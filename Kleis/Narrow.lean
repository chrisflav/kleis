import Kleis.Service.Registry
import Kleis.Spec

/-!
# Narrowings

A narrowing takes away from a token, per service, in the words of the service's extension:

```
mail: only read, flag
caldav: only read
github: repositories leanprover/lean4, leanprover-community/batteries
services: mail, caldav, github
```

`services:` confines the token to the services it names: a request to any other service is
refused (`reject if request_service($s), !["mail", "caldav"].contains($s);`). Passthrough hosts
belong to no service and are not affected.

`only` is compiled into one `reject if` per service:

```
reject if request_service("mail"), operation($op), !["list_mailboxes", …, "set_flags"].contains($op);
```

`repositories` confines a service's requests to the repositories it names, and refuses its
requests about no repository at all (`GET /user`, a search, a GraphQL query), so that the
narrowing cannot be stepped around by a request that names none:

```
reject if request_service("github"), repository($o, $r),
  !($o + "/" + $r).matches("^[lL][eE]…[4]$|^[lL][eE]…[sS]$");
reject if request_service("github"), request_lacks("repository");
```

GitHub reads owner and repository names without regard to case, and so does the narrowing: each
letter is matched in either case and every other character as a one-character class, anchored.
Datalog cannot ask whether a fact is absent, so the second reject reads a fact kleis asserts for
each of a manifest's `resources` predicates a request has no fact under
(`Service.Manifest.lacking`). The form is refused for a service whose manifest never emits
`repository`, or does not list it among its `resources`.

A reject and not a `check if`: a token's checks are also evaluated where there is no request at
all — at the daemon's own endpoints, for a passthrough tunnel (`Proxy.tokenHolds`) — and a
`check if request_service(…)` would fail there, locking a narrowed token out of its own card. A
reject fires only on a request to the service it names, and leaves everything else alone.

A narrowing only adds checks, so it can only refuse, and several accumulate as an intersection:
`github: only fetch` with `github: repositories a/b` lets through fetches of `a/b` alone. Groups
are expanded when it is compiled; a spec edited afterwards does not change it.
-/

namespace Kleis
namespace Narrow

open LeanBiscuit

/-- An owner GitHub would accept: letters, digits and hyphens, not beginning with a hyphen, at
most 39 characters. -/
private def validOwner (o : String) : Bool :=
  0 < o.length && o.length ≤ 39 && !o.startsWith "-"
    && o.all fun c => c.isAlphanum || c == '-'

/-- A repository name GitHub would accept: letters, digits, `.`, `_` and `-`, at most 100
characters, neither `.` nor `..`. -/
private def validRepo (r : String) : Bool :=
  0 < r.length && r.length ≤ 100 && r != "." && r != ".."
    && r.all fun c => c.isAlphanum || c == '.' || c == '_' || c == '-'

/-- A regular expression matching exactly `s` without regard to case: each letter as `[xX]`,
every other character as a one-character class, anchored at both ends. -/
def anyCase (s : String) : String :=
  let cls (c : Char) : String :=
    if c.toLower != c.toUpper then s!"[{c.toLower}{c.toUpper}]" else s!"[{c}]"
  "^" ++ String.join (s.toList.map cls) ++ "$"

/-- Compile `svc: repositories owner/name, owner/name` to its two rejects. -/
private def repositories (manifest : Service.Manifest) (svc rest : String) :
    Except String String := do
  let names := (rest.splitOn ",").map Str.trim |>.filter (!·.isEmpty)
  if names.isEmpty then throw s!"the narrowing of `{svc}` names no repository"
  for n in names do
    match n.splitOn "/" with
    | [o, r] =>
      if !validOwner o then throw s!"`{n}`: `{o}` is not an owner GitHub allows"
      if !validRepo r then throw s!"`{n}`: `{r}` is not a repository name"
      if (Str.toLowerAscii r).endsWith ".git" then
        throw s!"`{n}`: name the repository without `.git`"
    | _ => throw s!"a repository is `owner/name`, not `{n}`"
  -- What the second reject reads is asserted only for the manifest's `resources`; and a
  -- service that never says what repository a request is about has nothing to confine.
  let emits := manifest.routes.any (·.emit.any (·.predicate.name == "repository"))
    || manifest.facts.any (·.predicate.name == "repository")
    || manifest.rules.any (·.head.name == "repository")
  if !emits || !manifest.resourceNames.contains "repository" then
    throw s!"`{svc}` says of no request what repository it is about"
  let lowered := (names.map Str.toLowerAscii).eraseDups
  let pattern := "|".intercalate (lowered.map anyCase)
  let q := Spec.quote svc
  return s!"reject if request_service({q}), repository($o, $r), " ++
    s!"!($o + \"/\" + $r).matches({Spec.quote pattern});\n" ++
    s!"reject if request_service({q}), request_lacks(\"repository\");"

/-- Compile one narrowing line to the datalog of its reject. -/
def toDatalog (registry : Service.Registry) (line : String) : Except String String := do
  let some (svc, rest) := Str.splitOnce? line ":"
    | throw s!"a narrowing is `service: only op, op`, not `{line}`"
  let svc := Str.trim svc
  let rest := Str.trim rest
  -- `services: zulip, mail` confines the token to those services: a request to any other is
  -- refused, whatever its spec or grants reach. Passthrough is not a service and is unaffected.
  if svc == "services" then
    let names := (rest.splitOn ",").map Str.trim |>.filter (!·.isEmpty)
    if names.isEmpty then throw "`services:` names at least one service"
    for n in names do
      if (registry.manifest? n).isNone then throw s!"`{n}` is not a service kleis knows"
    let list := Spec.Value.render (.list (names.eraseDups.map .str))
    return s!"reject if request_service($s), !{list}.contains($s);"
  let some manifest := registry.manifest? svc
    | throw s!"`{svc}` is not a service kleis knows"
  if rest == "repositories" || rest.startsWith "repositories " then
    return (← repositories manifest svc (Str.stripPrefix rest "repositories"))
  if !rest.startsWith "only " then
    throw s!"a narrowing says `only` or `repositories`: `{svc}: only read`"
  let names := ((Str.stripPrefix rest "only ").splitOn ",").map Str.trim |>.filter (!·.isEmpty)
  if names.isEmpty then throw s!"the narrowing of `{svc}` names no operation"
  let ops := Service.Manifest.operations manifest
  let mut allowed : List String := []
  for n in names do
    let expanded := match registry.extension? svc with
      | some e => e.expand ops n
      | none => if ops.contains n then some [n] else none
    match expanded with
    | some os => allowed := allowed ++ os
    | none => throw s!"`{n}` is neither an operation of `{svc}` nor a group it defines"
  let list := Spec.Value.render (.list (allowed.eraseDups.map .str))
  pure s!"reject if request_service({Spec.quote svc}), operation($op), !{list}.contains($op);"

/-- Compile narrowings to checks. -/
def compile (registry : Service.Registry) (lines : List String) :
    Except String (List Builder.Check) := do
  let mut checks : List Builder.Check := []
  for l in lines do
    let src ← toDatalog registry l
    match Parser.parseBlock src with
    | .ok b => checks := checks ++ b.checks
    | .error e => throw s!"the narrowing `{l}` did not compile: {e}"
  pure checks

end Narrow
end Kleis
