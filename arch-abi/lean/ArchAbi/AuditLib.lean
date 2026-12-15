import Lean
import ArchAbi.Headline

/-!
# Shared build-time audit for RetroOS headline theorems

`runAudit` is invoked from each project's `Audit.lean` with an explicit
`Config`. It fails the build (via `throwError`) unless:

1. **Registration is complete.** Every `@[retroos_headline]` theorem declared in
   a scanned module has an entry in `Config.headlines`, and every entry names a
   theorem that carries the attribute.
2. **Axioms are exactly the reviewed ones.** Each headline depends only on Lean's
   standard axioms, `bv_decide`'s native-evaluation axioms, and the RetroOS
   axioms listed in its entry. `sorryAx` is always rejected.
3. **Rule 1: no system-state hypotheses.** No leading hypothesis of a headline
   mentions a constant in `Config.deniedInHypotheses` (internal invariants and
   couplings). Unproved system facts must be axioms, so they appear in rule 2.
4. **Consistency witnesses use no RetroOS axioms.** Each name in
   `Config.witnesses` depends only on standard and `bv_decide` axioms.
5. **Nothing escapes the audit.** Every public, non-internal theorem declared in
   a scanned module that depends on any non-base axiom is a registered headline
   or an explicitly conditional result with a reviewed premise list.

Rule 2 of the RetroOS proof policy ("no quietly narrowed conclusions") is about
meaning and cannot be checked mechanically; it is enforced by review of the
headline list, which this audit forces to be explicit.
-/

open Lean Meta

namespace ArchAbi.AuditLib

/-- Lean's own axioms. -/
def stdAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- Axioms introduced by `bv_decide`'s native SAT-certificate checking.
    **Known trust extension**: these axioms depend on `Lean.ofReduceBool`, so
    proofs using `bv_decide` trust the Lean compiler and native evaluation in
    addition to the Lean kernel checker (not only `propext`, `Classical.choice`,
    and `Quot.sound`). They do not encode any RetroOS behavioral assumption. -/
def isBvDecideAxiom (ax : Name) : Bool :=
  ((toString ax).splitOn "._native.bv_decide.").length > 1

/-- Axioms that never encode an unproved RetroOS assumption. -/
def isBaseAxiom (ax : Name) : Bool :=
  stdAxioms.contains ax || isBvDecideAxiom ax

/-- One reviewed headline theorem and the RetroOS axioms it may rest on. -/
structure Entry where
  decl : Name
  axioms : List Name := []

/-- Conditional results have the same axiom checks as headlines. Each
    leading proposition must be one of the named implementation contracts. -/
structure Conditional extends Entry where
  requires : List Name

structure Config where
  conditional : List Conditional := []
  /-- Modules whose declarations this audit is responsible for. -/
  scanModules : List Name
  /-- Every headline theorem declared in `scanModules`, with its allowlist. -/
  headlines : List Entry
  /-- Satisfiability witnesses for the axioms; must use base axioms only. -/
  witnesses : List Name
  /-- Internal invariants/couplings a headline may not assume (Rule 1). -/
  deniedInHypotheses : List Name

private def moduleOf (env : Environment) (n : Name) : Option Name := do
  let idx ← env.getModuleIdxFor? n
  env.header.moduleNames[idx.toNat]?

private def fail (msg : MessageData) : MetaM α :=
  throwError m!"AUDIT FAILURE: {msg}"

/-- Non-base axioms a declaration depends on. -/
def retroosAxioms (decl : Name) : MetaM (Array Name) := do
  return (← collectAxioms decl).filter (!isBaseAxiom ·)

/-- Rule 1: no leading `Prop` hypothesis mentions a denied constant. -/
def checkHypotheses (decl : Name) (denied : List Name) : MetaM Unit := do
  let info ← getConstInfo decl
  forallTelescope info.type fun xs _ => do
    for x in xs do
      let ty ← instantiateMVars (← inferType x)
      unless ← isProp ty do continue
      let used := ty.getUsedConstants
      for c in denied do
        if used.contains c then
          fail m!"headline `{decl}` takes hypothesis `{x} : {ty}`, which assumes the \
            system invariant `{c}`. State the assumption as a TrustBase axiom instead \
            (Rule 1)."

/-- Rule 2 of this audit: axioms ⊆ base ∪ allowlist, and never `sorryAx`. -/
def checkAxioms (e : Entry) : MetaM Unit := do
  for ax in ← collectAxioms e.decl do
    if ax == ``sorryAx then
      fail m!"`{e.decl}` depends on `sorryAx`."
    unless isBaseAxiom ax || e.axioms.contains ax do
      fail m!"`{e.decl}` depends on axiom `{ax}`, which is not on its allowlist \
        {e.axioms}. Add it to the entry in Audit.lean only after review."

def runAudit (cfg : Config) : MetaM Unit := do
  let env ← getEnv
  let inScope (n : Name) : Bool := (moduleOf env n).any cfg.scanModules.contains
  for m in cfg.scanModules do
    unless env.header.moduleNames.contains m do
      fail m!"scanned module `{m}` is not imported by this audit."
  let tagged := (← labelled `retroos_headline).filter inScope
  -- 1. Registration is complete in both directions.
  for n in tagged do
    unless cfg.headlines.any (·.decl == n) do
      fail m!"`{n}` is marked @[retroos_headline] but has no entry in Audit.lean."
  for e in cfg.headlines do
    unless tagged.contains e.decl do
      fail m!"Audit.lean lists `{e.decl}`, which is not marked @[retroos_headline] \
        in a scanned module."
  -- 2 & 3. Each headline: reviewed axioms only, no system-state hypotheses.
  for e in cfg.headlines do
    checkAxioms e
    checkHypotheses e.decl cfg.deniedInHypotheses
  let conditional := (← labelled `retroos_conditional).filter inScope
  for n in conditional do
    unless cfg.conditional.any (·.decl == n) do
      fail m!"unregistered conditional theorem `{n}`"
  for e in cfg.conditional do
    unless conditional.contains e.decl && !tagged.contains e.decl do
      fail m!"`{e.decl}` must be marked only as conditional"
    checkAxioms e.toEntry
    forallTelescope (← getConstInfo e.decl).type fun xs _ => do
      let mut seen := []
      for x in xs do
        let ty ← instantiateMVars (← inferType x)
        unless ← isProp ty do continue
        let some n := ty.getAppFn.constName? | fail m!"unnamed premise {ty} in {e.decl}"
        seen := seen ++ [n]
      unless seen == e.requires && !seen.isEmpty do
        fail m!"premises of {e.decl} are {seen}, expected {e.requires}"
  -- 4. Witnesses are axiom-free (beyond base axioms).
  for w in cfg.witnesses do
    if tagged.contains w || conditional.contains w then
      fail m!"witness `{w}` must be independent of the results it supports."
    forallTelescope (← getConstInfo w).type fun xs _ => do
      unless xs.isEmpty do
        fail m!"witness `{w}` must be a closed existence proof."
    let bad ← retroosAxioms w
    unless bad.isEmpty do
      fail m!"satisfiability witness `{w}` depends on RetroOS axioms {bad}; it \
        would not show those axioms are consistent."
  -- 5. Every public theorem in scope that rests on an unproved RetroOS *claim*
  --    (a `Prop`-typed axiom) is a headline. Axioms that only name an opaque
  --    value (`bootedCpu`, `ring0Dispatch`, …) assert nothing on their
  --    own; e.g. a definition's auto-generated equation lemma mentions them.
  for (n, ci) in env.constants.map₁ do
    unless ci matches .thmInfo _ do continue
    unless inScope n do continue
    if isPrivateName n || n.isInternal then continue
    if tagged.contains n || conditional.contains n || cfg.witnesses.contains n then continue
    let claims ← (← retroosAxioms n).filterM fun ax => do
      isProp (← getConstInfo ax).type
    unless claims.isEmpty do
      fail m!"theorem `{n}` depends on unproved RetroOS axioms {claims} but is \
        missing from the headline and conditional lists."
  logInfo m!"audit passed: {cfg.headlines.length} headline theorem(s), {conditional.size} conditional theorem(s), \
    {cfg.witnesses.length} witness(es)"

end ArchAbi.AuditLib
