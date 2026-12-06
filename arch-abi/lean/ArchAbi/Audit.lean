/-
  RetroOS `arch-abi` Compile-Time Axiom Audit (`Audit.lean`)
  ==========================================================

  Enforces at `lake build` time that:
    1. No headline theorem in `ArchAbi.TrustBase` uses `sorryAx` or any axiom
       outside its explicit allowlist.
    2. `archAbi_trustbase_axioms_satisfiable` uses ONLY standard Lean axioms
       (`propext`, `Classical.choice`, `Quot.sound`) — proving the TCB axioms
       are consistent.
-/

import Lean
import ArchAbi.TrustBase

open Lean

namespace ArchAbi.Audit

private def stdAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

private def checkAxiomAllowlist (decl : Name) (extraAllowed : List Name) : CoreM Unit := do
  let axioms ← Lean.collectAxioms decl
  let allowed := stdAxioms ++ extraAllowed
  for ax in axioms do
    if ax == ``sorryAx then
      throwError "AUDIT FAILURE: `{decl}` depends on `sorryAx`!"
    if !allowed.contains ax then
      throwError "AUDIT FAILURE: `{decl}` depends on unapproved axiom `{ax}`!\nAllowed extra axioms: {extraAllowed}"

-- 1. Consistency witness: ZERO custom axioms allowed
#eval checkAxiomAllowlist ``ArchAbi.TrustBase.archAbi_trustbase_axioms_satisfiable []

-- 2. Headline theorems: ONLY their explicit `TrustBase` backend conformance axioms
#eval checkAxiomAllowlist ``ArchAbi.TrustBase.real_edit_range_reserve_zero
  [``ArchAbi.TrustBase.RealEditBackend,
   ``ArchAbi.TrustBase.RealEditBackend.inst,
   ``ArchAbi.TrustBase.RealEditBackend.toModel,
   ``ArchAbi.TrustBase.RealEditBackend.freshFrame,
   ``ArchAbi.TrustBase.real_edit_range_conforms]

#eval checkAxiomAllowlist ``ArchAbi.TrustBase.real_rearrange_alias_memmove_safe
  [``ArchAbi.TrustBase.RealRearrangeBackend,
   ``ArchAbi.TrustBase.RealRearrangeBackend.inst,
   ``ArchAbi.TrustBase.RealRearrangeBackend.toModel,
   ``ArchAbi.TrustBase.real_rearrange_conforms]

end ArchAbi.Audit
