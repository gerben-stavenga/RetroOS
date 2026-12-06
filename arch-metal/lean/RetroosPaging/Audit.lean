/-
  RetroOS `arch-metal` Compile-Time Axiom Audit (`Audit.lean`)
  ============================================================

  Enforces at `lake build` time that:
    1. No headline theorem in `RetroosPaging.TrustBase` uses `sorryAx` or any
       axiom outside its explicit allowlist.
    2. All three axiom satisfiability witnesses (`axioms_1_2_3_satisfiable`,
       `axiom_4_satisfiable`, `axiom_5_satisfiable`) use ZERO custom `TrustBase`
       axioms and ZERO `sorryAx` — guaranteeing the TCB axioms cannot derive `False`.
-/

import Lean
import RetroosPaging.TrustBase

open Lean

namespace RetroosPaging.Audit

private def stdAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

private def isBvDecideAxiom (ax : Name) : Bool :=
  ((toString ax).splitOn "_native.bv_decide.").length > 1

private def checkAxiomAllowlist (decl : Name) (extraAllowed : List Name)
    (allowBvDecide : Bool := false) : CoreM Unit := do
  let axioms ← Lean.collectAxioms decl
  let allowed := stdAxioms ++ extraAllowed
  for ax in axioms do
    if ax == ``sorryAx then
      throwError "AUDIT FAILURE: `{decl}` depends on `sorryAx`!"
    if !allowed.contains ax && !(allowBvDecide && isBvDecideAxiom ax) then
      throwError "AUDIT FAILURE: `{decl}` depends on unapproved axiom `{ax}`!\nAllowed extra axioms: {extraAllowed}"

-- 1. Satisfiability witnesses: ZERO custom TrustBase axioms allowed!
#eval checkAxiomAllowlist ``RetroosPaging.TrustBase.axioms_1_2_3_satisfiable [] (allowBvDecide := true)
#eval checkAxiomAllowlist ``RetroosPaging.TrustBase.axiom_4_satisfiable [] (allowBvDecide := false)
#eval checkAxiomAllowlist ``RetroosPaging.TrustBase.axiom_5_satisfiable [] (allowBvDecide := true)

-- 2. Headline theorems: ONLY their explicit TrustBase axioms allowed!
#eval checkAxiomAllowlist ``RetroosPaging.TrustBase.retroos_ring3_isolation_full_run
  [``RetroosPaging.TrustBase.bootedCpu,
   ``RetroosPaging.TrustBase.bootedKernelFrames,
   ``RetroosPaging.TrustBase.bootedVectorBase,
   ``RetroosPaging.TrustBase.bootedKernelCs,
   ``RetroosPaging.TrustBase.bootedUserIntSel,
   ``RetroosPaging.TrustBase.boot_establishes_unified_ring3_inv,
   ``RetroosPaging.TrustBase.boot_idt_gp_pf_safe,
   ``RetroosPaging.TrustBase.ring0HandleAndResume,
   ``RetroosPaging.TrustBase.ring0_handler_preserves_ring3_inv]
  (allowBvDecide := true)

#eval checkAxiomAllowlist ``RetroosPaging.TrustBase.retroos_ring3_isolation_until_first_trap
  [``RetroosPaging.TrustBase.bootedCpu,
   ``RetroosPaging.TrustBase.bootedKernelFrames,
   ``RetroosPaging.TrustBase.bootedVectorBase,
   ``RetroosPaging.TrustBase.bootedKernelCs,
   ``RetroosPaging.TrustBase.bootedUserIntSel,
   ``RetroosPaging.TrustBase.boot_establishes_unified_ring3_inv,
   ``RetroosPaging.TrustBase.boot_idt_gp_pf_safe]
  (allowBvDecide := true)

#eval checkAxiomAllowlist ``RetroosPaging.TrustBase.retroos_frame_conservation_unconditional
  [``RetroosPaging.TrustBase.bootedSupplyState,
   ``RetroosPaging.TrustBase.boot_establishes_supply_metal_coupling]
  (allowBvDecide := false)

#eval checkAxiomAllowlist ``RetroosPaging.TrustBase.retroos_teardown_zero_leak_unconditional
  [``RetroosPaging.TrustBase.bootedSupplyState,
   ``RetroosPaging.TrustBase.boot_establishes_supply_metal_coupling]
  (allowBvDecide := false)

#eval checkAxiomAllowlist ``RetroosPaging.TrustBase.retroos_cow_pf_resume_long64_from_boot
  [``RetroosPaging.TrustBase.bootedVectorBase,
   ``RetroosPaging.TrustBase.bootedKernelCs,
   ``RetroosPaging.TrustBase.bootedUserIntSel,
   ``RetroosPaging.TrustBase.bootedCowCpu,
   ``RetroosPaging.TrustBase.bootedCowMetal,
   ``RetroosPaging.TrustBase.boot_establishes_cow_coupling]
  (allowBvDecide := true)

end RetroosPaging.Audit
