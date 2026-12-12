import ArchAbi.AuditLib
import ArchAbi.Invariant
import Metal.TrustBase
import Metal.RustGuarantees

/-!
  RetroOS `arch-metal` Compile-Time Axiom Audit (`Audit.lean`)
  ============================================================

  Runs `ArchAbi.AuditLib.runAudit` at `lake build` time. The build fails unless:
    * every `@[retroos_headline]` theorem in `Metal.TrustBase` is listed below
      (and everything listed is tagged),
    * each headline depends only on base axioms plus its reviewed allowlist,
      never `sorryAx`,
    * no headline takes a hypothesis assuming an internal invariant or coupling
      (Rule 1) — those must be TrustBase axioms,
    * the joint witness `all_axioms_satisfiable` uses no RetroOS axioms, and
    * no other public theorem in `Metal.TrustBase` uses a RetroOS axiom.
-/

open Lean ArchAbi.AuditLib

namespace Metal.Audit

private def bootRing3 : List Name :=
  [``Metal.TrustBase.bootedCpu,
   ``Metal.TrustBase.bootedKernelFrames,
   ``Metal.TrustBase.bootedVectorBase,
   ``Metal.TrustBase.bootedKernelCs,
   ``Metal.TrustBase.bootedUserIntSel,
   ``Metal.TrustBase.boot_establishes_unified_ring3_inv,
   ``Metal.TrustBase.boot_idt_gp_pf_safe]

private def ring0Handler : List Name :=
  [``Metal.TrustBase.ring0Dispatch,
   ``Metal.TrustBase.ring0_resume_conforms,
   ``Metal.TrustBase.ring0_kernel_path_preserves_ring3_inv]

private def bootSupply : List Name :=
  [``Metal.TrustBase.bootedSupplyState,
   ``Metal.TrustBase.boot_establishes_supply_metal_coupling]

private def bootCow : List Name :=
  [``Metal.TrustBase.bootedVectorBase,
   ``Metal.TrustBase.bootedKernelCs,
   ``Metal.TrustBase.bootedUserIntSel,
   ``Metal.TrustBase.bootedCowCpu,
   ``Metal.TrustBase.bootedCowMetal,
   ``Metal.TrustBase.boot_establishes_cow_coupling]

private def editBackend : List Name :=
  [``Metal.TrustBase.MetalEditBackend,
   ``Metal.TrustBase.MetalEditBackend.inst,
   ``Metal.TrustBase.MetalEditBackend.toModel,
   ``Metal.TrustBase.MetalEditBackend.freshFrame,
   ``Metal.TrustBase.metal_edit_range_conforms]

private def rearrangeBackend : List Name :=
  [``Metal.TrustBase.MetalRearrangeBackend,
   ``Metal.TrustBase.MetalRearrangeBackend.inst,
   ``Metal.TrustBase.MetalRearrangeBackend.toModel,
   ``Metal.TrustBase.metal_rearrange_conforms]

def config : Config where
  scanModules := [`Metal.TrustBase]
  headlines :=
    [{ decl := ``Metal.TrustBase.retroos_ring3_isolation_full_run,
       axioms := bootRing3 ++ ring0Handler },
     { decl := ``Metal.TrustBase.retroos_ring3_isolation_until_first_trap,
       axioms := bootRing3 },
     { decl := ``Metal.TrustBase.retroos_frame_conservation_unconditional,
       axioms := bootSupply },
     { decl := ``Metal.TrustBase.retroos_teardown_zero_leak_unconditional,
       axioms := bootSupply },
     { decl := ``Metal.TrustBase.retroos_cow_pf_resume_long64_from_boot,
       axioms := bootCow },
     { decl := ``Metal.TrustBase.metal_edit_range_reserve_zero,
       axioms := editBackend },
     { decl := ``Metal.TrustBase.metal_rearrange_alias_memmove_safe,
       axioms := rearrangeBackend }]
  witnesses := [``Metal.TrustBase.all_axioms_satisfiable]
  deniedInHypotheses :=
    [``X86.UnifiedCpuIsolation.UnifiedRing3Inv,
     ``X86.Ring3Isolation.RetroosRing3Inv,
     ``X86.HardwareBridge.CpuMetalCoupling,
     ``X86.HardwareBridge.CpuMetalCowCoupling,
     ``X86.HardwareBridge.LowTreeCoupling,
     ``X86.HardwareBridge.HighTreeCoupling,
     ``X86.HardwareBridge.Long4LeafPathWF,
     ``X86.SupplyRefinement.SupplyMetalCoupling,
     ``X86.MetalMachine.MetalInv,
     ``ArchAbi.Invariant.ValidState,
     ``Metal.TrustBase.Ax1Body,
     ``Metal.TrustBase.Ax2Body,
     ``Metal.TrustBase.Ax3aBody,
     ``Metal.TrustBase.Ax3bBody,
     ``Metal.TrustBase.ResumeSafe,
     ``Metal.TrustBase.Ax4Body,
     ``Metal.TrustBase.Ax5Body,
     ``ArchAbi.MappingProofs.EditConformsBody,
     ``ArchAbi.MappingProofs.RearrangeConformsBody]

run_meta runAudit config

run_meta do
  checkAxioms { decl := ``Metal.RustGuarantees.metal_rust_frame_condition, axioms := [] }
  logInfo m!"Metal Rust frame audit passed"

end Metal.Audit
