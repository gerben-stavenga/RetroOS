import ArchAbi.AuditLib
import ArchAbi.Invariant
import X86.Audit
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
  [``Metal.TrustBase.preBootCpu,
   ``Metal.TrustBase.bootedCpu,
   ``Metal.TrustBase.bootedKernelFrames,
   ``Metal.TrustBase.bootedVectorBase,
   ``Metal.TrustBase.boot_from_pre_mem_safe]

private def bootSupply : List Name :=
  [``Metal.TrustBase.bootedSupplyState,
   ``Metal.TrustBase.boot_establishes_supply_metal_coupling]

private def bootCow : List Name :=
  [``Metal.TrustBase.bootedVectorBase,
   ``Metal.TrustBase.bootedCowCpu,
   ``Metal.TrustBase.bootedCowMetal,
   ``Metal.TrustBase.boot_establishes_cow_coupling]

def config : Config where
  scanModules := [`Metal.TrustBase]
  conditional :=
    [{ decl := ``Metal.TrustBase.retroos_ring3_isolation_full_run,
       axioms := bootRing3 ++ X86.Audit.transitionOpaqueDecls,
       requires := [``X86.RealDispatch.HwSpec, ``X86.RealDispatch.CoreSteps,
         ``Metal.TrustBase.ring0_kernel_path_preserves_ring3_inv] }]
  headlines :=
    [{ decl := ``Metal.TrustBase.retroos_ring3_isolation_until_first_trap,
       axioms := bootRing3 },
     { decl := ``Metal.TrustBase.retroos_frame_conservation_unconditional,
       axioms := bootSupply },
     { decl := ``Metal.TrustBase.retroos_teardown_zero_leak_unconditional,
       axioms := bootSupply },
     { decl := ``Metal.TrustBase.retroos_cow_pf_resume_long64_from_boot,
       axioms := bootCow }]
  witnesses := [``Metal.TrustBase.all_axioms_satisfiable]
  deniedInHypotheses :=
    [``X86.RealDispatch.HwSpec, ``X86.RealDispatch.CoreSteps,
     ``Metal.TrustBase.ring0_kernel_path_preserves_ring3_inv,
     ``X86.UnifiedCpuIsolation.UnifiedRing3Inv,
     ``X86.Ring3Isolation.RetroosRing3Inv,
     ``X86.HardwareBridge.CpuMetalCoupling,
     ``X86.HardwareBridge.CpuMetalCowCoupling,
     ``X86.HardwareBridge.LowTreeCoupling,
     ``X86.HardwareBridge.HighTreeCoupling,
     ``X86.HardwareBridge.Long4LeafPathWF,
     ``X86.SupplyRefinement.SupplyMetalCoupling,
     ``X86.MetalMachine.MetalInv,
     ``ArchAbi.Invariant.ValidState,
     ``X86.SystemIsolation.Ax1Body,
     ``X86.SystemIsolation.Ax2Body,
     ``X86.SystemIsolation.Ax3aBody,
     ``X86.SystemIsolation.Ax3bBody,
     ``X86.SystemIsolation.ResumeSafe,
     ``X86.BootProofs.PreBootMemSafe,
     ``X86.BootProofs.FunctionalBootFrom,
     ``X86.SystemIsolation.Ax4Body,
     ``X86.SystemIsolation.Ax5Body]

run_meta runAudit config

run_meta do
  checkAxioms { decl := ``Metal.RustGuarantees.metal_rust_frame_condition, axioms := [] }
  logInfo m!"Metal Rust frame audit passed"

end Metal.Audit
