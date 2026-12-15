import ArchAbi.AuditLib
import ArchAbi.Invariant
import X86.Audit
import Kvm.KvmRefinement
import Kvm.TrustBase

/-!
  RetroOS `arch-interp` (KVM) Compile-Time Axiom Audit (`Audit.lean`)
  ===================================================================

  Audits both the KVM mailbox refinement and the KVM Ring-3 isolation results,
  including the explicit x86 refinement and proxy premises.
-/

open Lean ArchAbi.AuditLib

namespace Kvm.Audit

private def kvmBootRing3 : List Name :=
  [``Kvm.TrustBase.kvmPreBootCpu,
   ``Kvm.TrustBase.kvmBootedCpu,
   ``Kvm.TrustBase.kvmKernelFrames,
   ``Kvm.TrustBase.kvmVectorBase,
   ``Kvm.TrustBase.kvm_boot_from_pre_mem_safe]

def config : Config where
  scanModules := [`Kvm.TrustBase, `Kvm.KvmRefinement]
  conditional :=
    [{ decl := ``Kvm.TrustBase.kvm_ring3_isolation_full_run,
       axioms := kvmBootRing3 ++ X86.Audit.transitionOpaqueDecls,
       requires := [``X86.RealDispatch.HwSpec, ``X86.RealDispatch.CoreSteps,
         ``Kvm.TrustBase.kvm_proxy_preserves_ring3_inv] }]
  headlines :=
    [{ decl := ``Kvm.TrustBase.kvm_ring3_isolation_until_first_trap,
       axioms := kvmBootRing3 }]
  witnesses := [``Kvm.TrustBase.kvm_axioms_satisfiable]
  deniedInHypotheses :=
    [``X86.RealDispatch.HwSpec, ``X86.RealDispatch.CoreSteps,
     ``Kvm.TrustBase.kvm_proxy_preserves_ring3_inv,
     ``X86.UnifiedCpuIsolation.UnifiedRing3Inv,
     ``ArchAbi.Invariant.ValidState,
     ``X86.SystemIsolation.Ax1Body,
     ``X86.SystemIsolation.Ax2Body,
     ``X86.SystemIsolation.Ax3aBody,
     ``X86.SystemIsolation.Ax3bBody,
     ``X86.SystemIsolation.ResumeSafe,
     ``X86.BootProofs.PreBootMemSafe,
     ``X86.BootProofs.FunctionalBootFrom]

run_meta runAudit config

run_meta do
  let checks := [
    ``Kvm.KvmRefinement.kvmMachineRefinement,
    ``Kvm.KvmRefinement.metal_kvm_equivalence]
  for decl in checks do
    checkAxioms { decl := decl, axioms := [] }
  logInfo m!"Kvm model audit passed: {checks.length} model-level conformance checks"

end Kvm.Audit
