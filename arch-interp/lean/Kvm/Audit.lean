import ArchAbi.AuditLib
import ArchAbi.Invariant
import X86.Audit
import Kvm.KvmRefinement
import Kvm.TrustBase

/-!
  RetroOS `arch-interp` (KVM) Compile-Time Axiom Audit (`Audit.lean`)
  ===================================================================

  Audits both the KVM mailbox refinement and the KVM Ring-3 isolation headlines
  (which inherit Axiom 3a from `X86` without depending on `Metal`).
-/

open Lean ArchAbi.AuditLib

namespace Kvm.Audit

private def kvmBootRing3 : List Name :=
  [``Kvm.TrustBase.kvmPreBootCpu,
   ``Kvm.TrustBase.kvmBootedCpu,
   ``Kvm.TrustBase.kvmKernelFrames,
   ``Kvm.TrustBase.kvmVectorBase,
   ``Kvm.TrustBase.kvm_boot_from_pre_mem_safe]

private def kvmRing0Handler : List Name :=
  [``X86.TrustBase.x86HwModel,
   ``X86.TrustBase.x86_hw_spec,
   ``Kvm.TrustBase.kvm_proxy_preserves_ring3_inv] ++
  X86.Audit.dispatchOpaqueDecls

def config : Config where
  scanModules := [`Kvm.TrustBase, `Kvm.KvmRefinement]
  headlines :=
    [{ decl := ``Kvm.TrustBase.kvm_ring3_isolation_full_run,
       axioms := kvmBootRing3 ++ kvmRing0Handler },
     { decl := ``Kvm.TrustBase.kvm_ring3_isolation_until_first_trap,
       axioms := kvmBootRing3 }]
  witnesses := [``Kvm.TrustBase.kvm_axioms_satisfiable]
  deniedInHypotheses :=
    [``X86.UnifiedCpuIsolation.UnifiedRing3Inv,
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
