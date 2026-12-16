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

def config : Config where
  scanModules := [`Kvm.TrustBase, `Kvm.KvmRefinement]
  headlines := []
  conditional :=
    [{ decl := ``Kvm.TrustBase.kvm_ring3_isolation_full_run,
       axioms := X86.Audit.transitionOpaqueDecls,
       requires := [``X86.BootProofs.FunctionalBootFrom, ``X86.RealDispatch.HwSpec,
         ``Kvm.TrustBase.kvm_proxy_preserves_ring3_inv] },
     { decl := ``Kvm.TrustBase.kvm_ring3_isolation_until_first_trap,
       requires := [``X86.BootProofs.FunctionalBootFrom] }]
  witnesses := [``Kvm.TrustBase.kvm_boot_inhabited]

run_meta runAudit config

run_meta do
  let checks := [
    ``Kvm.KvmRefinement.kvmMachineRefinement,
    ``Kvm.KvmRefinement.metal_kvm_equivalence]
  for decl in checks do
    checkAxioms { decl := decl, axioms := [] }
  logInfo m!"Kvm model audit passed: {checks.length} model-level conformance checks"

end Kvm.Audit
