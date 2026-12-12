import ArchAbi.AuditLib
import ArchAbi.Invariant
import Kvm.KvmRefinement

/-!
  RetroOS `arch-interp` (KVM) Compile-Time Axiom Audit (`Audit.lean`)
  ===================================================================

  Audits the hosted KVM refinement proofs against `ArchAbi` and `X86`.
-/

open Lean ArchAbi.AuditLib

namespace Kvm.Audit

def config : Config where
  scanModules := [`Kvm.KvmRefinement]
  headlines := []
  witnesses := []
  deniedInHypotheses := [``ArchAbi.Invariant.ValidState]

run_meta runAudit config

run_meta do
  let checks := [
    ``Kvm.KvmRefinement.kvmMachineRefinement,
    ``Kvm.KvmRefinement.metal_kvm_equivalence]
  for decl in checks do
    checkAxioms { decl := decl, axioms := [] }
  logInfo m!"Kvm model audit passed: {checks.length} model-level conformance checks"

end Kvm.Audit
