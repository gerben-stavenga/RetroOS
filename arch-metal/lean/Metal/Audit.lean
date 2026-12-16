import ArchAbi.AuditLib
import ArchAbi.Invariant
import X86.Audit
import Metal.TrustBase
import Metal.RustGuarantees

/-!
  RetroOS `arch-metal` Compile-Time Axiom Audit (`Audit.lean`)
  ============================================================

  Each outstanding boot, hardware and handler premise is audited below.
-/

open Lean ArchAbi.AuditLib

namespace Metal.Audit

def config : Config where
  scanModules := [`Metal.TrustBase]
  headlines := []
  conditional :=
    [{ decl := ``Metal.TrustBase.retroos_ring3_isolation_full_run,
       axioms := X86.Audit.transitionOpaqueDecls,
       requires := [``X86.BootProofs.FunctionalBootFrom, ``X86.RealDispatch.HwSpec,
         ``Metal.TrustBase.ring0_kernel_path_preserves_ring3_inv] },
     { decl := ``Metal.TrustBase.retroos_ring3_isolation_until_first_trap,
       requires := [``X86.BootProofs.FunctionalBootFrom] },
     { decl := ``Metal.TrustBase.retroos_frame_conservation,
       requires := [``X86.SystemIsolation.Ax4Body, ``X86.SupplyRefinement.CoupledTrace] },
     { decl := ``Metal.TrustBase.retroos_teardown_zero_leak,
       requires := [``X86.SystemIsolation.Ax4Body, ``X86.SupplyRefinement.CoupledTrace,
         ``Metal.TrustBase.TornDown] },
     { decl := ``Metal.TrustBase.retroos_cow_pf_resume_long64_from_boot,
       requires := [``X86.SystemIsolation.Ax5Body, ``Eq] }]
  witnesses := [``Metal.TrustBase.boot_models_inhabited]

run_meta runAudit config

run_meta do
  checkAxioms { decl := ``Metal.RustGuarantees.metal_rust_frame_condition, axioms := [] }
  logInfo m!"Metal Rust frame audit passed"

end Metal.Audit
