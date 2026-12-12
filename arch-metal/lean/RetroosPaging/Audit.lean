import ArchAbi.AuditLib
import ArchAbi.Invariant
import RetroosPaging.TrustBase
import RetroosPaging.RustGuarantees
import RetroosPaging.KvmRefinement
import RetroosPaging.KernelHalf
import RetroosPaging.TrapClassify
import RetroosPaging.Ring0Trap
import RetroosPaging.PagingIsolation
import RetroosPaging.LowCowResume
import RetroosPaging.ModeAlignment
import RetroosPaging.TrapGlue

/-!
  RetroOS `arch-metal` Compile-Time Axiom Audit (`Audit.lean`)
  ============================================================

  Runs `ArchAbi.AuditLib.runAudit` at `lake build` time. The build fails unless:
    * every `@[retroos_headline]` theorem in `RetroosPaging.TrustBase`,
      `RetroosPaging.KernelHalf` and `RetroosPaging.TrapClassify` is listed
      below (and everything listed is tagged),
    * each headline depends only on base axioms plus its reviewed allowlist,
      never `sorryAx`,
    * no headline takes a hypothesis assuming an internal invariant or coupling
      (Rule 1) — those must be TrustBase axioms,
    * the joint witness `all_axioms_satisfiable` uses no RetroOS axioms, and
    * the modeled Rust frame-preservation obligations and their concrete
      instances use only base axioms, and
    * no other public theorem in `RetroosPaging.TrustBase` uses a RetroOS axiom.

  Adding an axiom to an allowlist below is the review point: it is the one
  place where a new unproved assumption becomes part of a headline's meaning.
-/

open Lean ArchAbi.AuditLib

namespace RetroosPaging.Audit

private def bootRing3 : List Name :=
  [``RetroosPaging.TrustBase.bootedCpu,
   ``RetroosPaging.TrustBase.bootedKernelFrames,
   ``RetroosPaging.TrustBase.bootedVectorBase,
   ``RetroosPaging.TrustBase.bootedKernelCs,
   ``RetroosPaging.TrustBase.bootedUserIntSel,
   ``RetroosPaging.TrustBase.boot_establishes_unified_ring3_inv,
   ``RetroosPaging.TrustBase.boot_idt_gp_pf_safe]

private def ring0Handler : List Name :=
  [``RetroosPaging.TrustBase.ring0Dispatch,
   ``RetroosPaging.TrustBase.ring0_resume_conforms,
   ``RetroosPaging.TrustBase.ring0_kernel_path_preserves_ring3_inv]

private def bootSupply : List Name :=
  [``RetroosPaging.TrustBase.bootedSupplyState,
   ``RetroosPaging.TrustBase.boot_establishes_supply_metal_coupling]

private def bootCow : List Name :=
  [``RetroosPaging.TrustBase.bootedVectorBase,
   ``RetroosPaging.TrustBase.bootedKernelCs,
   ``RetroosPaging.TrustBase.bootedUserIntSel,
   ``RetroosPaging.TrustBase.bootedCowCpu,
   ``RetroosPaging.TrustBase.bootedCowMetal,
   ``RetroosPaging.TrustBase.boot_establishes_cow_coupling]

private def editBackend : List Name :=
  [``RetroosPaging.TrustBase.MetalEditBackend,
   ``RetroosPaging.TrustBase.MetalEditBackend.inst,
   ``RetroosPaging.TrustBase.MetalEditBackend.toModel,
   ``RetroosPaging.TrustBase.MetalEditBackend.freshFrame,
   ``RetroosPaging.TrustBase.metal_edit_range_conforms]

private def rearrangeBackend : List Name :=
  [``RetroosPaging.TrustBase.MetalRearrangeBackend,
   ``RetroosPaging.TrustBase.MetalRearrangeBackend.inst,
   ``RetroosPaging.TrustBase.MetalRearrangeBackend.toModel,
   ``RetroosPaging.TrustBase.metal_rearrange_conforms]

def config : Config where
  scanModules := [`RetroosPaging.TrustBase, `RetroosPaging.KernelHalf,
                  `RetroosPaging.TrapClassify, `RetroosPaging.Ring0Trap]
  headlines :=
    [{ decl := ``RetroosPaging.TrustBase.retroos_ring3_isolation_full_run,
       axioms := bootRing3 ++ ring0Handler },
     { decl := ``RetroosPaging.TrustBase.retroos_ring3_isolation_until_first_trap,
       axioms := bootRing3 },
     { decl := ``RetroosPaging.TrustBase.retroos_frame_conservation_unconditional,
       axioms := bootSupply },
     { decl := ``RetroosPaging.TrustBase.retroos_teardown_zero_leak_unconditional,
       axioms := bootSupply },
     { decl := ``RetroosPaging.TrustBase.retroos_cow_pf_resume_long64_from_boot,
       axioms := bootCow },
     { decl := ``RetroosPaging.TrustBase.metal_edit_range_reserve_zero,
       axioms := editBackend },
     { decl := ``RetroosPaging.TrustBase.metal_rearrange_alias_memmove_safe,
       axioms := rearrangeBackend },
     -- Metal's kernel-half page-table writes: proved outright, no axioms.
     { decl := ``RetroosPaging.KernelHalf.kernel_half_isolated_e32 },
     { decl := ``RetroosPaging.KernelHalf.kernel_half_isolated_e64 },
     { decl := ``RetroosPaging.KernelHalf.ring1_window_spec },
     -- Metal's ring-3 guest trap routing (including register-only #GP route):
     -- proved outright, no axioms.
     { decl := ``RetroosPaging.TrapClassify.route_guest_trap_spec },
     -- Metal's ring-0 -> ring-3 exit funnel: proved outright, no axioms.
     { decl := ``RetroosPaging.Ring0Trap.guest_exit_core_spec }]
  witnesses := [``RetroosPaging.TrustBase.all_axioms_satisfiable]
  deniedInHypotheses :=
    [``RetroosPaging.UnifiedCpuIsolation.UnifiedRing3Inv,
     ``RetroosPaging.Ring3Isolation.RetroosRing3Inv,
     ``RetroosPaging.HardwareBridge.CpuMetalCoupling,
     ``RetroosPaging.HardwareBridge.CpuMetalCowCoupling,
     ``RetroosPaging.HardwareBridge.LowTreeCoupling,
     ``RetroosPaging.HardwareBridge.HighTreeCoupling,
     ``RetroosPaging.HardwareBridge.Long4LeafPathWF,
     ``RetroosPaging.SupplyRefinement.SupplyMetalCoupling,
     ``RetroosPaging.MetalMachine.MetalInv,
     ``ArchAbi.Invariant.ValidState,
     ``RetroosPaging.TrustBase.Ax1Body,
     ``RetroosPaging.TrustBase.Ax2Body,
     ``RetroosPaging.TrustBase.Ax3aBody,
     ``RetroosPaging.TrustBase.Ax3bBody,
     ``RetroosPaging.TrustBase.ResumeSafe,
     ``RetroosPaging.TrustBase.Ax4Body,
     ``RetroosPaging.TrustBase.Ax5Body,
     ``ArchAbi.MappingProofs.EditConformsBody,
     ``ArchAbi.MappingProofs.RearrangeConformsBody]

run_meta runAudit config

-- Unlike headlines about the booted implementation, these are model-level
-- conformance proofs and must not rely on any RetroOS behavioral axiom.
run_meta do
  let checks := [``ArchAbi.Refinement.machine_refines_caller_isolation,
    ``RetroosPaging.MetalMachine.metalAlpha_ignores_caller_memory,
    ``RetroosPaging.MetalMachine.metalMachineRefinement,
    ``RetroosPaging.AbiInstance.archMetalBackendContract,
    ``RetroosPaging.RustGuarantees.metal_rust_frame_condition,
    ``RetroosPaging.KvmRefinement.kvmMachineRefinement,
    ``RetroosPaging.LowCowResume.walkLegacy_writeLeafPteLegacy,
    ``RetroosPaging.LowCowResume.intelCpu_cow_pf_resume_legacy_refines,
    ``RetroosPaging.LowCowResume.walkPae_writeLeafPtePae,
    ``RetroosPaging.LowCowResume.intelCpu_cow_pf_resume_pae_refines,
    ``RetroosPaging.ModeAlignment.mode_geometry_core_spec,
    ``RetroosPaging.ModeAlignment.decide_mode_toggle_core_spec,
    ``RetroosPaging.ModeAlignment.exit_mode_toggle_preserves_alignment,
    ``RetroosPaging.ModeAlignment.root_switch_preserves_alignment,
    ``RetroosPaging.ModeAlignment.core_mode_trace_always_aligned,
    ``RetroosPaging.TrapGlue.is_hw_irq_spec,
    ``RetroosPaging.TrapGlue.normalize_vector_never_impossible,
    ``RetroosPaging.TrapGlue.is_allowed_ring1_msr_spec,
    ``RetroosPaging.TrapGlue.classify_user_exception_target_spec,
    ``RetroosPaging.TrapGlue.reflect_to_user_trap_guest_exit_safe,
    ``RetroosPaging.TrapGlue.apply_user_exception_guest_exit_safe,
    ``RetroosPaging.TrapGlue.reflect_softint_frame_guest_exit_safe,
    ``RetroosPaging.TrapGlue.reflect_user_pf_frame_guest_exit_safe,
    ``RetroosPaging.TrapGlue.try_toggle_vm86_guest_exit_safe,
    ``RetroosPaging.PagingIsolation.isPtFrame_preserved_by_leaf_write,
    ``RetroosPaging.PagingIsolation.leaf_pte_write_preserves_inv,
    ``RetroosPaging.PagingIsolation.zeroed_table_write_preserves_inv,
    ``RetroosPaging.PagingIsolation.zero_is_zeroed_table_word_safe,
    ``RetroosPaging.PagingIsolation.kernel_leaf_e64_is_leaf_word_safe,
    ``RetroosPaging.PagingIsolation.clear_hw_writable_e32_not_user_writable,
    ``RetroosPaging.PagingIsolation.clear_hw_writable_e64_leaf_word_safe,
    ``RetroosPaging.PagingIsolation.build_kernel_entry_e64_leaf_word_safe,
    ``RetroosPaging.PagingIsolation.ring0_paging_preserves_inv]
  for decl in checks do
    checkAxioms { decl := decl, axioms := [] }
  logInfo m!"Rust frame audit passed: {checks.length} model-level conformance checks"


end RetroosPaging.Audit
