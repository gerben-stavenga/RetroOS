import ArchAbi.AuditLib
import ArchAbi.Invariant
import X86.KernelHalf
import X86.TrapClassify
import X86.Ring0Trap
import X86.PagingIsolation
import X86.LowMmu
import X86.LowCowResume
import X86.ModeAlignment
import X86.TrapGlue
import X86.AbiInstance
import X86.SupplyRefinement
import X86.BootProofs
import X86.X86MappingProofs
import X86.TrustBase

/-!
  RetroOS `arch-x86` Compile-Time Axiom Audit (`Audit.lean`)
  ==========================================================

  `arch-x86` is shared between bare metal (`arch-metal`) and hosted KVM
  (`arch-interp`) and declares **zero** custom behavioral axioms.
  Every `@[retroos_headline]` theorem and model-level proof in `X86` must
  depend only on standard Lean axioms and `bv_decide`.
-/

open Lean ArchAbi.AuditLib

namespace X86.Audit

private def editBackend : List Name :=
  [``X86.TrustBase.X86EditBackend,
   ``X86.TrustBase.X86EditBackend.inst,
   ``X86.TrustBase.X86EditBackend.toModel,
   ``X86.TrustBase.X86EditBackend.freshFrame,
   ``X86.TrustBase.x86_edit_range_conforms]

private def rearrangeBackend : List Name :=
  [``X86.TrustBase.X86RearrangeBackend,
   ``X86.TrustBase.X86RearrangeBackend.inst,
   ``X86.TrustBase.X86RearrangeBackend.toModel,
   ``X86.TrustBase.x86_rearrange_conforms]

def config : Config where
  scanModules := [`X86.TrustBase, `X86.KernelHalf, `X86.TrapClassify, `X86.Ring0Trap]
  headlines :=
    [{ decl := ``X86.TrustBase.x86_edit_range_reserve_zero,
       axioms := editBackend },
     { decl := ``X86.TrustBase.x86_rearrange_alias_memmove_safe,
       axioms := rearrangeBackend },
     { decl := ``X86.KernelHalf.kernel_half_isolated_e32 },
     { decl := ``X86.KernelHalf.kernel_half_isolated_e64 },
     { decl := ``X86.KernelHalf.ring1_window_spec },
     { decl := ``X86.TrapClassify.route_guest_trap_spec },
     { decl := ``X86.Ring0Trap.guest_exit_core_spec }]
  witnesses := [``X86.TrustBase.x86_trustbase_axioms_satisfiable]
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
     ``ArchAbi.MappingProofs.EditConformsBody,
     ``ArchAbi.MappingProofs.RearrangeConformsBody]

run_meta runAudit config

run_meta do
  let checks := [``ArchAbi.Refinement.machine_refines_caller_isolation,
    ``X86.MetalMachine.metalAlpha_ignores_caller_memory,
    ``X86.MetalMachine.metalMachineRefinement,
    ``X86.AbiInstance.archMetalBackendContract,
    ``X86.LowCowResume.walkLegacy_writeLeafPteLegacy,
    ``X86.LowCowResume.intelCpu_cow_pf_resume_legacy_refines,
    ``X86.LowCowResume.walkPae_writeLeafPtePae,
    ``X86.LowCowResume.intelCpu_cow_pf_resume_pae_refines,
    ``X86.ModeAlignment.mode_geometry_core_spec,
    ``X86.ModeAlignment.decide_mode_toggle_core_spec,
    ``X86.ModeAlignment.exit_mode_toggle_preserves_alignment,
    ``X86.ModeAlignment.root_switch_preserves_alignment,
    ``X86.ModeAlignment.core_mode_trace_always_aligned,
    ``X86.TrapGlue.is_hw_irq_spec,
    ``X86.TrapGlue.normalize_vector_never_impossible,
    ``X86.TrapGlue.is_allowed_ring1_msr_spec,
    ``X86.TrapGlue.classify_user_exception_target_spec,
    ``X86.TrapGlue.reflect_to_user_trap_guest_exit_safe,
    ``X86.TrapGlue.apply_user_exception_guest_exit_safe,
    ``X86.TrapGlue.reflect_softint_frame_guest_exit_safe,
    ``X86.TrapGlue.reflect_user_pf_frame_guest_exit_safe,
    ``X86.TrapGlue.try_toggle_vm86_guest_exit_safe,
    ``X86.PagingIsolation.isPtFrame_preserved_by_leaf_write,
    ``X86.PagingIsolation.leaf_pte_write_preserves_inv,
    ``X86.PagingIsolation.zeroed_table_write_preserves_inv,
    ``X86.PagingIsolation.zero_is_zeroed_table_word_safe,
    ``X86.PagingIsolation.kernel_leaf_e64_is_leaf_word_safe,
    ``X86.PagingIsolation.clear_hw_writable_e32_not_user_writable,
    ``X86.PagingIsolation.clear_hw_writable_e64_leaf_word_safe,
    ``X86.PagingIsolation.build_kernel_entry_e64_leaf_word_safe,
    ``X86.PagingIsolation.ring0_paging_preserves_inv,
    ``X86.LowMmu.build_kernel_entry_e32_spec,
    ``X86.LowMmu.build_kernel_entry_e64_spec,
    ``X86.LowMmu.harden_kernel_e32_spec,
    ``X86.LowMmu.harden_kernel_e64_spec,
    ``X86.LowMmu.cow_entry_e32_core_spec,
    ``X86.LowMmu.cow_entry_e64_core_spec,
    ``X86.LowMmu.fork_e32_core_spec,
    ``X86.LowMmu.fork_e64_core_spec,
    ``X86.LowMmu.free_user_e32_core_spec,
    ``X86.LowMmu.free_user_e64_core_spec,
    ``X86.BootProofs.functionalBoot_establishes_resumeSafe,
    ``X86.BootProofs.functionalBootFrom_implies_resumeSafe,
    ``X86.BootProofs.functionalBootFrom_inhabited,
    ``X86.X86MappingProofs.owns_frame_raw_spec,
    ``X86.X86MappingProofs.owns_frame_raw_sentinels,
    ``X86.X86MappingProofs.pte_page_num_spec,
    ``X86.X86MappingProofs.owned_backing_spec,
    ``X86.X86MappingProofs.replace_mapping_core_spec]
  for decl in checks do
    checkAxioms { decl := decl, axioms := [] }
  logInfo m!"X86 model audit passed: {checks.length} model-level conformance checks"

end X86.Audit
