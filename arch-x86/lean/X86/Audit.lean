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
import X86.CoreProofs
import X86.RealDispatch
import X86.TrustBase

/-!
  RetroOS `arch-x86` Compile-Time Axiom Audit (`Audit.lean`)
  ==========================================================

  `arch-x86` is shared between bare metal (`arch-metal`) and hosted KVM
  (`arch-interp`). Every `@[retroos_headline]` theorem, zero-axiom proof, and
  full-core dispatch proof in `X86` goes through `ArchAbi.AuditLib.checkAxioms`
  with an explicit allowlist.

  **Known trust extension (`bv_decide`)**: proofs using `bv_decide` introduce
  `._native.bv_decide.*` axioms backed by `Lean.ofReduceBool` (trusting the
  Lean compiler and native evaluation in addition to the kernel checker).
  These are allowed by `ArchAbi.AuditLib.isBaseAxiom` and do not encode any
  RetroOS behavioral assumption.
-/

open Lean ArchAbi.AuditLib

namespace X86.Audit

private def editBackend : List Name :=
  [``X86.TrustBase.X86EditBackend,
   ``X86.TrustBase.X86EditBackend.inst,
   ``X86.TrustBase.X86EditBackend.toModel,
   ``X86.TrustBase.X86EditBackend.freshFrame,
   ``X86.TrustBase.x86_edit_range_conforms]

/-- Opaque Aeneas external-crate function/type declarations transitively
    referenced in the body of `arch_x86_core.dispatch.dispatch` (not `Prop`
    behavioral axioms). Explicitly audited so any new opaque symbol in
    `dispatch.dispatch` is caught at build time. -/
def dispatchOpaqueDecls : List Name :=
  [``arch_x86_core.mapping.edit_mappings,
   ``arch_x86_core.mapping.rearrange_mappings,
   ``arch_x86_core.arch_abi.KernelMapMode.from_u32,
   ``arch_x86_core.arch_abi.Regs.code_seg,
   ``arch_x86_core.arch_abi.Regs.is_vm86,
   ``arch_x86_core.arch_abi.Regs.mode,
   ``arch_x86_core.arch_abi.page_supply.FrameOwnership,
   ``arch_x86_core.core.mem.take,
   ``arch_x86_core.arch_abi.backend.page_supply_core.supply_pages_core,
   ``arch_x86_core.arch_abi.page_supply.FrameOwnership.references,
   ``arch_x86_core.arch_abi.page_supply.FrameOwnership.retain,
   ``arch_x86_core.core.bool.Bool.then_some,
   ``arch_x86_core.core.option.Option.as_ref,
   ``arch_x86_core.core.result.Result.is_err,
   ``arch_x86_core.core.result.Result.ok,
   ``arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq,
   ``arch_x86_core.arch_abi.backend.page_supply.PageSupply.page_available,
   ``arch_x86_core.arch_abi.backend.page_supply_core.SupplyCore.can_fault,
   ``arch_x86_core.arch_abi.backend.page_supply_core.SupplyCore.fault_enter,
   ``arch_x86_core.arch_abi.backend.page_supply_core.SupplyCore.fault_exit,
   ``arch_x86_core.core.ops.range.Range.contains,
   ``arch_x86_core.arch_abi.page_supply.PageInput.Insts.CoreDefaultDefault.default,
   ``arch_x86_core.core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual,
   ``arch_x86_core.core.option.Option.Insts.CoreOpsTry_traitTry.branch,
   ``arch_x86_core.arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.fault_enter,
   ``arch_x86_core.arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.fault_exit,
   ``arch_x86_core.arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.page_available,
   ``arch_x86_core.arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.references,
   ``arch_x86_core.arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.release_page_link,
   ``arch_x86_core.arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.retain,
   ``arch_x86_core.arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page]

def transitionOpaqueDecls : List Name :=
  [``arch_x86_core.core.mem.size_of] ++ dispatchOpaqueDecls

def config : Config where
  scanModules := [`X86.TrustBase, `X86.KernelHalf, `X86.TrapClassify, `X86.Ring0Trap]
  conditional :=
    [{ decl := ``X86.TrustBase.x86_rearrange_alias_memmove_safe,
       requires := [``X86.TrustBase.CowAliasRefines, ``X86.TrustBase.ValidAliasRange,
         ``X86.TrustBase.ValidAliasRange] }]
  headlines :=
    [{ decl := ``X86.TrustBase.x86_edit_range_reserve_zero,
       axioms := editBackend },
     { decl := ``X86.KernelHalf.kernel_half_isolated_e32 },
     { decl := ``X86.KernelHalf.kernel_half_isolated_e64 },
     { decl := ``X86.KernelHalf.ring1_window_spec },
     { decl := ``X86.TrapClassify.route_guest_trap_spec },
     { decl := ``X86.Ring0Trap.guest_exit_core_spec }]
  witnesses := [``X86.TrustBase.mapping_models_inhabited, ``X86.RealDispatch.modelStore_inhabited]
  deniedInHypotheses :=
    [``X86.RealDispatch.HwSpec,
     ``X86.TrustBase.CowAliasRefines,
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
    ``X86.TrapGlue.apply_reflect_exception64_guest_exit_safe,
    ``X86.TrapGlue.apply_reflect_exception32_guest_exit_safe,
    ``X86.TrapGlue.apply_reflect_softint_guest_exit_safe,
    ``X86.TrapGlue.reflect_user_pf_frame_guest_exit_safe,
    ``X86.TrapGlue.try_toggle_vm86_guest_exit_safe,
    ``X86.TrapGlue.entry_path_total,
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
    ``X86.X86MappingProofs.replace_mapping_core_spec,
    ``X86.CoreProofs.cpu_supports_refl,
    ``X86.CoreProofs.cpu_supports_trans,
    ``X86.CoreProofs.cpu_fx_format_compat,
    ``X86.CoreProofs.cpu_fx_format_non_compat,
    ``X86.CoreProofs.frame32_expand_canonical,
    ``X86.CoreProofs.set_tls_entry_invalid_no_gdt_write,
    ``X86.CoreProofs.load_ldt_writes_gdt_ldt,
    ``X86.CoreProofs.mapping_direct_page_rejects_kernel_half,
    ``X86.CoreProofs.mapping_direct_page_sound,
    ``X86.RealDispatch.direct_page_cpl0_write_safe,
    ``X86.RealDispatch.Replay.sound,
    ``X86.RealDispatch.empty_trace_preserves_slots,
    ``X86.RealDispatch.dropEffects_rejected,
    ``X86.RealDispatch.failed_walk_rejected,
    ``X86.RealDispatch.modelStore_faithful]
  for decl in checks do
    checkAxioms { decl := decl, axioms := [] }

  checkAxioms
    { decl := ``X86.CoreProofs.handle_ring0_hw_irq_delegates,
      axioms := [``arch_x86_core.U64.Insts.CoreFmtLowerHex.fmt] }

  let dispatchChecks := [
    ``X86.CoreProofs.arch_dispatch_execute_pending_irq,
    ``X86.CoreProofs.arch_dispatch_rdmsr_denied,
    ``X86.CoreProofs.arch_dispatch_wrmsr_denied,
    ``X86.CoreProofs.arch_dispatch_only_execute_returns_execute,
    ``X86.CoreProofs.dispatch_arch_privilege_panics,
    ``X86.CoreProofs.arch_dispatch_map_kernel_physical_in_ring1_window,
    ``X86.CoreProofs.arch_dispatch_rdmsr_in_whitelist,
    ``X86.CoreProofs.arch_dispatch_wrmsr_in_whitelist,
    ``X86.CoreProofs.reflect_or_escalate_exception_resume_guest_exit_safe,
    ``X86.CoreProofs.try_reflect_user_pf_true_guest_exit_safe,
    ``X86.CoreProofs.reflect_softint_via_landing_cs_resume_guest_exit_safe,
    ``X86.CoreProofs.guest_trap_resume_guest_exit_safe,
    ``X86.CoreProofs.dispatch_guest_exit_safe,
    ``X86.CoreProofs.write_user_bytes_fast_path_sound,
    ``X86.CoreProofs.write_user_bytes_slow_step_requires_resolve,
    ``X86.CoreProofs.store_user_vcpu_in_sound,
    ``X86.RealDispatch.write_user_bytes_modelHw_fast_path_log_safe]
  checkAxioms
    { decl := ``X86.RealDispatch.realX86Ring0Dispatch_satisfies_ax3a,
      axioms := transitionOpaqueDecls }
  checkAxioms
    { decl := ``X86.RealDispatch.hwSpec_dropEffects_rejected,
      axioms := transitionOpaqueDecls }
  for decl in dispatchChecks do
    checkAxioms { decl := decl, axioms := dispatchOpaqueDecls }
  logInfo m!"X86 model audit passed: {checks.length} zero-axiom checks + {dispatchChecks.length} full-core dispatch checks"

end X86.Audit
