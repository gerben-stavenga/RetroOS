import ArchAbi.AuditLib
import X86.ModelHardware
import X86.FirstFault
import X86.X86MappingProofs

/-! Audit the extracted slot interface, its physical models and the
    operations that use it. The full dispatch audit imports these checks. -/

open Lean ArchAbi.AuditLib

namespace X86.Audit

/-- Opaque Aeneas external-crate function/type declarations transitively
    referenced in the body of `arch_x86_core.dispatch.dispatch` (not `Prop`
    behavioral axioms). Explicitly audited so any new opaque symbol in
    `dispatch.dispatch` is caught at build time. -/
def dispatchOpaqueDecls : List Name :=
  [``arch_x86_core.mapping.edit_mappings,
   ``arch_x86_core.mapping.rearrange_mappings,
   ``arch_x86_core.core.mem.take]

run_meta do
  let checks := [
    ``X86.LiveEntries.physical32_spec,
    ``X86.LiveEntries.physical64_spec,
    ``X86.LiveEntries.write_live_entry_spec,
    ``X86.RealDispatch.modelPageHw_live,
    ``X86.RealDispatch.frameBytes_word,
    ``X86.RealDispatch.commitFrame_read,
    ``X86.RealDispatch.modelWindow_hardware,
    ``X86.RealDispatch.refill_safe,
    ``X86.RealDispatch.initial_supply_safe,
    ``X86.RealDispatch.empty_high_no_alias,
    ``X86.RealDispatch.FaultWindow.pop,
    ``X86.SelfMap.leaf_snapshot,
    ``X86.RealDispatch.rootOk_swap,
    ``X86.RealDispatch.KernelPath.store,
    ``X86.RealDispatch.KernelPath.buffer,
    ``X86.RealDispatch.TempLayout.keep,
    ``X86.RealDispatch.TempLayout.swap,
    ``X86.RealDispatch.TempLayout.invalidate,
    ``X86.RealDispatch.ReserveSafe.push,
    ``X86.RealDispatch.take_isolated,
    ``X86.RealDispatch.count_allows_root,
    ``X86.RealDispatch.changed_load_requires_new_snapshot,
    ``X86.RealDispatch.write_user_bytes_modelHw_fast_path_log_safe,
    ``X86.X86MappingProofs.replace_mapping_core_spec]
  for decl in checks do
    checkAxioms { decl := decl, axioms := [] }
  -- HwSpec.returnFrame mentions dispatch, so its users see those externals.
  let viaHwSpec := [
    ``X86.RealDispatch.live_load_ok,
    ``X86.RealDispatch.live_swap_ok,
    ``X86.RealDispatch.sync_pae_hw_pdpt_ok,
    ``X86.RealDispatch.high_temp_swap_in_reachable,
    ``X86.RealDispatch.high_temp_swap_in_safe,
    ``X86.RealDispatch.high_read_table_ok,
    ``X86.RealDispatch.high_write_table_ok,
    ``X86.RealDispatch.high_fill_table_ok,
    ``X86.RealDispatch.high_copy_phys_page_ok,
    ``X86.RealDispatch.high_table_core_loop_ok,
    ``X86.RealDispatch.release_page_high_ok,
    ``X86.RealDispatch.high_table_core_ok,
    ``X86.RealDispatch.FaultWindow.writeRoot,
    ``X86.RealDispatch.resolve_high_leaf_pf_ok,
    ``X86.RealDispatch.resolve_high_pf_core_ok,
    ``X86.RealDispatch.high_paging_fault_ok,
    ``X86.RealDispatch.high_paging_fault_moves,
    ``X86.RealDispatch.initial_layout,
    ``X86.RealDispatch.first_high_fault,
    ``X86.RealDispatch.reserve_fill_safe]
  for decl in viaHwSpec do
    checkAxioms { decl := decl, axioms := dispatchOpaqueDecls }
  logInfo m!"Verified {checks.length + viaHwSpec.length} live paging declarations"

end X86.Audit
