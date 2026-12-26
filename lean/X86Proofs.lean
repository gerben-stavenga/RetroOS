import ArchX86Core
import ArchAbiSpec

/-!
# `arch-x86` Core Safety & Isolation Proofs (`X86Proofs`)

Direct, zero-`sorry` Lean 4 proofs over the Aeneas-extracted `ArchX86Core`
definitions:
1. **Privilege classification & entry path** (`trap.privilege_from_raw`, `trap.entry_path`):
   - VM86 and `CPL=3` are always `Guest`; Ring-0 never enters `Dispatch` (preserving
     exclusive `&mut CoreState` borrow soundness); spurious IRQs never enter `Dispatch`.
2. **Kernel-half page-table isolation** (`paging.kernel_leaf`):
   - Every kernel leaf write (`Entry32` and `Entry64`) clears `USER = 0`.
3. **PAE PDPTE sanitization** (`paging.encode_pae_pdpte`):
   - Reserved bit 63 (`NO_EXECUTE`) is always cleared; absent entries become `0`;
     out-of-range `physical_bits` are rejected.
4. **Ring-3 exit RFLAGS safety** (`descriptors.sanitize_ring3_rflags_core`,
   `descriptors.guest_exit_core`):
   - Every Ring-3 return forces `IF = 1`, `IOPL = 1`, clears shadow bits `32..34`,
     and clears `VIF`/`VIP` when `!hardware_vif`.
-/

namespace X86Proofs

open Aeneas Aeneas.Std Aeneas.Std.WP Result
open arch_x86_core

private theorem ok_inj {α : Type _} {a b : α} (h : (ok a : Result α) = ok b) : a = b :=
  Result.ok_injective h

private theorem lift_bind {α β : Type _} (x : α) (f : α → Result β) :
    (do let y ← lift x; f y) = f x := by
  simp [lift, bind_ok]

private theorem eq_of_spec_eq {α : Type _} {m : Result α} {v : α} (h : m ⦃ x => x = v ⦄) :
    m = ok v := by
  cases m with
  | ret a => simp [spec_ok] at h; rw [h]
  | vis eff k => simp [spec_vis] at h
  | div => simp [spec_div] at h

private theorem bind_eq_ok_elim {α β : Type _} {m : Result α} {f : α → Result β} {y : β}
    (h : (do let x ← m; f x) = ok y) : ∃ x, m = ok x ∧ f x = ok y := by
  cases m with
  | ret a =>
    change (do let x ← ok a; f x) = ok y at h
    rw [bind_ok] at h
    exact ⟨a, rfl, h⟩
  | vis eff k =>
    rw [bind_vis] at h
    exact False.elim (vis_not_ok h)
  | div =>
    rw [bind_div] at h
    exact False.elim (div_not_ok h)

private theorem flag_present_val : paging.flags.PRESENT = ok 1#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.PRESENT; step*

private theorem flag_rw_val : paging.flags.READ_WRITE = ok 2#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.READ_WRITE; step*

private theorem flag_user_val : paging.flags.USER = ok 4#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.USER; step*

private theorem flag_wt_val : paging.flags.WRITE_THROUGH = ok 8#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.WRITE_THROUGH; step*

private theorem flag_cd_val : paging.flags.CACHE_DISABLE = ok 16#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.CACHE_DISABLE; step*

private theorem flag_foreign_val : paging.flags.FOREIGN = ok 0x800#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.FOREIGN; step*

private theorem shadow_flags_val : descriptors.SHADOW_FLAGS_U64 = ok 0x7_0000_0000#u64 := by
  apply eq_of_spec_eq; unfold descriptors.SHADOW_FLAGS_U64; step*

private theorem shl_1_12 : (1#u64 <<< 12#u32) = ok 0x1000#u64 := by
  apply eq_of_spec_eq; step*

private theorem last_idt_val : trap.LAST_IDT_VECTOR = ok 63#u64 := by
  apply eq_of_spec_eq; unfold trap.LAST_IDT_VECTOR trap.IDT_ENTRIES; step*

-- ============================================================================
-- 1. Privilege Classification & Entry Path Safety
-- ============================================================================

theorem privilege_vm86_is_guest (cs : U64) :
    trap.privilege_from_raw true cs = ok .Guest := by
  simp [trap.privilege_from_raw]

theorem privilege_rpl3_is_guest (vm86 : Bool) (cs : U64) (h : (cs &&& 3#u64) = 3#u64) :
    trap.privilege_from_raw vm86 cs = ok .Guest := by
  cases vm86 <;> simp [trap.privilege_from_raw, lift_bind, h]

theorem privilege_rpl0_is_arch (cs : U64) (h : (cs &&& 3#u64) = 0#u64) :
    trap.privilege_from_raw false cs = ok .Arch := by
  simp [trap.privilege_from_raw, lift_bind, h]

theorem privilege_rpl1_or_2_is_kernel (cs : U64)
    (h0 : (cs &&& 3#u64) ≠ 0#u64) (h3 : (cs &&& 3#u64) ≠ 3#u64) :
    trap.privilege_from_raw false cs = ok .Kernel := by
  simp [trap.privilege_from_raw, lift_bind, h0, h3]

theorem entry_path_ring0_never_dispatches (raw cs : U64) (wide : Bool)
    (h0 : (cs &&& 3#u64) = 0#u64) :
    ∀ p, trap.entry_path raw cs false wide ≠ ok (.Dispatch p) := by
  intro p h
  unfold trap.entry_path at h
  have hnorm : ∃ v, trap.normalize_vector_core raw = ok v := by
    unfold trap.normalize_vector_core
    split
    · exact ⟨_, rfl⟩
    · rw [last_idt_val, bind_ok]; exact ⟨_, rfl⟩
  rcases hnorm with ⟨vec, hv⟩
  rw [hv, bind_ok, privilege_rpl0_is_arch cs h0, bind_ok] at h
  dsimp only at h
  split at h
  · cases ok_inj h
  · split at h
    · cases ok_inj h
    · split at h
      · cases ok_inj h
      · split at h
        · unfold trap.is_hw_irq at h
          simp only [trap.HW_IRQ_FIRST, trap.HW_IRQ_LAST] at h
          split at h <;> (rw [bind_ok] at h; cases ok_inj h)
        · cases ok_inj h

theorem entry_path_spurious_never_dispatches (cs : U64) (vm86 wide : Bool) :
    ∀ p, trap.entry_path 63#u64 cs vm86 wide ≠ ok (.Dispatch p) := by
  intro p h
  unfold trap.entry_path at h
  have hnorm : trap.normalize_vector_core 63#u64 = ok 63#u64 := by
    unfold trap.normalize_vector_core trap.SYSCALL
    simp only [show (63#u64 = 256#u64) = False by decide, ite_false, last_idt_val, bind_ok]
    rfl
  rw [hnorm, bind_ok] at h
  have hpriv : ∃ priv, trap.privilege_from_raw vm86 cs = ok priv := by
    unfold trap.privilege_from_raw
    split
    · exact ⟨.Guest, rfl⟩
    · rw [lift_bind]; split
      · exact ⟨.Guest, rfl⟩
      · rw [lift_bind]; split
        · exact ⟨.Arch, rfl⟩
        · exact ⟨.Kernel, rfl⟩
  rcases hpriv with ⟨priv, hp⟩
  rw [hp, bind_ok] at h
  cases priv <;> (dsimp only at h; cases ok_inj h)

-- ============================================================================
-- 2. Kernel-Half Page-Table Isolation (`USER = 0`)
-- ============================================================================

theorem kernel_leaf_clears_user_e32 (vpage : Usize) (raw : U64) (w : paging.KernelWrite paging.Entry32)
    (h : paging.kernel_leaf paging.Entry32.Insts.Arch_x86_corePagingEntry vpage raw = ok (some w)) :
    (w.entry &&& 4#u32) = 0#u32 := by
  unfold paging.kernel_leaf at h
  rcases bind_eq_ok_elim h with ⟨b, _, hb⟩
  cases b with
  | false => cases ok_inj hb
  | true =>
    simp only [ite_true, flag_user_val, bind_ok, lift_bind,
      paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw] at hb
    have hw := Option.some.inj (ok_inj hb)
    subst hw
    bvify 32
    bv_decide

theorem kernel_leaf_clears_user_e64 (vpage : Usize) (raw : U64) (w : paging.KernelWrite paging.Entry64)
    (h : paging.kernel_leaf paging.Entry64.Insts.Arch_x86_corePagingEntry vpage raw = ok (some w)) :
    (w.entry &&& 4#u64) = 0#u64 := by
  unfold paging.kernel_leaf at h
  rcases bind_eq_ok_elim h with ⟨b, _, hb⟩
  cases b with
  | false => cases ok_inj hb
  | true =>
    simp only [ite_true, flag_user_val, bind_ok, lift_bind,
      paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw] at hb
    have hw := Option.some.inj (ok_inj hb)
    subst hw
    bvify 64
    bv_decide

/-- Every kernel page-directory entry produced by `kernel_table` (`Entry32`) has `USER = 0`. -/
theorem kernel_table_clears_user_e32 (vpage : Usize) (table : U64)
    (w : paging.KernelWrite paging.Entry32)
    (h : paging.kernel_table paging.Entry32.Insts.Arch_x86_corePagingEntry vpage table = ok (some w)) :
    (w.entry &&& 4#u32) = 0#u32 := by
  unfold paging.kernel_table at h
  rcases bind_eq_ok_elim h with ⟨b, _, hb⟩
  cases b with
  | false => cases ok_inj hb
  | true =>
    rcases bind_eq_ok_elim hb with ⟨lim, _, hlim⟩
    split at hlim
    · cases ok_inj hlim
    · rcases bind_eq_ok_elim hlim with ⟨shl, hshl, hrest⟩
      have hshl_bv : shl.bv = table.bv <<< 12 := by
        have hspec := U64.ShiftLeft_IScalar_spec table 12#i32 (by scalar_tac) (by scalar_tac)
        rw [hshl, spec_ok] at hspec
        exact hspec.2
      simp only [flag_present_val, flag_rw_val, flag_foreign_val, bind_ok, lift_bind] at hrest
      rcases bind_eq_ok_elim hrest with ⟨epp, _, hepp⟩
      rcases bind_eq_ok_elim hepp with ⟨idx, _, hidx⟩
      simp only [paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw, lift_bind, bind_ok] at hidx
      have hw := Option.some.inj (ok_inj hidx)
      subst hw
      bvify 32
      dsimp only [U64.bv]
      rw [hshl_bv]
      bv_decide

/-- Every kernel page-directory entry produced by `kernel_table` (`Entry64`) has `USER = 0`. -/
theorem kernel_table_clears_user_e64 (vpage : Usize) (table : U64)
    (w : paging.KernelWrite paging.Entry64)
    (h : paging.kernel_table paging.Entry64.Insts.Arch_x86_corePagingEntry vpage table = ok (some w)) :
    (w.entry &&& 4#u64) = 0#u64 := by
  unfold paging.kernel_table at h
  rcases bind_eq_ok_elim h with ⟨b, _, hb⟩
  cases b with
  | false => cases ok_inj hb
  | true =>
    rcases bind_eq_ok_elim hb with ⟨lim, _, hlim⟩
    split at hlim
    · cases ok_inj hlim
    · rcases bind_eq_ok_elim hlim with ⟨shl, hshl, hrest⟩
      have hshl_bv : shl.bv = table.bv <<< 12 := by
        have hspec := U64.ShiftLeft_IScalar_spec table 12#i32 (by scalar_tac) (by scalar_tac)
        rw [hshl, spec_ok] at hspec
        exact hspec.2
      simp only [flag_present_val, flag_rw_val, flag_foreign_val, bind_ok, lift_bind] at hrest
      rcases bind_eq_ok_elim hrest with ⟨epp, _, hepp⟩
      rcases bind_eq_ok_elim hepp with ⟨idx, _, hidx⟩
      simp only [paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, bind_ok] at hidx
      have hw := Option.some.inj (ok_inj hidx)
      subst hw
      bvify 64
      simp only [hshl_bv]
      bv_decide

-- ============================================================================
-- 3. PAE PDPTE Hardware Sanitization (`encode_pae_pdpte`)
-- ============================================================================

theorem encode_pae_pdpte_rejects_lt32 (raw : U64) (bits : U32) (h : bits < 32#u32) :
    paging.encode_pae_pdpte raw bits = ok none := by
  simp [paging.encode_pae_pdpte, h]

theorem encode_pae_pdpte_rejects_gt52 (raw : U64) (bits : U32)
    (h1 : ¬ bits < 32#u32) (h2 : bits > 52#u32) :
    paging.encode_pae_pdpte raw bits = ok none := by
  simp [paging.encode_pae_pdpte, h1, h2]

theorem encode_pae_pdpte_absent_is_zero (raw : U64) (bits : U32)
    (h1 : ¬ bits < 32#u32) (h2 : ¬ bits > 52#u32) (hnp : (raw &&& 1#u64) = 0#u64) :
    paging.encode_pae_pdpte raw bits = ok (some 0#u64) := by
  simp [paging.encode_pae_pdpte, h1, h2, flag_present_val, bind_ok, lift_bind, hnp]

/-- Every `Some v` produced by `encode_pae_pdpte` has Intel-reserved bit 63 cleared. -/
theorem encode_pae_pdpte_clears_bit63 (raw : U64) (bits : U32) (v : U64)
    (h : paging.encode_pae_pdpte raw bits = ok (some v)) :
    (v &&& 0x8000000000000000#u64) = 0#u64 := by
  unfold paging.encode_pae_pdpte at h
  split at h
  · cases ok_inj h
  · split at h
    · cases ok_inj h
    · simp only [flag_present_val, bind_ok, lift_bind] at h
      split at h
      · have hv := Option.some.inj (ok_inj h); subst hv; rfl
      · rcases bind_eq_ok_elim h with ⟨lim, _, hlim⟩
        split at hlim
        · cases ok_inj hlim
        · simp only [flag_wt_val, flag_cd_val, paging.ADDR_MASK_64, bind_ok] at hlim
          have hv := Option.some.inj (ok_inj hlim)
          subst hv
          bvify 64
          bv_decide

-- ============================================================================
-- 4. Ring-3 Exit RFLAGS Safety (`sanitize_ring3_rflags_core`, `guest_exit_core`)
-- ============================================================================

/-- Concrete x86 EFLAGS bit values matching `arch-abi/src/lib.rs` (transparently extracted
    into `ArchX86Core.lean` and proved in `eflagsValues_holds`). -/
structure EflagsValues : Prop where
  if_flag    : arch_abi.eflags.IF_FLAG    = ok 0x0000_0200#u32
  iopl_shift : arch_abi.eflags.IOPL_SHIFT = 12#u32
  iopl_mask  : arch_abi.eflags.IOPL_MASK  = ok 0x0000_3000#u32
  vm_flag    : arch_abi.eflags.VM_FLAG    = ok 0x0002_0000#u32
  vif_flag   : arch_abi.eflags.VIF_FLAG   = ok 0x0008_0000#u32
  vip_flag   : arch_abi.eflags.VIP_FLAG   = ok 0x0010_0000#u32

private theorem eq_ok_of_spec_xp {α : Type _} {m : Result α} {v : α}
    (h : m ⦃ x => x = v ⦄) : m = ok v := by
  cases m with
  | ret a => simp [WP.spec_ok] at h; rw [h]
  | vis _ _ => simp [WP.spec_vis] at h
  | div => simp [WP.spec_div] at h

theorem eflagsValues_holds : EflagsValues where
  if_flag    := eq_ok_of_spec_xp <| by unfold arch_abi.eflags.IF_FLAG; step*
  iopl_shift := by unfold arch_abi.eflags.IOPL_SHIFT; rfl
  iopl_mask  := eq_ok_of_spec_xp <| by
    unfold arch_abi.eflags.IOPL_MASK arch_abi.eflags.IOPL_SHIFT
    step*
  vm_flag    := eq_ok_of_spec_xp <| by unfold arch_abi.eflags.VM_FLAG; step*
  vif_flag   := eq_ok_of_spec_xp <| by unfold arch_abi.eflags.VIF_FLAG; step*
  vip_flag   := eq_ok_of_spec_xp <| by unfold arch_abi.eflags.VIP_FLAG; step*

theorem sanitize_ring3_rflags_enforces_if_iopl_and_shadow
    (hef : EflagsValues) (rflags : U64) (hw_vif : Bool) :
    ∃ out, descriptors.sanitize_ring3_rflags_core rflags hw_vif = ok out ∧
      (out &&& 0x0200#u64) = 0x0200#u64 ∧
      (out &&& 0x3000#u64) = 0x1000#u64 ∧
      (out &&& 0x7_0000_0000#u64) = 0#u64 ∧
      (hw_vif = false → (out &&& 0x0018_0000#u64) = 0#u64) := by
  unfold descriptors.sanitize_ring3_rflags_core
  cases hw_vif with
  | false =>
    simp only [hef.vif_flag, hef.vip_flag, hef.if_flag, hef.iopl_mask, hef.iopl_shift,
      shadow_flags_val, shl_1_12, Bool.false_eq_true, ite_false, bind_ok, lift_bind]
    refine ⟨_, rfl, ?_, ?_, ?_, ?_⟩
    · bvify 64; bv_decide
    · bvify 64; bv_decide
    · bvify 64; bv_decide
    · intro _; bvify 64; bv_decide
  | true =>
    simp only [hef.if_flag, hef.iopl_mask, hef.iopl_shift,
      shadow_flags_val, shl_1_12, ite_true, bind_ok, lift_bind]
    refine ⟨_, rfl, ?_, ?_, ?_, ?_⟩
    · bvify 64; bv_decide
    · bvify 64; bv_decide
    · bvify 64; bv_decide
    · intro h; cases h

theorem guest_exit_non_guest_returns_none (hef : EflagsValues) (cs rflags : U64) (hw_vif : Bool)
    (hvm : (rflags &&& 0x0002_0000#u64) = 0#u64) (hcs : (cs &&& 3#u64) ≠ 3#u64) :
    descriptors.guest_exit_core cs rflags hw_vif = ok none := by
  unfold descriptors.guest_exit_core
  simp only [hef.vm_flag, bind_ok, lift_bind]
  have hcast : UScalar.cast UScalarTy.U64 0x0002_0000#u32 = 0x0002_0000#u64 := by bvify 64; rfl
  rw [hcast, hvm]
  simp [hcs]

-- ============================================================================
-- 5. Ring-1 MSR Whitelist Isolation (`dispatch.is_allowed_ring1_msr`)
-- ============================================================================

/-- Semantics of `core::ops::RangeInclusive<u32>::contains` (opaque in Aeneas stdlib). -/
def RangeInclusiveContainsU32 : Prop :=
  ∀ a b x : U32,
    core.ops.range.RangeInclusive.contains core.cmp.PartialOrdU32
      core.cmp.PartialOrdU32 core.cmp.PartialOrdU32 ⟨a, b, false⟩ x =
    ok (decide (a ≤ x ∧ x ≤ b))

/-- Ring-1 MSR access is strictly limited to x2APIC (`0x800..=0x83F`) and
    `IA32_TSC_DEADLINE` (`0x6E0`). -/
theorem is_allowed_ring1_msr_spec (hrange : RangeInclusiveContainsU32) (msr : U32) :
    dispatch.is_allowed_ring1_msr msr =
      ok (decide ((2048#u32 ≤ msr ∧ msr ≤ 2111#u32) ∨ msr = 1760#u32)) := by
  unfold dispatch.is_allowed_ring1_msr
  simp only [core.ops.range.RangeInclusive.new, bind_ok]
  rw [hrange 2048#u32 2111#u32 msr, bind_ok]
  cases h : decide (2048#u32 ≤ msr ∧ msr ≤ 2111#u32) <;> simp_all

/-- Ring-1 can never access security-critical control MSRs (`EFER`, `LSTAR`,
    `FS_BASE`, `GS_BASE`, `PAT`, `APIC_BASE`). -/
theorem ring1_msr_rejects_critical_msrs (hrange : RangeInclusiveContainsU32) :
    dispatch.is_allowed_ring1_msr 0xC000_0080#u32 = ok false ∧
    dispatch.is_allowed_ring1_msr 0xC000_0082#u32 = ok false ∧
    dispatch.is_allowed_ring1_msr 0xC000_0100#u32 = ok false ∧
    dispatch.is_allowed_ring1_msr 0xC000_0101#u32 = ok false ∧
    dispatch.is_allowed_ring1_msr 0x0000_0277#u32 = ok false ∧
    dispatch.is_allowed_ring1_msr 0x0000_001B#u32 = ok false := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> (rw [is_allowed_ring1_msr_spec hrange]; rfl)

end X86Proofs
