/-
  Metal kernel-half page-table writes (`KernelHalf.lean`)
  ========================================================

  After boot, every write `arch-x86` makes to a kernel slot of the recursive
  `entries[]` view is a `KernelWrite<E>` from `arch-x86/src/paging.rs`. Its
  fields are private to that module, so `kernel_leaf` and `kernel_table` are
  the only ways to name a slot and an entry; `write_kernel` is the one place
  that stores them. (The mode-toggle trampoline, which borrows a user root slot
  while no user code runs, is the single exception and is not covered here.)

  This file proves, against the Aeneas translation of that Rust:

  1. **The user tree is below the recursive slot.** Every index `≤ R` (the
     recursive entry, `0xC0300` legacy / `0xC0603` PAE+compat) has its parent
     `≤ R` too. All user leaves (`< 0xC0000`) are `≤ R`, so every page-table
     entry on a user page's walk is `≤ R`.
  2. **Kernel writes land strictly above it**, and above the compat PML4
     back-pointer (`0xC0604`). So they never change a user leaf, a user
     page-table entry, the recursive entry or the back-pointer.
  3. **Kernel writes never set `USER`.** Ring 3 needs `USER = 1` at every
     level of a walk, so nothing a kernel write installs is reachable from
     ring 3.
  4. **Ring-1 remaps stay in the physical windows.** `ring1_window` (checked by
     the ring-0 `MAP_KERNEL_PHYSICAL` handler) only admits page ranges inside
     the low-memory, device, framebuffer or USB window, which are disjoint from
     the kernel image and heap, the physical aperture, the LAPIC/HPET/IOAPIC
     pages and the page tables.

  None of these theorems uses an axiom beyond Lean's standard ones and
  `bv_decide`'s.
-/

import Aeneas
import ArchX86Core

open Aeneas Aeneas.Std Result arch_x86_core arch_x86_core.paging

namespace X86.KernelHalf

/-- Concrete `arch_abi` address-layout constants from `arch-abi/src/lib.rs` (all now
    transparently extracted into `ArchX86Core.lean` and proved in `archAbiLayout_holds`). -/
structure ArchAbiLayout : Prop where
  page_size          : arch_abi.PAGE_SIZE          = 0x1000#usize
  low_mem_base       : arch_abi.LOW_MEM_BASE       = 0xC0A0_0000#usize
  device_window_base : arch_abi.DEVICE_WINDOW_BASE = ok 0xF7FF_0000#usize
  device_window_end  : arch_abi.DEVICE_WINDOW_END  = ok 0xFBFF_0000#usize
  fb_window_base     : arch_abi.FB_WINDOW_BASE     = 0xFC00_0000#usize
  fb_window_end      : arch_abi.FB_WINDOW_END      = 0xFFE0_0000#usize
  usb_window_base    : arch_abi.USB_WINDOW_BASE    = 0xFFF1_0000#usize
  usb_window_end     : arch_abi.USB_WINDOW_END     = 0xFFFF_0000#usize

private theorem eq_ok_of_spec {α : Type _} {m : Result α} {v : α}
    (h : m ⦃ x => x = v ⦄) : m = ok v := by
  cases m with
  | ret a => simp [WP.spec_ok] at h; rw [h]
  | vis _ _ => simp [WP.spec_vis] at h
  | div => simp [WP.spec_div] at h

theorem archAbiLayout_holds : ArchAbiLayout where
  page_size          := by unfold arch_abi.PAGE_SIZE; rfl
  low_mem_base       := by unfold arch_abi.LOW_MEM_BASE; rfl
  device_window_base := eq_ok_of_spec <| by
    unfold arch_abi.DEVICE_WINDOW_BASE arch_abi.DEVICE_WINDOW_END arch_abi.FB_WINDOW_BASE
    step*
  device_window_end  := eq_ok_of_spec <| by
    unfold arch_abi.DEVICE_WINDOW_END arch_abi.FB_WINDOW_BASE
    step*
  fb_window_base     := by unfold arch_abi.FB_WINDOW_BASE; rfl
  fb_window_end      := by unfold arch_abi.FB_WINDOW_END; rfl
  usb_window_base    := by unfold arch_abi.USB_WINDOW_BASE; rfl
  usb_window_end     := by unfold arch_abi.USB_WINDOW_END; rfl

-- ============================================================================
-- 1. The user tree is the parent-closed set of indices at or below `R`
-- ============================================================================

/-- Legacy: indices `≤ 0xC0300` are closed under `parent_index_for_epp · 1024`. -/
theorem user_tree_closed_e32 (i : Std.Usize) (h : i.val ≤ 0xC0300) :
    parent_index_for_epp i 1024#usize ⦃ p => p.val ≤ 0xC0300 ⦄ := by
  unfold parent_index_for_epp PAGE_TABLE_BASE_IDX
  step*

/-- PAE/compat: indices `≤ 0xC0603` are closed under `parent_index_for_epp · 512`. -/
theorem user_tree_closed_e64 (i : Std.Usize) (h : i.val ≤ 0xC0603) :
    parent_index_for_epp i 512#usize ⦃ p => p.val ≤ 0xC0603 ⦄ := by
  unfold parent_index_for_epp PAGE_TABLE_BASE_IDX
  step*

-- ============================================================================
-- 2 & 3. Kernel writes: slot above the user tree, `USER = 0`
-- ============================================================================

@[step] theorem flags_PRESENT_spec : flags.PRESENT ⦃ v => v.bv = 0x1#64 ⦄ := by
  unfold flags.PRESENT; step*

@[step] theorem flags_READ_WRITE_spec : flags.READ_WRITE ⦃ v => v.bv = 0x2#64 ⦄ := by
  unfold flags.READ_WRITE; step*

@[step] theorem flags_USER_spec : flags.USER ⦃ v => v.bv = 0x4#64 ⦄ := by
  unfold flags.USER; step*

@[step] theorem flags_FOREIGN_spec : flags.FOREIGN ⦃ v => v.bv = 0x800#64 ⦄ := by
  unfold flags.FOREIGN; step*

theorem is_kernel_leaf_spec (hl : ArchAbiLayout) (vpage : Std.Usize) :
    is_kernel_leaf vpage ⦃ b => b = (0xC0A00 ≤ vpage.val ∧ vpage.val < 0x100000) ⦄ := by
  unfold is_kernel_leaf KERNEL_LEAF_FIRST NUM_ENTRIES
  simp only [hl.low_mem_base, hl.page_size]
  step*

/-- A leaf write is the requested kernel page, and the entry is `raw` with
    `USER` cleared. It exists exactly for kernel leaves `[0xC0A00, 2^20)`. -/
theorem kernel_leaf_e32_spec (hl : ArchAbiLayout) (vpage : Std.Usize) (raw : Std.U64) :
    kernel_leaf Entry32.Insts.Arch_x86_corePagingEntry vpage raw ⦃ r =>
      (r.isSome ↔ (0xC0A00 ≤ vpage.val ∧ vpage.val < 0x100000)) ∧
      ∀ w, r = some w →
        w.index = vpage ∧ 0xC0300 < w.index.val ∧
        (w.entry.bv &&& 0x4#32) = 0#32 ∧
        (w.entry.bv ||| 0x4#32) = (raw.bv.setWidth 32 ||| 0x4#32) ⦄ := by
  have hikl := is_kernel_leaf_spec hl
  unfold kernel_leaf Entry32.Insts.Arch_x86_corePagingEntry Entry32.Insts.Arch_x86_corePagingEntry.from_raw
  dsimp only
  step with hikl as ⟨b, hb⟩
  cases b with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok, Option.isSome_none]
    refine ⟨by simp_all, by rintro w ⟨⟩⟩
  | true =>
    simp only [↓reduceIte]
    step*
    have hv : 788992 ≤ vpage.val ∧ vpage.val < 1048576 := by simp_all
    refine ⟨by simp [hv], ?_⟩
    intro w hw; cases hw
    refine ⟨rfl, by simp; omega, ?_, ?_⟩
    all_goals bvify 32 at *; simp_all; bv_decide

theorem kernel_leaf_e64_spec (hl : ArchAbiLayout) (vpage : Std.Usize) (raw : Std.U64) :
    kernel_leaf Entry64.Insts.Arch_x86_corePagingEntry vpage raw ⦃ r =>
      (r.isSome ↔ (0xC0A00 ≤ vpage.val ∧ vpage.val < 0x100000)) ∧
      ∀ w, r = some w →
        w.index = vpage ∧ 0xC0604 < w.index.val ∧
        (w.entry.bv &&& 0x4#64) = 0#64 ∧
        (w.entry.bv ||| 0x4#64) = (raw.bv ||| 0x4#64) ⦄ := by
  have hikl := is_kernel_leaf_spec hl
  unfold kernel_leaf Entry64.Insts.Arch_x86_corePagingEntry Entry64.Insts.Arch_x86_corePagingEntry.from_raw
  dsimp only
  step with hikl as ⟨b, hb⟩
  cases b with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok, Option.isSome_none]
    refine ⟨by simp_all, by rintro w ⟨⟩⟩
  | true =>
    simp only [↓reduceIte]
    step*
    have hv : 788992 ≤ vpage.val ∧ vpage.val < 1048576 := by simp_all
    refine ⟨by simp [hv], ?_⟩
    intro w hw; cases hw
    refine ⟨rfl, by simp; omega, ?_, ?_⟩
    all_goals simp only [UScalar.bv_not, *]; bv_decide

/-- A table write installs `table` as a present, writable, supervisor,
    `FOREIGN` entry in the parent slot of kernel page `vpage`. -/
theorem kernel_table_e32_spec (hl : ArchAbiLayout) (vpage : Std.Usize) (table : Std.U64) :
    kernel_table Entry32.Insts.Arch_x86_corePagingEntry vpage table ⦃ r =>
      (r.isSome ↔ (0xC0A00 ≤ vpage.val ∧ vpage.val < 0x100000 ∧ table.val < 2 ^ 20)) ∧
      ∀ w, r = some w →
        w.index.val = 0xC0000 + vpage.val / 1024 ∧ 0xC0300 < w.index.val ∧
        (w.entry.bv &&& 0x4#32) = 0#32 ∧
        (w.entry.bv &&& 0xFFF#32) = 0x803#32 ∧
        (w.entry.bv >>> 12) = table.bv.setWidth 32 ⦄ := by
  have hikl := is_kernel_leaf_spec hl
  unfold kernel_table
  dsimp only [Entry32.Insts.Arch_x86_corePagingEntry]
  unfold Entry32.Insts.Arch_x86_corePagingEntry.is_pae Entry32.Insts.Arch_x86_corePagingEntry.from_raw
    FRAME_LIMIT_32 parent_index_for_epp PAGE_TABLE_BASE_IDX
  simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  step with hikl as ⟨b, hb⟩
  cases b with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok, Option.isSome_none]
    refine ⟨by simp_all, by rintro w ⟨⟩⟩
  | true =>
    simp only [↓reduceIte]
    step*
    have hv : 788992 ≤ vpage.val ∧ vpage.val < 1048576 := by simp_all
    have ht : table.val < 1048576 := by simp_all
    have htb : table.bv < 1048576#64 := by
      rw [BitVec.lt_def, UScalar.bv_toNat]; simp; omega
    refine ⟨by simp [hv, ht], ?_⟩
    intro w hw; cases hw
    refine ⟨by simp; omega, by simp; omega, ?_, ?_, ?_⟩
    all_goals bvify 32 at *; simp_all; bv_decide

theorem kernel_table_e64_spec (hl : ArchAbiLayout) (vpage : Std.Usize) (table : Std.U64) :
    kernel_table Entry64.Insts.Arch_x86_corePagingEntry vpage table ⦃ r =>
      (r.isSome ↔ (0xC0A00 ≤ vpage.val ∧ vpage.val < 0x100000 ∧ table.val < 2 ^ 40)) ∧
      ∀ w, r = some w →
        w.index.val = 0xC0000 + vpage.val / 512 ∧ 0xC0604 < w.index.val ∧
        (w.entry.bv &&& 0x4#64) = 0#64 ∧
        (w.entry.bv &&& 0xFFF#64) = 0x803#64 ∧
        (w.entry.bv >>> 12) = table.bv ∧
        (w.entry.bv >>> 52) = 0#64 ⦄ := by
  have hikl := is_kernel_leaf_spec hl
  unfold kernel_table
  dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
  unfold Entry64.Insts.Arch_x86_corePagingEntry.is_pae Entry64.Insts.Arch_x86_corePagingEntry.from_raw
    FRAME_LIMIT_64 parent_index_for_epp PAGE_TABLE_BASE_IDX
  simp only [↓reduceIte, Std.bind_ok]
  step with hikl as ⟨b, hb⟩
  cases b with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok, Option.isSome_none]
    refine ⟨by simp_all, by rintro w ⟨⟩⟩
  | true =>
    simp only [↓reduceIte]
    step*
    have hv : 788992 ≤ vpage.val ∧ vpage.val < 1048576 := by simp_all
    have ht : table.val < 1099511627776 := by simp_all
    have htb : table.bv < 1099511627776#64 := by
      rw [BitVec.lt_def, UScalar.bv_toNat]; simp; omega
    refine ⟨by simp [hv, ht], ?_⟩
    intro w hw; cases hw
    refine ⟨by simp; omega, by simp; omega, ?_, ?_, ?_, ?_⟩
    all_goals simp only [*]; bv_decide

-- ============================================================================
-- 4. Ring-1 physical windows
-- ============================================================================

/-- The pages a ring-1 window may cover. -/
def InRing1Window (p : Nat) : Prop :=
  (0xC0A00 ≤ p ∧ p < 0xC0B00) ∨ (0xF7FF0 ≤ p ∧ p < 0xFBFF0) ∨
  (0xFC000 ≤ p ∧ p < 0xFFE00) ∨ (0xFFF10 ≤ p ∧ p < 0xFFFF0)

/-- An accepted ring-1 remap covers only window pages. -/
theorem ring1_window_spec (hl : ArchAbiLayout) (vpage count : Std.Usize) :
    ring1_window vpage count ⦃ b =>
      b = true → ∀ p, vpage.val ≤ p → p < vpage.val + count.val → InRing1Window p ⦄ := by
  unfold ring1_window NUM_ENTRIES LOW_WINDOW_FIRST LOW_WINDOW_END DEVICE_WINDOW_FIRST
    DEVICE_WINDOW_END FB_WINDOW_FIRST FB_WINDOW_END USB_WINDOW_FIRST USB_WINDOW_END
  unfold LOW_WINDOW_FIRST
  simp only [hl.low_mem_base, hl.page_size, hl.device_window_base, hl.device_window_end,
    hl.fb_window_base, hl.fb_window_end, hl.usb_window_base, hl.usb_window_end, Std.bind_ok]
  unfold InRing1Window
  step*

/-- Window pages are kernel leaves and miss everything else metal maps: the
    kernel image and heap `[KERNEL_BASE, DEVICE_WINDOW_BASE)`, the physical
    aperture `[DEVICE_WINDOW_END, FB_WINDOW_BASE)`, the Ring-0-only per-core
    alias window + LAPIC/HPET/IOAPIC pages `[FB_WINDOW_END, USB_WINDOW_BASE)`,
    and the page tables (below `LOW_MEM_BASE`). -/
theorem ring1_window_disjoint (p : Nat) (h : InRing1Window p) :
    0xC0A00 ≤ p ∧ p < 0x100000 ∧
    ¬ (0xC0B00 ≤ p ∧ p < 0xF7FF0) ∧
    ¬ (0xFBFF0 ≤ p ∧ p < 0xFC000) ∧
    ¬ (0xFFE00 ≤ p ∧ p < 0xFFF10) := by
  unfold InRing1Window at h
  omega

-- ============================================================================
-- Summary
-- ============================================================================

/-- **Kernel-half writes cannot reach ring 3 or the user tree (legacy).**
    The slots `≤ 0xC0300` hold every user leaf and are closed under `parent`,
    so they contain every entry of every user page walk. Every kernel write
    lands above them and stores an entry with `USER = 0`. -/
theorem kernel_half_isolated_e32 (hl : ArchAbiLayout) :
    (∀ i : Std.Usize, i.val ≤ 0xC0300 →
        parent_index_for_epp i 1024#usize ⦃ p => p.val ≤ 0xC0300 ⦄) ∧
    (∀ vpage raw, kernel_leaf Entry32.Insts.Arch_x86_corePagingEntry vpage raw ⦃ r => ∀ w, r = some w →
        0xC0300 < w.index.val ∧ (w.entry.bv &&& 0x4#32) = 0#32 ⦄) ∧
    (∀ vpage table, kernel_table Entry32.Insts.Arch_x86_corePagingEntry vpage table ⦃ r => ∀ w, r = some w →
        0xC0300 < w.index.val ∧ (w.entry.bv &&& 0x4#32) = 0#32 ⦄) := by
  refine ⟨user_tree_closed_e32, fun vpage raw => ?_, fun vpage table => ?_⟩
  · apply WP.spec_mono (kernel_leaf_e32_spec hl vpage raw)
    intro r ⟨_, h⟩ w hw
    have := h w hw
    exact ⟨this.2.1, this.2.2.1⟩
  · apply WP.spec_mono (kernel_table_e32_spec hl vpage table)
    intro r ⟨_, h⟩ w hw
    have := h w hw
    exact ⟨this.2.1, this.2.2.1⟩

/-- **Kernel-half writes cannot reach ring 3 or the user tree (PAE/compat).**
    As above with `R = 0xC0603`; kernel writes also miss the compat PML4
    back-pointer at `0xC0604`. -/
theorem kernel_half_isolated_e64 (hl : ArchAbiLayout) :
    (∀ i : Std.Usize, i.val ≤ 0xC0603 →
        parent_index_for_epp i 512#usize ⦃ p => p.val ≤ 0xC0603 ⦄) ∧
    (∀ vpage raw, kernel_leaf Entry64.Insts.Arch_x86_corePagingEntry vpage raw ⦃ r => ∀ w, r = some w →
        0xC0604 < w.index.val ∧ (w.entry.bv &&& 0x4#64) = 0#64 ⦄) ∧
    (∀ vpage table, kernel_table Entry64.Insts.Arch_x86_corePagingEntry vpage table ⦃ r => ∀ w, r = some w →
        0xC0604 < w.index.val ∧ (w.entry.bv &&& 0x4#64) = 0#64 ⦄) := by
  refine ⟨user_tree_closed_e64, fun vpage raw => ?_, fun vpage table => ?_⟩
  · apply WP.spec_mono (kernel_leaf_e64_spec hl vpage raw)
    intro r ⟨_, h⟩ w hw
    have := h w hw
    exact ⟨this.2.1, this.2.2.1⟩
  · apply WP.spec_mono (kernel_table_e64_spec hl vpage table)
    intro r ⟨_, h⟩ w hw
    have := h w hw
    exact ⟨this.2.1, this.2.2.1⟩

end X86.KernelHalf
