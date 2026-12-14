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
import X86.ArchX86Core
import X86.Proofs
import ArchAbi.Headline

open Aeneas Aeneas.Std Result arch_x86_core arch_x86_core.paging

namespace X86.KernelHalf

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

/-- The bound `R` used above is exactly the extracted recursive slot. -/
theorem recursive_slot_e32 :
    recursive_idx_for_mode 2#usize 1024#usize ⦃ r => r.val = 0xC0300 ⦄ := by
  have := X86.Proofs.recursive_idx_for_mode_spec 2#usize 1024#usize
    (Or.inl ⟨rfl, rfl⟩)
  apply WP.spec_mono this
  intro r ⟨h, _, _⟩
  exact h ⟨rfl, rfl⟩

theorem recursive_slot_e64 (levels : Std.Usize) (h : levels.val = 3 ∨ levels.val = 4) :
    recursive_idx_for_mode levels 512#usize ⦃ r => r.val = 0xC0603 ⦄ := by
  have := X86.Proofs.recursive_idx_for_mode_spec levels 512#usize
    (by rcases h with h | h <;> simp [h])
  apply WP.spec_mono this
  intro r ⟨_, h3, _⟩
  exact h3 ⟨h, rfl⟩

-- ============================================================================
-- 2 & 3. Kernel writes: slot above the user tree, `USER = 0`
-- ============================================================================

@[step] theorem flags_USER_spec : flags.USER ⦃ v => v.bv = 0x4#64 ⦄ := by
  unfold flags.USER; step*

@[step] theorem is_kernel_leaf_spec (vpage : Std.Usize) :
    is_kernel_leaf vpage ⦃ b => b = (0xC0A00 ≤ vpage.val ∧ vpage.val < 0x100000) ⦄ := by
  unfold is_kernel_leaf KERNEL_LEAF_FIRST NUM_ENTRIES
    arch_abi.LOW_MEM_BASE arch_abi.PAGE_SIZE
  step*

/-- A leaf write is the requested kernel page, and the entry is `raw` with
    `USER` cleared. It exists exactly for kernel leaves `[0xC0A00, 2^20)`. -/
theorem kernel_leaf_e32_spec (vpage : Std.Usize) (raw : Std.U64) :
    kernel_leaf Entry32.Insts.Arch_x86_corePagingEntry vpage raw ⦃ r =>
      (r.isSome ↔ (0xC0A00 ≤ vpage.val ∧ vpage.val < 0x100000)) ∧
      ∀ w, r = some w →
        w.index = vpage ∧ 0xC0300 < w.index.val ∧
        (w.entry.bv &&& 0x4#32) = 0#32 ∧
        (w.entry.bv ||| 0x4#32) = (raw.bv.setWidth 32 ||| 0x4#32) ⦄ := by
  unfold kernel_leaf
  dsimp only [Entry32.Insts.Arch_x86_corePagingEntry]
  step*
  have hv : 788992 ≤ vpage.val ∧ vpage.val < 1048576 := by simp_all
  refine ⟨by simp [hv], ?_⟩
  rintro w ⟨⟩
  refine ⟨rfl, by simp; omega, ?_, ?_⟩
  all_goals simp only [UScalar.bv_not, *]; bv_decide

theorem kernel_leaf_e64_spec (vpage : Std.Usize) (raw : Std.U64) :
    kernel_leaf Entry64.Insts.Arch_x86_corePagingEntry vpage raw ⦃ r =>
      (r.isSome ↔ (0xC0A00 ≤ vpage.val ∧ vpage.val < 0x100000)) ∧
      ∀ w, r = some w →
        w.index = vpage ∧ 0xC0604 < w.index.val ∧
        (w.entry.bv &&& 0x4#64) = 0#64 ∧
        (w.entry.bv ||| 0x4#64) = (raw.bv ||| 0x4#64) ⦄ := by
  unfold kernel_leaf
  dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
  step*
  have hv : 788992 ≤ vpage.val ∧ vpage.val < 1048576 := by simp_all
  refine ⟨by simp [hv], ?_⟩
  rintro w ⟨⟩
  refine ⟨rfl, by simp; omega, ?_, ?_⟩
  all_goals simp only [UScalar.bv_not, *]; bv_decide

/-- A table write installs `table` as a present, writable, supervisor,
    `FOREIGN` entry in the parent slot of kernel page `vpage`. -/
theorem kernel_table_e32_spec (vpage : Std.Usize) (table : Std.U64) :
    kernel_table Entry32.Insts.Arch_x86_corePagingEntry vpage table ⦃ r =>
      (r.isSome ↔ (0xC0A00 ≤ vpage.val ∧ vpage.val < 0x100000 ∧ table.val < 2 ^ 20)) ∧
      ∀ w, r = some w →
        w.index.val = 0xC0000 + vpage.val / 1024 ∧ 0xC0300 < w.index.val ∧
        (w.entry.bv &&& 0x4#32) = 0#32 ∧
        (w.entry.bv &&& 0xFFF#32) = 0x803#32 ∧
        (w.entry.bv >>> 12) = table.bv.setWidth 32 ⦄ := by
  unfold kernel_table
  dsimp only [Entry32.Insts.Arch_x86_corePagingEntry]
  unfold Entry32.Insts.Arch_x86_corePagingEntry.is_pae FRAME_LIMIT_32 parent_index_for_epp PAGE_TABLE_BASE_IDX
  simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  step*
  have hv : 788992 ≤ vpage.val ∧ vpage.val < 1048576 := by simp_all
  have ht : table.val < 1048576 := by simp_all
  have htb : table.bv < 1048576#64 := by
    rw [BitVec.lt_def, UScalar.bv_toNat]; simp; omega
  refine ⟨by simp [hv, ht], ?_⟩
  rintro w ⟨⟩
  refine ⟨by simp; omega, by simp; omega, ?_, ?_, ?_⟩
  all_goals simp only [*]; bv_decide

theorem kernel_table_e64_spec (vpage : Std.Usize) (table : Std.U64) :
    kernel_table Entry64.Insts.Arch_x86_corePagingEntry vpage table ⦃ r =>
      (r.isSome ↔ (0xC0A00 ≤ vpage.val ∧ vpage.val < 0x100000 ∧ table.val < 2 ^ 40)) ∧
      ∀ w, r = some w →
        w.index.val = 0xC0000 + vpage.val / 512 ∧ 0xC0604 < w.index.val ∧
        (w.entry.bv &&& 0x4#64) = 0#64 ∧
        (w.entry.bv &&& 0xFFF#64) = 0x803#64 ∧
        (w.entry.bv >>> 12) = table.bv ∧
        (w.entry.bv >>> 52) = 0#64 ⦄ := by
  unfold kernel_table
  dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
  unfold Entry64.Insts.Arch_x86_corePagingEntry.is_pae FRAME_LIMIT_64 parent_index_for_epp PAGE_TABLE_BASE_IDX
  simp only [↓reduceIte, Std.bind_ok]
  step*
  have hv : 788992 ≤ vpage.val ∧ vpage.val < 1048576 := by simp_all
  have ht : table.val < 1099511627776 := by simp_all
  have htb : table.bv < 1099511627776#64 := by
    rw [BitVec.lt_def, UScalar.bv_toNat]; simp; omega
  refine ⟨by simp [hv, ht], ?_⟩
  rintro w ⟨⟩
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
@[retroos_headline] theorem ring1_window_spec (vpage count : Std.Usize) :
    ring1_window vpage count ⦃ b =>
      b = true → ∀ p, vpage.val ≤ p → p < vpage.val + count.val → InRing1Window p ⦄ := by
  unfold ring1_window NUM_ENTRIES LOW_WINDOW_FIRST LOW_WINDOW_END DEVICE_WINDOW_FIRST
    DEVICE_WINDOW_END FB_WINDOW_FIRST FB_WINDOW_END USB_WINDOW_FIRST USB_WINDOW_END
  unfold LOW_WINDOW_FIRST arch_abi.LOW_MEM_BASE arch_abi.PAGE_SIZE arch_abi.DEVICE_WINDOW_BASE
    arch_abi.DEVICE_WINDOW_END arch_abi.FB_WINDOW_BASE arch_abi.FB_WINDOW_END
    arch_abi.USB_WINDOW_BASE arch_abi.USB_WINDOW_END
  unfold InRing1Window
  step*
  intro _ p _ _; scalar_tac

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
@[retroos_headline] theorem kernel_half_isolated_e32 :
    (∀ i : Std.Usize, i.val ≤ 0xC0300 →
        parent_index_for_epp i 1024#usize ⦃ p => p.val ≤ 0xC0300 ⦄) ∧
    (∀ vpage raw, kernel_leaf Entry32.Insts.Arch_x86_corePagingEntry vpage raw ⦃ r => ∀ w, r = some w →
        0xC0300 < w.index.val ∧ (w.entry.bv &&& 0x4#32) = 0#32 ⦄) ∧
    (∀ vpage table, kernel_table Entry32.Insts.Arch_x86_corePagingEntry vpage table ⦃ r => ∀ w, r = some w →
        0xC0300 < w.index.val ∧ (w.entry.bv &&& 0x4#32) = 0#32 ⦄) := by
  refine ⟨user_tree_closed_e32, fun vpage raw => ?_, fun vpage table => ?_⟩
  · apply WP.spec_mono (kernel_leaf_e32_spec vpage raw)
    intro r ⟨_, h⟩ w hw
    have := h w hw
    exact ⟨this.2.1, this.2.2.1⟩
  · apply WP.spec_mono (kernel_table_e32_spec vpage table)
    intro r ⟨_, h⟩ w hw
    have := h w hw
    exact ⟨this.2.1, this.2.2.1⟩

/-- **Kernel-half writes cannot reach ring 3 or the user tree (PAE/compat).**
    As above with `R = 0xC0603`; kernel writes also miss the compat PML4
    back-pointer at `0xC0604`. -/
@[retroos_headline] theorem kernel_half_isolated_e64 :
    (∀ i : Std.Usize, i.val ≤ 0xC0603 →
        parent_index_for_epp i 512#usize ⦃ p => p.val ≤ 0xC0603 ⦄) ∧
    (∀ vpage raw, kernel_leaf Entry64.Insts.Arch_x86_corePagingEntry vpage raw ⦃ r => ∀ w, r = some w →
        0xC0604 < w.index.val ∧ (w.entry.bv &&& 0x4#64) = 0#64 ⦄) ∧
    (∀ vpage table, kernel_table Entry64.Insts.Arch_x86_corePagingEntry vpage table ⦃ r => ∀ w, r = some w →
        0xC0604 < w.index.val ∧ (w.entry.bv &&& 0x4#64) = 0#64 ⦄) := by
  refine ⟨user_tree_closed_e64, fun vpage raw => ?_, fun vpage table => ?_⟩
  · apply WP.spec_mono (kernel_leaf_e64_spec vpage raw)
    intro r ⟨_, h⟩ w hw
    have := h w hw
    exact ⟨this.2.1, this.2.2.1⟩
  · apply WP.spec_mono (kernel_table_e64_spec vpage table)
    intro r ⟨_, h⟩ w hw
    have := h w hw
    exact ⟨this.2.1, this.2.2.1⟩

end X86.KernelHalf
