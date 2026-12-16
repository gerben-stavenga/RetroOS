import X86.ArchX86Core
import X86.Proofs
import X86.PageWalk
import X86.HighTreeRefinement

/-!
# Intel MMU Hardware Model: `CR3` Correctness, PAE/Compat `USER` Bits, and TLB Coherence

This file proves hardware-level MMU invariants **directly on the Aeneas-translated
Rust functions** in `arch-metal/src/arch_x86_core.paging.rs` (wired into `paging2.rs` and
`high_paging.rs`):

1. **`sync_and_load_cr3_spec`** (on Rust `paging_core::sync_and_load_cr3`):
   - Sets `CR3` to the exact right physical root for the active `CoreCpuMode`:
     `root_pd_phys` (Legacy), `hw_pdpt_phys` (PAE), or `pml4_phys` (Compat/Long).
   - Flushes the CPU's internal TLB (`tlbCoherent = true`).
   - In **PAE** mode: enforces `USER = 0` on every present `ROOT[0..2]` (blocking
     Ring-3 from accessing its own page tables) and sanitizes `HW_PDPT[0..3]` via
     `encode_pae_pdpte`.
   - In **Compat/Long** mode: enforces `USER = 1` on every present `ROOT[0..2]`
     while leaving `ROOT[3]` (the 1 GiB kernel) untouched.
2. **`high_fork_core_spec`** (on Rust `paging_core::high_fork_core`):
   - Shares `PML4[1..255]` with `child_slots[0..254]`, clears `READ_WRITE` on every
     present entry, preserves `entryWalkEq`, leaves `PML4[0]` (32-bit user + 1 GiB
     kernel) and `PML4[256..511]` untouched, **and flushes the TLB (`tlbCoherent = true`)**.
3. **`high_clean_core_spec`** (on Rust `paging_core::high_clean_core`):
   - Zeroes `PML4[1..255]`, leaves `PML4[0]` and `PML4[256..511]` untouched, **and
     flushes the TLB (`tlbCoherent = true`)**.
-/

namespace X86.IntelMmu

open Aeneas Aeneas.Std Aeneas.Std.Result
open arch_x86_core arch_x86_core.paging
open X86.Proofs
open X86.TreeRefinement
open X86.HighTreeRefinement

-- ============================================================================
-- 1. Intel MMU Register & TLB State (`CR3` + `tlbCoherent`)
-- ============================================================================

/-- Hardware MMU state: live `CR3` register + whether the CPU's internal TLB
    matches the in-memory page tables. -/
structure IntelMmuState where
  cr3         : BitVec 64
  tlbCoherent : Bool

/-- Concrete `PagingOps`: writing `CR3` updates `cr3` and flushes the TLB. -/
def intelActivateOps : PagingOps IntelMmuState Entry64 :=
  { stubPagingOps Entry64.Insts.Arch_x86_corePagingEntry with
    write_cr3 := fun mmu cr3 =>
      ok { mmu with cr3 := cr3.bv, tlbCoherent := true } }

/-- Expected `CR3` value for each paging mode. -/
def expectedCr3 (mode : CoreCpuMode) (root_pd_phys hw_pdpt_phys pml4_phys : BitVec 64) : BitVec 64 :=
  match mode with
  | CoreCpuMode.Legacy => root_pd_phys
  | CoreCpuMode.Pae    => hw_pdpt_phys
  | CoreCpuMode.Compat => pml4_phys

-- ============================================================================
-- 2. Theorem 1: `sync_and_load_cr3` (CR3 + PAE USER=0 + HW_PDPT + TLB Flush)
-- ============================================================================

/-- Root base index in the recursive page-table view for PAE and Compat/Long modes. -/
def paeRootBase : Nat := 787968

private theorem usize_max_ge_2m : 2000000 ≤ UScalar.max .Usize := by
  simp only [UScalar.max, UScalarTy.numBits]
  rcases System.Platform.numBits_eq with h | h <;> simp [h]

private theorem recursive_idx_pae_spec :
    recursive_idx_for_mode 3#usize 512#usize ⦃ r => r = 787971#usize ⦄ := by
  have hmax := usize_max_ge_2m
  unfold recursive_idx_for_mode recursive_idx_for_mode_loop PAGE_TABLE_BASE_IDX
  apply loop.spec_decr_nat
    (measure := fun ((_, d) : Std.Usize × Std.Usize) => 3 - d.val)
    (inv := fun ((idx, d) : Std.Usize × Std.Usize) =>
      (d.val = 1 ∧ idx.val = 786432) ∨
      (d.val = 2 ∧ idx.val = 787968) ∨
      (d.val = 3 ∧ idx.val = 787971))
  · rintro ⟨idx, d⟩ hinv
    unfold recursive_idx_for_mode_loop.body PAGE_TABLE_BASE_IDX
    dsimp only
    rcases hinv with ⟨hd, hidx⟩ | ⟨hd, hidx⟩ | ⟨hd, hidx⟩
    · have hlt : d < 3#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
    · have hlt : d < 3#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
      exact ⟨Or.inr (Or.inr ⟨by omega, by omega⟩), by omega⟩
    · have hge : ¬(d < 3#usize) := by scalar_tac
      simp only [hge, ↓reduceIte, WP.spec_ok]
      scalar_tac
  · exact Or.inl ⟨rfl, rfl⟩

private theorem recursive_idx_compat_spec :
    recursive_idx_for_mode 4#usize 512#usize ⦃ r => r = 787971#usize ⦄ := by
  have hmax := usize_max_ge_2m
  unfold recursive_idx_for_mode recursive_idx_for_mode_loop PAGE_TABLE_BASE_IDX
  apply loop.spec_decr_nat
    (measure := fun ((_, d) : Std.Usize × Std.Usize) => 4 - d.val)
    (inv := fun ((idx, d) : Std.Usize × Std.Usize) =>
      (d.val = 1 ∧ idx.val = 786432) ∨
      (d.val = 2 ∧ idx.val = 787968) ∨
      (d.val = 3 ∧ idx.val = 787971) ∨
      (d.val = 4 ∧ idx.val = 787971))
  · rintro ⟨idx, d⟩ hinv
    unfold recursive_idx_for_mode_loop.body PAGE_TABLE_BASE_IDX
    dsimp only
    rcases hinv with ⟨hd, hidx⟩ | ⟨hd, hidx⟩ | ⟨hd, hidx⟩ | ⟨hd, hidx⟩
    · have hlt : d < 4#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
      exact ⟨Or.inr (Or.inl ⟨by omega, by omega⟩), by omega⟩
    · have hlt : d < 4#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
      exact ⟨Or.inr (Or.inr (Or.inl ⟨by omega, by omega⟩)), by omega⟩
    · have hlt : d < 4#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
      exact ⟨Or.inr (Or.inr (Or.inr ⟨by omega, by omega⟩)), by omega⟩
    · have hge : ¬(d < 4#usize) := by scalar_tac
      simp only [hge, ↓reduceIte, WP.spec_ok]
      scalar_tac
  · exact Or.inl ⟨rfl, rfl⟩

private theorem recursive_idx_legacy_spec :
    recursive_idx_for_mode 2#usize 1024#usize ⦃ r => r = 787200#usize ⦄ := by
  have hmax := usize_max_ge_2m
  unfold recursive_idx_for_mode recursive_idx_for_mode_loop PAGE_TABLE_BASE_IDX
  apply loop.spec_decr_nat
    (measure := fun ((_, d) : Std.Usize × Std.Usize) => 2 - d.val)
    (inv := fun ((idx, d) : Std.Usize × Std.Usize) =>
      (d.val = 1 ∧ idx.val = 786432) ∨
      (d.val = 2 ∧ idx.val = 787200))
  · rintro ⟨idx, d⟩ hinv
    unfold recursive_idx_for_mode_loop.body PAGE_TABLE_BASE_IDX
    dsimp only
    rcases hinv with ⟨hd, hidx⟩ | ⟨hd, hidx⟩
    · have hlt : d < 2#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
      exact ⟨Or.inr ⟨by omega, by omega⟩, by omega⟩
    · have hge : ¬(d < 2#usize) := by scalar_tac
      simp only [hge, ↓reduceIte, WP.spec_ok]
      scalar_tac
  · exact Or.inl ⟨rfl, rfl⟩

private theorem cpu_root_base_spec (cpu : CpuPaging) :
    CpuPaging.root_base cpu ⦃ r =>
      (cpu.mode = CoreCpuMode.Legacy → r.val = 786432) ∧
      (cpu.mode = CoreCpuMode.Pae → r.val = paeRootBase) ∧
      (cpu.mode = CoreCpuMode.Compat → r.val = paeRootBase) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold CpuPaging.root_base CpuPaging.geometry mode_geometry_core root_base_for_mode
  cases hmode : cpu.mode with
  | Legacy =>
    simp only [Std.bind_ok]
    step with recursive_idx_legacy_spec as ⟨r, hr⟩
    subst hr
    unfold PAGE_TABLE_BASE_IDX
    step*
  | Pae =>
    simp only [Std.bind_ok]
    step with recursive_idx_pae_spec as ⟨r, hr⟩
    subst hr
    unfold PAGE_TABLE_BASE_IDX
    step*
    exact ⟨(fun h => by cases h), (by unfold paeRootBase; omega), (fun h => by cases h)⟩
  | Compat =>
    simp only [Std.bind_ok]
    step with recursive_idx_compat_spec as ⟨r, hr⟩
    subst hr
    unfold PAGE_TABLE_BASE_IDX
    step*
    exact ⟨(fun h => by cases h), (fun h => by cases h), (by unfold paeRootBase; omega)⟩

private theorem sync_loop0_spec {H : Type _} (h : H) (entries : Slice Entry64) (root : Std.Usize)
    (hlen : root.val + 4 ≤ entries.length) (hnum : root.val + 4 ≤ 1048576) :
    sync_pae_hw_pdpt_core_loop0 Entry64.Insts.Arch_x86_corePagingEntry (storeLive Entry64.Insts.Arch_x86_corePagingEntry) (h, entries) root 0#usize ⦃ st' =>
      st'.1 = h ∧
      st'.2.length = entries.length ∧
      (∀ k, k < 3 →
        (st'.2.val[root.val + k]!.bv &&& 0x1#64) = (entries.val[root.val + k]!.bv &&& 0x1#64) ∧
        ((entries.val[root.val + k]!.bv &&& 0x1#64) ≠ 0#64 →
          (st'.2.val[root.val + k]!.bv &&& 0x4#64) = 0#64)) ∧
      st'.2.val[root.val + 3]! = entries.val[root.val + 3]! ⦄ := by
  unfold sync_pae_hw_pdpt_core_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : (H × Slice Entry64) × Std.Usize) => 3 - i.val)
    (inv := fun (((h', r), i) : (H × Slice Entry64) × Std.Usize) =>
      i.val ≤ 3 ∧ h' = h ∧
      r.length = entries.length ∧
      (∀ k, i.val ≤ k → k < 4 → r.val[root.val + k]! = entries.val[root.val + k]!) ∧
      (∀ k, k < i.val →
        (r.val[root.val + k]!.bv &&& 0x1#64) = (entries.val[root.val + k]!.bv &&& 0x1#64) ∧
        ((entries.val[root.val + k]!.bv &&& 0x1#64) ≠ 0#64 →
          (r.val[root.val + k]!.bv &&& 0x4#64) = 0#64)))
  · intro ⟨⟨h0, r⟩, i⟩ ⟨hile, hh0, hrlen, hrem, hdone⟩
    subst hh0
    unfold sync_pae_hw_pdpt_core_loop0.body
    dsimp only
    by_cases hi3 : i < 3#usize
    · simp only [hi3, ↓reduceIte]
      have hi_lt3 : i.val < 3 := by scalar_tac
      have hr_max : r.length ≤ Usize.max := r.property
      step as ⟨i1, hi1⟩
      have hi1_r : i1 < NUM_ENTRIES := by unfold NUM_ENTRIES; scalar_tac
      have hi1_len : i1.val < r.val.length := by change i1.val < r.length; omega
      simp only [hi1_r, ↓reduceIte]
      step with storeLive_load_spec as ⟨e, e_post⟩
      have he_orig : e = entries.val[root.val + i.val]! := by
        rw [e_post]
        rw [show i1.val = root.val + i.val by omega]
        exact hrem i.val (Nat.le_refl _) (by omega)
      unfold Entry64.Insts.Arch_x86_corePagingEntry.raw flags.PRESENT
      simp only [Std.bind_ok]
      step as ⟨xp, _, hxp_bv⟩
      step as ⟨xand, _, hxand_bv⟩
      by_cases hbt : (xand != 0#u64) = true
      · simp only [hbt, ↓reduceIte]
        step with storeLive_load_spec as ⟨e', e'_post⟩
        have he'_eq : e' = e := by rw [e'_post, e_post]
        unfold Entry64.Insts.Arch_x86_corePagingEntry.from_raw flags.USER
        simp only [Std.bind_ok]
        step as ⟨i4, _, hi4_bv⟩
        step as ⟨i5, hi5_post⟩
        step as ⟨i6, _, hi6_bv_eq⟩
        step with storeLive_swap_spec as ⟨swr, _, hns1, s_post⟩
        rcases swr with ⟨_, h1, s⟩
        dsimp only at hns1 s_post
        subst hns1
        try dsimp only
        step as ⟨i7, hi7_post⟩
        have hset : s.val = r.val.set i1.val i6 := by simp [s_post, Slice.set, Slice.setAtNat]
        have hi6_bv : i6.bv = e.bv &&& (~~~0x4#64) :=
          hi6_bv_eq.trans (by rw [he'_eq, hi5_post, UScalar.bv_not, hi4_bv]; rfl)
        refine ⟨by omega, by simpa [s_post], ?_, ?_, by omega⟩
        · intro k hge hlt
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
              ← List.getElem!_eq_getElem?_getD]
          exact hrem k (by omega) hlt
        · intro k hlt
          by_cases hki : k = i.val
          · subst hki
            have hidx_eq : root.val + i.val = i1.val := by omega
            rw [hidx_eq, hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi1_len,
                Option.getD_some, ← hidx_eq, ← he_orig]
            refine ⟨by rw [hi6_bv]; bv_decide, fun _ => by rw [hi6_bv]; bv_decide⟩
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone k (by omega)
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hbt)]
        step as ⟨i7, hi7_post⟩
        have hnp : (entries.val[root.val + i.val]!.bv &&& 0x1#64) = 0#64 := by
          have hx0 : xand = 0#u64 := by
            by_contra hne
            exact hbt (by simp [bne_iff_ne, hne])
          have : e.bv &&& xp.bv = 0#64 := by rw [← hxand_bv, hx0]; rfl
          rw [← he_orig, ← this]; simp [hxp_bv]
        refine ⟨by omega, hrlen, fun k hge hlt => hrem k (by omega) hlt, ?_, by omega⟩
        · intro k hlt
          by_cases hki : k = i.val
          · subst hki
            rw [hrem i.val (Nat.le_refl _) (by omega)]
            exact ⟨rfl, fun hne => absurd hnp hne⟩
          · exact hdone k (by omega)
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hi3)]
      simp only [WP.spec_ok]
      have hi_eq3 : i.val = 3 := by scalar_tac
      exact ⟨trivial, hrlen, fun k hk => hdone k (by omega), hrem 3 (by omega) (by omega)⟩
  · exact ⟨by scalar_tac, rfl, rfl, fun _ _ _ => rfl, fun _ hlt => by scalar_tac⟩

private theorem sync_loop2_spec {H : Type _} (h : H) (entries : Slice Entry64) (root : Std.Usize)
    (hlen : root.val + 4 ≤ entries.length) (hnum : root.val + 4 ≤ 1048576) :
    sync_pae_hw_pdpt_core_loop2 Entry64.Insts.Arch_x86_corePagingEntry (storeLive Entry64.Insts.Arch_x86_corePagingEntry) (h, entries) root 0#usize ⦃ st' =>
      st'.1 = h ∧
      st'.2.length = entries.length ∧
      (∀ k, k < 3 →
        (st'.2.val[root.val + k]!.bv &&& 0x1#64) = (entries.val[root.val + k]!.bv &&& 0x1#64) ∧
        ((entries.val[root.val + k]!.bv &&& 0x1#64) ≠ 0#64 →
          (st'.2.val[root.val + k]!.bv &&& 0x4#64) = 0x4#64)) ∧
      st'.2.val[root.val + 3]! = entries.val[root.val + 3]! ⦄ := by
  unfold sync_pae_hw_pdpt_core_loop2
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : (H × Slice Entry64) × Std.Usize) => 3 - i.val)
    (inv := fun (((h', r), i) : (H × Slice Entry64) × Std.Usize) =>
      i.val ≤ 3 ∧ h' = h ∧
      r.length = entries.length ∧
      (∀ k, i.val ≤ k → k < 4 → r.val[root.val + k]! = entries.val[root.val + k]!) ∧
      (∀ k, k < i.val →
        (r.val[root.val + k]!.bv &&& 0x1#64) = (entries.val[root.val + k]!.bv &&& 0x1#64) ∧
        ((entries.val[root.val + k]!.bv &&& 0x1#64) ≠ 0#64 →
          (r.val[root.val + k]!.bv &&& 0x4#64) = 0x4#64)))
  · intro ⟨⟨h0, r⟩, i⟩ ⟨hile, hh0, hrlen, hrem, hdone⟩
    subst hh0
    unfold sync_pae_hw_pdpt_core_loop2.body
    dsimp only
    by_cases hi3 : i < 3#usize
    · simp only [hi3, ↓reduceIte]
      have hi_lt3 : i.val < 3 := by scalar_tac
      have hr_max : r.length ≤ Usize.max := r.property
      step as ⟨i1, hi1⟩
      have hi1_r : i1 < NUM_ENTRIES := by unfold NUM_ENTRIES; scalar_tac
      have hi1_len : i1.val < r.val.length := by change i1.val < r.length; omega
      simp only [hi1_r, ↓reduceIte]
      step with storeLive_load_spec as ⟨e, e_post⟩
      have he_orig : e = entries.val[root.val + i.val]! := by
        rw [e_post]
        rw [show i1.val = root.val + i.val by omega]
        exact hrem i.val (Nat.le_refl _) (by omega)
      unfold Entry64.Insts.Arch_x86_corePagingEntry.raw flags.PRESENT
      simp only [Std.bind_ok]
      step as ⟨xp, _, hxp_bv⟩
      step as ⟨xand, _, hxand_bv⟩
      by_cases hbt : (xand != 0#u64) = true
      · simp only [hbt, ↓reduceIte]
        step with storeLive_load_spec as ⟨e', e'_post⟩
        have he'_eq : e' = e := by rw [e'_post, e_post]
        unfold Entry64.Insts.Arch_x86_corePagingEntry.from_raw flags.USER
        simp only [Std.bind_ok]
        step as ⟨i4, _, hi4_bv⟩
        step as ⟨i5, _, hi5_bv_eq⟩
        step with storeLive_swap_spec as ⟨swr, _, hns1, s_post⟩
        rcases swr with ⟨_, h1, s⟩
        dsimp only at hns1 s_post
        subst hns1
        try dsimp only
        step as ⟨i6, hi6_post⟩
        have hset : s.val = r.val.set i1.val i5 := by simp [s_post, Slice.set, Slice.setAtNat]
        have hi5_bv : i5.bv = e.bv ||| 0x4#64 :=
          hi5_bv_eq.trans (by rw [he'_eq, hi4_bv]; rfl)
        refine ⟨by omega, by simpa [s_post], ?_, ?_, by omega⟩
        · intro k hge hlt
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
              ← List.getElem!_eq_getElem?_getD]
          exact hrem k (by omega) hlt
        · intro k hlt
          by_cases hki : k = i.val
          · subst hki
            have hidx_eq : root.val + i.val = i1.val := by omega
            rw [hidx_eq, hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi1_len,
                Option.getD_some, ← hidx_eq, ← he_orig]
            refine ⟨by rw [hi5_bv]; bv_decide, fun _ => by rw [hi5_bv]; bv_decide⟩
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone k (by omega)
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hbt)]
        step as ⟨i6, hi6_post⟩
        have hnp : (entries.val[root.val + i.val]!.bv &&& 0x1#64) = 0#64 := by
          have hx0 : xand = 0#u64 := by
            by_contra hne
            exact hbt (by simp [bne_iff_ne, hne])
          have : e.bv &&& xp.bv = 0#64 := by rw [← hxand_bv, hx0]; rfl
          rw [← he_orig, ← this]; simp [hxp_bv]
        refine ⟨by omega, hrlen, fun k hge hlt => hrem k (by omega) hlt, ?_, by omega⟩
        · intro k hlt
          by_cases hki : k = i.val
          · subst hki
            rw [hrem i.val (Nat.le_refl _) (by omega)]
            exact ⟨rfl, fun hne => absurd hnp hne⟩
          · exact hdone k (by omega)
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hi3)]
      simp only [WP.spec_ok]
      have hi_eq3 : i.val = 3 := by scalar_tac
      exact ⟨trivial, hrlen, fun k hk => hdone k (by omega), hrem 3 (by omega) (by omega)⟩
  · exact ⟨by scalar_tac, rfl, rfl, fun _ _ _ => rfl, fun _ hlt => by scalar_tac⟩

private theorem sync_loop1_spec {H : Type _} (h : H) (hw_pdpt : HwPdpt) (entries : Slice Entry64) (phys_bits : Std.U32)
    (root : Std.Usize) (hrlen : root.val + 4 ≤ entries.length) (hnum : root.val + 4 ≤ 1048576) :
    sync_pae_hw_pdpt_core_loop1 Entry64.Insts.Arch_x86_corePagingEntry (storeLive Entry64.Insts.Arch_x86_corePagingEntry) hw_pdpt (h, entries) phys_bits root true 0#usize ⦃ (hp', ok') =>
      ok' = true →
        ∀ j, j < 4 →
          -- Every PAE hardware PDPTE has zero Intel SDM Vol. 3A Table 4-8 reserved bits:
          (hp'.val[j]!.bv &&& paePdpteReservedMask) = 0#64 ⦄ := by
  unfold sync_pae_hw_pdpt_core_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, ok1, j) : HwPdpt × Bool × Std.Usize) =>
      if ok1 then 4 - j.val + 1 else 0)
    (inv := fun ((hp, ok1, j) : HwPdpt × Bool × Std.Usize) =>
      j.val ≤ 4 ∧
      (ok1 = true →
        ∀ k, k < j.val → (hp.val[k]!.bv &&& paePdpteReservedMask) = 0#64))
  · intro ⟨hp, ok1, j⟩ ⟨hjle, hdone⟩
    unfold sync_pae_hw_pdpt_core_loop1.body
    dsimp only
    by_cases hok : ok1 = true
    · subst hok
      simp only [↓reduceIte]
      by_cases hj4 : j < 4#usize
      · simp only [hj4, ↓reduceIte]
        have hj_lt4 : j.val < 4 := by scalar_tac
        have hent_max : entries.length ≤ Usize.max := entries.property
        step as ⟨i, hi⟩
        have hi_root : i < NUM_ENTRIES := by unfold NUM_ENTRIES; scalar_tac
        have hi_len : i.val < entries.length := by scalar_tac
        have hj_plen : j.val < hp.val.length := by have := hp.property; scalar_tac
        simp only [hi_root, ↓reduceIte]
        step with storeLive_load_spec as ⟨e, e_post⟩
        unfold Entry64.Insts.Arch_x86_corePagingEntry.raw
        simp only [Std.bind_ok]
        have hEnc := encode_pae_pdpte_spec e phys_bits
        step as ⟨o, _, ho_some⟩
        cases o with
        | none =>
          step as ⟨j1, hj1⟩
          refine ⟨by omega, fun h => absurd h (by decide), by simp⟩
        | some v =>
          step as ⟨s, s_post⟩
          step as ⟨j1, hj1⟩
          have hset : s.val = hp.val.set j.val v := by simp [s_post]
          have hv_clean : (v.bv &&& paePdpteReservedMask) = 0#64 := (ho_some v rfl).1
          refine ⟨by omega, fun _ k hk => ?_, by simp; omega⟩
          by_cases hkj : k = j.val
          · subst hkj
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hj_plen, Option.getD_some]
            exact hv_clean
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone rfl k (by omega)
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hj4)]
        simp only [WP.spec_ok]
        have hj_eq4 : j.val = 4 := by scalar_tac
        exact fun _ k hk => hdone rfl k (by omega)
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hok)]
      simp only [WP.spec_ok]
      exact fun h => absurd h hok
  · exact ⟨by scalar_tac, fun _ _ h => by scalar_tac⟩

private theorem sync_loop3_spec {H : Type _} (h : H) (hw_pdpt : HwPdpt) (entries : Slice Entry64) (phys_bits : Std.U32)
    (root : Std.Usize) (hrlen : root.val + 4 ≤ entries.length) (hnum : root.val + 4 ≤ 1048576) :
    sync_pae_hw_pdpt_core_loop3 Entry64.Insts.Arch_x86_corePagingEntry (storeLive Entry64.Insts.Arch_x86_corePagingEntry) hw_pdpt (h, entries) phys_bits root true 0#usize ⦃ (hp', ok') =>
      ok' = true →
        ∀ j, j < 4 →
          (hp'.val[j]!.bv &&& paePdpteReservedMask) = 0#64 ⦄ := by
  unfold sync_pae_hw_pdpt_core_loop3
  apply loop.spec_decr_nat
    (measure := fun ((_, ok1, j) : HwPdpt × Bool × Std.Usize) =>
      if ok1 then 4 - j.val + 1 else 0)
    (inv := fun ((hp, ok1, j) : HwPdpt × Bool × Std.Usize) =>
      j.val ≤ 4 ∧
      (ok1 = true →
        ∀ k, k < j.val → (hp.val[k]!.bv &&& paePdpteReservedMask) = 0#64))
  · intro ⟨hp, ok1, j⟩ ⟨hjle, hdone⟩
    unfold sync_pae_hw_pdpt_core_loop3.body
    dsimp only
    by_cases hok : ok1 = true
    · subst hok
      simp only [↓reduceIte]
      by_cases hj4 : j < 4#usize
      · simp only [hj4, ↓reduceIte]
        have hj_lt4 : j.val < 4 := by scalar_tac
        have hent_max : entries.length ≤ Usize.max := entries.property
        step as ⟨i, hi⟩
        have hi_root : i < NUM_ENTRIES := by unfold NUM_ENTRIES; scalar_tac
        have hi_len : i.val < entries.length := by scalar_tac
        have hj_plen : j.val < hp.val.length := by have := hp.property; scalar_tac
        simp only [hi_root, ↓reduceIte]
        step with storeLive_load_spec as ⟨e, e_post⟩
        unfold Entry64.Insts.Arch_x86_corePagingEntry.raw
        simp only [Std.bind_ok]
        have hEnc := encode_pae_pdpte_spec e phys_bits
        step as ⟨o, _, ho_some⟩
        cases o with
        | none =>
          step as ⟨j1, hj1⟩
          refine ⟨by omega, fun h => absurd h (by decide), by simp⟩
        | some v =>
          step as ⟨s, s_post⟩
          step as ⟨j1, hj1⟩
          have hset : s.val = hp.val.set j.val v := by simp [s_post]
          have hv_clean : (v.bv &&& paePdpteReservedMask) = 0#64 := (ho_some v rfl).1
          refine ⟨by omega, fun _ k hk => ?_, by simp; omega⟩
          by_cases hkj : k = j.val
          · subst hkj
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hj_plen, Option.getD_some]
            exact hv_clean
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone rfl k (by omega)
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hj4)]
        simp only [WP.spec_ok]
        have hj_eq4 : j.val = 4 := by scalar_tac
        exact fun _ k hk => hdone rfl k (by omega)
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hok)]
      simp only [WP.spec_ok]
      exact fun h => absurd h hok
  · exact ⟨by scalar_tac, fun _ _ h => by scalar_tac⟩

/-- Full specification of the extracted `sync_pae_hw_pdpt_core` over a slot
    store. Mode and store length are preserved on every return; on success the
    root PDPTEs keep their present bits, get `USER` cleared (PAE) or set
    (Compat) when present, slot 3 is untouched, and the hardware PDPT has no
    reserved bits. Shared by `ModeAlignment`. -/
theorem sync_pae_hw_pdpt_core_spec {H : Type _} (h : H)
    (cpu : CpuPaging) (entries : Slice Entry64) (phys_bits : Std.U32)
    (hNonLegacyLen : cpu.mode ≠ CoreCpuMode.Legacy → paeRootBase + 4 ≤ entries.length) :
    sync_pae_hw_pdpt_core Entry64.Insts.Arch_x86_corePagingEntry (storeLive Entry64.Insts.Arch_x86_corePagingEntry) cpu (h, entries) phys_bits ⦃ (ok', cpu', st') =>
      cpu'.mode = cpu.mode ∧
      st'.2.length = entries.length ∧
      (ok' = true →
        (cpu.mode = CoreCpuMode.Pae →
          (∀ k, k < 3 →
            (st'.2.val[paeRootBase + k]!.bv &&& 0x1#64) = (entries.val[paeRootBase + k]!.bv &&& 0x1#64) ∧
            ((entries.val[paeRootBase + k]!.bv &&& 0x1#64) ≠ 0#64 →
              (st'.2.val[paeRootBase + k]!.bv &&& 0x4#64) = 0#64)) ∧
          st'.2.val[paeRootBase + 3]! = entries.val[paeRootBase + 3]! ∧
          (∀ j, j < 4 → (cpu'.hw_pdpt.val[j]!.bv &&& paePdpteReservedMask) = 0#64)) ∧
        (cpu.mode = CoreCpuMode.Compat →
          (∀ k, k < 3 →
            (st'.2.val[paeRootBase + k]!.bv &&& 0x1#64) = (entries.val[paeRootBase + k]!.bv &&& 0x1#64) ∧
            ((entries.val[paeRootBase + k]!.bv &&& 0x1#64) ≠ 0#64 →
              (st'.2.val[paeRootBase + k]!.bv &&& 0x4#64) = 0x4#64)) ∧
          st'.2.val[paeRootBase + 3]! = entries.val[paeRootBase + 3]! ∧
          (∀ j, j < 4 → (cpu'.hw_pdpt.val[j]!.bv &&& paePdpteReservedMask) = 0#64))) ⦄ := by
  unfold sync_pae_hw_pdpt_core
  have hisPae : Entry.is_pae Entry64.Insts.Arch_x86_corePagingEntry = ok true := rfl
  rw [hisPae]
  simp only [Std.bind_ok, ↓reduceIte]
  step with cpu_root_base_spec cpu as ⟨root, _, hroot_pae, hroot_com⟩
  cases hmode : cpu.mode with
  | Legacy =>
    simp only [WP.spec_ok]
    exact ⟨hmode, rfl, fun _ => ⟨(fun h => by cases h), (fun h => by cases h)⟩⟩
  | Pae =>
    have hrv : root.val = paeRootBase := hroot_pae hmode
    have hrlen : root.val + 4 ≤ entries.length := by
      rw [hrv]; exact hNonLegacyLen (by rw [hmode]; intro h; cases h)
    have hnum : root.val + 4 ≤ 1048576 := by rw [hrv]; unfold paeRootBase; omega
    have hL0 := sync_loop0_spec h entries root hrlen hnum
    step with hL0 as ⟨st1, _, hr1_len, hr1_u, hr1_3⟩
    rcases st1 with ⟨h1, entries1⟩
    dsimp only at hr1_len hr1_u hr1_3
    have hL1 := sync_loop1_spec h1 cpu.hw_pdpt entries1 phys_bits root (by omega) hnum
    step with hL1 as ⟨hp1, ok1, hpdpt1⟩
    rw [hrv] at hr1_u hr1_3
    first
      | exact ⟨hr1_len, fun hok => ⟨hr1_u, hr1_3, hpdpt1 hok, fun h => by cases h⟩⟩
      | exact ⟨hmode, hr1_len, fun hok => ⟨fun _ => ⟨hr1_u, hr1_3, hpdpt1 hok⟩, fun h => by cases h⟩⟩
  | Compat =>
    have hrv : root.val = paeRootBase := hroot_com hmode
    have hrlen : root.val + 4 ≤ entries.length := by
      rw [hrv]; exact hNonLegacyLen (by rw [hmode]; intro h; cases h)
    have hnum : root.val + 4 ≤ 1048576 := by rw [hrv]; unfold paeRootBase; omega
    have hL2 := sync_loop2_spec h entries root hrlen hnum
    step with hL2 as ⟨st1, _, hr1_len, hr1_u, hr1_3⟩
    rcases st1 with ⟨h1, entries1⟩
    dsimp only at hr1_len hr1_u hr1_3
    have hL3 := sync_loop3_spec h1 cpu.hw_pdpt entries1 phys_bits root (by omega) hnum
    step with hL3 as ⟨hp1, ok1, hpdpt1⟩
    rw [hrv] at hr1_u hr1_3
    exact ⟨hr1_len, fun hok => ⟨(fun h => by cases h), hr1_u, hr1_3, hpdpt1 hok⟩⟩

theorem sync_and_load_cr3_spec
    (cpu : CpuPaging)
    (entries : Slice Entry64)
    (phys_bits : Std.U32) (root_pd_phys hw_pdpt_phys pml4_phys : Std.U64)
    (mmu : IntelMmuState)
    (hNonLegacyLen : cpu.mode ≠ CoreCpuMode.Legacy → paeRootBase + 4 ≤ entries.length) :
    sync_and_load_cr3 Entry64.Insts.Arch_x86_corePagingEntry (withSlots intelActivateOps) cpu phys_bits
      root_pd_phys hw_pdpt_phys pml4_phys (mmu, entries) ⦃ (ok', cpu', (mmu', entries')) =>
        ok' = true →
          cpu'.mode = cpu.mode ∧
          mmu'.cr3 = expectedCr3 cpu.mode root_pd_phys.bv hw_pdpt_phys.bv pml4_phys.bv ∧
          mmu'.tlbCoherent = true ∧
          (cpu.mode = CoreCpuMode.Pae →
            (∀ k, k < 3 → (entries.val[paeRootBase + k]!.bv &&& 0x1#64) ≠ 0#64 →
              (entries'.val[paeRootBase + k]!.bv &&& 0x4#64) = 0#64) ∧
            entries'.val[paeRootBase + 3]! = entries.val[paeRootBase + 3]! ∧
            (∀ j, j < 4 → (cpu'.hw_pdpt.val[j]!.bv &&& paePdpteReservedMask) = 0#64)) ∧
          (cpu.mode = CoreCpuMode.Compat →
            (∀ k, k < 3 → (entries.val[paeRootBase + k]!.bv &&& 0x1#64) ≠ 0#64 →
              (entries'.val[paeRootBase + k]!.bv &&& 0x4#64) = 0x4#64) ∧
            entries'.val[paeRootBase + 3]! = entries.val[paeRootBase + 3]! ∧
            (∀ j, j < 4 → (cpu'.hw_pdpt.val[j]!.bv &&& paePdpteReservedMask) = 0#64)) ⦄ := by
  unfold sync_and_load_cr3
  have hli : (withSlots intelActivateOps).hardwareLiveEntriesInst = storeLive Entry64.Insts.Arch_x86_corePagingEntry := rfl
  rw [hli]
  step with sync_pae_hw_pdpt_core_spec mmu cpu entries phys_bits hNonLegacyLen as ⟨ok1, cpu1, st1, hmode_eq, _, hsync⟩
  rcases st1 with ⟨mmu1, entries1⟩
  by_cases hok : ok1 = true
  · subst hok
    simp only [↓reduceIte]
    rcases hsync rfl with ⟨hpae, hcom⟩
    unfold target_cr3_for_mode
    rw [hmode_eq]
    cases hmode : cpu.mode with
    | Legacy =>
      rw [hmode] at hmode_eq hpae hcom
      dsimp only [withSlots, intelActivateOps, expectedCr3]
      simp only [Std.bind_ok]
      rw [WP.spec_ok]
      intro _
      exact ⟨hmode_eq, rfl, rfl, (fun h => by cases h), (fun h => by cases h)⟩
    | Pae =>
      rw [hmode] at hmode_eq hpae hcom
      dsimp only [withSlots, intelActivateOps, expectedCr3]
      simp only [Std.bind_ok]
      rw [WP.spec_ok]
      intro _
      exact ⟨hmode_eq, rfl, rfl, (fun _ => let ⟨hu, h3, hp⟩ := hpae rfl; ⟨fun k hk => (hu k hk).2, h3, hp⟩), (fun h => by cases h)⟩
    | Compat =>
      rw [hmode] at hmode_eq hpae hcom
      dsimp only [withSlots, intelActivateOps, expectedCr3]
      simp only [Std.bind_ok]
      rw [WP.spec_ok]
      intro _
      exact ⟨hmode_eq, rfl, rfl, (fun h => by cases h), (fun _ => let ⟨hu, h3, hp⟩ := hcom rfl; ⟨fun k hk => (hu k hk).2, h3, hp⟩)⟩
  · rw [ite_eq_right_iff.mpr (fun h => absurd h hok)]
    simp only [WP.spec_ok]
    intro h; exact absurd h hok

-- ============================================================================
-- 3. Intel MMU Model for `HighTableOps` + `PageSupplyOps`
-- ============================================================================

/-- Hardware state for `HighTableOps`: tracks the active `PML4[0..511]`, raw 4 KiB
    physical pages (for `temp_swap_in`), current temp-slot frame, AND `tlbCoherent`!
    Any write to `PML4` (`write_root`) marks `tlbCoherent := false`; calling
    `invalidate_tlb` restores `tlbCoherent := true`. -/
structure HighMmuHw where
  root        : Slice Entry64
  pages       : BitVec 64 → Array Std.U8 4096#usize
  curTemp     : Std.U64
  tlbCoherent : Bool
  /-- Resident per-frame reference counts (`FrameRefs`). -/
  refCount    : BitVec 64 → Nat

/-- Concrete `HighTableOps` backed by `HighMmuHw`. -/
def highMmuOps : HighTableOps HighMmuHw where
  arch_abibackendpage_supplyFrameRefsInst := {
    references := fun hw frame =>
      ok ⟨BitVec.ofNat 32 (min (hw.refCount frame.bv) 4294967295)⟩
    retain := fun hw frame =>
      ok (true, { hw with refCount := fun f => hw.refCount f + (if f = frame.bv then 1 else 0) })
    release_unless_unique := fun hw frame =>
      let rc := hw.refCount frame.bv
      ok (decide (rc ≤ 1), { hw with refCount := fun f => if f = frame.bv then rc - 1 else hw.refCount f }) }
  read_root := fun hw idx =>
    ok hw.root.val[idx.val]!
  write_root := fun hw idx entry =>
    ok { hw with
      root := hw.root.setAtNat idx.val entry
      tlbCoherent := false }
  temp_swap_in := fun hw frame =>
    let saved := hw.curTemp
    let buf := hw.pages frame.bv
    ok ((saved, buf), fun newBuf =>
      { hw with
        pages := fun f => if f = frame.bv then newBuf else hw.pages f
        curTemp := frame })
  invalidate_tlb := fun hw =>
    ok { hw with tlbCoherent := true }

/-- Page-supply state for high-paging operations: the counts live in the
    hardware (`HighMmuHw.refCount`), so the supply only retires frames. -/
structure HighMmuSupply where

/-- Concrete `PageSupplyOps`: retiring a frame links it with a null next pointer. -/
def highMmuSupplyOps : arch_abi.backend.page_supply.PageSupplyOps HighMmuSupply :=
  { stubPageSupplyOps with
    retire := fun s _ => ok (0#u64, s) }

-- ============================================================================
-- 4. Theorem 2: Real Rust `high_fork_core` Preserves `PML4[0]`, Refines & Flushes TLB!
-- ============================================================================

/-- **Theorem 2 (Real Rust `paging_core::high_fork_core` — Refinement + TLB Coherence)**:
    Running the Aeneas-translated Rust loop `high_fork_core` on `child_slots` (len 255)
    and `hw : HighMmuHw` (`hw.root.length = 512`):
    1. Leaves **`PML4[0]` (32-bit user + 1 GiB kernel)** and **`PML4[256..511]`** 100% untouched.
    2. For every `k ∈ 1..255`: `child_slots'[k - 1] = hw'.root[k]`, preserves `entryWalkEq`
       with the original `hw.root[k]`, and clears `READ_WRITE` on every present entry.
    3. Leaves **`hw'.tlbCoherent = true`** (proves Rust called `hw.invalidate_tlb()`!). -/
private theorem clear_hw_writable_exact (e : Entry64) :
    Entry64.clear_hw_writable e ⦃ e' => e'.bv = e.bv &&& (~~~0x2#64) ⦄ := by
  unfold Entry64.clear_hw_writable
  step*
  simp only [UScalar.bv_not, *]

theorem high_fork_core_spec (child_slots : Slice Entry64) (hw : HighMmuHw)
    (hChLen : child_slots.length = 255) (hRootLen : hw.root.length = 512) :
    high_fork_core highMmuOps child_slots hw ⦃ (child', hw') =>
      child'.length = 255 ∧
      hw'.root.length = 512 ∧
      hw'.root.val[0]! = hw.root.val[0]! ∧
      (∀ k, 256 ≤ k → k < 512 → hw'.root.val[k]! = hw.root.val[k]!) ∧
      (∀ k, 1 ≤ k → k < 256 →
        child'.val[k - 1]! = hw'.root.val[k]! ∧
        entryWalkEq hw'.root.val[k]! hw.root.val[k]! ∧
        (isPresent hw.root.val[k]! = true → (hw'.root.val[k]!.bv &&& 0x2#64) = 0#64)) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold high_fork_core high_fork_core_loop
  have hLoop :
      loop (fun (child_slots1, hw1, index1) =>
        high_fork_core_loop.body highMmuOps child_slots1 hw1 index1)
        (child_slots, hw, 1#usize) ⦃ (child', hw') =>
          child'.length = 255 ∧
          hw'.root.length = 512 ∧
          hw'.root.val[0]! = hw.root.val[0]! ∧
          (∀ k, 256 ≤ k → k < 512 → hw'.root.val[k]! = hw.root.val[k]!) ∧
          (∀ k, 1 ≤ k → k < 256 →
            child'.val[k - 1]! = hw'.root.val[k]! ∧
            entryWalkEq hw'.root.val[k]! hw.root.val[k]! ∧
            (isPresent hw.root.val[k]! = true → (hw'.root.val[k]!.bv &&& 0x2#64) = 0#64)) ⦄ := by
    apply loop.spec_decr_nat
      (measure := fun ((_, _, idx) : Slice Entry64 × HighMmuHw × Std.Usize) => 256 - idx.val)
      (inv := fun ((ch, h, idx) : Slice Entry64 × HighMmuHw × Std.Usize) =>
        1 ≤ idx.val ∧ idx.val ≤ 256 ∧
        ch.length = 255 ∧
        h.root.length = 512 ∧
        h.root.val[0]! = hw.root.val[0]! ∧
        (∀ k, idx.val ≤ k → k < 512 → h.root.val[k]! = hw.root.val[k]!) ∧
        (∀ k, 1 ≤ k → k < idx.val →
          ch.val[k - 1]! = h.root.val[k]! ∧
          entryWalkEq h.root.val[k]! hw.root.val[k]! ∧
          (isPresent hw.root.val[k]! = true → (h.root.val[k]!.bv &&& 0x2#64) = 0#64)))
    · intro ⟨ch, h, idx⟩ ⟨hge1, hle256, hchlen, hrlen, hr0, hrem, hdone⟩
      unfold high_fork_core_loop.body
      dsimp only
      by_cases hlt256 : idx < 256#usize
      · simp only [hlt256, ↓reduceIte]
        have hi_lt : idx.val < 256 := by scalar_tac
        have hch_len : idx.val - 1 < ch.val.length := by change idx.val - 1 < ch.length; omega
        have hr_len : idx.val < h.root.val.length := by change idx.val < h.root.length; omega
        step as ⟨i1, hi1⟩
        have hi1_lt : i1 < ch.len := by scalar_tac
        simp only [hi1_lt, ↓reduceIte]
        have hRead : highMmuOps.read_root h idx ⦃ e => e = hw.root.val[idx.val]! ⦄ := by
          simp only [highMmuOps, WP.spec_ok]; exact hrem idx.val (Nat.le_refl _) (by omega)
        step as ⟨e, he_orig⟩
        step as ⟨b, hb_post⟩
        by_cases hbt : b = true
        · simp only [hbt, ↓reduceIte]
          have hClear := clear_hw_writable_exact e
          step as ⟨e1, he1_bv⟩
          step as ⟨p, _⟩
          have hRet : highMmuOps.arch_abibackendpage_supplyFrameRefsInst.retain h p ⦃ (_, h1) =>
              h1.root = h.root ⦄ := by simp [highMmuOps]
          step with hRet as ⟨retRes, hroot1⟩
          rcases retRes with ⟨_, h1⟩
          have hWr : highMmuOps.write_root h1 idx e1 ⦃ h2 => h2.root = h.root.setAtNat idx.val e1 ⦄ := by
            simp only [highMmuOps, WP.spec_ok]; rw [hroot1]
          step with hWr as ⟨h2, hh2_root⟩
          step as ⟨ch1, hch1⟩
          step as ⟨idx1, hidx1⟩
          have hset_ch : ch1.val = ch.val.set (idx.val - 1) e1 := by
            have : i1.val = idx.val - 1 := by omega
            simp [hch1, Slice.set, Slice.setAtNat, this]
          have hset_r : h2.root.val = h.root.val.set idx.val e1 := by
            simp [hh2_root, Slice.setAtNat]
          have hweq : entryWalkEq e1 hw.root.val[idx.val]! := by
            rw [← he_orig]; unfold entryWalkEq isPresent isReserved isBlocked pteFrame64
            refine ⟨?_, ?_, ?_, fun _ => ?_⟩ <;> (rw [he1_bv]; bv_decide)
          have hno_rw : (e1.bv &&& 0x2#64) = 0#64 := by rw [he1_bv]; bv_decide
          refine ⟨by omega, by omega, by simpa [hch1], by simpa [Slice.length, hset_r] using hrlen, ?_, ?_, ?_, by omega⟩
          · rw [hset_r, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
                ← List.getElem!_eq_getElem?_getD]; exact hr0
          · intro k hk1 hk2
            rw [hset_r, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
                ← List.getElem!_eq_getElem?_getD]; exact hrem k (by omega) hk2
          · intro k hk1 hk2
            by_cases hki : k = idx.val
            · subst hki
              rw [hset_ch, hset_r, List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD,
                  List.getElem?_set_self hch_len, List.getElem?_set_self hr_len, Option.getD_some]
              exact ⟨rfl, hweq, fun _ => hno_rw⟩
            · rw [hset_ch, hset_r, List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD,
                  List.getElem?_set_ne (by omega), List.getElem?_set_ne (Ne.symm hki),
                  ← List.getElem!_eq_getElem?_getD, ← List.getElem!_eq_getElem?_getD]
              exact hdone k hk1 (by omega)
        · rw [ite_eq_right_iff.mpr (fun h' => absurd h' hbt)]
          step as ⟨ch1, hch1⟩
          step as ⟨idx1, hidx1⟩
          have hset_ch : ch1.val = ch.val.set (idx.val - 1) e := by
            have : i1.val = idx.val - 1 := by omega
            simp [hch1, Slice.set, Slice.setAtNat, this]
          have hnp : isPresent hw.root.val[idx.val]! = false := by
            have hbf : b = false := by cases h' : b; rfl; exact absurd h' hbt
            rw [← he_orig]; unfold isPresent; rw [← hb_post, hbf]
          refine ⟨by omega, by omega, by simpa [hch1], hrlen, hr0, fun k hk1 hk2 => hrem k (by omega) hk2, ?_, by omega⟩
          · intro k hk1 hk2
            by_cases hki : k = idx.val
            · subst hki
              rw [hset_ch, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hch_len, Option.getD_some,
                  hrem idx.val (Nat.le_refl _) (by omega), he_orig]
              exact ⟨rfl, ⟨rfl, rfl, rfl, fun _ => rfl⟩, fun hp => absurd hp (by rw [hnp]; decide)⟩
            · rw [hset_ch, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
                  ← List.getElem!_eq_getElem?_getD]
              exact hdone k hk1 (by omega)
      · rw [ite_eq_right_iff.mpr (fun h' => absurd h' hlt256)]
        simp only [WP.spec_ok]
        have hi256 : idx.val = 256 := by scalar_tac
        exact ⟨hchlen, hrlen, hr0, fun k hk1 hk2 => hrem k (by omega) hk2, fun k hk1 hk2 => hdone k hk1 (by omega)⟩
    · exact ⟨by scalar_tac, by scalar_tac, hChLen, hRootLen, rfl, fun _ _ _ => rfl, fun _ h1 h2 => by scalar_tac⟩
  step as ⟨child', hw1, hch', hr', hr0', hrhi', hslots'⟩
  simp only [highMmuOps, Std.bind_ok, WP.spec_ok]
  exact ⟨hch', hr', hr0', hrhi', hslots', rfl⟩

-- ============================================================================
-- 5. Theorem 3: Real Rust `high_clean_core` Clears `PML4[1..255]`, Preserves `PML4[0]` & Flushes TLB!
-- ============================================================================

private theorem read_le_u64_ok (b : Slice Std.U8) (off : Std.Usize)
    (h : off.val + 7 < b.length) :
    read_le_u64 b off ⦃ _ => True ⦄ := by
  unfold read_le_u64
  step*

private theorem write_le_u64_ok (b : Slice Std.U8) (off : Std.Usize) (v : Std.U64)
    (h : off.val + 7 < b.length) :
    write_le_u64 b off v ⦃ b' => b'.length = b.length ⦄ := by
  unfold write_le_u64
  step*
  all_goals (simp_all; first | done | omega)

private theorem high_read_table_preserves_root (hw : HighMmuHw) (frame : Std.U64) (index : Std.Usize)
    (hidx : index.val < 512) :
    high_read_table highMmuOps hw frame index ⦃ (_, hw') => hw'.root = hw.root ⦄ := by
  unfold high_read_table
  dsimp only [highMmuOps]
  simp only [Std.bind_ok]
  step as ⟨off, hoff⟩
  step as ⟨s, hs⟩
  have hoff_lt : off.val + 7 < s.length := by
    have : s.length = 4096 := by simp [hs]
    omega
  step with read_le_u64_ok s off hoff_lt as ⟨i⟩

private theorem release_page_high_preserves_root (supply : HighMmuSupply) (hw : HighMmuHw) (page : Std.U64) :
    release_page_high highMmuSupplyOps highMmuOps supply hw page ⦃ (_, hw') => hw'.root = hw.root ⦄ := by
  unfold release_page_high
  have hRel : highMmuOps.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique hw page
      ⦃ (_, h1) => h1.root = hw.root ⦄ := by simp [highMmuOps]
  step with hRel as ⟨b, h1, hroot1⟩
  by_cases hb : b = true
  · simp only [hb, ↓reduceIte]
    dsimp only [highMmuSupplyOps, highMmuOps]
    simp only [Std.bind_ok]
    step as ⟨s, to_slice_mut_back, hs_len, _⟩
    have h0_lt : (0#usize).val + 7 < s.length := by simp [hs_len]
    step with write_le_u64_ok s 0#usize _ h0_lt as ⟨s1, _⟩
    exact hroot1
  · simp only [hb, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    exact hroot1

private theorem high_release_l0_preserves_root (supply : HighMmuSupply) (e : Entry64) (hw : HighMmuHw) :
    high_release_l0 highMmuSupplyOps highMmuOps supply e hw ⦃ (_, hw') => hw'.root = hw.root ⦄ := by
  unfold high_release_l0
  step as ⟨b1, _⟩
  by_cases h1 : b1 = true
  · simp only [h1, ↓reduceIte]
    step as ⟨b2, _⟩
    by_cases h2 : b2 = true
    · simp only [h2, ↓reduceIte, WP.spec_ok]; rfl
    · rw [ite_eq_right_iff.mpr (fun h => absurd h h2)]
      step as ⟨p, _⟩
      exact release_page_high_preserves_root supply hw p
  · rw [ite_eq_right_iff.mpr (fun h => absurd h h1)]
    step as ⟨b2, _⟩
    by_cases h2 : b2 = true
    · simp only [h2, ↓reduceIte]
      step as ⟨b3, _⟩
      by_cases h3 : b3 = true
      · simp only [h3, ↓reduceIte, WP.spec_ok]; rfl
      · rw [ite_eq_right_iff.mpr (fun h => absurd h h3)]
        step as ⟨p, _⟩
        exact release_page_high_preserves_root supply hw p
    · rw [ite_eq_right_iff.mpr (fun h => absurd h h2)]
      simp only [WP.spec_ok]; rfl

private theorem high_release_loop_preserves_root
    (body : Std.U64 → HighMmuSupply → HighMmuHw → Std.Usize →
      Result (ControlFlow (HighMmuSupply × HighMmuHw × Std.Usize) (HighMmuSupply × HighMmuHw)))
    (page : Std.U64) (supply : HighMmuSupply) (hw : HighMmuHw)
    (hStep : ∀ (sup : HighMmuSupply) (h : HighMmuHw) (i : Std.Usize), i.val ≤ 512 →
      body page sup h i ⦃ cf =>
        match cf with
        | ControlFlow.cont (_, h', i') => h'.root = h.root ∧ i'.val = i.val + 1 ∧ i'.val ≤ 512
        | ControlFlow.done (_, h') => h'.root = h.root ∧ i.val = 512 ⦄) :
    loop (fun (sup, h, i) => body page sup h i) (supply, hw, 0#usize) ⦃ (_, hw') => hw'.root = hw.root ⦄ := by
  apply loop.spec_decr_nat
    (measure := fun ((_, _, i) : HighMmuSupply × HighMmuHw × Std.Usize) => 512 - i.val)
    (inv := fun ((_, h, i) : HighMmuSupply × HighMmuHw × Std.Usize) => i.val ≤ 512 ∧ h.root = hw.root)
  · intro ⟨sup, h, i⟩ ⟨hile, hr⟩
    have hs := hStep sup h i hile
    step as ⟨cf, hcf⟩
    cases cf with
    | cont p =>
      rcases p with ⟨sup', h', i'⟩
      rcases hcf with ⟨hr', hi', hle'⟩
      dsimp only
      exact ⟨hle', by rw [hr', hr], by omega⟩
    | done p =>
      rcases p with ⟨sup', h'⟩
      rcases hcf with ⟨hr', _⟩
      dsimp only
      rw [hr', hr]
  · exact ⟨by scalar_tac, rfl⟩

private theorem high_release_l1_preserves_root (supply : HighMmuSupply) (e : Entry64) (hw : HighMmuHw) :
    high_release_l1 highMmuSupplyOps highMmuOps supply e hw ⦃ (_, hw') => hw'.root = hw.root ⦄ := by
  unfold high_release_l1
  step as ⟨b, _⟩
  by_cases hb : b = true
  · simp only [hb, ↓reduceIte]
    step as ⟨page, _⟩
    have hGet : highMmuOps.arch_abibackendpage_supplyFrameRefsInst.references hw page ⦃ _ => True ⦄ := by simp [highMmuOps]
    step as ⟨rc⟩
    by_cases hrc1 : rc = 1#u32
    · simp only [hrc1, ↓reduceIte]
      unfold high_release_l1_loop
      have hL := high_release_loop_preserves_root
        (high_release_l1_loop.body highMmuSupplyOps highMmuOps) page supply hw (fun sup h i hile => by
          unfold high_release_l1_loop.body
          by_cases hi : i < 512#usize
          · simp only [hi, ↓reduceIte]
            have hRd := high_read_table_preserves_root h page i (by scalar_tac)
            step as ⟨child, h1, hh1⟩
            have hR0 := high_release_l0_preserves_root sup child h1
            step as ⟨sup1, h2, hh2⟩
            step as ⟨i1, hi1⟩
            exact ⟨by rw [hh2, hh1], by omega, by scalar_tac⟩
          · rw [ite_eq_right_iff.mpr (fun h' => absurd h' hi)]
            simp only [WP.spec_ok]
            exact ⟨trivial, by scalar_tac⟩)
      step as ⟨sup1, hw1, hhw1⟩
      have hRel := release_page_high_preserves_root sup1 hw1 page
      step as ⟨sup2, hw2, hhw2⟩
      rw [hhw2, hhw1]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hrc1)]
      exact release_page_high_preserves_root supply hw page
  · rw [ite_eq_right_iff.mpr (fun h => absurd h hb)]
    simp only [WP.spec_ok]; rfl

private theorem high_release_l2_preserves_root (supply : HighMmuSupply) (e : Entry64) (hw : HighMmuHw) :
    high_release_l2 highMmuSupplyOps highMmuOps supply e hw ⦃ (_, hw') => hw'.root = hw.root ⦄ := by
  unfold high_release_l2
  step as ⟨b, _⟩
  by_cases hb : b = true
  · simp only [hb, ↓reduceIte]
    step as ⟨page, _⟩
    have hGet : highMmuOps.arch_abibackendpage_supplyFrameRefsInst.references hw page ⦃ _ => True ⦄ := by simp [highMmuOps]
    step as ⟨rc⟩
    by_cases hrc1 : rc = 1#u32
    · simp only [hrc1, ↓reduceIte]
      unfold high_release_l2_loop
      have hL := high_release_loop_preserves_root
        (high_release_l2_loop.body highMmuSupplyOps highMmuOps) page supply hw (fun sup h i hile => by
          unfold high_release_l2_loop.body
          by_cases hi : i < 512#usize
          · simp only [hi, ↓reduceIte]
            have hRd := high_read_table_preserves_root h page i (by scalar_tac)
            step as ⟨child, h1, hh1⟩
            have hR1 := high_release_l1_preserves_root sup child h1
            step as ⟨sup1, h2, hh2⟩
            step as ⟨i1, hi1⟩
            exact ⟨by rw [hh2, hh1], by omega, by scalar_tac⟩
          · rw [ite_eq_right_iff.mpr (fun h' => absurd h' hi)]
            simp only [WP.spec_ok]
            exact ⟨trivial, by scalar_tac⟩)
      step as ⟨sup1, hw1, hhw1⟩
      have hRel := release_page_high_preserves_root sup1 hw1 page
      step as ⟨sup2, hw2, hhw2⟩
      rw [hhw2, hhw1]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hrc1)]
      exact release_page_high_preserves_root supply hw page
  · rw [ite_eq_right_iff.mpr (fun h => absurd h hb)]
    simp only [WP.spec_ok]; rfl

private theorem high_release_l3_preserves_root (supply : HighMmuSupply) (e : Entry64) (hw : HighMmuHw) :
    high_release_l3 highMmuSupplyOps highMmuOps supply e hw ⦃ (_, hw') => hw'.root = hw.root ⦄ := by
  unfold high_release_l3
  step as ⟨b, _⟩
  by_cases hb : b = true
  · simp only [hb, ↓reduceIte]
    step as ⟨page, _⟩
    have hGet : highMmuOps.arch_abibackendpage_supplyFrameRefsInst.references hw page ⦃ _ => True ⦄ := by simp [highMmuOps]
    step as ⟨rc⟩
    by_cases hrc1 : rc = 1#u32
    · simp only [hrc1, ↓reduceIte]
      unfold high_release_l3_loop
      have hL := high_release_loop_preserves_root
        (high_release_l3_loop.body highMmuSupplyOps highMmuOps) page supply hw (fun sup h i hile => by
          unfold high_release_l3_loop.body
          by_cases hi : i < 512#usize
          · simp only [hi, ↓reduceIte]
            have hRd := high_read_table_preserves_root h page i (by scalar_tac)
            step as ⟨child, h1, hh1⟩
            have hR2 := high_release_l2_preserves_root sup child h1
            step as ⟨sup1, h2, hh2⟩
            step as ⟨i1, hi1⟩
            exact ⟨by rw [hh2, hh1], by omega, by scalar_tac⟩
          · rw [ite_eq_right_iff.mpr (fun h' => absurd h' hi)]
            simp only [WP.spec_ok]
            exact ⟨trivial, by scalar_tac⟩)
      step as ⟨sup1, hw1, hhw1⟩
      have hRel := release_page_high_preserves_root sup1 hw1 page
      step as ⟨sup2, hw2, hhw2⟩
      rw [hhw2, hhw1]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hrc1)]
      exact release_page_high_preserves_root supply hw page
  · rw [ite_eq_right_iff.mpr (fun h => absurd h hb)]
    simp only [WP.spec_ok]; rfl

/-- **Theorem 3 (Real Rust `paging_core::high_clean_core` — Zeroes `PML4[1..255]`,
    Preserves `PML4[0]` & `PML4[256..511]`, and Flushes TLB!)**:
    Running the Aeneas-translated Rust loop `high_clean_core` on `hw : HighMmuHw`:
    1. Zeroes every slot `k ∈ 1..255` in `PML4`.
    2. Leaves **`PML4[0]` (32-bit user + 1 GiB kernel)** and **`PML4[256..511]`** 100% untouched.
    3. Leaves **`hw'.tlbCoherent = true`** (proves Rust called `hw.invalidate_tlb()`!). -/
theorem high_clean_core_spec (supply : HighMmuSupply) (hw : HighMmuHw) (hRootLen : hw.root.length = 512) :
    high_clean_core highMmuSupplyOps highMmuOps supply hw ⦃ (_, hw') =>
      hw'.root.length = 512 ∧
      hw'.root.val[0]! = hw.root.val[0]! ∧
      (∀ k, 1 ≤ k → k < 256 → hw'.root.val[k]! = 0#u64) ∧
      (∀ k, 256 ≤ k → k < 512 → hw'.root.val[k]! = hw.root.val[k]!) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold high_clean_core high_clean_core_loop
  have hLoop :
      loop (fun (sup1, hw1, index1) =>
        high_clean_core_loop.body highMmuSupplyOps highMmuOps sup1 hw1 index1)
        (supply, hw, 1#usize) ⦃ (_, hw') =>
          hw'.root.length = 512 ∧
          hw'.root.val[0]! = hw.root.val[0]! ∧
          (∀ k, 1 ≤ k → k < 256 → hw'.root.val[k]! = 0#u64) ∧
          (∀ k, 256 ≤ k → k < 512 → hw'.root.val[k]! = hw.root.val[k]!) ⦄ := by
    apply loop.spec_decr_nat
      (measure := fun ((_, _, idx) : HighMmuSupply × HighMmuHw × Std.Usize) => 256 - idx.val)
      (inv := fun ((_, h, idx) : HighMmuSupply × HighMmuHw × Std.Usize) =>
        1 ≤ idx.val ∧ idx.val ≤ 256 ∧
        h.root.length = 512 ∧
        h.root.val[0]! = hw.root.val[0]! ∧
        (∀ k, 1 ≤ k → k < idx.val → h.root.val[k]! = 0#u64) ∧
        (∀ k, idx.val ≤ k → k < 512 → h.root.val[k]! = hw.root.val[k]!))
    · intro ⟨sup, h, idx⟩ ⟨hge1, hle256, hrlen, hr0, hclr, hrem⟩
      unfold high_clean_core_loop.body
      dsimp only
      by_cases hlt256 : idx < 256#usize
      · simp only [hlt256, ↓reduceIte]
        have hi_lt : idx.val < 256 := by scalar_tac
        have hr_len : idx.val < h.root.val.length := by change idx.val < h.root.length; omega
        have hRd : highMmuOps.read_root h idx ⦃ _ => True ⦄ := by simp [highMmuOps]
        step as ⟨e⟩
        have hWr : highMmuOps.write_root h idx 0#u64 ⦃ h1 => h1.root = h.root.setAtNat idx.val 0#u64 ⦄ := by
          simp [highMmuOps]
        step as ⟨h1, hh1⟩
        have hRel := high_release_l3_preserves_root sup e h1
        step as ⟨sup1, h2, hh2⟩
        step as ⟨idx1, hidx1⟩
        have hset : h2.root.val = h.root.val.set idx.val 0#u64 := by
          rw [hh2, hh1]; simp [Slice.setAtNat]
        refine ⟨by omega, by omega, by simpa [Slice.length, hset] using hrlen, ?_, ?_, ?_, by omega⟩
        · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
              ← List.getElem!_eq_getElem?_getD]; exact hr0
        · intro k hk1 hk2
          by_cases hki : k = idx.val
          · subst hki; rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hr_len, Option.getD_some]
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]; exact hclr k hk1 (by omega)
        · intro k hk1 hk2
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
              ← List.getElem!_eq_getElem?_getD]; exact hrem k (by omega) hk2
      · rw [ite_eq_right_iff.mpr (fun h' => absurd h' hlt256)]
        simp only [WP.spec_ok]
        have hi256 : idx.val = 256 := by scalar_tac
        exact ⟨hrlen, hr0, fun k hk1 hk2 => hclr k hk1 (by omega), fun k hk1 hk2 => hrem k (by omega) hk2⟩
    · exact ⟨by scalar_tac, by scalar_tac, hRootLen, rfl, fun _ h1 h2 => by scalar_tac, fun _ _ _ => rfl⟩
  step as ⟨sup1, hw1, hr', hr0', hclr', hrhi'⟩
  simp only [highMmuOps, Std.bind_ok, WP.spec_ok]
  exact ⟨hr', hr0', hclr', hrhi', rfl⟩

end X86.IntelMmu
