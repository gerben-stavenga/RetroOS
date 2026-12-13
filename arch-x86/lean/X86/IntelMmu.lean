import X86.PagingCore
import X86.Proofs
import X86.PageWalk
import X86.HighTreeRefinement

/-!
# Intel MMU Hardware Model: `CR3` Correctness, PAE/Compat `USER` Bits, and TLB Coherence

This file proves hardware-level MMU invariants **directly on the Aeneas-translated
Rust functions** in `arch-metal/src/paging_core.rs` (wired into `paging2.rs` and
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
open paging_core
open X86.Proofs
open X86.TreeRefinement
open X86.HighTreeRefinement

-- ============================================================================
-- 1. Intel MMU Register & TLB State (`CR3` + `tlbCoherent`)
-- ============================================================================

/-- Hardware MMU state: live `CR3` register + whether the CPU's internal TLB
    matches the in-memory page tables. -/
structure IntelMmuState where
  cpu         : CpuPaging
  cr3         : BitVec 64
  tlbCoherent : Bool

/-- Concrete `PagingOps`: writing `CR3` updates `cr3` and flushes the TLB. -/
def intelActivateOps : PagingOps IntelMmuState Entry64 :=
  { stubPagingOps Entry64.Insts.Paging_coreEntry with
    cpu := fun mmu => ok mmu.cpu
    cpu_mut := fun mmu => ok (mmu.cpu, fun c => { mmu with cpu := c })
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

private theorem sync_loop0_spec (root : Slice Entry64) (hlen : 4 ≤ root.length) :
    sync_and_load_cr3_loop0 root 0#usize ⦃ root' =>
      root'.length = root.length ∧
      (∀ k, k < 3 →
        (root'.val[k]!.bv &&& 0x1#64) = (root.val[k]!.bv &&& 0x1#64) ∧
        ((root.val[k]!.bv &&& 0x1#64) ≠ 0#64 → (root'.val[k]!.bv &&& 0x4#64) = 0#64)) ∧
      root'.val[3]! = root.val[3]! ⦄ := by
  unfold sync_and_load_cr3_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : Slice Entry64 × Std.Usize) => 3 - i.val)
    (inv := fun ((r, i) : Slice Entry64 × Std.Usize) =>
      i.val ≤ 3 ∧
      r.length = root.length ∧
      (∀ k, i.val ≤ k → k < root.length → r.val[k]! = root.val[k]!) ∧
      (∀ k, k < i.val →
        (r.val[k]!.bv &&& 0x1#64) = (root.val[k]!.bv &&& 0x1#64) ∧
        ((root.val[k]!.bv &&& 0x1#64) ≠ 0#64 → (r.val[k]!.bv &&& 0x4#64) = 0#64)))
  · intro ⟨r, i⟩ ⟨hile, hrlen, hrem, hdone⟩
    unfold sync_and_load_cr3_loop0.body
    dsimp only
    by_cases hi3 : i < 3#usize
    · simp only [hi3, ↓reduceIte]
      have hi_lt3 : i.val < 3 := by scalar_tac
      have hi_r : i < r.len := by scalar_tac
      have hi_len : i.val < r.val.length := by change i.val < r.length; omega
      simp only [hi_r, ↓reduceIte]
      step as ⟨e, e_post⟩
      step as ⟨b, b_post⟩
      have he_orig : e = root.val[i.val]! := by
        have h1 := hrem i.val (Nat.le_refl _) (by omega)
        rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hi_len, Option.getD_some] at h1
        rw [e_post]; exact h1
      by_cases hbt : b = true
      · simp only [hbt, ↓reduceIte]
        unfold flags.USER
        step as ⟨i2, _, hi2_bv⟩
        step as ⟨i3, hi3_post⟩
        step as ⟨i4, _, hi4_bv_eq⟩
        step as ⟨s, s_post⟩
        step as ⟨i5, hi5_post⟩
        have hset : s.val = r.val.set i.val i4 := by simp [s_post, Slice.set, Slice.setAtNat]
        have hi4_bv : i4.bv = e.bv &&& (~~~0x4#64) :=
          hi4_bv_eq.trans (by rw [hi3_post, UScalar.bv_not, hi2_bv]; rfl)
        refine ⟨by omega, by simpa [s_post], ?_, ?_, by omega⟩
        · intro k hge hlt
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
              ← List.getElem!_eq_getElem?_getD]
          exact hrem k (by omega) hlt
        · intro k hlt
          by_cases hki : k = i.val
          · subst hki
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some, ← he_orig]
            refine ⟨by rw [hi4_bv]; bv_decide, fun _ => by rw [hi4_bv]; bv_decide⟩
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone k (by omega)
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hbt)]
        step as ⟨i5, hi5_post⟩
        have hnp : (root.val[i.val]!.bv &&& 0x1#64) = 0#64 := by
          have hbf : b = false := by cases h : b; rfl; exact absurd h hbt
          have : ((e.bv &&& 0x1#64) != 0#64) = false := by rw [← b_post, hbf]
          rw [← he_orig]; simpa [bne_iff_ne] using this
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
      exact ⟨hrlen, fun k hk => hdone k (by omega), hrem 3 (by omega) (by omega)⟩
  · exact ⟨by scalar_tac, rfl, fun _ _ _ => rfl, fun _ hlt => by scalar_tac⟩

private theorem sync_loop2_spec (root : Slice Entry64) (hlen : 4 ≤ root.length) :
    sync_and_load_cr3_loop2 root 0#usize ⦃ root' =>
      root'.length = root.length ∧
      (∀ k, k < 3 →
        (root'.val[k]!.bv &&& 0x1#64) = (root.val[k]!.bv &&& 0x1#64) ∧
        ((root.val[k]!.bv &&& 0x1#64) ≠ 0#64 → (root'.val[k]!.bv &&& 0x4#64) = 0x4#64)) ∧
      root'.val[3]! = root.val[3]! ⦄ := by
  unfold sync_and_load_cr3_loop2
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : Slice Entry64 × Std.Usize) => 3 - i.val)
    (inv := fun ((r, i) : Slice Entry64 × Std.Usize) =>
      i.val ≤ 3 ∧
      r.length = root.length ∧
      (∀ k, i.val ≤ k → k < root.length → r.val[k]! = root.val[k]!) ∧
      (∀ k, k < i.val →
        (r.val[k]!.bv &&& 0x1#64) = (root.val[k]!.bv &&& 0x1#64) ∧
        ((root.val[k]!.bv &&& 0x1#64) ≠ 0#64 → (r.val[k]!.bv &&& 0x4#64) = 0x4#64)))
  · intro ⟨r, i⟩ ⟨hile, hrlen, hrem, hdone⟩
    unfold sync_and_load_cr3_loop2.body
    dsimp only
    by_cases hi3 : i < 3#usize
    · simp only [hi3, ↓reduceIte]
      have hi_lt3 : i.val < 3 := by scalar_tac
      have hi_r : i < r.len := by scalar_tac
      have hi_len : i.val < r.val.length := by change i.val < r.length; omega
      simp only [hi_r, ↓reduceIte]
      step as ⟨e, e_post⟩
      step as ⟨b, b_post⟩
      have he_orig : e = root.val[i.val]! := by
        have h1 := hrem i.val (Nat.le_refl _) (by omega)
        rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hi_len, Option.getD_some] at h1
        rw [e_post]; exact h1
      by_cases hbt : b = true
      · simp only [hbt, ↓reduceIte]
        unfold flags.USER
        step as ⟨i2, _, hi2_bv⟩
        step as ⟨i3, _, hi3_bv_eq⟩
        step as ⟨s, s_post⟩
        step as ⟨i4, hi4_post⟩
        have hset : s.val = r.val.set i.val i3 := by simp [s_post, Slice.set, Slice.setAtNat]
        have hi3_bv : i3.bv = e.bv ||| 0x4#64 :=
          hi3_bv_eq.trans (by rw [hi2_bv]; rfl)
        refine ⟨by omega, by simpa [s_post], ?_, ?_, by omega⟩
        · intro k hge hlt
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
              ← List.getElem!_eq_getElem?_getD]
          exact hrem k (by omega) hlt
        · intro k hlt
          by_cases hki : k = i.val
          · subst hki
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some, ← he_orig]
            refine ⟨by rw [hi3_bv]; bv_decide, fun _ => by rw [hi3_bv]; bv_decide⟩
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone k (by omega)
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hbt)]
        step as ⟨i4, hi4_post⟩
        have hnp : (root.val[i.val]!.bv &&& 0x1#64) = 0#64 := by
          have hbf : b = false := by cases h : b; rfl; exact absurd h hbt
          have : ((e.bv &&& 0x1#64) != 0#64) = false := by rw [← b_post, hbf]
          rw [← he_orig]; simpa [bne_iff_ne] using this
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
      exact ⟨hrlen, fun k hk => hdone k (by omega), hrem 3 (by omega) (by omega)⟩
  · exact ⟨by scalar_tac, rfl, fun _ _ _ => rfl, fun _ hlt => by scalar_tac⟩

private theorem sync_loop1_spec (root : Slice Entry64) (phys_bits : Std.U32)
    (mmu : IntelMmuState) (hrlen : 4 ≤ root.length) :
    sync_and_load_cr3_loop1 intelActivateOps root phys_bits mmu true 0#usize ⦃ (mmu', ok') =>
      mmu'.cpu.mode = mmu.cpu.mode ∧
      (ok' = true →
        ∀ j, j < 4 →
          -- Every PAE hardware PDPTE has zero Intel SDM Vol. 3A Table 4-8 reserved bits:
          (mmu'.cpu.hw_pdpt.val[j]!.bv &&& paePdpteReservedMask) = 0#64) ⦄ := by
  unfold sync_and_load_cr3_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, ok1, j) : IntelMmuState × Bool × Std.Usize) =>
      if ok1 then 4 - j.val + 1 else 0)
    (inv := fun ((m, ok1, j) : IntelMmuState × Bool × Std.Usize) =>
      j.val ≤ 4 ∧
      m.cpu.mode = mmu.cpu.mode ∧
      (ok1 = true →
        ∀ k, k < j.val → (m.cpu.hw_pdpt.val[k]!.bv &&& paePdpteReservedMask) = 0#64))
  · intro ⟨m, ok1, j⟩ ⟨hjle, hmode, hdone⟩
    unfold sync_and_load_cr3_loop1.body
    dsimp only
    by_cases hok : ok1 = true
    · subst hok
      simp only [↓reduceIte]
      by_cases hj4 : j < 4#usize
      · simp only [hj4, ↓reduceIte]
        have hj_lt4 : j.val < 4 := by scalar_tac
        have hj_root : j < root.len := by scalar_tac
        have hj_plen : j.val < m.cpu.hw_pdpt.val.length := by have := m.cpu.hw_pdpt.property; scalar_tac
        simp only [hj_root, ↓reduceIte]
        step as ⟨e, e_post⟩
        have hEnc := encode_pae_pdpte_spec e phys_bits
        step as ⟨o, _, ho_some⟩
        cases o with
        | none =>
          step as ⟨j1, hj1⟩
          refine ⟨by omega, hmode, fun h => absurd h (by decide), by simp⟩
        | some v =>
          simp only [intelActivateOps, Std.bind_ok]
          step as ⟨s, s_post⟩
          step as ⟨j1, hj1⟩
          have hset : s.val = m.cpu.hw_pdpt.val.set j.val v := by simp [s_post]
          have hv_clean : (v.bv &&& paePdpteReservedMask) = 0#64 := (ho_some v rfl).1
          refine ⟨by omega, hmode, fun _ k hk => ?_, by simp; omega⟩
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
        exact ⟨hmode, fun _ k hk => hdone rfl k (by omega)⟩
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hok)]
      simp only [WP.spec_ok]
      exact ⟨hmode, fun h => absurd h hok⟩
  · exact ⟨by scalar_tac, rfl, fun _ _ h => by scalar_tac⟩

theorem sync_and_load_cr3_spec
    (root_entries : Slice Entry64)
    (phys_bits : Std.U32) (root_pd_phys hw_pdpt_phys pml4_phys : Std.U64)
    (mmu : IntelMmuState)
    (hNonLegacyLen : mmu.cpu.mode ≠ CoreCpuMode.Legacy → 4 ≤ root_entries.length) :
    sync_and_load_cr3 intelActivateOps root_entries phys_bits
      root_pd_phys hw_pdpt_phys pml4_phys mmu ⦃ (ok', root', mmu') =>
        ok' = true →
          mmu'.cpu.mode = mmu.cpu.mode ∧
          mmu'.cr3 = expectedCr3 mmu.cpu.mode root_pd_phys.bv hw_pdpt_phys.bv pml4_phys.bv ∧
          mmu'.tlbCoherent = true ∧
          (mmu.cpu.mode = CoreCpuMode.Pae →
            (∀ k, k < 3 → (root_entries.val[k]!.bv &&& 0x1#64) ≠ 0#64 → (root'.val[k]!.bv &&& 0x4#64) = 0#64) ∧
            root'.val[3]! = root_entries.val[3]! ∧
            (∀ j, j < 4 → (mmu'.cpu.hw_pdpt.val[j]!.bv &&& paePdpteReservedMask) = 0#64)) ∧
          (mmu.cpu.mode = CoreCpuMode.Compat →
            (∀ k, k < 3 → (root_entries.val[k]!.bv &&& 0x1#64) ≠ 0#64 → (root'.val[k]!.bv &&& 0x4#64) = 0x4#64) ∧
            root'.val[3]! = root_entries.val[3]!) ⦄ := by
  unfold sync_and_load_cr3
  have hcpu_step : intelActivateOps.cpu mmu ⦃ c => c = mmu.cpu ⦄ := by simp [intelActivateOps]
  step as ⟨cp, hcp⟩
  subst hcp
  cases hmode : mmu.cpu.mode with
  | Legacy =>
    unfold target_cr3_for_mode
    dsimp only [intelActivateOps, expectedCr3]
    simp only [Std.bind_ok]
    rw [WP.spec_ok]
    intro _
    exact ⟨hmode, rfl, rfl, (fun h => by cases h), (fun h => by cases h)⟩
  | Pae =>
    have hrlen := hNonLegacyLen (by rw [hmode]; intro h; cases h)
    have hL0 := sync_loop0_spec root_entries hrlen
    step as ⟨root1, hr1_len, hr1_u, hr1_3⟩
    have hL1 := sync_loop1_spec root1 phys_bits mmu (by omega)
    step as ⟨mmu1, ok1, hmmu1_mode, hpdpt1⟩
    by_cases hok : ok1 = true
    · subst hok
      simp only [↓reduceIte]
      unfold target_cr3_for_mode
      dsimp only [intelActivateOps, expectedCr3]
      simp only [Std.bind_ok]
      rw [WP.spec_ok]
      intro _
      exact ⟨hmmu1_mode.trans hmode, rfl, rfl,
        fun k hk hp => (hr1_u k hk).2 hp, hr1_3, hpdpt1 rfl,
        fun h => by cases h⟩
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hok)]
      rw [WP.spec_ok]
      intro h; exact absurd h hok
  | Compat =>
    have hrlen := hNonLegacyLen (by rw [hmode]; intro h; cases h)
    have hL2 := sync_loop2_spec root_entries hrlen
    step as ⟨root1, _, hr1_u, hr1_3⟩
    unfold target_cr3_for_mode
    dsimp only [intelActivateOps, expectedCr3]
    simp only [Std.bind_ok]
    rw [WP.spec_ok]
    intro _
    exact ⟨hmode, rfl, rfl, (fun h => by cases h),
      ⟨fun k hk hp => (hr1_u k hk).2 hp, hr1_3⟩⟩

-- ============================================================================
-- 3. Intel MMU Model for `HighTableOps` (Tracks Root + Tables + RefCounts + TLB!)
-- ============================================================================

/-- Hardware state for `HighTableOps`: tracks the active `PML4[0..511]`, inner tables,
    refcounts, bump allocator, AND `tlbCoherent`!
    Any write to `PML4` (`write_root`) marks `tlbCoherent := false`; calling
    `invalidate_tlb` restores `tlbCoherent := true`. -/
structure HighMmuHw where
  root        : Slice Entry64
  tables      : BitVec 64 → Slice Entry64
  refCount    : BitVec 64 → Nat
  nextFree    : BitVec 64
  tlbCoherent : Bool

/-- Concrete `HighTableOps` backed by `HighMmuHw`. -/
def highMmuOps : HighTableOps HighMmuHw where
  read_root := fun hw idx =>
    ok hw.root.val[idx.val]!
  write_root := fun hw idx entry =>
    ok { hw with
      root := hw.root.setAtNat idx.val entry
      tlbCoherent := false }
  read_table := fun hw frame idx =>
    ok (hw.tables frame.bv).val[idx.val]!
  write_table := fun hw frame idx entry =>
    ok { hw with
      tables := fun f => if f = frame.bv then (hw.tables f).setAtNat idx.val entry else hw.tables f
      tlbCoherent := false }
  alloc_filled_table := fun hw _ =>
    let nf := hw.nextFree
    ok (some ⟨nf⟩, { hw with
      refCount := fun f => if f = nf then 1 else hw.refCount f
      nextFree := nf + 1#64 })
  get_ref_count := fun hw frame =>
    ok ⟨BitVec.ofNat 32 (min (hw.refCount frame.bv) 4294967295)⟩
  inc_shared_count := fun hw frame =>
    ok { hw with refCount := fun f => hw.refCount f + (if f = frame.bv then 1 else 0) }
  release_page := fun hw frame =>
    ok { hw with refCount := fun f => if f = frame.bv then hw.refCount f - 1 else hw.refCount f }
  invalidate_tlb := fun hw =>
    ok { hw with tlbCoherent := true }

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
      loop (fun (child_slots1, hw1, index1) => high_fork_core_loop.body highMmuOps child_slots1 hw1 index1)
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
          have hInc : highMmuOps.inc_shared_count h p ⦃ h1 => h1.root = h.root ⦄ := by simp [highMmuOps]
          step as ⟨h1, hh1_root⟩
          have hWr : highMmuOps.write_root h1 idx e1 ⦃ h2 => h2.root = h.root.setAtNat idx.val e1 ⦄ := by
            simp [highMmuOps, hh1_root]
          step as ⟨h2, hh2_root⟩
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

private theorem high_release_l0_preserves_root (e : Entry64) (hw : HighMmuHw) :
    high_release_l0 highMmuOps e hw ⦃ hw' => hw'.root = hw.root ⦄ := by
  unfold high_release_l0
  step as ⟨b1, _⟩
  by_cases h1 : b1 = true
  · simp only [h1, ↓reduceIte]
    step as ⟨b2, _⟩
    by_cases h2 : b2 = true
    · simp only [h2, ↓reduceIte, WP.spec_ok]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h h2)]
      step as ⟨p, _⟩
      simp [highMmuOps]
  · rw [ite_eq_right_iff.mpr (fun h => absurd h h1)]
    step as ⟨b2, _⟩
    by_cases h2 : b2 = true
    · simp only [h2, ↓reduceIte]
      step as ⟨b3, _⟩
      by_cases h3 : b3 = true
      · simp only [h3, ↓reduceIte, WP.spec_ok]
      · rw [ite_eq_right_iff.mpr (fun h => absurd h h3)]
        step as ⟨p, _⟩
        simp [highMmuOps]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h h2)]
      simp only [WP.spec_ok]

private theorem high_release_loop_preserves_root
    (body : Std.U64 → HighMmuHw → Std.Usize → Result (ControlFlow (HighMmuHw × Std.Usize) HighMmuHw))
    (page : Std.U64) (hw : HighMmuHw)
    (hStep : ∀ (h : HighMmuHw) (i : Std.Usize), i.val ≤ 512 →
      body page h i ⦃ cf =>
        match cf with
        | ControlFlow.cont (h', i') => h'.root = h.root ∧ i'.val = i.val + 1 ∧ i'.val ≤ 512
        | ControlFlow.done h' => h'.root = h.root ∧ i.val = 512 ⦄) :
    loop (fun (h, i) => body page h i) (hw, 0#usize) ⦃ hw' => hw'.root = hw.root ⦄ := by
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : HighMmuHw × Std.Usize) => 512 - i.val)
    (inv := fun ((h, i) : HighMmuHw × Std.Usize) => i.val ≤ 512 ∧ h.root = hw.root)
  · intro ⟨h, i⟩ ⟨hile, hr⟩
    have hs := hStep h i hile
    step as ⟨cf, hcf⟩
    cases cf with
    | cont p =>
      rcases p with ⟨h', i'⟩
      rcases hcf with ⟨hr', hi', hle'⟩
      dsimp only
      exact ⟨hle', by rw [hr', hr], by omega⟩
    | done h' =>
      rcases hcf with ⟨hr', _⟩
      dsimp only
      rw [hr', hr]
  · exact ⟨by scalar_tac, rfl⟩

private theorem high_release_l1_preserves_root (e : Entry64) (hw : HighMmuHw) :
    high_release_l1 highMmuOps e hw ⦃ hw' => hw'.root = hw.root ⦄ := by
  unfold high_release_l1
  step as ⟨b, _⟩
  by_cases hb : b = true
  · simp only [hb, ↓reduceIte]
    step as ⟨page, _⟩
    have hGet : highMmuOps.get_ref_count hw page ⦃ _ => True ⦄ := by simp [highMmuOps]
    step as ⟨rc⟩
    by_cases hrc1 : rc = 1#u32
    · simp only [hrc1, ↓reduceIte]
      unfold high_release_l1_loop
      have hL := high_release_loop_preserves_root (high_release_l1_loop.body highMmuOps) page hw (fun h i hile => by
        unfold high_release_l1_loop.body
        by_cases hi : i < 512#usize
        · simp only [hi, ↓reduceIte]
          have hRd : highMmuOps.read_table h page i ⦃ _ => True ⦄ := by simp [highMmuOps]
          step as ⟨child⟩
          have hR0 := high_release_l0_preserves_root child h
          step as ⟨h1, hh1⟩
          step as ⟨i1, hi1⟩
          exact ⟨hh1, by omega, by scalar_tac⟩
        · rw [ite_eq_right_iff.mpr (fun h' => absurd h' hi)]
          simp only [WP.spec_ok]
          exact ⟨trivial, by scalar_tac⟩)
      step as ⟨hw1, hhw1⟩
      simp [highMmuOps, hhw1]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hrc1)]
      simp [highMmuOps]
  · rw [ite_eq_right_iff.mpr (fun h => absurd h hb)]
    simp only [WP.spec_ok]

private theorem high_release_l2_preserves_root (e : Entry64) (hw : HighMmuHw) :
    high_release_l2 highMmuOps e hw ⦃ hw' => hw'.root = hw.root ⦄ := by
  unfold high_release_l2
  step as ⟨b, _⟩
  by_cases hb : b = true
  · simp only [hb, ↓reduceIte]
    step as ⟨page, _⟩
    have hGet : highMmuOps.get_ref_count hw page ⦃ _ => True ⦄ := by simp [highMmuOps]
    step as ⟨rc⟩
    by_cases hrc1 : rc = 1#u32
    · simp only [hrc1, ↓reduceIte]
      unfold high_release_l2_loop
      have hL := high_release_loop_preserves_root (high_release_l2_loop.body highMmuOps) page hw (fun h i hile => by
        unfold high_release_l2_loop.body
        by_cases hi : i < 512#usize
        · simp only [hi, ↓reduceIte]
          have hRd : highMmuOps.read_table h page i ⦃ _ => True ⦄ := by simp [highMmuOps]
          step as ⟨child⟩
          have hR1 := high_release_l1_preserves_root child h
          step as ⟨h1, hh1⟩
          step as ⟨i1, hi1⟩
          exact ⟨hh1, by omega, by scalar_tac⟩
        · rw [ite_eq_right_iff.mpr (fun h' => absurd h' hi)]
          simp only [WP.spec_ok]
          exact ⟨trivial, by scalar_tac⟩)
      step as ⟨hw1, hhw1⟩
      simp [highMmuOps, hhw1]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hrc1)]
      simp [highMmuOps]
  · rw [ite_eq_right_iff.mpr (fun h => absurd h hb)]
    simp only [WP.spec_ok]

private theorem high_release_l3_preserves_root (e : Entry64) (hw : HighMmuHw) :
    high_release_l3 highMmuOps e hw ⦃ hw' => hw'.root = hw.root ⦄ := by
  unfold high_release_l3
  step as ⟨b, _⟩
  by_cases hb : b = true
  · simp only [hb, ↓reduceIte]
    step as ⟨page, _⟩
    have hGet : highMmuOps.get_ref_count hw page ⦃ _ => True ⦄ := by simp [highMmuOps]
    step as ⟨rc⟩
    by_cases hrc1 : rc = 1#u32
    · simp only [hrc1, ↓reduceIte]
      unfold high_release_l3_loop
      have hL := high_release_loop_preserves_root (high_release_l3_loop.body highMmuOps) page hw (fun h i hile => by
        unfold high_release_l3_loop.body
        by_cases hi : i < 512#usize
        · simp only [hi, ↓reduceIte]
          have hRd : highMmuOps.read_table h page i ⦃ _ => True ⦄ := by simp [highMmuOps]
          step as ⟨child⟩
          have hR2 := high_release_l2_preserves_root child h
          step as ⟨h1, hh1⟩
          step as ⟨i1, hi1⟩
          exact ⟨hh1, by omega, by scalar_tac⟩
        · rw [ite_eq_right_iff.mpr (fun h' => absurd h' hi)]
          simp only [WP.spec_ok]
          exact ⟨trivial, by scalar_tac⟩)
      step as ⟨hw1, hhw1⟩
      simp [highMmuOps, hhw1]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hrc1)]
      simp [highMmuOps]
  · rw [ite_eq_right_iff.mpr (fun h => absurd h hb)]
    simp only [WP.spec_ok]

/-- **Theorem 3 (Real Rust `paging_core::high_clean_core` — Zeroes `PML4[1..255]`,
    Preserves `PML4[0]` & `PML4[256..511]`, and Flushes TLB!)**:
    Running the Aeneas-translated Rust loop `high_clean_core` on `hw : HighMmuHw`:
    1. Zeroes every slot `k ∈ 1..255` in `PML4`.
    2. Leaves **`PML4[0]` (32-bit user + 1 GiB kernel)** and **`PML4[256..511]`** 100% untouched.
    3. Leaves **`hw'.tlbCoherent = true`** (proves Rust called `hw.invalidate_tlb()`!). -/
theorem high_clean_core_spec (hw : HighMmuHw) (hRootLen : hw.root.length = 512) :
    high_clean_core highMmuOps hw ⦃ hw' =>
      hw'.root.length = 512 ∧
      hw'.root.val[0]! = hw.root.val[0]! ∧
      (∀ k, 1 ≤ k → k < 256 → hw'.root.val[k]! = 0#u64) ∧
      (∀ k, 256 ≤ k → k < 512 → hw'.root.val[k]! = hw.root.val[k]!) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold high_clean_core high_clean_core_loop
  have hLoop :
      loop (fun (hw1, index1) => high_clean_core_loop.body highMmuOps hw1 index1)
        (hw, 1#usize) ⦃ hw' =>
          hw'.root.length = 512 ∧
          hw'.root.val[0]! = hw.root.val[0]! ∧
          (∀ k, 1 ≤ k → k < 256 → hw'.root.val[k]! = 0#u64) ∧
          (∀ k, 256 ≤ k → k < 512 → hw'.root.val[k]! = hw.root.val[k]!) ⦄ := by
    apply loop.spec_decr_nat
      (measure := fun ((_, idx) : HighMmuHw × Std.Usize) => 256 - idx.val)
      (inv := fun ((h, idx) : HighMmuHw × Std.Usize) =>
        1 ≤ idx.val ∧ idx.val ≤ 256 ∧
        h.root.length = 512 ∧
        h.root.val[0]! = hw.root.val[0]! ∧
        (∀ k, 1 ≤ k → k < idx.val → h.root.val[k]! = 0#u64) ∧
        (∀ k, idx.val ≤ k → k < 512 → h.root.val[k]! = hw.root.val[k]!))
    · intro ⟨h, idx⟩ ⟨hge1, hle256, hrlen, hr0, hclr, hrem⟩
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
        have hRel := high_release_l3_preserves_root e h1
        step as ⟨h2, hh2⟩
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
  step as ⟨hw1, hr', hr0', hclr', hrhi'⟩
  simp only [highMmuOps, WP.spec_ok]
  exact ⟨hr', hr0', hclr', hrhi', trivial⟩

end X86.IntelMmu
