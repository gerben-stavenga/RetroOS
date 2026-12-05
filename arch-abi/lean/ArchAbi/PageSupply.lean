/-
  RetroOS Frame Ownership & Per-CPU Page Supply Proofs (Aeneas -> Lean 4)
  =======================================================================

  Directly verifies the Aeneas-translated Rust core in `arch-abi/src/page_supply_core.rs`,
  closing the refcount, region-indexing, and page-supply assumptions underneath
  `LowMmu` and `IntelMmu`:
    1. Refcount state machine (`refcount_read`, `refcount_acquire`, `refcount_retain`,
       `refcount_release`, `retain_then_release_id`).
    2. Managed RAM region binary search (`region_index`, `region_frame`, bounds,
       injectivity / no counter aliasing, and exact bijection).
    3. Per-CPU reserve/batch stacks and `FaultGuard` bounds (`ReserveCore`, `BatchCore`,
       `SupplyCore.can_fault`, `fault_enter`, `fault_exit`).
    4. Freelist integrity, page conservation, and refcount coupling for
       `supply_pages_core`, `take_page_core`, and `release_page_core`.
-/

import Aeneas
import ArchAbi.PageSupplyCore

open Aeneas Aeneas.Std Result ControlFlow
open page_supply_core

namespace ArchAbi.PageSupply

-- ============================================================================
-- 0. Small Scalar Helpers
-- ============================================================================

@[local simp] private theorem permanent_shared_val : PERMANENT_SHARED.val = 4294967295 := by
  unfold PERMANENT_SHARED; decide

@[local simp] private theorem fault_pages_val : FAULT_PAGES.val = 6 := by
  unfold FAULT_PAGES; decide

@[local simp] private theorem supply_capacity_val : SUPPLY_CAPACITY.val = 64 := by
  unfold SUPPLY_CAPACITY; decide

private theorem usize_max_bounds :
    64 ≤ UScalar.max .Usize ∧ UScalar.max .Usize ≤ UScalar.max .U64 := by
  simp only [UScalar.max, UScalarTy.numBits]
  rcases System.Platform.numBits_eq with h | h <;> simp [h]

private theorem u64_cast_usize_val (x : Std.U64) (hx : x.val ≤ UScalar.max .Usize) :
    (UScalar.cast .Usize x).val = x.val := by
  simp only [UScalar.cast_val_eq]
  have hpos : 0 < 2 ^ UScalarTy.Usize.numBits := by simp
  have hlt : x.val < 2 ^ UScalarTy.Usize.numBits := by
    simp only [UScalar.max] at hx; omega
  exact Nat.mod_eq_of_lt hlt

private theorem usize_cast_u64_val (x : Std.Usize) :
    (UScalar.cast .U64 x).val = x.val := by
  simp only [UScalar.cast_val_eq]
  have hle := usize_max_bounds.2
  have hb := x.hBounds
  have hpos : 0 < 2 ^ UScalarTy.U64.numBits := by simp
  have hlt : x.val < 2 ^ UScalarTy.U64.numBits := by
    simp only [UScalar.max] at hle hb; omega
  exact Nat.mod_eq_of_lt hlt

private theorem uscalar_eq_of_val {ty : UScalarTy} {a b : UScalar ty} (h : a.val = b.val) :
    a = b := by
  cases a; cases b
  simp only [UScalar.val] at h
  congr
  exact BitVec.eq_of_toNat_eq h

private instance : Inhabited FrameRegion :=
  ⟨{ first := 0#u64, «end» := 0#u64, offset := 0#usize }⟩

-- ============================================================================
-- 1. Refcount State Machine
-- ============================================================================

theorem refcount_read_spec (managed is_zero : Bool) (stored : Std.U32) :
    refcount_read managed is_zero stored ⦃ r =>
      r = if is_zero || !managed then PERMANENT_SHARED else stored ⦄ := by
  unfold refcount_read
  cases is_zero <;> cases managed <;> simp

theorem refcount_acquire_spec (old : Std.U32) :
    refcount_acquire old ⦃ r =>
      (old.val = 0 → r = some 1#u32) ∧
      (old.val ≠ 0 → r = none) ⦄ := by
  unfold refcount_acquire
  split
  · rename_i h
    have hv : old.val = 0 := by scalar_tac
    simp [hv]
  · rename_i h
    have hv : old.val ≠ 0 := by scalar_tac
    simp [hv]

theorem refcount_retain_spec (old : Std.U32) :
    refcount_retain old ⦃ r =>
      (old.val = 4294967295 → r = none) ∧
      (old.val = 0 → r = none) ∧
      (1 ≤ old.val → old.val < 4294967295 → ∃ n : Std.U32, r = some n ∧ n.val = old.val + 1) ⦄ := by
  unfold refcount_retain
  split
  · rename_i h
    have hv : old.val = 4294967295 := by have := permanent_shared_val; scalar_tac
    simp; omega
  · split
    · rename_i h1 h2
      have hv : old.val = 0 := by scalar_tac
      simp; omega
    · rename_i h1 h2
      have hlt : old.val < 4294967295 := by have := permanent_shared_val; scalar_tac
      have hpos : 1 ≤ old.val := by scalar_tac
      step as ⟨i, hi⟩
      refine ⟨by omega, by omega, fun _ _ => ⟨i, rfl, by omega⟩⟩

theorem refcount_release_spec (old : Std.U32) :
    refcount_release old ⦃ res =>
      (old.val = 4294967295 → res = (none, false)) ∧
      (old.val = 0 → res = (none, false)) ∧
      (old.val = 1 → res = (some 0#u32, true)) ∧
      (2 ≤ old.val → old.val < 4294967295 →
        ∃ n : Std.U32, res = (some n, false) ∧ n.val = old.val - 1) ⦄ := by
  unfold refcount_release
  split
  · rename_i h
    have hv : old.val = 4294967295 := by have := permanent_shared_val; scalar_tac
    simp; omega
  · split
    · rename_i h1 h2
      have hv : old.val = 0 := by scalar_tac
      simp; omega
    · split
      · rename_i h1 h2 h3
        have hv : old.val = 1 := by scalar_tac
        simp; omega
      · rename_i h1 h2 h3
        have hlt : old.val < 4294967295 := by have := permanent_shared_val; scalar_tac
        have hge : 2 ≤ old.val := by scalar_tac
        step as ⟨i, hi⟩
        refine ⟨by omega, by omega, by omega, fun _ _ => ⟨i, rfl, by omega⟩⟩

/-- Retaining a non-saturating live reference (`1 ≤ old < 4294967294`) and immediately
    releasing it is an exact identity and never frees the frame. -/
theorem retain_then_release_id (old : Std.U32) (h1 : 1 ≤ old.val) (h2 : old.val < 4294967294) :
    (do
      let next ← refcount_retain old
      match next with
      | some n => refcount_release n
      | none => fail Error.panic) ⦃ res => res = (some old, false) ⦄ := by
  have hr := refcount_retain_spec old
  step as ⟨opt, _, _, hsome⟩
  obtain ⟨n, rfl, hn⟩ := hsome h1 (by omega)
  have hrel := refcount_release_spec n
  step as ⟨res, _, _, _, hdec⟩
  obtain ⟨m, rfl, hm⟩ := hdec (by omega) (by omega)
  have hv : m.val = old.val := by clear hr hsome hrel hdec; omega
  have hmo : m = old := uscalar_eq_of_val hv
  simp [hmo]

/-- Width-independent resource lifetime. Permanent frames remain accounted for,
    but are no longer eligible for reclamation. -/
inductive FrameLifetime where
  | counted (references : Nat)
  | permanent
  deriving DecidableEq

/-- A retain may increase the exact count or promote a live frame permanently.
    Promotion is deliberately independent of the machine counter width. -/
inductive RetainAllowed : FrameLifetime → FrameLifetime → Prop where
  | unchangedFree : RetainAllowed (.counted 0) (.counted 0)
  | increment (n : Nat) : RetainAllowed (.counted (n + 1)) (.counted (n + 2))
  | promote (n : Nat) : RetainAllowed (.counted (n + 1)) .permanent
  | pinned : RetainAllowed .permanent .permanent

def decodeLifetime (n : Std.U32) : FrameLifetime :=
  if n.val = 4294967295 then .permanent else .counted n.val

/-- The extracted Rust retain implements the abstract retain relation, including
    the permitted transition to permanent at the representation limit. -/
theorem refcount_retain_lifetime (old : Std.U32) :
    refcount_retain old ⦃ r =>
      RetainAllowed (decodeLifetime old) (decodeLifetime (r.getD old)) ⦄ := by
  have hs := refcount_retain_spec old
  step as ⟨r, hp, hz, hi⟩
  by_cases hmax : old.val = 4294967295
  · rw [hp hmax]
    simpa [decodeLifetime, hmax] using RetainAllowed.pinned
  by_cases hzero : old.val = 0
  · rw [hz hzero]
    simpa [decodeLifetime, hzero] using RetainAllowed.unchangedFree
  have hlt : old.val < 4294967295 := by
    have := old.hBounds
    scalar_tac
  obtain ⟨n, hr, hn⟩ := hi (by omega) hlt
  rw [hr]
  have he : old.val = (old.val - 1) + 1 := by omega
  by_cases hnmax : n.val = 4294967295
  · simp only [Option.getD_some, decodeLifetime, hmax, hnmax, ite_false, ite_true]
    exact he.symm ▸ RetainAllowed.promote (old.val - 1)
  · have he' : n.val = (old.val - 1) + 2 := by omega
    simp only [Option.getD_some, decodeLifetime, hmax, hnmax, ite_false]
    exact he.symm ▸ he'.symm ▸ RetainAllowed.increment (old.val - 1)

/-- Only the last counted reference frees a frame. Permanent promotion cannot
    be undone by release. -/
def releaseLifetime : FrameLifetime → FrameLifetime × Bool
  | .counted 0 => (.counted 0, false)
  | .counted (n + 1) => (.counted n, n == 0)
  | .permanent => (.permanent, false)

theorem refcount_release_lifetime (old : Std.U32) :
    refcount_release old ⦃ r =>
      (decodeLifetime (r.1.getD old), r.2) = releaseLifetime (decodeLifetime old) ⦄ := by
  have hs := refcount_release_spec old
  step as ⟨r, hp, hz, ho, hd⟩
  by_cases hmax : old.val = 4294967295
  · rw [hp hmax]
    simp [decodeLifetime, hmax, releaseLifetime]
  by_cases hzero : old.val = 0
  · rw [hz hzero]
    simp [decodeLifetime, hzero, releaseLifetime]
  by_cases hone : old.val = 1
  · rw [ho hone]
    simp [decodeLifetime, hone, releaseLifetime]
  have hlt : old.val < 4294967295 := by
    have := old.hBounds
    scalar_tac
  obtain ⟨n, hr, hn⟩ := hd (by omega) hlt
  rw [hr]
  have hnmax : n.val ≠ 4294967295 := by omega
  have hnn : n.val ≠ 0 := by omega
  have he : old.val = n.val + 1 := by omega
  simp only [Option.getD_some, decodeLifetime, hmax, hnmax, ite_false]
  conv_rhs => rw [he]
  simp [releaseLifetime, hnn]

-- ============================================================================
-- 2. Managed RAM Region Binary Search (`region_index`, `region_frame`)
-- ============================================================================

/-- Well-formedness of a sorted, disjoint, non-empty array of `FrameRegion`s
    with packed contiguous counter offsets summing to `total_pages`. -/
structure WellFormedRegions (regions : Slice FrameRegion) (total_pages : Nat) : Prop where
  total_le_max : total_pages ≤ UScalar.max .Usize
  non_empty_interval : ∀ i, i < regions.val.length →
    regions.val[i]!.first.val < regions.val[i]!.«end».val
  sorted_disjoint : ∀ i, i + 1 < regions.val.length →
    regions.val[i]!.«end».val ≤ regions.val[i + 1]!.first.val
  offset_zero : 0 < regions.val.length →
    regions.val[0]!.offset.val = 0
  offset_step : ∀ i, i + 1 < regions.val.length →
    regions.val[i + 1]!.offset.val =
      regions.val[i]!.offset.val + (regions.val[i]!.«end».val - regions.val[i]!.first.val)
  offset_total :
    (regions.val.length = 0 → total_pages = 0) ∧
    (0 < regions.val.length →
      regions.val[regions.val.length - 1]!.offset.val +
        (regions.val[regions.val.length - 1]!.«end».val -
         regions.val[regions.val.length - 1]!.first.val) = total_pages)

private theorem wf_offset_mono {regions : Slice FrameRegion} {total_pages : Nat}
    (hwf : WellFormedRegions regions total_pages) :
    ∀ i j, i < j → j < regions.val.length →
      regions.val[i]!.offset.val + (regions.val[i]!.«end».val - regions.val[i]!.first.val) ≤
      regions.val[j]!.offset.val := by
  intro i j hij hj
  induction j with
  | zero => omega
  | succ k ih =>
    have hstep := hwf.offset_step k hj
    by_cases hik : i = k
    · subst hik; omega
    · have hk : k < regions.val.length := by omega
      have hprev := ih (by omega) hk
      have hne := hwf.non_empty_interval k hk
      omega

private theorem wf_end_mono {regions : Slice FrameRegion} {total_pages : Nat}
    (hwf : WellFormedRegions regions total_pages) :
    ∀ i j, i < j → j < regions.val.length →
      regions.val[i]!.«end».val ≤ regions.val[j]!.first.val := by
  intro i j hij hj
  induction j with
  | zero => omega
  | succ k ih =>
    have hsd := hwf.sorted_disjoint k hj
    by_cases hik : i = k
    · subst hik; exact hsd
    · have hk : k < regions.val.length := by omega
      have hprev := ih (by omega) hk
      have hne := hwf.non_empty_interval k hk
      omega

private theorem wf_region_end_le_total {regions : Slice FrameRegion} {total_pages : Nat}
    (hwf : WellFormedRegions regions total_pages) :
    ∀ i, i < regions.val.length →
      regions.val[i]!.offset.val + (regions.val[i]!.«end».val - regions.val[i]!.first.val) ≤ total_pages := by
  intro i hi
  have htot := hwf.offset_total.2 (by omega)
  by_cases hlast : i = regions.val.length - 1
  · subst hlast; omega
  · have hm := wf_offset_mono hwf i (regions.val.length - 1) (by omega) (by omega)
    have hne := hwf.non_empty_interval (regions.val.length - 1) (by omega)
    omega

private theorem region_index_loop_spec
    (regions : Slice FrameRegion) (total_pages : Nat)
    (hwf : WellFormedRegions regions total_pages)
    (page : Std.U64) (lo hi : Std.Usize)
    (hlo : lo.val ≤ hi.val) (hhi : hi.val ≤ regions.val.length)
    (hleft : ∀ k, k < lo.val → regions.val[k]!.«end».val ≤ page.val)
    (hright : ∀ k, hi.val ≤ k → k < regions.val.length → page.val < regions.val[k]!.«end».val) :
    region_index_loop regions page lo hi ⦃ r =>
      r.val ≤ regions.val.length ∧
      (∀ k, k < r.val → regions.val[k]!.«end».val ≤ page.val) ∧
      (∀ k, r.val ≤ k → k < regions.val.length → page.val < regions.val[k]!.«end».val) ⦄ := by
  unfold region_index_loop
  apply loop.spec_decr_nat
    (measure := fun ((lo1, hi1) : Std.Usize × Std.Usize) => hi1.val - lo1.val)
    (inv := fun ((lo1, hi1) : Std.Usize × Std.Usize) =>
      lo1.val ≤ hi1.val ∧ hi1.val ≤ regions.val.length ∧
      (∀ k, k < lo1.val → regions.val[k]!.«end».val ≤ page.val) ∧
      (∀ k, hi1.val ≤ k → k < regions.val.length → page.val < regions.val[k]!.«end».val))
  · rintro ⟨lo1, hi1⟩ ⟨hlo1, hhi1, hl1, hr1⟩
    unfold region_index_loop.body
    dsimp only
    split
    · rename_i hlt
      have hlt_val : lo1.val < hi1.val := by scalar_tac
      step as ⟨diff, hdiff⟩
      step as ⟨half, hhalf⟩
      step as ⟨mid, hmid⟩
      have hmid_lt : mid.val < regions.val.length := by omega
      step as ⟨fr, hfr⟩
      have hfr_bang : fr = regions.val[mid.val]! := by
        rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hmid_lt]; simpa using hfr
      split
      · rename_i hle
        have hle_val : regions.val[mid.val]!.«end».val ≤ page.val := by
          rw [← hfr_bang]; scalar_tac
        step as ⟨lo2, hlo2⟩
        refine ⟨by omega, by omega, ?_, hr1, by omega⟩
        intro k hkl
        by_cases hkm : k = mid.val
        · subst hkm; exact hle_val
        · have hm := wf_end_mono hwf k mid.val (by omega) hmid_lt
          have hne := hwf.non_empty_interval mid.val hmid_lt
          omega
      · rename_i hgt
        have hgt_val : page.val < regions.val[mid.val]!.«end».val := by
          rw [← hfr_bang]; scalar_tac
        simp only [WP.spec_ok]
        refine ⟨by omega, by omega, hl1, ?_, by omega⟩
        intro k hkr hkl
        by_cases hkm : k = mid.val
        · subst hkm; exact hgt_val
        · have hm := wf_end_mono hwf mid.val k (by omega) hkl
          have hne := hwf.non_empty_interval k hkl
          omega
    · rename_i hge
      have heq : lo1.val = hi1.val := by scalar_tac
      simp only [WP.spec_ok]
      exact ⟨by omega, hl1, fun k hkr hkl => hr1 k (by omega) hkl⟩
  · exact ⟨hlo, hhi, hleft, hright⟩

/-- `region_index` is total on well-formed regions, returns `some idx` iff `page`
    belongs to some region, and guarantees `idx < total_pages` (in-bounds counter slot). -/
theorem region_index_spec
    (regions : Slice FrameRegion) (total_pages : Nat)
    (hwf : WellFormedRegions regions total_pages)
    (page : Std.U64) :
    region_index regions page ⦃ res =>
      (∀ idx, res = some idx →
        idx.val < total_pages ∧
        ∃ i, i < regions.val.length ∧
          regions.val[i]!.first.val ≤ page.val ∧
          page.val < regions.val[i]!.«end».val ∧
          idx.val = regions.val[i]!.offset.val + (page.val - regions.val[i]!.first.val)) ∧
      (∀ i, i < regions.val.length →
        regions.val[i]!.first.val ≤ page.val →
        page.val < regions.val[i]!.«end».val →
        ∃ idx, res = some idx ∧
          idx.val = regions.val[i]!.offset.val + (page.val - regions.val[i]!.first.val)) ⦄ := by
  unfold region_index
  have hloop := region_index_loop_spec regions total_pages hwf page 0#usize (Slice.len regions)
    (by scalar_tac) (by scalar_tac) (by intro k hk; scalar_tac) (by intro k hkr hkl; scalar_tac)
  step as ⟨lo, hlo_le, hleft, hright⟩
  split
  · rename_i hge
    have hlo_eq : lo.val = regions.val.length := by scalar_tac
    simp only [WP.spec_ok]
    refine ⟨(by intro idx h; cases h), ?_⟩
    intro i hi _ hlt
    have hle := hleft i (by omega)
    omega
  · rename_i hlt
    have hlo_lt : lo.val < regions.val.length := by scalar_tac
    step as ⟨region, hreg⟩
    have hreg_bang : region = regions.val[lo.val]! := by
      rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hlo_lt]; simpa using hreg
    split
    · rename_i hpf
      have hpf_val : page.val < regions.val[lo.val]!.first.val := by
        rw [← hreg_bang]; scalar_tac
      simp only [WP.spec_ok]
      refine ⟨(by intro idx h; cases h), ?_⟩
      intro i hi hge_i hlt_i
      by_cases hil : i < lo.val
      · have := hleft i hil; omega
      · by_cases heq : i = lo.val
        · subst heq; omega
        · have hm := wf_end_mono hwf lo.val i (by omega) hi
          have hne := hwf.non_empty_interval lo.val hlo_lt
          omega
    · rename_i hge_f
      have hge_f_val : regions.val[lo.val]!.first.val ≤ page.val := by
        rw [← hreg_bang]; scalar_tac
      have hlt_e_val : page.val < regions.val[lo.val]!.«end».val :=
        hright lo.val (Nat.le_refl _) hlo_lt
      have htot_lo := wf_region_end_le_total hwf lo.val hlo_lt
      have hmax := hwf.total_le_max
      step as ⟨delta, hdelta⟩
      have hdelta_eq : delta.val = page.val - regions.val[lo.val]!.first.val := by
        rw [← hreg_bang]; omega
      have hdelta_le : delta.val ≤ UScalar.max .Usize := by omega
      have hcast_max : (UScalar.cast .U64 core.num.Usize.MAX).val = UScalar.max .Usize := by
        rw [usize_cast_u64_val]
        scalar_tac
      simp only [lift, Std.bind_ok]
      split
      · rename_i hgt_max
        exfalso
        have : delta.val > (UScalar.cast .U64 core.num.Usize.MAX).val := by scalar_tac
        omega
      · rename_i hle_max
        have hcast_delta := u64_cast_usize_val delta hdelta_le
        have hsum_lt : region.offset.val + (UScalar.cast .Usize delta).val < total_pages := by
          rw [hcast_delta, hreg_bang]; omega
        have hca := core.num.checked_add_UScalar_bv_spec region.offset (UScalar.cast .Usize delta)
        cases hadd : core.num.checked_add_UScalar region.offset (UScalar.cast .Usize delta) with
        | none =>
          rw [hadd] at hca
          have htot_max := hwf.total_le_max
          omega
        | some z =>
          rw [hadd] at hca
          change (ok (core.num.checked_add_UScalar region.offset (UScalar.cast .Usize delta))) ⦃ _ ⦄
          rw [hadd]
          simp only [WP.spec_ok]
          refine ⟨?_, ?_⟩
          · intro idx hidx
            injection hidx with hidx'
            subst hidx'
            refine ⟨by omega, lo.val, hlo_lt, hge_f_val, hlt_e_val, ?_⟩
            rw [← hreg_bang]; omega
          · intro i hi hge_i hlt_i
            have hil : i = lo.val := by
              by_contra hne
              rcases Nat.lt_or_gt_of_ne hne with hlt' | hgt'
              · have := hleft i hlt'; omega
              · have hm := wf_end_mono hwf lo.val i hgt' hi; omega
            subst hil
            refine ⟨z, rfl, ?_⟩
            rw [← hreg_bang]; omega

/-- Distinct physical pages never alias the same refcount counter slot. -/
theorem region_index_injective
    (regions : Slice FrameRegion) (total_pages : Nat)
    (hwf : WellFormedRegions regions total_pages)
    (p1 p2 : Std.U64) (idx : Std.Usize)
    (h1 : region_index regions p1 = ok (some idx))
    (h2 : region_index regions p2 = ok (some idx)) :
    p1 = p2 := by
  have hs1 := region_index_spec regions total_pages hwf p1
  rw [h1] at hs1
  simp only [WP.spec_ok] at hs1
  obtain ⟨_, i1, hi1, hf1, he1, hidx1⟩ := hs1.1 idx rfl
  have hs2 := region_index_spec regions total_pages hwf p2
  rw [h2] at hs2
  simp only [WP.spec_ok] at hs2
  obtain ⟨_, i2, hi2, hf2, he2, hidx2⟩ := hs2.1 idx rfl
  have hi_eq : i1 = i2 := by
    by_contra hne
    rcases Nat.lt_or_gt_of_ne hne with hlt | hgt
    · have hm := wf_offset_mono hwf i1 i2 hlt hi2; omega
    · have hm := wf_offset_mono hwf i2 i1 hgt hi1; omega
  subst hi_eq
  exact uscalar_eq_of_val (by omega)

private theorem region_frame_loop_spec
    (regions : Slice FrameRegion) (total_pages : Nat)
    (hwf : WellFormedRegions regions total_pages)
    (index : Std.Usize) (lo hi : Std.Usize)
    (hlo : lo.val ≤ hi.val) (hhi : hi.val ≤ regions.val.length)
    (hleft : ∀ k, k < lo.val → regions.val[k]!.offset.val ≤ index.val)
    (hright : ∀ k, hi.val ≤ k → k < regions.val.length → index.val < regions.val[k]!.offset.val) :
    region_frame_loop regions index lo hi ⦃ r =>
      r.val ≤ regions.val.length ∧
      (∀ k, k < r.val → regions.val[k]!.offset.val ≤ index.val) ∧
      (∀ k, r.val ≤ k → k < regions.val.length → index.val < regions.val[k]!.offset.val) ⦄ := by
  unfold region_frame_loop
  apply loop.spec_decr_nat
    (measure := fun ((lo1, hi1) : Std.Usize × Std.Usize) => hi1.val - lo1.val)
    (inv := fun ((lo1, hi1) : Std.Usize × Std.Usize) =>
      lo1.val ≤ hi1.val ∧ hi1.val ≤ regions.val.length ∧
      (∀ k, k < lo1.val → regions.val[k]!.offset.val ≤ index.val) ∧
      (∀ k, hi1.val ≤ k → k < regions.val.length → index.val < regions.val[k]!.offset.val))
  · rintro ⟨lo1, hi1⟩ ⟨hlo1, hhi1, hl1, hr1⟩
    unfold region_frame_loop.body
    dsimp only
    split
    · rename_i hlt
      have hlt_val : lo1.val < hi1.val := by scalar_tac
      step as ⟨diff, hdiff⟩
      step as ⟨half, hhalf⟩
      step as ⟨mid, hmid⟩
      have hmid_lt : mid.val < regions.val.length := by omega
      step as ⟨fr, hfr⟩
      have hfr_bang : fr = regions.val[mid.val]! := by
        rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hmid_lt]; simpa using hfr
      split
      · rename_i hle
        have hle_val : regions.val[mid.val]!.offset.val ≤ index.val := by
          rw [← hfr_bang]; scalar_tac
        step as ⟨lo2, hlo2⟩
        refine ⟨by omega, by omega, ?_, hr1, by omega⟩
        intro k hkl
        by_cases hkm : k = mid.val
        · subst hkm; exact hle_val
        · have hm := wf_offset_mono hwf k mid.val (by omega) hmid_lt
          have hne := hwf.non_empty_interval k (by omega)
          omega
      · rename_i hgt
        have hgt_val : index.val < regions.val[mid.val]!.offset.val := by
          rw [← hfr_bang]; scalar_tac
        simp only [WP.spec_ok]
        refine ⟨by omega, by omega, hl1, ?_, by omega⟩
        intro k hkr hkl
        by_cases hkm : k = mid.val
        · subst hkm; exact hgt_val
        · have hm := wf_offset_mono hwf mid.val k (by omega) hkl
          have hne := hwf.non_empty_interval mid.val hmid_lt
          omega
    · rename_i hge
      have heq : lo1.val = hi1.val := by scalar_tac
      simp only [WP.spec_ok]
      exact ⟨by omega, hl1, fun k hkr hkl => hr1 k (by omega) hkl⟩
  · exact ⟨hlo, hhi, hleft, hright⟩

/-- `region_frame` is total on well-formed regions and returns the exact physical
    page for every `index < total_pages`. -/
theorem region_frame_spec
    (regions : Slice FrameRegion) (total_pages : Std.Usize)
    (hwf : WellFormedRegions regions total_pages.val)
    (index : Std.Usize) :
    region_frame regions total_pages index ⦃ res =>
      (index.val ≥ total_pages.val → res = none) ∧
      (index.val < total_pages.val →
        ∃ page i, i < regions.val.length ∧
          res = some page ∧
          regions.val[i]!.first.val ≤ page.val ∧
          page.val < regions.val[i]!.«end».val ∧
          index.val = regions.val[i]!.offset.val + (page.val - regions.val[i]!.first.val)) ⦄ := by
  unfold region_frame
  split
  · rename_i hge
    have hge_val : index.val ≥ total_pages.val := by scalar_tac
    simp only [WP.spec_ok]
    exact ⟨fun _ => trivial, fun h => by omega⟩
  · rename_i hlt
    have hlt_val : index.val < total_pages.val := by scalar_tac
    step as ⟨empty, hempty⟩
    split
    · rename_i hemp
      have hlen0 : regions.val.length = 0 := by
        change regions.length = 0
        exact hempty.mp hemp
      have htot0 := hwf.offset_total.1 hlen0
      omega
    · rename_i hne
      have hlen_pos : 0 < regions.val.length := by
        have : regions.val.length ≠ 0 := by
          intro h0
          have : regions.length = 0 := h0
          exact hne (hempty.mpr this)
        omega
      have hloop := region_frame_loop_spec regions total_pages.val hwf index 0#usize
        (Slice.len regions) (by scalar_tac) (by scalar_tac)
        (by intro k hk; scalar_tac) (by intro k hkr hkl; scalar_tac)
      step as ⟨lo, hlo_le, hleft, hright⟩
      split
      · rename_i hlo0
        exfalso
        have h0 := hwf.offset_zero hlen_pos
        have hr0 := hright 0 (by scalar_tac) hlen_pos
        omega
      · rename_i hlo_ne
        have hlo_pos : 0 < lo.val := by scalar_tac
        step as ⟨idx_reg, hidx_reg⟩
        have hreg_lt : idx_reg.val < regions.val.length := by omega
        step as ⟨region, hreg⟩
        have hreg_bang : region = regions.val[idx_reg.val]! := by
          rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hreg_lt]; simpa using hreg
        have hoff_le : region.offset.val ≤ index.val := by
          rw [hreg_bang]; exact hleft idx_reg.val (by omega)
        have hdelta_lt : index.val - region.offset.val < region.«end».val - region.first.val := by
          rw [hreg_bang] at hoff_le ⊢
          by_cases hlast : idx_reg.val + 1 = regions.val.length
          · have htot := hwf.offset_total.2 hlen_pos
            have heq_idx : regions.val.length - 1 = idx_reg.val := by omega
            rw [heq_idx] at htot
            omega
          · have hstep := hwf.offset_step idx_reg.val (by omega)
            have hr_next := hright (idx_reg.val + 1) (by omega) (by omega)
            omega
        step as ⟨diff, hdiff⟩
        have hcast_diff := usize_cast_u64_val diff
        have hsum_lt_u64 : region.first.val + (UScalar.cast .U64 diff).val ≤ UScalar.max .U64 := by
          have hb := region.«end».hBounds
          have hne_i := hwf.non_empty_interval idx_reg.val hreg_lt
          rw [← hreg_bang] at hne_i
          rw [hcast_diff]
          scalar_tac
        simp only [lift, Std.bind_ok]
        step as ⟨page, hpage⟩
        refine ⟨by omega, fun _ => ⟨page, idx_reg.val, hreg_lt, rfl, ?_, ?_, ?_⟩⟩
        · rw [← hreg_bang]; rw [hcast_diff] at hpage; scalar_tac
        · rw [← hreg_bang]; rw [hcast_diff] at hpage; scalar_tac
        · rw [← hreg_bang]; rw [hcast_diff] at hpage; scalar_tac

/-- `region_index` and `region_frame` are exact inverses on `0 .. total_pages`. -/
theorem region_index_frame_inv
    (regions : Slice FrameRegion) (total_pages : Std.Usize)
    (hwf : WellFormedRegions regions total_pages.val)
    (index : Std.Usize) (hlt : index.val < total_pages.val) :
    (do
      let p ← region_frame regions total_pages index
      match p with
      | some page => region_index regions page
      | none => fail Error.panic) ⦃ res => res = some index ⦄ := by
  have hf := region_frame_spec regions total_pages hwf index
  step as ⟨opt, _, hsome⟩
  obtain ⟨page, i, hi, rfl, hge, hlt_e, hidx⟩ := hsome hlt
  have hi_spec := region_index_spec regions total_pages.val hwf page
  step as ⟨res, _, hfound⟩
  obtain ⟨idx, rfl, hidx'⟩ := hfound i hi hge hlt_e
  have heq : idx = index := uscalar_eq_of_val (by omega)
  simp [heq]

-- ============================================================================
-- 3. Reserve / Batch Stacks & FaultGuard Bounds
-- ============================================================================

theorem reserve_push_spec (rc : ReserveCore) (page : Std.U64)
    (hlt : rc.count.val < 64) :
    ReserveCore.push rc page ⦃ rc' =>
      rc'.count.val = rc.count.val + 1 ∧
      rc'.pages.val[rc.count.val]! = page ∧
      ∀ k, k < rc.count.val → rc'.pages.val[k]! = rc.pages.val[k]! ⦄ := by
  unfold ReserveCore.push
  have hmax := usize_max_bounds.1
  have hcast := u64_cast_usize_val rc.count (by omega)
  have hlt_cap : UScalar.cast .Usize rc.count < SUPPLY_CAPACITY := by
    have := supply_capacity_val; scalar_tac
  simp only [lift, Std.bind_ok]
  step
  step as ⟨a, ha⟩
  step as ⟨c', hc'⟩
  have hlen_eq : rc.pages.val.length = 64 := by simp [rc.pages.property]
  refine ⟨by omega, ?_, ?_⟩
  · have hlen : rc.count.val < rc.pages.val.length := by omega
    rw [ha, Array.set_val_eq, hcast]
    simp [List.getElem?_set_self hlen]
  · intro k hk
    have hne : rc.count.val ≠ k := by omega
    rw [ha, Array.set_val_eq, hcast]
    simp [List.getElem?_set_ne hne]

theorem reserve_pop_spec (rc : ReserveCore) (hle : rc.count.val ≤ 64) :
    ReserveCore.pop rc ⦃ res =>
      (rc.count.val = 0 → res = (none, rc)) ∧
      (rc.count.val > 0 →
        ∃ p rc', res = (some p, rc') ∧
          rc'.count.val = rc.count.val - 1 ∧
          p = rc.pages.val[rc.count.val - 1]! ∧
          rc'.pages = rc.pages) ⦄ := by
  unfold ReserveCore.pop
  split
  · rename_i h0
    have hv : rc.count.val = 0 := by scalar_tac
    simp only [WP.spec_ok]
    exact ⟨fun _ => trivial, fun h => by omega⟩
  · rename_i hne
    have hv : rc.count.val > 0 := by scalar_tac
    step as ⟨c', hc'⟩
    have hmax := usize_max_bounds.1
    have hcast := u64_cast_usize_val c' (by omega)
    simp only [lift, Std.bind_ok]
    step as ⟨p, hp⟩
    have hlen_eq : rc.pages.val.length = 64 := by simp [rc.pages.property]
    have hlen : rc.count.val - 1 < rc.pages.val.length := by omega
    have heq_idx : c'.val = rc.count.val - 1 := by omega
    refine ⟨by omega, fun _ => ⟨p, { rc with count := c' }, rfl, rfl, by simp [hc'], ?_, rfl⟩⟩
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hlen, Option.getD_some, hp]
    congr 1; rw [hcast]; omega

theorem batch_push_spec (b : BatchCore) (page : Std.U64)
    (hlt : b.count.val < 64) :
    BatchCore.push b page ⦃ b' =>
      b'.count.val = b.count.val + 1 ∧
      b'.pages.val[b.count.val]! = page ∧
      ∀ k, k < b.count.val → b'.pages.val[k]! = b.pages.val[k]! ⦄ := by
  unfold BatchCore.push
  have hlt_cap : b.count < SUPPLY_CAPACITY := by have := supply_capacity_val; scalar_tac
  step
  step as ⟨a, ha⟩
  step as ⟨c', hc'⟩
  have hlen_eq : b.pages.val.length = 64 := by simp [b.pages.property]
  refine ⟨by omega, ?_, ?_⟩
  · have hlen : b.count.val < b.pages.val.length := by omega
    rw [ha, Array.set_val_eq]
    simp [List.getElem?_set_self hlen]
  · intro k hk
    have hne : b.count.val ≠ k := by omega
    rw [ha, Array.set_val_eq]
    simp [List.getElem?_set_ne hne]

theorem batch_pop_spec (b : BatchCore) (hle : b.count.val ≤ 64) :
    BatchCore.pop b ⦃ res =>
      (b.count.val = 0 → res = (none, b)) ∧
      (b.count.val > 0 →
        ∃ p b', res = (some p, b') ∧
          b'.count.val = b.count.val - 1 ∧
          p = b.pages.val[b.count.val - 1]! ∧
          b'.pages = b.pages) ⦄ := by
  unfold BatchCore.pop
  split
  · rename_i h0
    have hv : b.count.val = 0 := by scalar_tac
    simp only [WP.spec_ok]
    exact ⟨fun _ => trivial, fun h => by omega⟩
  · rename_i hne
    have hv : b.count.val > 0 := by scalar_tac
    step as ⟨c', hc'⟩
    step as ⟨p, hp⟩
    have hlen_eq : b.pages.val.length = 64 := by simp [b.pages.property]
    have hlen : b.count.val - 1 < b.pages.val.length := by omega
    have heq_idx : c'.val = b.count.val - 1 := by omega
    refine ⟨by omega, fun _ => ⟨p, { b with count := c' }, rfl, rfl, by simp [hc'], ?_, rfl⟩⟩
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hlen, Option.getD_some, hp]
    congr 1

theorem can_fault_spec (s : SupplyCore) (hle : s.reserve.count.val ≤ 64) :
    SupplyCore.can_fault s ⦃ b =>
      b = decide (s.fault_depth.val ≠ 0 ∨ s.reserve.count.val ≥ 6) ⦄ := by
  unfold SupplyCore.can_fault
  split
  · rename_i hne
    have hv : s.fault_depth.val ≠ 0 := by scalar_tac
    simp [WP.spec_ok, hv]
  · rename_i h0
    have hv : s.fault_depth.val = 0 := by scalar_tac
    unfold ReserveCore.len
    have hmax := usize_max_bounds.1
    have hcast := u64_cast_usize_val s.reserve.count (by omega)
    simp only [Std.bind_ok, WP.spec_ok, hv, ne_eq, not_true_eq_false, false_or]
    have hge : (UScalar.cast .Usize s.reserve.count ≥ FAULT_PAGES) ↔ (s.reserve.count.val ≥ 6) := by
      have := fault_pages_val
      constructor <;> intro h <;> scalar_tac
    simp [hge]

theorem fault_enter_spec (s : SupplyCore) (hdepth : s.fault_depth.val < UScalar.max .Usize) :
    SupplyCore.fault_enter s ⦃ s' =>
      s'.fault_depth.val = s.fault_depth.val + 1 ∧
      s'.fault_pages_current.val = (if s.fault_depth.val = 0 then 0 else s.fault_pages_current.val) ∧
      s'.reserve = s.reserve ∧
      s'.returned_head = s.returned_head ∧
      s'.returned_count = s.returned_count ⦄ := by
  unfold SupplyCore.fault_enter
  split
  · rename_i h0
    have hv : s.fault_depth.val = 0 := by scalar_tac
    simp only [Std.bind_ok]
    step as ⟨d', hd'⟩
    simp [hv, hd']
  · rename_i hne
    have hv : s.fault_depth.val ≠ 0 := by scalar_tac
    simp only [Std.bind_ok]
    step as ⟨d', hd'⟩
    simp [hv, hd']

theorem fault_exit_spec (s : SupplyCore) (hpos : 0 < s.fault_depth.val)
    (hbound : s.fault_depth.val = 1 → s.fault_pages_current.val ≤ 6) :
    SupplyCore.fault_exit s ⦃ s' =>
      s'.fault_depth.val = s.fault_depth.val - 1 ∧
      (s.fault_depth.val = 1 →
        s'.fault_pages_peak.val = max s.fault_pages_peak.val s.fault_pages_current.val ∧
        s.fault_pages_current.val ≤ 6) ∧
      s'.reserve = s.reserve ∧
      s'.returned_head = s.returned_head ∧
      s'.returned_count = s.returned_count ⦄ := by
  unfold SupplyCore.fault_exit
  step as ⟨d', hd'⟩
  split
  · rename_i h0
    have hd1 : s.fault_depth.val = 1 := by scalar_tac
    have hcur := hbound hd1
    have hle_fp : s.fault_pages_current ≤ FAULT_PAGES := by have := fault_pages_val; scalar_tac
    split
    · rename_i hgt
      have hgt_val : s.fault_pages_current.val > s.fault_pages_peak.val := by scalar_tac
      simp only [Std.bind_ok]
      step
      omega
    · rename_i hle
      have hle_val : s.fault_pages_current.val ≤ s.fault_pages_peak.val := by scalar_tac
      simp only [Std.bind_ok]
      step
      omega
  · rename_i hne
    have hd_gt : s.fault_depth.val ≠ 1 := by scalar_tac
    simp only [WP.spec_ok]
    exact ⟨by omega, fun h => absurd h hd_gt, trivial, trivial, trivial⟩

-- ============================================================================
-- 4. Freelist Integrity, Page Conservation & Refcount Coupling
-- ============================================================================

/-- Concrete hardware/memory model implementing `SupplyMemOps`:
    tracks freelist next-pointers (`links`) and per-frame reference counts
    (`refcounts`), parameterized by `managed` and `zero_page`. -/
structure SupplyHwModel where
  links : Nat → Std.U64
  refcounts : Nat → Std.U32
  managed : Nat → Bool
  zero_page : Std.U64

def SupplyHwModel.ops : SupplyMemOps SupplyHwModel := {
  read_link := fun hw page => ok (hw.links page.val)
  write_link := fun hw page next =>
    ok { hw with links := fun p => if p = page.val then next else hw.links p }
  acquire := fun hw page => do
    if page = hw.zero_page || !hw.managed page.val then
      ok hw
    else
      let opt ← refcount_acquire (hw.refcounts page.val)
      match opt with
      | some c' => ok { hw with refcounts := fun p => if p = page.val then c' else hw.refcounts p }
      | none => fail Error.panic
  release_shared := fun hw page => do
    if page = hw.zero_page || !hw.managed page.val then
      ok (false, hw)
    else
      let (next, freed) ← refcount_release (hw.refcounts page.val)
      match next with
      | some c' => ok (freed, { hw with refcounts := fun p => if p = page.val then c' else hw.refcounts p })
      | none => ok (freed, hw)
}

/-- A valid singly-linked returned-page freelist of exact length `count` starting
    at `head`, where every node is nonzero and the list terminates at `0`. -/
def FreelistValid (links : Nat → Std.U64) : Std.U64 → Nat → Prop
  | head, 0 => head.val = 0
  | head, n + 1 => head.val ≠ 0 ∧ FreelistValid links (links head.val) n

/-- Membership of a frame `p` in the first `count` nodes of the freelist. -/
def InFreelist (links : Nat → Std.U64) (p : Nat) : Std.U64 → Nat → Prop
  | _, 0 => False
  | head, n + 1 => p = head.val ∨ InFreelist links p (links head.val) n

private theorem freelist_frame_update_of_not_mem
    {links : Nat → Std.U64} {page next : Std.U64} :
    ∀ {head : Std.U64} {n : Nat},
      FreelistValid links head n →
      ¬ InFreelist links page.val head n →
      FreelistValid (fun p => if p = page.val then next else links p) head n := by
  intro head n
  induction n generalizing head with
  | zero =>
    intro hv _
    exact hv
  | succ k ih =>
    intro ⟨hne, hrest⟩ hnot
    have hne_p : head.val ≠ page.val := fun h => hnot (Or.inl h.symm)
    have hnot_rest : ¬ InFreelist links page.val (links head.val) k := fun h => hnot (Or.inr h)
    refine ⟨hne, ?_⟩
    simp only [hne_p, ↓reduceIte]
    exact ih hrest hnot_rest

private theorem supply_loop0_spec (rc : ReserveCore) (batch : BatchCore)
    (hrc : rc.count.val ≤ 64) (hb : batch.count.val ≤ 64) :
    supply_pages_core_loop0 rc batch ⦃ res =>
      res.1.count.val ≤ 64 ∧
      res.2.count.val ≤ 64 ∧
      res.1.count.val + res.2.count.val = rc.count.val + batch.count.val ∧
      (res.1.count.val = 64 ∨ res.2.count.val = 0) ⦄ := by
  unfold supply_pages_core_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, b) : ReserveCore × BatchCore) => b.count.val)
    (inv := fun ((rc1, b1) : ReserveCore × BatchCore) =>
      rc1.count.val ≤ 64 ∧ b1.count.val ≤ 64 ∧
      rc1.count.val + b1.count.val = rc.count.val + batch.count.val)
  · rintro ⟨rc1, b1⟩ ⟨hrc1, hb1, hsum1⟩
    unfold supply_pages_core_loop0.body ReserveCore.len
    dsimp only
    have hmax := usize_max_bounds.1
    have hcast := u64_cast_usize_val rc1.count (by omega)
    simp only [Std.bind_ok]
    split
    · rename_i hlt
      have hlt_val : rc1.count.val < 64 := by have := supply_capacity_val; scalar_tac
      have hpop := batch_pop_spec b1 hb1
      step as ⟨opt, b2, hnone, hsome⟩
      cases opt with
      | none =>
        have hb0 : b1.count.val = 0 := by
          by_contra hne
          obtain ⟨_, _, hcontra, _⟩ := hsome (by omega)
          cases hcontra
        have ⟨_, hb_eq⟩ := hnone hb0
        subst hb_eq
        simp only [WP.spec_ok]
        exact ⟨hrc1, hb1, hsum1, Or.inr hb0⟩
      | some page =>
        have hb_pos : b1.count.val > 0 := by
          by_contra h0
          have ⟨hcontra, _⟩ := hnone (by omega)
          cases hcontra
        obtain ⟨p', b2', hp_eq, rfl, hb2, _, _⟩ := hsome hb_pos
        injection hp_eq with hp_eq'
        subst hp_eq'
        have hpush := reserve_push_spec rc1 page hlt_val
        step as ⟨rc2, hrc2, _, _⟩
        exact ⟨by omega, by omega, by omega, by omega⟩
    · rename_i hge
      have hrc64 : rc1.count.val = 64 := by have := supply_capacity_val; scalar_tac
      simp only [WP.spec_ok]
      exact ⟨hrc1, hb1, hsum1, Or.inl hrc64⟩
  · exact ⟨hrc, hb, rfl⟩

private theorem supply_loop1_spec
    (hw : SupplyHwModel) (head : Std.U64) (ret_count : Std.Usize) (batch : BatchCore)
    (hb : batch.count.val ≤ 64)
    (hfl : FreelistValid hw.links head ret_count.val) :
    supply_pages_core_loop1 SupplyHwModel.ops head ret_count batch hw ⦃ res =>
      res.2.2.count.val ≤ 64 ∧
      res.2.1.val + res.2.2.count.val = ret_count.val + batch.count.val ∧
      FreelistValid hw.links res.1 res.2.1.val ∧
      (res.2.2.count.val = 64 ∨ res.2.1.val = 0) ⦄ := by
  unfold supply_pages_core_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, rc, _) : Std.U64 × Std.Usize × BatchCore) => rc.val)
    (inv := fun ((h1, rc1, b1) : Std.U64 × Std.Usize × BatchCore) =>
      b1.count.val ≤ 64 ∧
      rc1.val + b1.count.val = ret_count.val + batch.count.val ∧
      FreelistValid hw.links h1 rc1.val)
  · rintro ⟨h1, rc1, b1⟩ ⟨hb1, hsum1, hfl1⟩
    unfold supply_pages_core_loop1.body BatchCore.len
    dsimp only
    simp only [Std.bind_ok]
    split
    · rename_i hlt
      have hlt_val : b1.count.val < 64 := by have := supply_capacity_val; scalar_tac
      split
      · rename_i hne0
        have hh_ne : h1.val ≠ 0 := by scalar_tac
        have hrc_pos : 0 < rc1.val := by
          by_contra h0
          have hrc0 : rc1.val = 0 := by omega
          rw [hrc0] at hfl1
          exact hh_ne hfl1
        have hfl_step : FreelistValid hw.links (hw.links h1.val) (rc1.val - 1) := by
          cases hrc_eq : rc1.val with
          | zero => omega
          | succ k =>
            rw [hrc_eq] at hfl1
            simpa using hfl1.2
        simp only [SupplyHwModel.ops, Std.bind_ok]
        step as ⟨rc2, hrc2⟩
        have hpush := batch_push_spec b1 h1 hlt_val
        step as ⟨b2, hb2, _, _⟩
        refine ⟨by omega, by omega, ?_, by omega⟩
        rw [hrc2]
        exact hfl_step
      · rename_i h0
        have hh0 : h1.val = 0 := by scalar_tac
        have hrc0 : rc1.val = 0 := by
          cases hrc_eq : rc1.val with
          | zero => rfl
          | succ k =>
            rw [hrc_eq] at hfl1
            exact absurd hh0 hfl1.1
        simp only [WP.spec_ok]
        exact ⟨hb1, hsum1, hfl1, Or.inr hrc0⟩
    · rename_i hge
      have hb64 : b1.count.val = 64 := by have := supply_capacity_val; scalar_tac
      simp only [WP.spec_ok]
      exact ⟨hb1, hsum1, hfl1, Or.inl hb64⟩
  · exact ⟨hb, rfl, hfl⟩

/-- `supply_pages_core` preserves exact page conservation across `reserve`,
    `returned_count`, and `batch`, maintains freelist integrity, enforces
    capacity bounds (`≤ 64`), and returns `needed = 64 - reserve'.count`. -/
theorem supply_pages_core_spec
    (state : SupplyCore) (batch : BatchCore) (hw : SupplyHwModel)
    (hdepth : state.fault_depth.val = 0)
    (hrc : state.reserve.count.val ≤ 64)
    (hb : batch.count.val ≤ 64)
    (hfl : FreelistValid hw.links state.returned_head state.returned_count.val) :
    supply_pages_core SupplyHwModel.ops state batch hw ⦃ res =>
      let needed := res.1
      let state' := res.2.1
      let batch' := res.2.2
      state'.reserve.count.val ≤ 64 ∧
      batch'.count.val ≤ 64 ∧
      needed.val = 64 - state'.reserve.count.val ∧
      state'.reserve.count.val + state'.returned_count.val + batch'.count.val =
        state.reserve.count.val + state.returned_count.val + batch.count.val ∧
      FreelistValid hw.links state'.returned_head state'.returned_count.val ∧
      (batch'.count.val = 64 ∨ state'.returned_count.val = 0) ⦄ := by
  unfold supply_pages_core
  have hdepth0 : state.fault_depth = 0#usize := uscalar_eq_of_val hdepth
  step
  have hl0 := supply_loop0_spec state.reserve batch hrc hb
  step as ⟨rc1, batch1, hrc1, hb1, hsum1, _⟩
  have hl1 := supply_loop1_spec hw state.returned_head state.returned_count batch1 hb1 hfl
  step as ⟨ret_head', ret_count', batch2, hb2, hsum2, hfl2, hdone2⟩
  unfold ReserveCore.len
  have hmax := usize_max_bounds.1
  have hcast := u64_cast_usize_val rc1.count (by omega)
  have hle_cap : UScalar.cast .Usize rc1.count ≤ SUPPLY_CAPACITY := by
    have := supply_capacity_val; scalar_tac
  simp only [Std.bind_ok]
  step as ⟨needed, hneeded⟩
  have hcap := supply_capacity_val
  refine ⟨hrc1, hb2, by omega, by omega, hfl2, hdone2⟩

/-- `take_page_core` pops from `reserve` when `fault_depth ≠ 0` (and from `input`
    when `fault_depth = 0`), never cross-contaminates the other pool, and
    transitions the popped managed non-zero frame's refcount `0 → 1`. -/
theorem take_page_core_spec
    (state : SupplyCore) (input : BatchCore) (hw : SupplyHwModel)
    (hrc : state.reserve.count.val ≤ 64)
    (hin : input.count.val ≤ 64)
    (hcur : state.fault_pages_current.val < UScalar.max .Usize)
    (hused : state.fault_pages_used.val < UScalar.max .Usize)
    (hunowned_res : ∀ k, k < state.reserve.count.val →
      let p := state.reserve.pages.val[k]!
      p ≠ hw.zero_page → hw.managed p.val = true → (hw.refcounts p.val).val = 0)
    (hunowned_in : ∀ k, k < input.count.val →
      let p := input.pages.val[k]!
      p ≠ hw.zero_page → hw.managed p.val = true → (hw.refcounts p.val).val = 0) :
    take_page_core SupplyHwModel.ops state input hw ⦃ res =>
      let opt := res.1
      let state' := res.2.1
      let input' := res.2.2.1
      let hw' := res.2.2.2
      (state.fault_depth.val ≠ 0 →
        input' = input ∧
        (state.reserve.count.val = 0 → opt = none ∧ state' = state ∧ hw' = hw) ∧
        (state.reserve.count.val > 0 →
          ∃ p, opt = some p ∧
            state'.reserve.count.val = state.reserve.count.val - 1 ∧
            state'.fault_pages_current.val = state.fault_pages_current.val + 1 ∧
            state'.fault_pages_used.val = state.fault_pages_used.val + 1 ∧
            (p ≠ hw.zero_page → hw.managed p.val = true → (hw'.refcounts p.val).val = 1) ∧
            (∀ q, q ≠ p.val → hw'.refcounts q = hw.refcounts q))) ∧
      (state.fault_depth.val = 0 →
        state' = state ∧
        (input.count.val = 0 → opt = none ∧ input' = input ∧ hw' = hw) ∧
        (input.count.val > 0 →
          ∃ p, opt = some p ∧
            input'.count.val = input.count.val - 1 ∧
            (p ≠ hw.zero_page → hw.managed p.val = true → (hw'.refcounts p.val).val = 1) ∧
            (∀ q, q ≠ p.val → hw'.refcounts q = hw.refcounts q))) ⦄ := by
  unfold take_page_core
  split
  · rename_i hne
    have hdepth_ne : state.fault_depth.val ≠ 0 := by scalar_tac
    have hpop := reserve_pop_spec state.reserve hrc
    step as ⟨opt, rc1, hnone, hsome⟩
    cases opt with
    | none =>
      have h0 : state.reserve.count.val = 0 := by
        by_contra hpos
        obtain ⟨_, _, hc, _⟩ := hsome (by omega)
        cases hc
      have ⟨_, hrc_eq⟩ := hnone h0
      subst hrc_eq
      simp only [WP.spec_ok]
      exact ⟨fun _ => ⟨trivial, fun _ => ⟨trivial, trivial, trivial⟩, fun h => by omega⟩, fun h => absurd h hdepth_ne⟩
    | some p =>
      have hpos : state.reserve.count.val > 0 := by
        by_contra h0
        have ⟨hc, _⟩ := hnone (by omega)
        cases hc
      obtain ⟨p', rc1', hp_eq, rfl, hrc1, hp_val, _⟩ := hsome hpos
      injection hp_eq with hp_eq'
      subst hp_eq'
      step as ⟨cur', hcur'⟩
      step as ⟨used', hused'⟩
      simp only [SupplyHwModel.ops]
      split
      · rename_i hskip
        simp only [Std.bind_ok, WP.spec_ok]
        refine ⟨fun _ => ⟨trivial, fun h => by omega, fun _ => ⟨p, rfl, hrc1, hcur', hused', ?_, fun _ _ => trivial⟩⟩,
                fun h => absurd h hdepth_ne⟩
        intro hnz hman
        simp [hnz, hman] at hskip
      · rename_i hman_nz
        have hnz : p ≠ hw.zero_page := by intro h; simp [h] at hman_nz
        have hman : hw.managed p.val = true := by
          cases hm : hw.managed p.val
          · simp [hm] at hman_nz
          · rfl
        have hzero_rc : (hw.refcounts p.val).val = 0 := by
          rw [hp_val]
          exact hunowned_res (state.reserve.count.val - 1) (by omega) (by rw [← hp_val]; exact hnz) (by rw [← hp_val]; exact hman)
        have hacq := refcount_acquire_spec (hw.refcounts p.val)
        step as ⟨opt_c, hc_some, _⟩
        rw [hc_some hzero_rc]
        simp only [Std.bind_ok, WP.spec_ok]
        refine ⟨fun _ => ⟨trivial, fun h => by omega, fun _ => ⟨p, rfl, hrc1, hcur', hused', ?_, ?_⟩⟩,
                fun h => absurd h hdepth_ne⟩
        · intro _ _; simp
        · intro q hq; simp [hq]
  · rename_i h0
    have hdepth_0 : state.fault_depth.val = 0 := by scalar_tac
    have hpop := batch_pop_spec input hin
    step as ⟨opt, in1, hnone, hsome⟩
    cases opt with
    | none =>
      have h0' : input.count.val = 0 := by
        by_contra hpos
        obtain ⟨_, _, hc, _⟩ := hsome (by omega)
        cases hc
      have ⟨_, hin_eq⟩ := hnone h0'
      subst hin_eq
      simp only [WP.spec_ok]
      exact ⟨fun h => absurd hdepth_0 h, fun _ => ⟨trivial, fun _ => ⟨trivial, trivial, trivial⟩, fun h => by omega⟩⟩
    | some p =>
      have hpos : input.count.val > 0 := by
        by_contra h0'
        have ⟨hc, _⟩ := hnone (by omega)
        cases hc
      obtain ⟨p', in1', hp_eq, rfl, hin1, hp_val, _⟩ := hsome hpos
      injection hp_eq with hp_eq'
      subst hp_eq'
      simp only [SupplyHwModel.ops]
      split
      · rename_i hskip
        simp only [Std.bind_ok, WP.spec_ok]
        refine ⟨fun h => absurd hdepth_0 h,
                fun _ => ⟨trivial, fun h => by omega, fun _ => ⟨p, rfl, hin1, ?_, fun _ _ => trivial⟩⟩⟩
        intro hnz hman
        simp [hnz, hman] at hskip
      · rename_i hman_nz
        have hnz : p ≠ hw.zero_page := by intro h; simp [h] at hman_nz
        have hman : hw.managed p.val = true := by
          cases hm : hw.managed p.val
          · simp [hm] at hman_nz
          · rfl
        have hzero_rc : (hw.refcounts p.val).val = 0 := by
          rw [hp_val]
          exact hunowned_in (input.count.val - 1) (by omega) (by rw [← hp_val]; exact hnz) (by rw [← hp_val]; exact hman)
        have hacq := refcount_acquire_spec (hw.refcounts p.val)
        step as ⟨opt_c, hc_some, _⟩
        rw [hc_some hzero_rc]
        simp only [Std.bind_ok, WP.spec_ok]
        refine ⟨fun h => absurd hdepth_0 h,
                fun _ => ⟨trivial, fun h => by omega, fun _ => ⟨p, rfl, hin1, ?_, ?_⟩⟩⟩
        · intro _ _; simp
        · intro q hq; simp [hq]

private theorem hw_release_shared_spec (hw : SupplyHwModel) (page : Std.U64) :
    SupplyHwModel.ops.release_shared hw page ⦃ res =>
      let freed := res.1
      let hw' := res.2
      hw'.links = hw.links ∧
      hw'.managed = hw.managed ∧
      hw'.zero_page = hw.zero_page ∧
      (∀ q, q ≠ page.val → hw'.refcounts q = hw.refcounts q) ∧
      ((page = hw.zero_page ∨ hw.managed page.val = false) → freed = false ∧ hw' = hw) ∧
      (page ≠ hw.zero_page → hw.managed page.val = true →
        ((hw.refcounts page.val).val = 4294967295 → freed = false ∧ hw' = hw) ∧
        ((hw.refcounts page.val).val = 0 → freed = false ∧ hw' = hw) ∧
        (2 ≤ (hw.refcounts page.val).val → (hw.refcounts page.val).val < 4294967295 →
          freed = false ∧ (hw'.refcounts page.val).val = (hw.refcounts page.val).val - 1) ∧
        ((hw.refcounts page.val).val = 1 → freed = true ∧ (hw'.refcounts page.val).val = 0)) ⦄ := by
  dsimp only [SupplyHwModel.ops]
  split
  · rename_i hskip
    simp only [WP.spec_ok]
    refine ⟨trivial, trivial, trivial, fun _ _ => trivial, fun _ => ⟨trivial, trivial⟩, ?_⟩
    intro hnz hman
    simp [hnz, hman] at hskip
  · rename_i hman_nz
    have hnz : page ≠ hw.zero_page := by intro h; simp [h] at hman_nz
    have hman : hw.managed page.val = true := by
      cases hm : hw.managed page.val
      · simp [hm] at hman_nz
      · rfl
    have hrel := refcount_release_spec (hw.refcounts page.val)
    step as ⟨next_opt, freed, h255, h0, h1, hdec⟩
    cases next_opt with
    | none =>
      simp only [WP.spec_ok]
      have hff : freed = false := by
        by_cases hc255 : (hw.refcounts page.val).val = 4294967295
        · exact (h255 hc255).2
        · by_cases hc0 : (hw.refcounts page.val).val = 0
          · exact (h0 hc0).2
          · by_cases hc1 : (hw.refcounts page.val).val = 1
            · cases (h1 hc1).1
            · have hlt : (hw.refcounts page.val).val < 4294967295 := by
                have := (hw.refcounts page.val).hBounds; simp at this; omega
              obtain ⟨_, hcontra, _⟩ := hdec (by omega) hlt
              cases hcontra
      refine ⟨trivial, trivial, trivial, fun _ _ => trivial, ?_, ?_⟩
      · intro h; rcases h with rfl | h <;> [exact absurd rfl hnz; simp [hman] at h]
      · intro _ _
        refine ⟨fun _ => ⟨hff, trivial⟩, fun _ => ⟨hff, trivial⟩, ?_, ?_⟩
        · intro hge hlt
          obtain ⟨_, hcontra, _⟩ := hdec hge hlt
          cases hcontra
        · intro hc1; cases (h1 hc1).1
    | some c' =>
      simp only [WP.spec_ok]
      refine ⟨trivial, trivial, trivial, fun q hq => by simp [hq], ?_, ?_⟩
      · intro h; rcases h with rfl | h <;> [exact absurd rfl hnz; simp [hman] at h]
      · intro _ _
        refine ⟨?_, ?_, ?_, ?_⟩
        · intro hc255; cases (h255 hc255).1
        · intro hc0; cases (h0 hc0).1
        · intro hge hlt
          obtain ⟨n, heq1, heq2, hn⟩ := hdec hge hlt
          injection heq1 with hn_eq
          subst hn_eq
          exact ⟨heq2, by simp [hn]⟩
        · intro hc1
          obtain ⟨heq1, heq2⟩ := h1 hc1
          injection heq1 with hc0_eq
          subst hc0_eq
          exact ⟨heq2, by simp⟩

/-- `release_page_core` leaves `state` and `links` untouched unless the frame is
    managed, non-zero, and its refcount transitions `1 → 0`; when freed, it
    conserves the frame into either `reserve` or the `returned_head` freelist
    while preserving `FreelistValid`. -/
theorem release_page_core_spec
    (state : SupplyCore) (page : Std.U64) (hw : SupplyHwModel)
    (hrc : state.reserve.count.val ≤ 64)
    (hret : state.returned_count.val < UScalar.max .Usize)
    (hfl : FreelistValid hw.links state.returned_head state.returned_count.val)
    (hfree_nz : page ≠ hw.zero_page → hw.managed page.val = true →
      (hw.refcounts page.val).val = 1 → page.val ≠ 0 ∧ ¬ InFreelist hw.links page.val state.returned_head state.returned_count.val) :
    release_page_core SupplyHwModel.ops state page hw ⦃ res =>
      let state' := res.1
      let hw' := res.2
      state'.reserve.count.val ≤ 64 ∧
      FreelistValid hw'.links state'.returned_head state'.returned_count.val ∧
      (∀ q, q ≠ page.val → hw'.refcounts q = hw.refcounts q) ∧
      ((page = hw.zero_page ∨ hw.managed page.val = false) →
        state' = state ∧ hw' = hw) ∧
      (page ≠ hw.zero_page → hw.managed page.val = true →
        ((hw.refcounts page.val).val = 4294967295 →
          state' = state ∧ hw' = hw) ∧
        ((hw.refcounts page.val).val = 0 →
          state' = state ∧ hw' = hw) ∧
        (2 ≤ (hw.refcounts page.val).val → (hw.refcounts page.val).val < 4294967295 →
          state' = state ∧ (hw'.refcounts page.val).val = (hw.refcounts page.val).val - 1) ∧
        ((hw.refcounts page.val).val = 1 →
          (hw'.refcounts page.val).val = 0 ∧
          state'.reserve.count.val + state'.returned_count.val =
            state.reserve.count.val + state.returned_count.val + 1)) ⦄ := by
  unfold release_page_core
  have hrel := hw_release_shared_spec hw page
  step as ⟨freed, hw1, hlinks, hman_eq, hzero_eq, hother, hskip, hmanaged⟩
  split
  · rename_i hfreed
    have hnz : page ≠ hw.zero_page := by
      intro h; have := (hskip (Or.inl h)).1; rw [hfreed] at this; cases this
    have hman : hw.managed page.val = true := by
      cases hm : hw.managed page.val
      · have := (hskip (Or.inr hm)).1; rw [hfreed] at this; cases this
      · rfl
    obtain ⟨h255, h0, hdec, h1⟩ := hmanaged hnz hman
    have hc1 : (hw.refcounts page.val).val = 1 := by
      by_contra hne1
      by_cases hc255 : (hw.refcounts page.val).val = 4294967295
      · have := (h255 hc255).1; rw [hfreed] at this; cases this
      · by_cases hc0 : (hw.refcounts page.val).val = 0
        · have := (h0 hc0).1; rw [hfreed] at this; cases this
        · have hlt : (hw.refcounts page.val).val < 4294967295 := by
            have := (hw.refcounts page.val).hBounds; simp at this; omega
          have := (hdec (by omega) hlt).1; rw [hfreed] at this; cases this
    have hrc0 := (h1 hc1).2
    unfold ReserveCore.len
    have hmax := usize_max_bounds.1
    have hcast := u64_cast_usize_val state.reserve.count (by omega)
    simp only [Std.bind_ok]
    split
    · rename_i hlt
      have hlt_val : state.reserve.count.val < 64 := by have := supply_capacity_val; scalar_tac
      have hpush := reserve_push_spec state.reserve page hlt_val
      step as ⟨rc', hrc', _, _⟩
      refine ⟨by omega, by rw [hlinks]; exact hfl, hother, ?_, ?_⟩
      · intro h; rcases h with rfl | h <;> [exact absurd rfl hnz; simp [hman] at h]
      · intro _ _
        exact ⟨by omega, by omega, by omega, fun _ => ⟨hrc0, by omega⟩⟩
    · rename_i hge
      have hrc64 : state.reserve.count.val = 64 := by have := supply_capacity_val; scalar_tac
      obtain ⟨hp_nz, hp_not_in⟩ := hfree_nz hnz hman hc1
      simp only [SupplyHwModel.ops, Std.bind_ok]
      step as ⟨ret', hret'⟩
      refine ⟨hrc, ?_, hother, ?_, ?_⟩
      · rw [hret']
        refine ⟨hp_nz, ?_⟩
        simp only [↓reduceIte]
        rw [hlinks]
        exact freelist_frame_update_of_not_mem hfl hp_not_in
      · intro h; rcases h with rfl | h <;> [exact absurd rfl hnz; simp [hman] at h]
      · intro _ _
        exact ⟨by omega, by omega, by omega, fun _ => ⟨hrc0, by omega⟩⟩
  · rename_i hnot_freed
    have hff : freed = false := by cases freed <;> simp_all
    simp only [WP.spec_ok]
    refine ⟨hrc, by rw [hlinks]; exact hfl, hother, fun h => ⟨trivial, (hskip h).2⟩, ?_⟩
    intro hnz hman
    obtain ⟨h255, h0, hdec, h1⟩ := hmanaged hnz hman
    refine ⟨fun hc => ⟨trivial, (h255 hc).2⟩, fun hc => ⟨trivial, (h0 hc).2⟩,
            fun hge hlt => ⟨trivial, (hdec hge hlt).2⟩,
            fun hc1 => by have := (h1 hc1).1; rw [hff] at this; cases this⟩

end ArchAbi.PageSupply
