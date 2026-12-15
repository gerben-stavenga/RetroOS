/-
  RetroOS Real Rust Mapping Layer Proofs (Aeneas -> Lean 4)
  =========================================================

  Directly verifies the Aeneas-translated real Rust code in `arch-abi/src/mapping.rs`
  (extracted into `ArchAbi.MappingCore`):
    1. `mapping.UserPage.new` ↔ `ArchAbi.Spec.validUserPage` (exact biconditional)
       and `mapping.UserPage.offset` (exact arithmetic + 3 GiB boundary guard +
       range-prefix monotonicity).
    2. `mapping.precheck_range`: read-only, zero-mutation range validation for
       `AlreadyMapped` (vacancy) and `InvalidAddress` (mappedness).
    3. `mapping.edit_range`: empty/invalid-range handling, atomic pre-check
       (`completed = 0`, zero mutations on failure), and exact functional specs
       for `ReserveZero`, `CommitZero`, `Discard`, and `MakePrivate`.
    4. `mapping.rearrange`: `NeedPages` retry safety (including persistent COW source preparation), `memmove`-safe overlapping alias (`swap = false`),
       and balanced-refcount disjoint swap (`swap = true`).
-/

import Aeneas
import ArchAbi.MappingCore
import ArchAbi.Spec

open Aeneas Aeneas.Std Result ControlFlow
open mapping_core

namespace ArchAbi.MappingProofs

-- ============================================================================
-- 0. Small Scalar Helpers
-- ============================================================================

private theorem usize_max_le_u64_max :
    UScalar.max .Usize ≤ UScalar.max .U64 := by
  simp only [UScalar.max, UScalarTy.numBits]
  rcases System.Platform.numBits_eq with h | h <;> simp [h]

private theorem usize_cast_u64_val (x : Std.Usize) :
    (UScalar.cast .U64 x).val = x.val := by
  simp only [UScalar.cast_val_eq]
  have hle := usize_max_le_u64_max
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

private theorem u64_and_4095_val (a : Std.U64) :
    (a &&& 4095#u64).val = a.val % 4096 := by
  have hbv : (a &&& 4095#u64).bv = a.bv &&& (4095#64) := rfl
  simp only [UScalar.val, hbv]
  rw [BitVec.toNat_and]
  have h1 : (4095#64).toNat = 2 ^ 12 - 1 := by decide
  rw [h1, Nat.and_two_pow_sub_one_eq_mod]

private theorem u64_and_4095_eq_zero_iff (a : Std.U64) :
    (a &&& 4095#u64 = 0#u64) ↔ (a.bv &&& 0xFFF#64 = 0#64) := by
  constructor
  · intro h; exact congrArg UScalar.bv h
  · intro h; cases a with | mk bv => exact congrArg UScalar.mk h

private theorem pow2_39_eq : (2 : Nat) ^ 39 = 549755813888 := by norm_num
private theorem pow2_47_eq : (2 : Nat) ^ 47 = 140737488355328 := by norm_num
private theorem pow2_64_eq : (2 : Nat) ^ 64 = 18446744073709551616 := by norm_num

private theorem validUserPage_iff_val (a : Std.U64) :
    ArchAbi.Spec.validUserPage a.bv ↔
      a.val % 4096 = 0 ∧
      (a.val < 3221225472 ∨ (549755813888 ≤ a.val ∧ a.val < 140737488355328)) := by
  unfold ArchAbi.Spec.validUserPage
  have h1 : (a.bv &&& 0xFFF#64 = 0#64) ↔ a.val % 4096 = 0 := by
    rw [← u64_and_4095_eq_zero_iff]
    constructor
    · intro h
      have hv := congrArg UScalar.val h
      rw [u64_and_4095_val] at hv
      exact hv
    · intro h
      apply uscalar_eq_of_val
      rw [u64_and_4095_val]
      exact h
  rw [h1, pow2_39_eq, pow2_47_eq]
  rfl

-- ============================================================================
-- 1. UserPage.new & UserPage.offset (Real Rust -> ArchAbi.Spec.validUserPage)
-- ============================================================================

/-- Exact biconditional specification of the real Rust `mapping::UserPage::new`:
    returns `Ok addr` iff `ArchAbi.Spec.validUserPage addr.bv`, and
    `Err InvalidAddress` otherwise. -/
theorem userPage_new_spec (address : Std.U64) :
    mapping.UserPage.new address ⦃ r =>
      (r = core.result.Result.Ok address ↔ ArchAbi.Spec.validUserPage address.bv) ∧
      (r = core.result.Result.Err mapping.MappingError.InvalidAddress ↔
        ¬ ArchAbi.Spec.validUserPage address.bv) ⦄ := by
  unfold mapping.UserPage.new
  simp only [lift, Std.bind_ok, validUserPage_iff_val]
  by_cases halign : (address &&& 4095#u64) != 0#u64
  · simp only [halign, ↓reduceIte, WP.spec_ok]
    have hne : (address &&& 4095#u64).val ≠ 0 := by
      intro h0
      have heq : address &&& 4095#u64 = 0#u64 := uscalar_eq_of_val h0
      simp [heq] at halign
    rw [u64_and_4095_val] at hne
    constructor <;> simp [hne]
  · simp only [halign, Bool.false_eq_true, ↓reduceIte]
    have hmod : address.val % 4096 = 0 := by
      have heq : address &&& 4095#u64 = 0#u64 := by
        by_contra hne
        have : ((address &&& 4095#u64) != 0#u64) = true := bne_iff_ne.mpr hne
        exact halign this
      have hv := congrArg UScalar.val heq
      rw [u64_and_4095_val] at hv
      exact hv
    by_cases hlow : address < 3221225472#u64
    · simp only [hlow, ↓reduceIte, WP.spec_ok]
      have hv : address.val < 3221225472 := by scalar_tac
      constructor <;> simp [hmod, hv]
    · simp only [hlow, ↓reduceIte]
      have hge_low : ¬ (address.val < 3221225472) := by scalar_tac
      by_cases hhi_lo : address ≥ 549755813888#u64
      · simp only [hhi_lo, ↓reduceIte]
        have hv_lo : 549755813888 ≤ address.val := by scalar_tac
        by_cases hhi_hi : address < 140737488355328#u64
        · simp only [hhi_hi, ↓reduceIte, WP.spec_ok]
          have hv_hi : address.val < 140737488355328 := by scalar_tac
          constructor <;> simp [hmod, hv_lo, hv_hi]
        · simp only [hhi_hi, ↓reduceIte, WP.spec_ok]
          have hv_hi : ¬ (address.val < 140737488355328) := by scalar_tac
          constructor <;> simp [hmod, hge_low, hv_hi]
      · simp only [hhi_lo, ↓reduceIte, WP.spec_ok]
        have hv_lo : ¬ (549755813888 ≤ address.val) := by scalar_tac
        constructor <;> simp [hmod, hge_low, hv_lo]

/-- Predicate characterizing when `UserPage::offset self pages` is valid in pure arithmetic. -/
def validUserOffset (start : mapping.UserPage) (pages : Nat) : Prop :=
  start.val + pages * 4096 < 18446744073709551616 ∧
  (start.val + pages * 4096) % 4096 = 0 ∧
  ((start.val < 3221225472 ∧ start.val + pages * 4096 < 3221225472) ∨
   (¬ (start.val < 3221225472) ∧
    549755813888 ≤ start.val + pages * 4096 ∧
    start.val + pages * 4096 < 140737488355328))

private theorem u64_max_val : U64.max = 18446744073709551615 := by
  simp only [U64.max, U64.numBits]; norm_num

/-- Exact specification of the real Rust `mapping::UserPage::offset`. -/
theorem userPage_offset_spec (self : mapping.UserPage) (pages : Std.Usize) :
    mapping.UserPage.offset self pages ⦃ r =>
      (∀ p, r = core.result.Result.Ok p →
        p.val = self.val + pages.val * 4096 ∧
        ArchAbi.Spec.validUserPage p.bv ∧
        validUserOffset self pages.val) ∧
      (validUserOffset self pages.val →
        ∃ p, r = core.result.Result.Ok p ∧ p.val = self.val + pages.val * 4096) ∧
      (¬ validUserOffset self pages.val →
        r = core.result.Result.Err mapping.MappingError.InvalidAddress) ⦄ := by
  unfold mapping.UserPage.offset
  simp only [lift, Std.bind_ok, core.option.Option.ok_or,
    core.result.Result.Insts.CoreOpsTry.branch,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
  have hcast := usize_cast_u64_val pages
  have hmul_spec := U64.checked_mul_bv_spec (UScalar.cast .U64 pages) 4096#u64
  cases hmul : U64.checked_mul (UScalar.cast .U64 pages) 4096#u64 with
  | none =>
    rw [hmul] at hmul_spec
    simp [WP.spec_ok]
    have hov : pages.val * 4096 ≥ 18446744073709551616 := by
      rw [u64_max_val, hcast] at hmul_spec
      change 18446744073709551615 < pages.val * 4096 at hmul_spec
      omega
    intro hv
    unfold validUserOffset at hv
    omega
  | some delta =>
    rw [hmul] at hmul_spec
    have hdelta : delta.val = pages.val * 4096 := by
      have h1 := hmul_spec.2.1
      rw [hcast] at h1
      exact h1
    simp only [Std.bind_ok]
    have hadd_spec := U64.checked_add_bv_spec self delta
    cases hadd : U64.checked_add self delta with
    | none =>
      rw [hadd] at hadd_spec
      simp [WP.spec_ok]
      have hov : self.val + pages.val * 4096 ≥ 18446744073709551616 := by
        rw [u64_max_val, hdelta] at hadd_spec
        omega
      intro hv
      unfold validUserOffset at hv
      omega
    | some val1 =>
      rw [hadd] at hadd_spec
      have hval1 : val1.val = self.val + pages.val * 4096 := by
        have h1 := hadd_spec.2.1
        rw [hdelta] at h1
        exact h1
      have hval1_lt : val1.val < 18446744073709551616 := by
        have hb := val1.hBounds
        simp only [UScalarTy.numBits] at hb
        norm_num at hb
        exact hb
      simp only [Std.bind_ok]
      by_cases hlow : self < 3221225472#u64
      · simp only [hlow, ↓reduceIte]
        have hself_low : self.val < 3221225472 := by scalar_tac
        by_cases hcross : val1 ≥ 3221225472#u64
        · simp only [hcross, ↓reduceIte, WP.spec_ok]
          have hval1_ge : val1.val ≥ 3221225472 := by scalar_tac
          refine ⟨(by intro p hp; cases hp), ?_, fun _ => trivial⟩
          intro hv
          unfold validUserOffset at hv
          omega
        · simp only [hcross, ↓reduceIte]
          have hval1_low : val1.val < 3221225472 := by scalar_tac
          have hnew := userPage_new_spec val1
          step as ⟨r, hok_iff, herr_iff⟩
          have hvp_iff := validUserPage_iff_val val1
          refine ⟨?_, ?_, ?_⟩
          · intro p hp
            have hv_p : ArchAbi.Spec.validUserPage val1.bv := by
              by_contra hnot
              have herr := herr_iff.mpr hnot
              rw [herr] at hp; cases hp
            have hr_ok := hok_iff.mpr hv_p
            rw [hr_ok] at hp; injection hp with hp'; subst hp'
            have hmod := (hvp_iff.mp hv_p).1
            refine ⟨hval1, hv_p, ?_⟩
            unfold validUserOffset
            exact ⟨by omega, by omega, Or.inl ⟨hself_low, by omega⟩⟩
          · intro hv
            unfold validUserOffset at hv
            have hvp : ArchAbi.Spec.validUserPage val1.bv :=
              hvp_iff.mpr ⟨by omega, Or.inl hval1_low⟩
            exact ⟨val1, hok_iff.mpr hvp, hval1⟩
          · intro hnot
            apply herr_iff.mpr
            intro hvp
            apply hnot
            have hmod := (hvp_iff.mp hvp).1
            unfold validUserOffset
            exact ⟨by omega, by omega, Or.inl ⟨hself_low, by omega⟩⟩
      · simp only [hlow, ↓reduceIte]
        have hself_ge : ¬ (self.val < 3221225472) := by scalar_tac
        have hnew := userPage_new_spec val1
        step as ⟨r, hok_iff, herr_iff⟩
        have hvp_iff := validUserPage_iff_val val1
        refine ⟨?_, ?_, ?_⟩
        · intro p hp
          have hv_p : ArchAbi.Spec.validUserPage val1.bv := by
            by_contra hnot
            have herr := herr_iff.mpr hnot
            rw [herr] at hp; cases hp
          have hr_ok := hok_iff.mpr hv_p
          rw [hr_ok] at hp; injection hp with hp'; subst hp'
          have ⟨hmod, hwin⟩ := hvp_iff.mp hv_p
          have hhi : 549755813888 ≤ val1.val ∧ val1.val < 140737488355328 := by
            rcases hwin with h1 | h2
            · omega
            · exact h2
          refine ⟨hval1, hv_p, ?_⟩
          unfold validUserOffset
          exact ⟨by omega, by omega, Or.inr ⟨hself_ge, by omega, by omega⟩⟩
        · intro hv
          unfold validUserOffset at hv
          rcases hv.2.2 with ⟨h1, _⟩ | ⟨_, h2, h3⟩
          · exact absurd h1 hself_ge
          · have hvp : ArchAbi.Spec.validUserPage val1.bv :=
              hvp_iff.mpr ⟨by omega, Or.inr ⟨by omega, by omega⟩⟩
            exact ⟨val1, hok_iff.mpr hvp, hval1⟩
        · intro hnot
          apply herr_iff.mpr
          intro hvp
          apply hnot
          have ⟨hmod, hwin⟩ := hvp_iff.mp hvp
          have hhi : 549755813888 ≤ val1.val ∧ val1.val < 140737488355328 := by
            rcases hwin with h1 | h2
            · omega
            · exact h2
          unfold validUserOffset
          exact ⟨by omega, by omega, Or.inr ⟨hself_ge, by omega, by omega⟩⟩

/-- Range-prefix monotonicity: if `start` is a valid `UserPage` and `offset start last`
    is valid, then every `k ≤ last` is also a valid offset from `start`. -/
theorem validUserOffset_mono {start : mapping.UserPage} {k last : Nat}
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hlast : validUserOffset start last)
    (hle : k ≤ last) :
    validUserOffset start k := by
  have ⟨hmod_s, hwin_s⟩ := (validUserPage_iff_val start).mp hstart
  unfold validUserOffset at hlast ⊢
  have hmul_le : k * 4096 ≤ last * 4096 := Nat.mul_le_mul_right 4096 hle
  have hmod_k : (start.val + k * 4096) % 4096 = 0 := by
    rw [Nat.add_mul_mod_self_right, hmod_s]
  refine ⟨Nat.lt_of_le_of_lt (Nat.add_le_add_left hmul_le start.val) hlast.1, hmod_k, ?_⟩
  rcases hlast.2.2 with ⟨hlow_s, hlow_l⟩ | ⟨hge_s, _, hhi_hi⟩
  · exact Or.inl ⟨hlow_s, Nat.lt_of_le_of_lt (Nat.add_le_add_left hmul_le start.val) hlow_l⟩
  · rcases hwin_s with hlow_s | ⟨hs_lo, _⟩
    · exact absurd hlow_s hge_s
    · exact Or.inr ⟨hge_s, Nat.le_trans hs_lo (Nat.le_add_right _ _),
        Nat.lt_of_le_of_lt (Nat.add_le_add_left hmul_le start.val) hhi_hi⟩

-- ============================================================================
-- 2. EditModel & precheck_range (Real Rust mapping::precheck_range)
-- ============================================================================

/-- Pure predicate matching `mapping::mapped(entry).is_some()`. -/
def isMapped : page_entry.PageEntry → Bool
  | .Absent | .Intercepted => false
  | .NoAccess _ | .ReadOnly _ | .Writable _ | .CopyOnWrite _ => true

/-- Pure predicate matching `entry == PageEntry::Absent`. -/
def isAbsent : page_entry.PageEntry → Bool
  | .Absent => true
  | _       => false

private theorem pageEntry_eq_absent_spec (e : page_entry.PageEntry) :
    page_entry.PageEntry.Insts.CoreCmpPartialEqPageEntry.eq e page_entry.PageEntry.Absent =
      ok (isAbsent e) := by
  cases e <;>
    simp [page_entry.PageEntry.Insts.CoreCmpPartialEqPageEntry.eq, isAbsent,
      page_entry.PageEntry.read_discriminant]

def isAlreadyMapped : mapping.MappingError → Bool
  | .AlreadyMapped => true
  | _              => false

private theorem mappingError_eq_alreadyMapped_spec (e : mapping.MappingError) :
    mapping.MappingError.Insts.CoreCmpPartialEqMappingError.eq e
      mapping.MappingError.AlreadyMapped =
      ok (isAlreadyMapped e) := by
  cases e <;>
    simp [mapping.MappingError.Insts.CoreCmpPartialEqMappingError.eq,
      mapping.MappingError.read_discriminant, isAlreadyMapped]

private theorem mapped_is_some_spec (e : page_entry.PageEntry) :
    (do let o ← mapping.mapped e; ok o.isSome) = ok (isMapped e) := by
  cases e <;> simp [mapping.mapped, isMapped]

/-- Page predicate checked by `precheck_range` for a given `error` tag. -/
def precheckOk (error : mapping.MappingError) (e : page_entry.PageEntry) : Bool :=
  match error with
  | .AlreadyMapped => isAbsent e
  | _              => isMapped e

private theorem precheck_branch_eq (error : mapping.MappingError) (e : page_entry.PageEntry) :
    (if isAlreadyMapped error = true
     then ok (isAbsent e)
     else (do let o ← mapping.mapped e; ok o.isSome)) =
    ok (precheckOk error e) := by
  cases error <;> simp [isAlreadyMapped, precheckOk, mapped_is_some_spec]

/-- Abstract page-table + frame-allocator backend implementing the real Rust
    `mapping::EditMappings` trait. -/
structure EditModel where
  entries    : Nat → page_entry.PageEntry
  nextFrame  : Nat
  refBalance : Int

/-- Pure range fill on `entries`: updates every 4 KiB-aligned page in
    `[base, base + len * 4096)` to `entry`, leaving all other pages unchanged. -/
def fillRange (entries : Nat → page_entry.PageEntry)
    (base len : Nat) (entry : page_entry.PageEntry) : Nat → page_entry.PageEntry :=
  fun va =>
    if base ≤ va ∧ va < base + len * 4096 ∧ (va - base) % 4096 = 0 then entry
    else entries va

private def oneUsize : Std.Usize := 1#usize
private theorem oneUsize_val : oneUsize.val = 1 := by unfold oneUsize; decide

/-- Deterministic `EditMappings` instance parameterized by a fresh-frame generator. -/
def EditModel.ops (freshFrame : Nat → page_entry.PhysicalFrame) :
    mapping.EditMappings EditModel := {
  read_run := fun m p _max_len =>
    ok (core.result.Result.Ok (m.entries p.val, oneUsize), m)
  fill := fun m p len entry =>
    ok (core.result.Result.Ok (),
      { m with entries := fillRange m.entries p.val len.val entry })
  copy := fun m _src =>
    let f := freshFrame m.nextFrame
    ok (core.result.Result.Ok f,
      { m with nextFrame := m.nextFrame + 1, refBalance := m.refBalance + 1 })
  release := fun m _f =>
    ok { m with refBalance := m.refBalance - 1 }
}

/-- Loop invariant proof for `mapping.precheck_range_loop`:
    never mutates `m`, and returns `Ok first_run` iff every remaining page in
    `[offset, count)` satisfies `precheckOk error`, else returns
    `Err { completed := 0, error }`. -/
private theorem precheck_range_loop_spec
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m : EditModel) (start : mapping.UserPage) (count : Std.Usize)
    (error : mapping.MappingError)
    (first_run0 : Option (page_entry.PageEntry × Std.Usize))
    (offset0 : Std.Usize)
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → validUserOffset start (count.val - 1))
    (hoff0 : offset0.val ≤ count.val)
    (hprev : ∀ k, k < offset0.val → precheckOk error (m.entries (start.val + k * 4096)) = true)
    (hfirst0 : offset0.val > 0 →
      first_run0 = some (m.entries start.val, 1#usize)) :
    mapping.precheck_range_loop (EditModel.ops freshFrame) m start count error first_run0 offset0 ⦃ res =>
      res.2 = m ∧
      ((∀ k, k < count.val → precheckOk error (m.entries (start.val + k * 4096)) = true) →
        res.1 = core.result.Result.Ok
          (if count.val = 0 then first_run0 else some (m.entries start.val, 1#usize))) ∧
      ((∃ k, k < count.val ∧ precheckOk error (m.entries (start.val + k * 4096)) = false) →
        res.1 = core.result.Result.Err { completed := 0#usize, error }) ⦄ := by
  unfold mapping.precheck_range_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, _, off) : EditModel × Option (page_entry.PageEntry × Std.Usize) × Std.Usize) =>
      count.val - off.val)
    (inv := fun ((m1, fr1, off1) : EditModel × Option (page_entry.PageEntry × Std.Usize) × Std.Usize) =>
      m1 = m ∧
      off1.val ≤ count.val ∧
      (∀ k, k < off1.val → precheckOk error (m.entries (start.val + k * 4096)) = true) ∧
      (off1.val = 0 → fr1 = first_run0) ∧
      (off1.val > 0 → fr1 = some (m.entries start.val, 1#usize)))
  · rintro ⟨m1, fr1, off1⟩ ⟨rfl, hoff1, hprev1, hfr0, hfrpos⟩
    unfold mapping.precheck_range_loop.body
    dsimp only
    by_cases hlt : off1 < count
    · simp only [hlt, ↓reduceIte]
      have hoff_lt : off1.val < count.val := by scalar_tac
      have hvo : validUserOffset start off1.val :=
        validUserOffset_mono hstart (hcount (by omega)) (by omega)
      have hoff_spec := userPage_offset_spec start off1
      step as ⟨r_off, _, hok_off, _⟩
      obtain ⟨p, rfl, hp_val⟩ := hok_off hvo
      step as ⟨diff, hdiff⟩
      have hread : (EditModel.ops freshFrame).read_run m1 p diff ⦃ r =>
          r = (core.result.Result.Ok (m1.entries p.val, oneUsize), m1) ⦄ := by
        simp [EditModel.ops, WP.spec_ok]
      step as ⟨r1, ops1, hr1, hops1⟩
      rw [hr1, hops1]
      have hmeq : mapping.MappingError.Insts.CoreCmpPartialEqMappingError.eq error
          mapping.MappingError.AlreadyMapped ⦃ b => b = isAlreadyMapped error ⦄ := by
        rw [mappingError_eq_alreadyMapped_spec]; exact (WP.spec_ok _).mpr rfl
      step as ⟨b_err, hb_err⟩
      subst hb_err
      have hval : (if isAlreadyMapped error = true
          then page_entry.PageEntry.Insts.CoreCmpPartialEqPageEntry.eq (m1.entries p.val) page_entry.PageEntry.Absent
          else (do let o ← mapping.mapped (m1.entries p.val); ok o.isSome)) ⦃ v =>
            v = precheckOk error (m1.entries p.val) ⦄ := by
        rw [pageEntry_eq_absent_spec, precheck_branch_eq]; exact (WP.spec_ok _).mpr rfl
      step as ⟨valid, hvalid⟩
      subst hvalid
      split
      · rename_i hok
        have h1 : oneUsize.val = 1 := oneUsize_val
        by_cases hz : off1 = 0#usize
        · subst hz
          simp only [↓reduceIte, Std.bind_ok]
          step as ⟨off2, hoff2⟩
          have h0 : (0#usize).val = 0 := by scalar_tac
          have hoff2_val : off2.val = 1 := by rw [h1] at hoff2; simpa using hoff2
          have hp0 : p.val = start.val := by rw [h0] at hp_val; simpa using hp_val
          have hprev2 : ∀ k, k < off2.val →
              precheckOk error (m1.entries (start.val + k * 4096)) = true := by
            intro k hk
            have hk0 : k = 0 := by omega
            subst hk0; simp only [Nat.zero_mul, Nat.add_zero, ← hp0]; exact hok
          refine ⟨by omega, hprev2, by intro h; omega, fun _ => by rw [hp0]; rfl, by omega⟩
        · simp only [hz, ↓reduceIte, Std.bind_ok]
          step as ⟨off2, hoff2⟩
          have hoff2_val : off2.val = off1.val + 1 := by omega
          have hoff1_pos : off1.val > 0 := by
            by_contra h0
            have : off1.val = 0 := by omega
            exact hz (uscalar_eq_of_val this)
          have hprev2 : ∀ k, k < off2.val →
              precheckOk error (m1.entries (start.val + k * 4096)) = true := by
            intro k hk
            by_cases hkeq : k = off1.val
            · subst hkeq; rw [← hp_val]; exact hok
            · exact hprev1 k (by omega)
          refine ⟨by omega, hprev2, by intro h; omega, fun _ => hfrpos hoff1_pos, by omega⟩
      · rename_i hok
        simp only [WP.spec_ok]
        have hfalse : precheckOk error (m1.entries (start.val + off1.val * 4096)) = false := by
          rw [← hp_val]; cases h : precheckOk error (m1.entries p.val) <;> simp_all
        refine ⟨trivial, ?_, fun _ _ _ => trivial⟩
        intro hall
        have := hall off1.val hoff_lt
        rw [hfalse] at this; cases this
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have heq_cnt : off1.val = count.val := by scalar_tac
      refine ⟨trivial, ?_, ?_⟩
      · intro _
        by_cases hc0 : count.val = 0
        · simp only [hc0, ↓reduceIte]
          rw [hfr0 (by omega)]
        · simp only [hc0, ↓reduceIte]
          rw [hfrpos (by omega)]
      · rintro ⟨k, hk, hkf⟩
        have hkt := hprev1 k (by omega)
        rw [hkt] at hkf; cases hkf
  · exact ⟨rfl, hoff0, hprev, fun _ => rfl, hfirst0⟩

/-- Exact specification of the real Rust `mapping::precheck_range`:
    never mutates `ops`, returns `Ok` iff every page in `[start, start + count)`
    satisfies `precheckOk error`, and returns `Err { completed := 0, error }` otherwise. -/
theorem precheck_range_spec
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m : EditModel) (start : mapping.UserPage) (count : Std.Usize)
    (error : mapping.MappingError)
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → validUserOffset start (count.val - 1)) :
    mapping.precheck_range (EditModel.ops freshFrame) m start count error ⦃ res =>
      res.2 = m ∧
      ((∀ k, k < count.val → precheckOk error (m.entries (start.val + k * 4096)) = true) →
        res.1 = core.result.Result.Ok
          (if count.val = 0 then none else some (m.entries start.val, 1#usize))) ∧
      ((∃ k, k < count.val ∧ precheckOk error (m.entries (start.val + k * 4096)) = false) →
        res.1 = core.result.Result.Err { completed := 0#usize, error }) ⦄ := by
  unfold mapping.precheck_range
  exact precheck_range_loop_spec freshFrame m start count error none 0#usize
    hstart hcount (by simp) (by intro k hk; simp at hk) (by intro h; simp at h)

-- ============================================================================
-- 3. edit_range (Real Rust mapping::edit_range & mapping::edit_loop)
-- ============================================================================

/-- Pure page-range membership predicate: `va` is the `k`-th 4 KiB page from `base`
    for some `k < len`. -/
def inPageRange (base len va : Nat) : Prop :=
  base ≤ va ∧ va < base + len * 4096 ∧ (va - base) % 4096 = 0

private theorem inPageRange_iff (base len va : Nat) :
    inPageRange base len va ↔ ∃ k, k < len ∧ va = base + k * 4096 := by
  unfold inPageRange
  constructor
  · rintro ⟨hle, hlt, hmod⟩
    refine ⟨(va - base) / 4096, ?_, ?_⟩
    · omega
    · omega
  · rintro ⟨k, hk, rfl⟩
    refine ⟨Nat.le_add_right _ _, ?_, ?_⟩
    · have : k * 4096 < len * 4096 := Nat.mul_lt_mul_of_pos_right hk (by decide)
      omega
    · rw [Nat.add_sub_cancel_left, Nat.mul_mod_left]

private theorem fillRange_in (entries : Nat → page_entry.PageEntry)
    (base len : Nat) (entry : page_entry.PageEntry) {va : Nat}
    (h : inPageRange base len va) :
    fillRange entries base len entry va = entry := by
  unfold fillRange
  exact ite_eq_left_iff.mpr (fun hn => absurd h hn)

private theorem fillRange_out (entries : Nat → page_entry.PageEntry)
    (base len : Nat) (entry : page_entry.PageEntry) {va : Nat}
    (h : ¬ inPageRange base len va) :
    fillRange entries base len entry va = entries va := by
  unfold fillRange
  exact ite_eq_right_iff.mpr (fun hp => absurd hp h)

private theorem fillRange_one_eq (entries : Nat → page_entry.PageEntry)
    (base : Nat) (entry : page_entry.PageEntry) (va : Nat) :
    fillRange entries base 1 entry va = if va = base then entry else entries va := by
  unfold fillRange
  by_cases h : va = base
  · subst h; simp
  · have hnot : ¬ (base ≤ va ∧ va < base + 1 * 4096 ∧ (va - base) % 4096 = 0) := by omega
    simp [h, hnot]

/-- Pure target entry for `Edit::ReserveZero`. -/
def reserveZeroEntry (access : mapping.Protection) (executable : Bool)
    (zero : page_entry.PhysicalFrame) : page_entry.PageEntry :=
  let attrs : page_entry.Attributes := if executable then 1#u8 else 0#u8
  let m : page_entry.Mapping := { backing := .Borrowed zero, attributes := attrs }
  match access with
  | .None      => .NoAccess m
  | .ReadOnly  => .ReadOnly m
  | .ReadWrite => .CopyOnWrite m

/-- Pure target entry for `Edit::Discard` on a mapped entry. -/
def discardEntry (zero : page_entry.PhysicalFrame) (e : page_entry.PageEntry) :
    page_entry.PageEntry :=
  match e with
  | .NoAccess m    => .NoAccess { m with backing := .Borrowed zero }
  | .ReadOnly m    => .ReadOnly { m with backing := .Borrowed zero }
  | .Writable m    => .CopyOnWrite { m with backing := .Borrowed zero }
  | .CopyOnWrite m => .CopyOnWrite { m with backing := .Borrowed zero }
  | other          => other

/-- Pure target entry for `Edit::MakePrivate` on a mapped entry with fresh frame `f`. -/
def makePrivateEntry (f : page_entry.PhysicalFrame) (e : page_entry.PageEntry) :
    page_entry.PageEntry :=
  match e with
  | .NoAccess m | .ReadOnly m | .Writable m | .CopyOnWrite m =>
      .Writable { m with backing := .Owned f }
  | other => other

/-- Expected precheck error tag for an `Edit` operation, matching `mapping::edit_range`. -/
def editPrecheckError : mapping.Edit → Option mapping.MappingError
  | .ReserveZero _ _ true   => some .AlreadyMapped
  | .ReserveZero _ _ false  => none
  | .CommitZero             => none
  | .Protect _ _ .Skip      => none
  | .Protect _ _ .Reject    => some .InvalidAddress
  | .Discard                => some .InvalidAddress
  | .MakePrivate            => some .InvalidAddress

private theorem with_executable_default (executable : Bool) :
    page_entry.Attributes.with_executable core.default.DefaultU8.default executable =
      ok (if executable then 1#u8 else 0#u8) := by
  cases executable <;>
    simp [page_entry.Attributes.with_executable, core.default.DefaultU8.default, lift] <;>
    decide

private theorem edit_eq_commitZero_spec (op : mapping.Edit) :
    mapping.Edit.Insts.CoreCmpPartialEqEdit.eq op mapping.Edit.CommitZero =
      ok (match op with | .CommitZero => true | _ => false) := by
  cases op <;>
    simp [mapping.Edit.Insts.CoreCmpPartialEqEdit.eq, mapping.Edit.read_discriminant]

/-- `edit_range` with `count = 0` immediately succeeds with zero mutations. -/
theorem edit_range_zero_count
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m : EditModel) (start : mapping.UserPage) (op : mapping.Edit)
    (zero : page_entry.PhysicalFrame) :
    mapping.edit_range (EditModel.ops freshFrame) m start 0#usize op zero ⦃ res =>
      res = (core.result.Result.Ok (), m) ⦄ := by
  unfold mapping.edit_range
  simp [WP.spec_ok]

/-- `edit_range` with an invalid range endpoint immediately fails with
    `completed = 0`, `error = InvalidAddress`, and zero mutations. -/
theorem edit_range_invalid_range
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m : EditModel) (start : mapping.UserPage) (count : Std.Usize) (op : mapping.Edit)
    (zero : page_entry.PhysicalFrame)
    (hpos : count.val > 0)
    (hinv : ¬ validUserOffset start (count.val - 1)) :
    mapping.edit_range (EditModel.ops freshFrame) m start count op zero ⦃ res =>
      res = (core.result.Result.Err
        { completed := 0#usize, error := mapping.MappingError.InvalidAddress }, m) ⦄ := by
  unfold mapping.edit_range
  have hne : count ≠ 0#usize := by scalar_tac
  simp only [hne, ↓reduceIte]
  step as ⟨last, hlast⟩
  have hlast_val : last.val = count.val - 1 := by
    have h1 : (1#usize).val = 1 := by scalar_tac
    omega
  have hoff := userPage_offset_spec start last
  step as ⟨r, _, _, herr⟩
  have hr : r = core.result.Result.Err mapping.MappingError.InvalidAddress :=
    herr (by rw [hlast_val]; exact hinv)
  subst hr
  simp [WP.spec_ok]

/-- Strict atomic precheck: whenever `editPrecheckError op = some err` and ANY page
    in `[start, start + count)` fails `precheckOk err`, `edit_range` fails with
    `completed = 0` and ZERO mutations to `m`. -/
theorem edit_range_precheck_atomic
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m : EditModel) (start : mapping.UserPage) (count : Std.Usize) (op : mapping.Edit)
    (zero : page_entry.PhysicalFrame) (err : mapping.MappingError)
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hpos : count.val > 0)
    (hvalid : validUserOffset start (count.val - 1))
    (herr_tag : editPrecheckError op = some err)
    (hbad : ∃ k, k < count.val ∧ precheckOk err (m.entries (start.val + k * 4096)) = false) :
    mapping.edit_range (EditModel.ops freshFrame) m start count op zero ⦃ res =>
      res = (core.result.Result.Err { completed := 0#usize, error := err }, m) ⦄ := by
  unfold mapping.edit_range
  have hne : count ≠ 0#usize := by scalar_tac
  simp only [hne, ↓reduceIte]
  step as ⟨last, hlast⟩
  have hlast_val : last.val = count.val - 1 := by
    have h1 : (1#usize).val = 1 := by scalar_tac
    omega
  have hoff := userPage_offset_spec start last
  step as ⟨r_off, _, hok_off, _⟩
  obtain ⟨p_last, rfl, _⟩ := hok_off (by rw [hlast_val]; exact hvalid)
  have hpre := precheck_range_spec freshFrame m start count err hstart (fun _ => hvalid)
  cases op with
  | ReserveZero acc ex only_vac =>
    cases only_vac with
    | false => simp [editPrecheckError] at herr_tag
    | true =>
      simp only [editPrecheckError, Option.some.injEq] at herr_tag
      subst herr_tag
      simp only [↓reduceIte, Std.bind_ok]
      step as ⟨r_pre, ops1, hops1, _, hpre_err⟩
      subst ops1
      rcases hbad with ⟨k, hk, hkf⟩
      rw [hpre_err k hk hkf]
      simp [core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]
  | CommitZero => simp [editPrecheckError] at herr_tag
  | Protect acc ex miss =>
    cases miss with
    | Skip => simp [editPrecheckError] at herr_tag
    | Reject =>
      simp only [editPrecheckError, Option.some.injEq] at herr_tag
      subst herr_tag
      simp only [Std.bind_ok]
      step as ⟨r_pre, ops1, hops1, _, hpre_err⟩
      subst ops1
      rcases hbad with ⟨k, hk, hkf⟩
      rw [hpre_err k hk hkf]
      simp [core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]
  | Discard =>
    simp only [editPrecheckError, Option.some.injEq] at herr_tag
    subst herr_tag
    simp only [Std.bind_ok]
    step as ⟨r_pre, ops1, hops1, _, hpre_err⟩
    subst ops1
    rcases hbad with ⟨k, hk, hkf⟩
    rw [hpre_err k hk hkf]
    simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]
  | MakePrivate =>
    simp only [editPrecheckError, Option.some.injEq] at herr_tag
    subst herr_tag
    simp only [Std.bind_ok]
    step as ⟨r_pre, ops1, hops1, _, hpre_err⟩
    subst ops1
    rcases hbad with ⟨k, hk, hkf⟩
    rw [hpre_err k hk hkf]
    simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]

/-- Exact functional specification of `edit_range` for `Edit::ReserveZero`. -/
theorem edit_range_reserve_zero_spec
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m : EditModel) (start : mapping.UserPage) (count : Std.Usize)
    (access : mapping.Protection) (executable : Bool) (only_if_vacant : Bool)
    (zero : page_entry.PhysicalFrame)
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → validUserOffset start (count.val - 1))
    (hvac : only_if_vacant = true →
      ∀ k, k < count.val → m.entries (start.val + k * 4096) = page_entry.PageEntry.Absent) :
    mapping.edit_range (EditModel.ops freshFrame) m start count
      (mapping.Edit.ReserveZero access executable only_if_vacant) zero ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      res.2.nextFrame = m.nextFrame ∧
      res.2.refBalance = m.refBalance ∧
      (∀ va, inPageRange start.val count.val va →
        res.2.entries va = reserveZeroEntry access executable zero) ∧
      (∀ va, ¬ inPageRange start.val count.val va →
        res.2.entries va = m.entries va) ⦄ := by
  by_cases h0 : count = 0#usize
  · subst h0
    have hz := edit_range_zero_count freshFrame m start
      (mapping.Edit.ReserveZero access executable only_if_vacant) zero
    step as ⟨res, hres⟩
    subst hres
    have hc0 : (0#usize).val = 0 := by scalar_tac
    refine ⟨rfl, rfl, rfl, ?_, fun _ _ => rfl⟩
    intro va hin
    rw [inPageRange_iff] at hin
    rcases hin with ⟨k, hk, _⟩
    omega
  · have hpos : count.val > 0 := by
      by_contra hle
      have : count.val = 0 := by omega
      exact h0 (uscalar_eq_of_val this)
    unfold mapping.edit_range
    simp only [h0, ↓reduceIte]
    step as ⟨last, hlast⟩
    have hlast_val : last.val = count.val - 1 := by
      have h1 : (1#usize).val = 1 := by scalar_tac
      omega
    have hvalid := hcount hpos
    have hoff := userPage_offset_spec start last
    step as ⟨r_off, _, hok_off, _⟩
    obtain ⟨p_last, rfl, _⟩ := hok_off (by rw [hlast_val]; exact hvalid)
    cases only_if_vacant with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok,
        page_entry.Attributes.Insts.CoreDefaultDefault.default, with_executable_default]
      cases access <;>
        (simp only [Std.bind_ok, EditModel.ops, WP.spec_ok, reserveZeroEntry];
         exact ⟨trivial, trivial, trivial,
           fun _ hva => fillRange_in _ _ _ _ hva,
           fun _ hva => fillRange_out _ _ _ _ hva⟩)
    | true =>
      simp only [↓reduceIte, Std.bind_ok]
      have hpre := precheck_range_spec freshFrame m start count
        mapping.MappingError.AlreadyMapped hstart hcount
      step as ⟨r_pre, ops1, hops1, hpre_ok, _⟩
      subst ops1
      have hall : ∀ k, k < count.val →
          precheckOk mapping.MappingError.AlreadyMapped (m.entries (start.val + k * 4096)) = true := by
        intro k hk
        rw [hvac rfl k hk]
        rfl
      rw [hpre_ok hall]
      simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok,
        page_entry.Attributes.Insts.CoreDefaultDefault.default, with_executable_default]
      cases access <;>
        (simp only [Std.bind_ok, EditModel.ops, WP.spec_ok, reserveZeroEntry];
         exact ⟨trivial, trivial, trivial,
           fun _ hva => fillRange_in _ _ _ _ hva,
           fun _ hva => fillRange_out _ _ _ _ hva⟩)

/-- Loop specification for `edit_loop` on `Edit::CommitZero`:
    allocates one fresh frame per page, installs `Writable (Owned f) EXECUTABLE`,
    releases the temporary ref (net `refBalance` change = 0), and leaves all pages
    outside `[start, start + count)` untouched. -/
private theorem edit_loop_commit_zero_spec
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m0 : EditModel) (start : mapping.UserPage) (count : Std.Usize)
    (zero : page_entry.PhysicalFrame)
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → validUserOffset start (count.val - 1)) :
    mapping.edit_loop (EditModel.ops freshFrame) m0 start count
      mapping.Edit.CommitZero zero none ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      res.2.nextFrame = m0.nextFrame + count.val ∧
      res.2.refBalance = m0.refBalance ∧
      (∀ k, k < count.val →
        res.2.entries (start.val + k * 4096) =
          page_entry.PageEntry.Writable
            { backing := page_entry.Backing.Owned (freshFrame (m0.nextFrame + k)),
              attributes := page_entry.Attributes.EXECUTABLE }) ∧
      (∀ va, ¬ inPageRange start.val count.val va →
        res.2.entries va = m0.entries va) ⦄ := by
  unfold mapping.edit_loop mapping.edit_loop_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, _, comp) : EditModel × Option (page_entry.PageEntry × Std.Usize) × Std.Usize) =>
      count.val - comp.val)
    (inv := fun ((m1, _, comp) : EditModel × Option (page_entry.PageEntry × Std.Usize) × Std.Usize) =>
      comp.val ≤ count.val ∧
      m1.nextFrame = m0.nextFrame + comp.val ∧
      m1.refBalance = m0.refBalance ∧
      (∀ k, k < comp.val →
        m1.entries (start.val + k * 4096) =
          page_entry.PageEntry.Writable
            { backing := page_entry.Backing.Owned (freshFrame (m0.nextFrame + k)),
              attributes := page_entry.Attributes.EXECUTABLE }) ∧
      (∀ va, ¬ inPageRange start.val comp.val va → m1.entries va = m0.entries va))
  · rintro ⟨m1, fr1, comp⟩ ⟨hcomp, hnf, hrb, hdone, hout⟩
    unfold mapping.edit_loop_loop.body
    dsimp only
    by_cases hlt : comp < count
    · simp only [hlt, ↓reduceIte]
      have hcomp_lt : comp.val < count.val := by scalar_tac
      have hvo : validUserOffset start comp.val :=
        validUserOffset_mono hstart (hcount (by omega)) (by omega)
      have hoff := userPage_offset_spec start comp
      step as ⟨r_off, _, hok_off, _⟩
      obtain ⟨p, rfl, hp_val⟩ := hok_off hvo
      simp only [edit_eq_commitZero_spec, Std.bind_ok, ↓reduceIte,
        page_entry.Backing.frame, EditModel.ops, mapping.Access.entry]
      step as ⟨comp2, hcomp2⟩
      have h1 : (1#usize).val = 1 := by scalar_tac
      have hcomp2_val : comp2.val = comp.val + 1 := by omega
      refine ⟨by omega, by omega, by omega, ?_, ?_, by omega⟩
      · intro k hk
        rw [h1, fillRange_one_eq]
        by_cases hkeq : k = comp.val
        · subst hkeq
          simp [hp_val, hnf]
        · have hne : start.val + k * 4096 ≠ p.val := by omega
          simp [hne, hdone k (by omega)]
      · intro va hva
        rw [h1, fillRange_one_eq]
        have hne : va ≠ p.val := by
          intro heq
          apply hva
          rw [inPageRange_iff]
          exact ⟨comp.val, by omega, by rw [heq, hp_val]⟩
        simp only [hne, ↓reduceIte]
        apply hout
        intro hin
        apply hva
        rw [inPageRange_iff] at hin ⊢
        rcases hin with ⟨k, hk, rfl⟩
        exact ⟨k, by omega, rfl⟩
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have heq : comp.val = count.val := by scalar_tac
      rw [heq] at hnf hdone hout
      exact ⟨trivial, hnf, hrb, hdone, hout⟩
  · refine ⟨by simp, by simp, rfl, by intro k hk; simp at hk, fun _ _ => rfl⟩

/-- Exact functional specification of `edit_range` for `Edit::CommitZero`. -/
theorem edit_range_commit_zero_spec
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m : EditModel) (start : mapping.UserPage) (count : Std.Usize)
    (zero : page_entry.PhysicalFrame)
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → validUserOffset start (count.val - 1)) :
    mapping.edit_range (EditModel.ops freshFrame) m start count
      mapping.Edit.CommitZero zero ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      res.2.nextFrame = m.nextFrame + count.val ∧
      res.2.refBalance = m.refBalance ∧
      (∀ k, k < count.val →
        res.2.entries (start.val + k * 4096) =
          page_entry.PageEntry.Writable
            { backing := page_entry.Backing.Owned (freshFrame (m.nextFrame + k)),
              attributes := page_entry.Attributes.EXECUTABLE }) ∧
      (∀ va, ¬ inPageRange start.val count.val va →
        res.2.entries va = m.entries va) ⦄ := by
  by_cases h0 : count = 0#usize
  · subst h0
    have hz := edit_range_zero_count freshFrame m start mapping.Edit.CommitZero zero
    step as ⟨res, hres⟩
    subst hres
    dsimp only
    have hc0 : (0#usize).val = 0 := by scalar_tac
    refine ⟨rfl, by omega, rfl, by intro k hk; omega, fun _ _ => rfl⟩
  · have hpos : count.val > 0 := by scalar_tac
    unfold mapping.edit_range
    simp only [h0, ↓reduceIte]
    step as ⟨last, hlast⟩
    have hlast_val : last.val = count.val - 1 := by
      have h1 : (1#usize).val = 1 := by scalar_tac
      omega
    have hoff := userPage_offset_spec start last
    step as ⟨r_off, _, hok_off, _⟩
    obtain ⟨p_last, rfl, _⟩ := hok_off (by rw [hlast_val]; exact hcount hpos)
    exact edit_loop_commit_zero_spec freshFrame m start count zero hstart hcount

/-- Loop specification for `edit_loop` on `Edit::Discard`:
    when all pages in `[start, start + count)` are mapped, replaces every page's
    backing with `Borrowed zero` via `discardEntry`, leaves all pages outside untouched,
    and preserves `nextFrame` and `refBalance`. -/
private theorem edit_loop_discard_spec
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m0 : EditModel) (start : mapping.UserPage) (count : Std.Usize)
    (zero : page_entry.PhysicalFrame)
    (fr0 : Option (page_entry.PageEntry × Std.Usize))
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → validUserOffset start (count.val - 1))
    (hfr0 : ∀ e len, fr0 = some (e, len) →
      count.val > 0 ∧ e = m0.entries start.val ∧ len = oneUsize) :
    mapping.edit_loop (EditModel.ops freshFrame) m0 start count
      mapping.Edit.Discard zero fr0 ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      res.2.nextFrame = m0.nextFrame ∧
      res.2.refBalance = m0.refBalance ∧
      (∀ k, k < count.val →
        res.2.entries (start.val + k * 4096) =
          discardEntry zero (m0.entries (start.val + k * 4096))) ∧
      (∀ va, ¬ inPageRange start.val count.val va →
        res.2.entries va = m0.entries va) ⦄ := by
  unfold mapping.edit_loop mapping.edit_loop_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, _, comp) : EditModel × Option (page_entry.PageEntry × Std.Usize) × Std.Usize) =>
      count.val - comp.val)
    (inv := fun ((m1, fr1, comp) : EditModel × Option (page_entry.PageEntry × Std.Usize) × Std.Usize) =>
      comp.val ≤ count.val ∧
      m1.nextFrame = m0.nextFrame ∧
      m1.refBalance = m0.refBalance ∧
      (∀ e len, fr1 = some (e, len) →
        comp.val = 0 ∧ count.val > 0 ∧ e = m0.entries start.val ∧ len = oneUsize) ∧
      (∀ k, k < comp.val →
        m1.entries (start.val + k * 4096) =
          discardEntry zero (m0.entries (start.val + k * 4096))) ∧
      (∀ va, ¬ inPageRange start.val comp.val va → m1.entries va = m0.entries va))
  · rintro ⟨m1, fr1, comp⟩ ⟨hcomp, hnf, hrb, hfr1, hdone, hout⟩
    unfold mapping.edit_loop_loop.body
    dsimp only
    by_cases hlt : comp < count
    · simp only [hlt, ↓reduceIte]
      have hcomp_lt : comp.val < count.val := by scalar_tac
      have hvo : validUserOffset start comp.val :=
        validUserOffset_mono hstart (hcount (by omega)) (by omega)
      have hoff := userPage_offset_spec start comp
      step as ⟨r_off, _, hok_off, _⟩
      obtain ⟨p, rfl, hp_val⟩ := hok_off hvo
      simp only [edit_eq_commitZero_spec, Std.bind_ok, Bool.false_eq_true, ↓reduceIte]
      have h1 : oneUsize.val = 1 := oneUsize_val
      have hp_orig : m1.entries p.val = m0.entries (start.val + comp.val * 4096) := by
        rw [hp_val]
        apply hout
        rw [inPageRange_iff]
        rintro ⟨k, hk, heq⟩
        omega
      cases fr1 with
      | none =>
        step as ⟨diff, hdiff⟩
        have hread : (EditModel.ops freshFrame).read_run m1 p diff ⦃ r =>
            r = (core.result.Result.Ok (m1.entries p.val, oneUsize), m1) ⦄ := by
          simp [EditModel.ops, WP.spec_ok]
        step as ⟨r1, ops1, hr1, hops1⟩
        rw [hr1, hops1]
        cases hme : m1.entries p.val with
        | Absent | Intercepted =>
          simp only [mapping.mapped]
          step as ⟨comp2, hcomp2⟩
          have hcomp2_val : comp2.val = comp.val + 1 := by omega
          refine ⟨by omega, hnf, hrb, (fun _ _ h => by cases h), ?_, ?_, by omega⟩
          · intro k hk
            by_cases hkeq : k = comp.val
            · subst hkeq; rw [← hp_orig, ← hp_val, hme]; rfl
            · exact hdone k (by omega)
          · intro va hva
            apply hout
            intro hin; apply hva
            rw [inPageRange_iff] at hin ⊢
            rcases hin with ⟨k, hk, rfl⟩; exact ⟨k, by omega, rfl⟩
        | NoAccess pm | ReadOnly pm | Writable pm | CopyOnWrite pm =>
          simp only [mapping.mapped, Std.bind_ok, mapping.Access.entry, EditModel.ops]
          step as ⟨comp2, hcomp2⟩
          have hcomp2_val : comp2.val = comp.val + 1 := by omega
          refine ⟨by omega, hnf, hrb, (fun _ _ h => by cases h), ?_, ?_, by omega⟩
          · intro k hk
            rw [h1, fillRange_one_eq]
            by_cases hkeq : k = comp.val
            · subst hkeq; rw [← hp_orig, ← hp_val]; simp [hme, discardEntry]
            · have hne : start.val + k * 4096 ≠ p.val := by omega
              simp [hne, hdone k (by omega)]
          · intro va hva
            rw [h1, fillRange_one_eq]
            have hne : va ≠ p.val := by
              intro heq; apply hva; rw [inPageRange_iff]
              exact ⟨comp.val, by omega, by rw [heq, hp_val]⟩
            simp only [hne, ↓reduceIte]
            apply hout; intro hin; apply hva
            rw [inPageRange_iff] at hin ⊢
            rcases hin with ⟨k, hk, rfl⟩; exact ⟨k, by omega, rfl⟩
      | some fr_pair =>
        rcases fr_pair with ⟨e0, len0⟩
        obtain ⟨hcomp0, _, he0, hlen0⟩ := hfr1 e0 len0 rfl
        subst hlen0
        have hp_start : p.val = start.val := by omega
        have he0_eq : e0 = m0.entries (start.val + comp.val * 4096) := by
          rw [hcomp0, Nat.zero_mul, Nat.add_zero]; exact he0
        cases hme : e0 with
        | Absent | Intercepted =>
          simp only [mapping.mapped]
          step as ⟨comp2, hcomp2⟩
          have hcomp2_val : comp2.val = comp.val + 1 := by omega
          refine ⟨by omega, hnf, hrb, (fun _ _ h => by cases h), ?_, ?_, by omega⟩
          · intro k hk
            have hk0 : k = 0 := by omega
            subst hk0
            have hm_eq : m1.entries (start.val + 0 * 4096) = m0.entries (start.val + 0 * 4096) := by
              apply hout; rw [inPageRange_iff]; rintro ⟨j, hj, _⟩; omega
            rw [hm_eq, ← hcomp0, ← he0_eq, hme]; rfl
          · intro va hva
            apply hout; intro hin; apply hva
            rw [inPageRange_iff] at hin ⊢
            rcases hin with ⟨k, hk, rfl⟩; exact ⟨k, by omega, rfl⟩
        | NoAccess pm | ReadOnly pm | Writable pm | CopyOnWrite pm =>
          simp only [mapping.mapped, Std.bind_ok, mapping.Access.entry, EditModel.ops]
          step as ⟨comp2, hcomp2⟩
          have hcomp2_val : comp2.val = comp.val + 1 := by omega
          refine ⟨by omega, hnf, hrb, (fun _ _ h => by cases h), ?_, ?_, by omega⟩
          · intro k hk
            rw [h1, fillRange_one_eq]
            have hk0 : k = 0 := by omega
            subst hk0
            rw [hp_start]; simp [← he0, hme, discardEntry]
          · intro va hva
            rw [h1, fillRange_one_eq]
            have hne : va ≠ p.val := by
              intro heq; apply hva; rw [inPageRange_iff]
              exact ⟨0, by omega, by simp [heq, hp_start]⟩
            simp only [hne, ↓reduceIte]
            apply hout; intro hin; apply hva
            rw [inPageRange_iff] at hin ⊢
            rcases hin with ⟨k, hk, rfl⟩; exact ⟨k, by omega, rfl⟩
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have heq : comp.val = count.val := by scalar_tac
      rw [heq] at hdone hout
      exact ⟨trivial, hnf, hrb, hdone, hout⟩
  · refine ⟨by simp, rfl, rfl, fun e len h => ⟨by simp, hfr0 e len h⟩,
      by intro k hk; simp at hk, fun _ _ => rfl⟩

/-- Exact functional specification of `edit_range` for `Edit::Discard` when all pages
    in `[start, start + count)` are mapped. -/
theorem edit_range_discard_spec
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m : EditModel) (start : mapping.UserPage) (count : Std.Usize)
    (zero : page_entry.PhysicalFrame)
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → validUserOffset start (count.val - 1))
    (hmapped : ∀ k, k < count.val → isMapped (m.entries (start.val + k * 4096)) = true) :
    mapping.edit_range (EditModel.ops freshFrame) m start count
      mapping.Edit.Discard zero ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      res.2.nextFrame = m.nextFrame ∧
      res.2.refBalance = m.refBalance ∧
      (∀ k, k < count.val →
        res.2.entries (start.val + k * 4096) =
          discardEntry zero (m.entries (start.val + k * 4096))) ∧
      (∀ va, ¬ inPageRange start.val count.val va →
        res.2.entries va = m.entries va) ⦄ := by
  by_cases h0 : count = 0#usize
  · subst h0
    have hz := edit_range_zero_count freshFrame m start mapping.Edit.Discard zero
    step as ⟨res, hres⟩
    subst hres
    have hc0 : (0#usize).val = 0 := by scalar_tac
    refine ⟨rfl, rfl, rfl, by intro k hk; omega, fun _ _ => rfl⟩
  · have hpos : count.val > 0 := by scalar_tac
    unfold mapping.edit_range
    simp only [h0, ↓reduceIte]
    step as ⟨last, hlast⟩
    have hlast_val : last.val = count.val - 1 := by
      have h1 : (1#usize).val = 1 := by scalar_tac
      omega
    have hoff := userPage_offset_spec start last
    step as ⟨r_off, _, hok_off, _⟩
    obtain ⟨p_last, rfl, _⟩ := hok_off (by rw [hlast_val]; exact hcount hpos)
    have hpre := precheck_range_spec freshFrame m start count
      mapping.MappingError.InvalidAddress hstart hcount
    step as ⟨r_pre, ops1, hops1, hpre_ok, _⟩
    subst ops1
    have hall : ∀ k, k < count.val →
        precheckOk mapping.MappingError.InvalidAddress (m.entries (start.val + k * 4096)) = true :=
      hmapped
    rw [hpre_ok hall]
    have hne0 : count.val ≠ 0 := by omega
    simp only [hne0, ↓reduceIte, core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
    exact edit_loop_discard_spec freshFrame m start count zero
      (some (m.entries start.val, 1#usize)) hstart hcount
      (fun e len h => by injection h with h'; injection h' with he hlen; exact ⟨hpos, he.symm, hlen.symm⟩)

/-- Loop specification for `edit_loop` on `Edit::MakePrivate`:
    when all pages in `[start, start + count)` are mapped, allocates one fresh frame
    per page, installs `Writable (Owned f)` preserving `attributes`, balances
    `copy`/`release` (`refBalance` unchanged), and leaves all pages outside untouched. -/
private theorem edit_loop_make_private_spec
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m0 : EditModel) (start : mapping.UserPage) (count : Std.Usize)
    (zero : page_entry.PhysicalFrame)
    (fr0 : Option (page_entry.PageEntry × Std.Usize))
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → validUserOffset start (count.val - 1))
    (hmapped : ∀ k, k < count.val → isMapped (m0.entries (start.val + k * 4096)) = true)
    (hfr0 : ∀ e len, fr0 = some (e, len) →
      count.val > 0 ∧ e = m0.entries start.val ∧ len = oneUsize) :
    mapping.edit_loop (EditModel.ops freshFrame) m0 start count
      mapping.Edit.MakePrivate zero fr0 ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      res.2.nextFrame = m0.nextFrame + count.val ∧
      res.2.refBalance = m0.refBalance ∧
      (∀ k, k < count.val →
        res.2.entries (start.val + k * 4096) =
          makePrivateEntry (freshFrame (m0.nextFrame + k))
            (m0.entries (start.val + k * 4096))) ∧
      (∀ va, ¬ inPageRange start.val count.val va →
        res.2.entries va = m0.entries va) ⦄ := by
  unfold mapping.edit_loop mapping.edit_loop_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, _, comp) : EditModel × Option (page_entry.PageEntry × Std.Usize) × Std.Usize) =>
      count.val - comp.val)
    (inv := fun ((m1, fr1, comp) : EditModel × Option (page_entry.PageEntry × Std.Usize) × Std.Usize) =>
      comp.val ≤ count.val ∧
      m1.nextFrame = m0.nextFrame + comp.val ∧
      m1.refBalance = m0.refBalance ∧
      (∀ e len, fr1 = some (e, len) →
        comp.val = 0 ∧ count.val > 0 ∧ e = m0.entries start.val ∧ len = oneUsize) ∧
      (∀ k, k < comp.val →
        m1.entries (start.val + k * 4096) =
          makePrivateEntry (freshFrame (m0.nextFrame + k))
            (m0.entries (start.val + k * 4096))) ∧
      (∀ va, ¬ inPageRange start.val comp.val va → m1.entries va = m0.entries va))
  · rintro ⟨m1, fr1, comp⟩ ⟨hcomp, hnf, hrb, hfr1, hdone, hout⟩
    unfold mapping.edit_loop_loop.body
    dsimp only
    by_cases hlt : comp < count
    · simp only [hlt, ↓reduceIte]
      have hcomp_lt : comp.val < count.val := by scalar_tac
      have hvo : validUserOffset start comp.val :=
        validUserOffset_mono hstart (hcount (by omega)) (by omega)
      have hoff := userPage_offset_spec start comp
      step as ⟨r_off, _, hok_off, _⟩
      obtain ⟨p, rfl, hp_val⟩ := hok_off hvo
      simp only [edit_eq_commitZero_spec, Std.bind_ok, Bool.false_eq_true, ↓reduceIte]
      have h1 : (1#usize).val = 1 := by scalar_tac
      have hp_orig : m1.entries p.val = m0.entries (start.val + comp.val * 4096) := by
        rw [hp_val]
        apply hout; rw [inPageRange_iff]; rintro ⟨k, hk, heq⟩; omega
      have hmp : isMapped (m0.entries (start.val + comp.val * 4096)) = true :=
        hmapped comp.val hcomp_lt
      cases fr1 with
      | none =>
        step as ⟨diff, hdiff⟩
        have hread : (EditModel.ops freshFrame).read_run m1 p diff ⦃ r =>
            r = (core.result.Result.Ok (m1.entries p.val, oneUsize), m1) ⦄ := by
          simp [EditModel.ops, WP.spec_ok]
        step as ⟨r1, ops1, hr1, hops1⟩
        rw [hr1, hops1]
        cases hme : m1.entries p.val with
        | Absent | Intercepted =>
          rw [← hp_orig, hme] at hmp; cases hmp
        | NoAccess pm | ReadOnly pm | Writable pm | CopyOnWrite pm =>
          rcases pm with ⟨pm_b, pm_a⟩
          cases pm_b <;>
          (simp only [mapping.mapped, Std.bind_ok,
            page_entry.Backing.frame, EditModel.ops, mapping.Access.entry];
           step as ⟨comp2, hcomp2⟩;
           have hcomp2_val : comp2.val = comp.val + 1 := by omega;
           refine ⟨by omega, by omega, by omega, (fun _ _ h => by cases h), ?_, ?_, by omega⟩;
           · intro k hk
             rw [h1, fillRange_one_eq]
             by_cases hkeq : k = comp.val
             · subst hkeq; rw [← hp_orig, ← hp_val]; simp [hme, hnf, makePrivateEntry]
             · have hne : start.val + k * 4096 ≠ p.val := by omega
               simp [hne, hdone k (by omega)]
           · intro va hva
             rw [h1, fillRange_one_eq]
             have hne : va ≠ p.val := by
               intro heq; apply hva; rw [inPageRange_iff]
               exact ⟨comp.val, by omega, by rw [heq, hp_val]⟩
             simp only [hne, ↓reduceIte]
             apply hout; intro hin; apply hva
             rw [inPageRange_iff] at hin ⊢
             rcases hin with ⟨k, hk, rfl⟩; exact ⟨k, by omega, rfl⟩)
      | some fr_pair =>
        rcases fr_pair with ⟨e0, len0⟩
        obtain ⟨hcomp0, _, he0, hlen0⟩ := hfr1 e0 len0 rfl
        subst hlen0
        have hp_start : p.val = start.val := by omega
        have he0_eq : e0 = m0.entries (start.val + comp.val * 4096) := by
          rw [hcomp0, Nat.zero_mul, Nat.add_zero]; exact he0
        cases hme : e0 with
        | Absent | Intercepted =>
          rw [← he0_eq, hme] at hmp; cases hmp
        | NoAccess pm | ReadOnly pm | Writable pm | CopyOnWrite pm =>
          rcases pm with ⟨pm_b, pm_a⟩
          cases pm_b <;>
          (simp only [mapping.mapped, Std.bind_ok,
            page_entry.Backing.frame, EditModel.ops, mapping.Access.entry];
           step as ⟨comp2, hcomp2⟩;
           have hcomp2_val : comp2.val = comp.val + 1 := by omega;
           refine ⟨by omega, by omega, by omega, (fun _ _ h => by cases h), ?_, ?_, by omega⟩;
           · intro k hk
             rw [h1, fillRange_one_eq]
             have hk0 : k = 0 := by omega
             subst hk0
             rw [hp_start]; simp [← he0, hme, hnf, hcomp0, makePrivateEntry]
           · intro va hva
             rw [h1, fillRange_one_eq]
             have hne : va ≠ p.val := by
               intro heq; apply hva; rw [inPageRange_iff]
               exact ⟨0, by omega, by simp [heq, hp_start]⟩
             simp only [hne, ↓reduceIte]
             apply hout; intro hin; apply hva
             rw [inPageRange_iff] at hin ⊢
             rcases hin with ⟨k, hk, rfl⟩; exact ⟨k, by omega, rfl⟩)
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have heq : comp.val = count.val := by scalar_tac
      rw [heq] at hnf hdone hout
      exact ⟨trivial, hnf, hrb, hdone, hout⟩
  · refine ⟨by simp, by simp, rfl, fun e len h => ⟨by simp, hfr0 e len h⟩,
      by intro k hk; simp at hk, fun _ _ => rfl⟩

/-- Exact functional specification of `edit_range` for `Edit::MakePrivate` when all
    pages in `[start, start + count)` are mapped. -/
theorem edit_range_make_private_spec
    (freshFrame : Nat → page_entry.PhysicalFrame)
    (m : EditModel) (start : mapping.UserPage) (count : Std.Usize)
    (zero : page_entry.PhysicalFrame)
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → validUserOffset start (count.val - 1))
    (hmapped : ∀ k, k < count.val → isMapped (m.entries (start.val + k * 4096)) = true) :
    mapping.edit_range (EditModel.ops freshFrame) m start count
      mapping.Edit.MakePrivate zero ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      res.2.nextFrame = m.nextFrame + count.val ∧
      res.2.refBalance = m.refBalance ∧
      (∀ k, k < count.val →
        res.2.entries (start.val + k * 4096) =
          makePrivateEntry (freshFrame (m.nextFrame + k))
            (m.entries (start.val + k * 4096))) ∧
      (∀ va, ¬ inPageRange start.val count.val va →
        res.2.entries va = m.entries va) ⦄ := by
  by_cases h0 : count = 0#usize
  · subst h0
    have hz := edit_range_zero_count freshFrame m start mapping.Edit.MakePrivate zero
    step as ⟨res, hres⟩
    subst hres
    dsimp only
    have hc0 : (0#usize).val = 0 := by scalar_tac
    refine ⟨rfl, by omega, rfl, by intro k hk; omega, fun _ _ => rfl⟩
  · have hpos : count.val > 0 := by scalar_tac
    unfold mapping.edit_range
    simp only [h0, ↓reduceIte]
    step as ⟨last, hlast⟩
    have hlast_val : last.val = count.val - 1 := by
      have h1 : (1#usize).val = 1 := by scalar_tac
      omega
    have hoff := userPage_offset_spec start last
    step as ⟨r_off, _, hok_off, _⟩
    obtain ⟨p_last, rfl, _⟩ := hok_off (by rw [hlast_val]; exact hcount hpos)
    have hpre := precheck_range_spec freshFrame m start count
      mapping.MappingError.InvalidAddress hstart hcount
    step as ⟨r_pre, ops1, hops1, hpre_ok, _⟩
    subst ops1
    rw [hpre_ok hmapped]
    have hne0 : count.val ≠ 0 := by omega
    simp only [hne0, ↓reduceIte, core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
    exact edit_loop_make_private_spec freshFrame m start count zero
      (some (m.entries start.val, 1#usize)) hstart hcount hmapped
      (fun e len h => by injection h with h'; injection h' with he hlen; exact ⟨hpos, he.symm, hlen.symm⟩)

-- ============================================================================
-- 4. rearrange (Real Rust mapping::rearrange, rearrange_prepare, rearrange_apply)
-- ============================================================================

/-- Abstract backend implementing the real Rust `mapping::Rearrange` trait.
    - `entries va` stores the `PageEntry` at byte address `va`
    - `netRetain` tracks net `retain` (+1) minus `release` (-1) calls
    - `failPrepAt` optionally injects `MappingError::NeedPages` during `prepare`. -/
structure RearrangeModel where
  entries    : Nat → page_entry.PageEntry
  netRetain  : Int
  failPrepAt : Option Nat

/-- Baseline for already-private sources and swaps. For COW use
    `cowOps` and `rearrange_cow_alias_spec` below. -/
def RearrangeModel.ops : mapping.Rearrange RearrangeModel := {
  read := fun m p => ok (core.result.Result.Ok (m.entries p.val), m)
  prepare := fun m p =>
    if m.failPrepAt = some p.val
    then ok (core.result.Result.Err mapping.MappingError.NeedPages, m)
    else ok (core.result.Result.Ok (), m)
  private_alias := fun m _p => ok (core.result.Result.Ok (), m)
  replace := fun m p entry =>
    ok (core.result.Result.Ok (),
      { m with entries := fun va => if va = p.val then entry else m.entries va })
  retain := fun m _e => ok { m with netRetain := m.netRetain + 1 }
  release := fun m _e => ok { m with netRetain := m.netRetain - 1 }
}

private theorem userPage_eq_spec (a b : mapping.UserPage) :
    mapping.UserPage.Insts.CoreCmpPartialEqUserPage.eq a b = ok (decide (a = b)) := by
  unfold mapping.UserPage.Insts.CoreCmpPartialEqUserPage.eq
  rfl

/-- On already-private sources, `rearrange_prepare` never mutates `m` (`res.2 = m`), succeeds iff `failPrepAt`
    does not hit any page in `[a, a + count) ∪ [b, b + count)`, and returns
    `Err NeedPages` otherwise. -/
theorem rearrange_prepare_spec
    (m : RearrangeModel) (a b : mapping.UserPage) (count : Std.Usize) (swap : Bool)
    (ha : ArchAbi.Spec.validUserPage a.bv)
    (hb : ArchAbi.Spec.validUserPage b.bv)
    (hca : count.val > 0 → validUserOffset a (count.val - 1))
    (hcb : count.val > 0 → validUserOffset b (count.val - 1)) :
    mapping.rearrange_prepare RearrangeModel.ops m a b count swap ⦃ res =>
      res.2 = m ∧
      ((∀ va, (inPageRange a.val count.val va ∨ inPageRange b.val count.val va) →
          m.failPrepAt ≠ some va) →
        res.1 = core.result.Result.Ok ()) ∧
      ((∃ va, (inPageRange a.val count.val va ∨ inPageRange b.val count.val va) ∧
          m.failPrepAt = some va) →
        res.1 = core.result.Result.Err mapping.MappingError.NeedPages) ⦄ := by
  unfold mapping.rearrange_prepare mapping.rearrange_prepare_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : RearrangeModel × Std.Usize) => count.val - i.val)
    (inv := fun ((m1, i) : RearrangeModel × Std.Usize) =>
      m1 = m ∧
      i.val ≤ count.val ∧
      (∀ k, k < i.val →
        m.failPrepAt ≠ some (a.val + k * 4096) ∧
        m.failPrepAt ≠ some (b.val + k * 4096)))
  · rintro ⟨m1, i⟩ ⟨rfl, hi, hprev⟩
    unfold mapping.rearrange_prepare_loop.body
    dsimp only
    by_cases hlt : i < count
    · simp only [hlt, ↓reduceIte]
      have hi_lt : i.val < count.val := by scalar_tac
      have hvo_a : validUserOffset a i.val :=
        validUserOffset_mono ha (hca (by omega)) (by omega)
      have hvo_b : validUserOffset b i.val :=
        validUserOffset_mono hb (hcb (by omega)) (by omega)
      have hoff_a := userPage_offset_spec a i
      step as ⟨ra, _, hok_a, _⟩
      obtain ⟨pa, rfl, hpa_val⟩ := hok_a hvo_a
      simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok, RearrangeModel.ops]
      by_cases hfa : m1.failPrepAt = some pa.val
      · simp [hfa, core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]
        exact Or.inl ((inPageRange_iff _ _ _).mpr ⟨i.val, hi_lt, hpa_val⟩)
      · simp only [hfa, ↓reduceIte, Std.bind_ok]
        cases swap with
        | true =>
          simp only [↓reduceIte]
          have hoff_b := userPage_offset_spec b i
          step as ⟨rb, _, hok_b, _⟩
          obtain ⟨pb, rfl, hpb_val⟩ := hok_b hvo_b
          simp only [Std.bind_ok]
          by_cases hfb : m1.failPrepAt = some pb.val
          · simp [hfb, core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]
            exact Or.inr ((inPageRange_iff _ _ _).mpr ⟨i.val, hi_lt, hpb_val⟩)
          · simp only [hfb, ↓reduceIte, Std.bind_ok]
            step as ⟨i2, hi2⟩
            have h1 : (1#usize).val = 1 := by scalar_tac
            have hi2_val : i2.val = i.val + 1 := by omega
            refine ⟨by omega, ?_, by omega⟩
            intro k hk
            by_cases hkeq : k = i.val
            · subst hkeq; rw [← hpa_val, ← hpb_val]; exact ⟨hfa, hfb⟩
            · exact hprev k (by omega)
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          have hoff_b := userPage_offset_spec b i
          step as ⟨rb, _, hok_b, _⟩
          obtain ⟨pb, rfl, hpb_val⟩ := hok_b hvo_b
          simp only [Std.bind_ok]
          by_cases hfb : m1.failPrepAt = some pb.val
          · simp [hfb, core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]
            exact Or.inr ((inPageRange_iff _ _ _).mpr ⟨i.val, hi_lt, hpb_val⟩)
          · simp only [hfb, ↓reduceIte, Std.bind_ok]
            step as ⟨i2, hi2⟩
            have h1 : (1#usize).val = 1 := by scalar_tac
            have hi2_val : i2.val = i.val + 1 := by omega
            refine ⟨by omega, ?_, by omega⟩
            intro k hk
            by_cases hkeq : k = i.val
            · subst hkeq; rw [← hpa_val, ← hpb_val]; exact ⟨hfa, hfb⟩
            · exact hprev k (by omega)
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have heq : i.val = count.val := by scalar_tac
      refine ⟨trivial, fun _ => trivial, ?_⟩
      rintro ⟨va, hmem, hfail⟩
      rcases hmem with ha_m | hb_m
      · rw [inPageRange_iff] at ha_m
        rcases ha_m with ⟨k, hk, rfl⟩
        exact absurd hfail (hprev k (by omega)).1
      · rw [inPageRange_iff] at hb_m
        rcases hb_m with ⟨k, hk, rfl⟩
        exact absurd hfail (hprev k (by omega)).2
  · exact ⟨rfl, by simp, by intro k hk; simp at hk⟩

/-- `rearrange` with `count = 0` or `a = b` (with valid range) immediately returns
    `Ok ()` with zero mutations. -/
theorem rearrange_zero_or_same
    (m : RearrangeModel) (a b : mapping.UserPage) (count : Std.Usize) (swap : Bool)
    (h : count = 0#usize ∨ (a = b ∧ validUserOffset a (count.val - 1)))
    (ops : mapping.Rearrange RearrangeModel := RearrangeModel.ops) :
    mapping.rearrange ops m a b count swap ⦃ res =>
      res = (core.result.Result.Ok (), m) ⦄ := by
  unfold mapping.rearrange
  rcases h with rfl | ⟨rfl, hval⟩
  · simp [WP.spec_ok]
  · by_cases h0 : count = 0#usize
    · subst h0; simp [WP.spec_ok]
    · simp only [h0, ↓reduceIte]
      have hpos : count.val > 0 := by scalar_tac
      step as ⟨last, hlast⟩
      have hlast_val : last.val = count.val - 1 := by
        have h1 : (1#usize).val = 1 := by scalar_tac
        omega
      have hoff := userPage_offset_spec a last
      step as ⟨r1, _, hok1, _⟩
      obtain ⟨p1, rfl, _⟩ := hok1 (by rw [hlast_val]; exact hval)
      simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
      have hoff2 := userPage_offset_spec a last
      step as ⟨r2, _, hok2, _⟩
      obtain ⟨p2, rfl, _⟩ := hok2 (by rw [hlast_val]; exact hval)
      simp [userPage_eq_spec, WP.spec_ok]

/-- Already-private sources only. Retry safety: if `prepare` returns `NeedPages` at ANY page in
    `[a, a + count) ∪ [b, b + count)`, `rearrange` returns `Err NeedPages` and
    performs ZERO replacements (`res.2 = m`). -/
theorem rearrange_need_pages_retry_safe
    (m : RearrangeModel) (a b : mapping.UserPage) (count : Std.Usize) (swap : Bool)
    (ha : ArchAbi.Spec.validUserPage a.bv)
    (hb : ArchAbi.Spec.validUserPage b.bv)
    (hpos : count.val > 0)
    (hne : a ≠ b)
    (hca : validUserOffset a (count.val - 1))
    (hcb : validUserOffset b (count.val - 1))
    (hfail : ∃ va, (inPageRange a.val count.val va ∨ inPageRange b.val count.val va) ∧
      m.failPrepAt = some va) :
    mapping.rearrange RearrangeModel.ops m a b count swap ⦃ res =>
      res = (core.result.Result.Err mapping.MappingError.NeedPages, m) ⦄ := by
  unfold mapping.rearrange
  have h0 : count ≠ 0#usize := by scalar_tac
  simp only [h0, ↓reduceIte]
  step as ⟨last, hlast⟩
  have hlast_val : last.val = count.val - 1 := by
    have h1 : (1#usize).val = 1 := by scalar_tac
    omega
  have hoff_a := userPage_offset_spec a last
  step as ⟨ra, _, hok_a, _⟩
  obtain ⟨pa, rfl, _⟩ := hok_a (by rw [hlast_val]; exact hca)
  simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
  have hoff_b := userPage_offset_spec b last
  step as ⟨rb, _, hok_b, _⟩
  obtain ⟨pb, rfl, _⟩ := hok_b (by rw [hlast_val]; exact hcb)
  simp only [userPage_eq_spec, Std.bind_ok, decide_eq_true_eq, hne, ↓reduceIte]
  have hprep := rearrange_prepare_spec m a b count swap ha hb (fun _ => hca) (fun _ => hcb)
  step as ⟨r_prep, ops1, hops1, _, hprep_err⟩
  subst ops1
  rcases hfail with ⟨va, hmem, hf⟩
  rw [hprep_err va hmem hf]
  simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]

/-- Model the entry-level effect of private_alias_core. The allocator
    supplies the replacement frame. Page contents and liveness are separate. -/
def privateAt (fresh : Nat → page_entry.PhysicalFrame) (m : RearrangeModel)
    (va : Nat) : RearrangeModel :=
  match m.entries va with
  | .CopyOnWrite old =>
    { m with entries := fun x => if x = va then
        .Writable { old with backing := .Owned (fresh va) } else m.entries x }
  | _ => m

def cowOps (fresh : Nat → page_entry.PhysicalFrame) : mapping.Rearrange RearrangeModel :=
  { RearrangeModel.ops with
    private_alias := fun m p => ok (core.result.Result.Ok (), privateAt fresh m p.val) }

/-- Preparing a destination may fail after the corresponding source was
    made private. Keep that source in the prepared prefix on retry. -/
def preparedPrefix (fresh : Nat → page_entry.PhysicalFrame) (m : RearrangeModel)
    (base : Nat) : Nat → RearrangeModel
  | 0 => m
  | n + 1 => privateAt fresh (preparedPrefix fresh m base n) (base + n * 4096)

theorem preparedPrefix_outside (fresh m base n va)
    (h : ¬ inPageRange base n va) :
    (preparedPrefix fresh m base n).entries va = m.entries va := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [inPageRange_iff] at h
    have ne : va ≠ base + n * 4096 := fun eq => h ⟨n, by omega, eq⟩
    have prev := ih (fun inside => by
      obtain ⟨k, hk, eq⟩ := (inPageRange_iff _ _ _).mp inside
      exact h ⟨k, by omega, eq⟩)
    rw [preparedPrefix, privateAt]
    split <;> simp [ne, prev]

/-- Regression for one COW source followed by a failing destination.
    The extracted first iteration exits with the new writable mapping. -/
theorem cow_destination_retry
    (fresh : Nat → page_entry.PhysicalFrame) (m : RearrangeModel)
    (a b : mapping.UserPage) (old : page_entry.Mapping)
    (ha : validUserOffset a 0) (hb : validUserOffset b 0)
    (different : a.val ≠ b.val) (cow : m.entries a.val = .CopyOnWrite old)
    (failDst : m.failPrepAt = some b.val) :
    mapping.rearrange_prepare_loop.body (cowOps fresh) a b 1#usize false m 0#usize ⦃ r =>
      ∃ out, r = done (core.result.Result.Err mapping.MappingError.NeedPages, out) ∧
        out.entries a.val = .Writable { old with backing := .Owned (fresh a.val) } ∧
        out.entries b.val = m.entries b.val ⦄ := by
  unfold mapping.rearrange_prepare_loop.body
  simp only [show 0#usize < 1#usize from by decide, ↓reduceIte]
  have hoff_a := userPage_offset_spec a 0#usize
  step as ⟨ra, _, hok_a, _⟩
  obtain ⟨pa, rfl, hpa⟩ := hok_a ha
  simp at hpa
  simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok, cowOps, RearrangeModel.ops,
    hpa, failDst, Option.some.injEq, Ne.symm different, ↓reduceIte, Bool.false_eq_true]
  have hoff_b := userPage_offset_spec b 0#usize
  step as ⟨rb, _, hok_b, _⟩
  obtain ⟨pb, rfl, hpb⟩ := hok_b hb
  simp at hpb
  simp [privateAt, cow, hpb, failDst, Ne.symm different,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]

private theorem prepare_cow_prefix
    (fresh : Nat → page_entry.PhysicalFrame)
    (m : RearrangeModel) (a b : mapping.UserPage) (count : Std.Usize)
    (ha : ArchAbi.Spec.validUserPage a.bv) (hb : ArchAbi.Spec.validUserPage b.bv)
    (hca : count.val > 0 → validUserOffset a (count.val - 1))
    (hcb : count.val > 0 → validUserOffset b (count.val - 1)) :
    mapping.rearrange_prepare (cowOps fresh) m a b count false ⦃ res =>
      (res.1 = core.result.Result.Err mapping.MappingError.NeedPages ∧
        ∃ n ≤ count.val, res.2 = preparedPrefix fresh m a.val n) ∨
      (res.1 = core.result.Result.Ok () ∧ res.2 = preparedPrefix fresh m a.val count.val) ⦄ := by
  unfold mapping.rearrange_prepare mapping.rearrange_prepare_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : RearrangeModel × Std.Usize) => count.val - i.val)
    (inv := fun ((m1, i) : RearrangeModel × Std.Usize) =>
      m1 = preparedPrefix fresh m a.val i.val ∧ i.val ≤ count.val)
  · rintro ⟨m1, i⟩ ⟨hm, hi⟩
    unfold mapping.rearrange_prepare_loop.body
    dsimp only
    by_cases hlt : i < count
    · simp only [hlt, ↓reduceIte]
      have hi_lt : i.val < count.val := by scalar_tac
      have hoff_a := userPage_offset_spec a i
      step as ⟨ra, _, hok_a, _⟩
      obtain ⟨pa, rfl, hpa⟩ := hok_a (validUserOffset_mono ha (hca (by omega)) (by omega))
      simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok, cowOps, RearrangeModel.ops]
      by_cases hfa : m1.failPrepAt = some pa.val
      · simp [hfa,
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]
        exact ⟨i.val, hi, hm⟩
      · simp only [hfa, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
        have hoff_b := userPage_offset_spec b i
        step as ⟨rb, _, hok_b, _⟩
        obtain ⟨pb, rfl, _⟩ := hok_b (validUserOffset_mono hb (hcb (by omega)) (by omega))
        have next : privateAt fresh m1 pa.val = preparedPrefix fresh m a.val (i.val + 1) := by
          rw [hm, hpa, preparedPrefix]
        simp only [Std.bind_ok]
        by_cases hfb : (privateAt fresh m1 pa.val).failPrepAt = some pb.val
        · simp [hfb,
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]
          exact ⟨i.val + 1, hi_lt, next⟩
        · simp only [hfb, ↓reduceIte, Std.bind_ok]
          step as ⟨i2, hi2⟩
          have h1 : (1#usize).val = 1 := by scalar_tac
          have hi2_val : i2.val = i.val + 1 := by omega
          exact ⟨by rw [hi2_val]; exact next, by omega, by omega⟩
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have heq : i.val = count.val := by scalar_tac
      exact .inr ⟨trivial, by rw [hm, heq]⟩
  · exact ⟨rfl, Nat.zero_le _⟩

/-- Core `memmove`-safe aliasing loop proof for `mapping.rearrange_apply` (`swap = false`):
    works even when `[a, a + count)` and `[b, b + count)` overlap!
    - When `b > a`, iterates descending (`i = count - 1 - step`): every source index
      `a + i * 4096 < b + i * 4096` is strictly below every already-written destination
      `b + j * 4096` (`j > i`), so `m1.entries (a + i * 4096) = m0.entries (a + i * 4096)`.
    - When `b < a`, iterates ascending (`i = step`): every source index
      `a + i * 4096 > b + i * 4096` is strictly above every already-written destination
      `b + j * 4096` (`j < i`), so `m1.entries (a + i * 4096) = m0.entries (a + i * 4096)`. -/
private theorem rearrange_apply_alias_spec
    (priv : RearrangeModel → mapping.UserPage → Result (core.result.Result Unit mapping.MappingError × RearrangeModel))
    (m0 : RearrangeModel) (a b : mapping.UserPage) (count : Std.Usize)
    (ha : ArchAbi.Spec.validUserPage a.bv)
    (hb : ArchAbi.Spec.validUserPage b.bv)
    (hne : a ≠ b)
    (hca : count.val > 0 → validUserOffset a (count.val - 1))
    (hcb : count.val > 0 → validUserOffset b (count.val - 1)) :
    mapping.rearrange_apply { RearrangeModel.ops with private_alias := priv } m0 a b count false ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      res.2.netRetain = m0.netRetain ∧
      (∀ k, k < count.val →
        res.2.entries (b.val + k * 4096) = m0.entries (a.val + k * 4096)) ∧
      (∀ va, ¬ inPageRange b.val count.val va →
        res.2.entries va = m0.entries va) ⦄ := by
  unfold mapping.rearrange_apply mapping.rearrange_apply_loop
  have hne_val : a.val ≠ b.val := fun h => hne (uscalar_eq_of_val h)
  let doneIdx (step : Nat) (k : Nat) : Prop :=
    if b.val > a.val then count.val - step ≤ k ∧ k < count.val else k < step
  apply loop.spec_decr_nat
    (measure := fun ((_, step) : RearrangeModel × Std.Usize) => count.val - step.val)
    (inv := fun ((m1, step) : RearrangeModel × Std.Usize) =>
      step.val ≤ count.val ∧
      m1.netRetain = m0.netRetain ∧
      (∀ k, k < count.val → doneIdx step.val k →
        m1.entries (b.val + k * 4096) = m0.entries (a.val + k * 4096)) ∧
      (∀ va, (∀ k, k < count.val → doneIdx step.val k → va ≠ b.val + k * 4096) →
        m1.entries va = m0.entries va))
  · rintro ⟨m1, step_u⟩ ⟨hstep, hnr, hdone, hout⟩
    unfold mapping.rearrange_apply_loop.body
    dsimp only
    by_cases hlt : step_u < count
    · simp only [hlt, ↓reduceIte, Bool.false_eq_true, mapping.UserPage.address, Std.bind_ok]
      have hstep_lt : step_u.val < count.val := by scalar_tac
      by_cases hgt : b > a
      · simp only [hgt, ↓reduceIte]
        have hba : b.val > a.val := by scalar_tac
        step as ⟨last, hlast⟩
        step as ⟨idx, hidx⟩
        have h1 : (1#usize).val = 1 := by scalar_tac
        have hidx_val : idx.val = count.val - 1 - step_u.val := by omega
        have hvo_a : validUserOffset a idx.val :=
          validUserOffset_mono ha (hca (by omega)) (by omega)
        have hvo_b : validUserOffset b idx.val :=
          validUserOffset_mono hb (hcb (by omega)) (by omega)
        have hoff_a := userPage_offset_spec a idx
        step as ⟨ra, _, hok_a, _⟩
        obtain ⟨pa, rfl, hpa_val⟩ := hok_a hvo_a
        simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
        have hoff_b := userPage_offset_spec b idx
        step as ⟨rb, _, hok_b, _⟩
        obtain ⟨pb, rfl, hpb_val⟩ := hok_b hvo_b
        simp only [Std.bind_ok, RearrangeModel.ops]
        step as ⟨step2, hstep2⟩
        have hstep2_val : step2.val = step_u.val + 1 := by omega
        -- Key memmove safety fact: `pa` has NOT been overwritten yet because `pa < b + k*4096`
        -- for every already-written `k ≥ count - step_u > idx`.
        have hpa_orig : m1.entries pa.val = m0.entries (a.val + idx.val * 4096) := by
          rw [hpa_val]
          apply hout
          intro k hk hdk
          simp only [doneIdx, hba, ↓reduceIte] at hdk
          have hmul : idx.val * 4096 < k * 4096 :=
            Nat.mul_lt_mul_of_pos_right (by omega) (by decide)
          omega
        refine ⟨by omega, hnr, ?_, ?_, by omega⟩
        · intro k hk hdk2
          simp only [doneIdx, hba, ↓reduceIte] at hdk2
          by_cases hkeq : k = idx.val
          · subst hkeq
            rw [← hpb_val]; simp [hpa_orig]
          · have hne_p : b.val + k * 4096 ≠ pb.val := by omega
            simp only [hne_p, ↓reduceIte]
            exact hdone k hk (by simp only [doneIdx, hba, ↓reduceIte]; omega)
        · intro va hva
          have hne_p : va ≠ pb.val := by
            rw [hpb_val]
            exact hva idx.val (by omega) (by simp only [doneIdx, hba, ↓reduceIte]; omega)
          simp only [hne_p, ↓reduceIte]
          apply hout
          intro k hk hdk
          apply hva k hk
          simp only [doneIdx, hba, ↓reduceIte] at hdk ⊢
          omega
      · simp only [hgt, ↓reduceIte]
        have hba : ¬ (b.val > a.val) := by scalar_tac
        have hlt_ba : b.val < a.val := by omega
        have hvo_a : validUserOffset a step_u.val :=
          validUserOffset_mono ha (hca (by omega)) (by omega)
        have hvo_b : validUserOffset b step_u.val :=
          validUserOffset_mono hb (hcb (by omega)) (by omega)
        have hoff_a := userPage_offset_spec a step_u
        step as ⟨ra, _, hok_a, _⟩
        obtain ⟨pa, rfl, hpa_val⟩ := hok_a hvo_a
        simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
        have hoff_b := userPage_offset_spec b step_u
        step as ⟨rb, _, hok_b, _⟩
        obtain ⟨pb, rfl, hpb_val⟩ := hok_b hvo_b
        simp only [Std.bind_ok, RearrangeModel.ops]
        step as ⟨step2, hstep2⟩
        have h1 : (1#usize).val = 1 := by scalar_tac
        have hstep2_val : step2.val = step_u.val + 1 := by omega
        -- Key memmove safety fact: `pa` has NOT been overwritten yet because `pa > b + k*4096`
        -- for every already-written `k < step_u`.
        have hpa_orig : m1.entries pa.val = m0.entries (a.val + step_u.val * 4096) := by
          rw [hpa_val]
          apply hout
          intro k hk hdk
          simp only [doneIdx, hba, ↓reduceIte] at hdk
          have hmul : k * 4096 < step_u.val * 4096 :=
            Nat.mul_lt_mul_of_pos_right (by omega) (by decide)
          omega
        refine ⟨by omega, hnr, ?_, ?_, by omega⟩
        · intro k hk hdk2
          simp only [doneIdx, hba, ↓reduceIte] at hdk2
          by_cases hkeq : k = step_u.val
          · subst hkeq
            rw [← hpb_val]; simp [hpa_orig]
          · have hne_p : b.val + k * 4096 ≠ pb.val := by omega
            simp only [hne_p, ↓reduceIte]
            exact hdone k hk (by simp only [doneIdx, hba, ↓reduceIte]; omega)
        · intro va hva
          have hne_p : va ≠ pb.val := by
            rw [hpb_val]
            exact hva step_u.val (by omega) (by simp only [doneIdx, hba, ↓reduceIte]; omega)
          simp only [hne_p, ↓reduceIte]
          apply hout
          intro k hk hdk
          apply hva k hk
          simp only [doneIdx, hba, ↓reduceIte] at hdk ⊢
          omega
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have heq : step_u.val = count.val := by scalar_tac
      refine ⟨trivial, hnr, ?_, ?_⟩
      · intro k hk
        apply hdone k hk
        by_cases hba : b.val > a.val <;> simp [doneIdx, hba] <;> omega
      · intro va hva
        apply hout
        intro k hk _ heq_va
        apply hva
        rw [inPageRange_iff]
        exact ⟨k, hk, heq_va⟩
  · refine ⟨by simp, rfl, ?_, fun _ _ => rfl⟩
    intro k hk hdk
    have h0 : (0#usize).val = 0 := by scalar_tac
    by_cases hba : b.val > a.val
    · simp [doneIdx, hba, h0] at hdk; omega
    · simp [doneIdx, hba, h0] at hdk

/-- Overlapping aliasing for already-private sources in `mapping::rearrange`
    (`swap = false`), valid EVEN WHEN `[a, a + count)` and `[b, b + count)` overlap! -/
theorem rearrange_alias_memmove_safe
    (m : RearrangeModel) (a b : mapping.UserPage) (count : Std.Usize)
    (ha : ArchAbi.Spec.validUserPage a.bv)
    (hb : ArchAbi.Spec.validUserPage b.bv)
    (hca : count.val > 0 → validUserOffset a (count.val - 1))
    (hcb : count.val > 0 → validUserOffset b (count.val - 1))
    (hno_fail : m.failPrepAt = none) :
    mapping.rearrange RearrangeModel.ops m a b count false ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      res.2.netRetain = m.netRetain ∧
      (∀ k, k < count.val →
        res.2.entries (b.val + k * 4096) = m.entries (a.val + k * 4096)) ∧
      (∀ va, ¬ inPageRange b.val count.val va →
        res.2.entries va = m.entries va) ⦄ := by
  by_cases h0 : count = 0#usize
  · subst h0
    have hz := rearrange_zero_or_same m a b 0#usize false (Or.inl rfl)
    step as ⟨res, hres⟩
    subst hres
    dsimp only
    have hc0 : (0#usize).val = 0 := by scalar_tac
    exact ⟨rfl, rfl, by intro k hk; omega, fun _ _ => rfl⟩
  · have hpos : count.val > 0 := by scalar_tac
    by_cases hab : a = b
    · subst hab
      have hs := rearrange_zero_or_same m a a count false (Or.inr ⟨rfl, hca hpos⟩)
      step as ⟨res, hres⟩
      subst hres
      dsimp only
      exact ⟨rfl, rfl, fun _ _ => rfl, fun _ _ => rfl⟩
    · unfold mapping.rearrange
      simp only [h0, ↓reduceIte]
      step as ⟨last, hlast⟩
      have hlast_val : last.val = count.val - 1 := by
        have h1 : (1#usize).val = 1 := by scalar_tac
        omega
      have hoff_a := userPage_offset_spec a last
      step as ⟨ra, _, hok_a, _⟩
      obtain ⟨pa, rfl, _⟩ := hok_a (by rw [hlast_val]; exact hca hpos)
      simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
      have hoff_b := userPage_offset_spec b last
      step as ⟨rb, _, hok_b, _⟩
      obtain ⟨pb, rfl, _⟩ := hok_b (by rw [hlast_val]; exact hcb hpos)
      simp only [userPage_eq_spec, Std.bind_ok, decide_eq_true_eq, hab, ↓reduceIte]
      have hprep := rearrange_prepare_spec m a b count false ha hb hca hcb
      step as ⟨r_prep, ops1, hops1, hprep_ok, _⟩
      subst ops1
      rw [hprep_ok (fun _ _ => by simp [hno_fail])]
      simp only [Std.bind_ok]
      exact rearrange_apply_alias_spec RearrangeModel.ops.private_alias m a b count ha hb hab hca hcb

/-- Total alias result for the baseline model with identity privatization.
    For COW sources, retries instead satisfy `rearrange_cow_alias_spec`. -/
theorem rearrange_alias_total_spec
    (m : RearrangeModel) (a b : mapping.UserPage) (count : Std.Usize)
    (ha : ArchAbi.Spec.validUserPage a.bv)
    (hb : ArchAbi.Spec.validUserPage b.bv)
    (hca : count.val > 0 → validUserOffset a (count.val - 1))
    (hcb : count.val > 0 → validUserOffset b (count.val - 1)) :
    mapping.rearrange RearrangeModel.ops m a b count false ⦃ res =>
      (res.1 = core.result.Result.Err mapping.MappingError.NeedPages ∧ res.2 = m) ∨
      (res.1 = core.result.Result.Ok () ∧
       res.2.netRetain = m.netRetain ∧
       (∀ k, k < count.val →
         res.2.entries (b.val + k * 4096) = m.entries (a.val + k * 4096)) ∧
       (∀ va, ¬ inPageRange b.val count.val va →
         res.2.entries va = m.entries va)) ⦄ := by
  by_cases h0 : count = 0#usize
  · subst h0
    have hz := rearrange_zero_or_same m a b 0#usize false (Or.inl rfl)
    step as ⟨res, hres⟩
    subst hres
    dsimp only
    have hc0 : (0#usize).val = 0 := by scalar_tac
    exact Or.inr ⟨rfl, rfl, by intro k hk; omega, fun _ _ => rfl⟩
  · have hpos : count.val > 0 := by scalar_tac
    by_cases hab : a = b
    · subst hab
      have hs := rearrange_zero_or_same m a a count false (Or.inr ⟨rfl, hca hpos⟩)
      step as ⟨res, hres⟩
      subst hres
      dsimp only
      exact Or.inr ⟨rfl, rfl, fun _ _ => rfl, fun _ _ => rfl⟩
    · by_cases hfail : ∃ va, (inPageRange a.val count.val va ∨ inPageRange b.val count.val va) ∧
          m.failPrepAt = some va
      · have herr := rearrange_need_pages_retry_safe m a b count false ha hb hpos hab
          (hca hpos) (hcb hpos) hfail
        step as ⟨res, hres⟩
        subst hres
        exact Or.inl ⟨rfl, rfl⟩
      · unfold mapping.rearrange
        simp only [h0, ↓reduceIte]
        step as ⟨last, hlast⟩
        have hlast_val : last.val = count.val - 1 := by
          have h1 : (1#usize).val = 1 := by scalar_tac
          omega
        have hoff_a := userPage_offset_spec a last
        step as ⟨ra, _, hok_a, _⟩
        obtain ⟨pa, rfl, _⟩ := hok_a (by rw [hlast_val]; exact hca hpos)
        simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
        have hoff_b := userPage_offset_spec b last
        step as ⟨rb, _, hok_b, _⟩
        obtain ⟨pb, rfl, _⟩ := hok_b (by rw [hlast_val]; exact hcb hpos)
        simp only [userPage_eq_spec, Std.bind_ok, decide_eq_true_eq, hab, ↓reduceIte]
        have hprep := rearrange_prepare_spec m a b count false ha hb hca hcb
        step as ⟨r_prep, ops1, hops1, hprep_ok, _⟩
        subst ops1
        have hno : ∀ va, (inPageRange a.val count.val va ∨ inPageRange b.val count.val va) →
            m.failPrepAt ≠ some va := fun va hmem hf => hfail ⟨va, hmem, hf⟩
        rw [hprep_ok hno]
        simp only [Std.bind_ok]
        have happly := rearrange_apply_alias_spec RearrangeModel.ops.private_alias m a b count ha hb hab hca hcb
        step as ⟨res, hok, hnr, hin, hout⟩
        exact Or.inr ⟨hok, hnr, hin, hout⟩

/-- The copy sees the snapshot *after* source privatization. A failed
    prepare has performed no alias copies but may retain a private prefix. -/
def AliasResult (fresh : Nat → page_entry.PhysicalFrame)
    (m : RearrangeModel) (a b : mapping.UserPage) (count : Std.Usize)
    (r : core.result.Result Unit mapping.MappingError) (out : RearrangeModel) : Prop :=
  (r = .Err .NeedPages ∧ ∃ n ≤ count.val, out = preparedPrefix fresh m a.val n) ∨
  (r = .Ok () ∧
    let snapshot := if a = b then m else preparedPrefix fresh m a.val count.val
    out.netRetain = snapshot.netRetain ∧
    (∀ k, k < count.val → out.entries (b.val + k * 4096) = snapshot.entries (a.val + k * 4096)) ∧
    (∀ va, ¬ inPageRange b.val count.val va → out.entries va = snapshot.entries va))

theorem rearrange_cow_alias_spec
    (fresh : Nat → page_entry.PhysicalFrame)
    (m : RearrangeModel) (a b : mapping.UserPage) (count : Std.Usize)
    (ha : ArchAbi.Spec.validUserPage a.bv) (hb : ArchAbi.Spec.validUserPage b.bv)
    (hca : count.val > 0 → validUserOffset a (count.val - 1))
    (hcb : count.val > 0 → validUserOffset b (count.val - 1)) :
    mapping.rearrange (cowOps fresh) m a b count false ⦃ res =>
      AliasResult fresh m a b count res.1 res.2 ⦄ := by
  unfold AliasResult
  by_cases h0 : count = 0#usize
  · subst count
    have hz := rearrange_zero_or_same m a b 0#usize false (Or.inl rfl) (cowOps fresh)
    step as ⟨res, hres⟩
    subst res
    simp [preparedPrefix]
  have hpos : count.val > 0 := by scalar_tac
  by_cases hab : a = b
  · subst b
    have hz := rearrange_zero_or_same m a a count false (Or.inr ⟨rfl, hca hpos⟩) (cowOps fresh)
    step as ⟨res, hres⟩
    subst res
    simp
  unfold mapping.rearrange
  simp only [h0, ↓reduceIte]
  step as ⟨last, hlast⟩
  have hlast_val : last.val = count.val - 1 := by
    have h1 : (1#usize).val = 1 := by scalar_tac
    omega
  have hoff_a := userPage_offset_spec a last
  step as ⟨ra, _, hok_a, _⟩
  obtain ⟨pa, rfl, _⟩ := hok_a (by rw [hlast_val]; exact hca hpos)
  simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
  have hoff_b := userPage_offset_spec b last
  step as ⟨rb, _, hok_b, _⟩
  obtain ⟨pb, rfl, _⟩ := hok_b (by rw [hlast_val]; exact hcb hpos)
  simp only [userPage_eq_spec, Std.bind_ok, decide_eq_true_eq, hab, ↓reduceIte]
  have hprep := prepare_cow_prefix fresh m a b count ha hb hca hcb
  step as ⟨r, state, h⟩
  rcases h with ⟨rfl, hp⟩ | ⟨rfl, rfl⟩
  · simpa [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, WP.spec_ok]
      using hp
  · simp only [Std.bind_ok]
    have hap := rearrange_apply_alias_spec (cowOps fresh).private_alias
      (preparedPrefix fresh m a.val count.val) a b count ha hb hab hca hcb
    unfold cowOps at *
    step as ⟨res, hok, hnr, hin, hout⟩
    exact Or.inr ⟨hok, hnr, hin, hout⟩

/-- Core disjoint swap loop proof for `mapping.rearrange_apply` (`swap = true`):
    swaps every pair `(a + k*4096, b + k*4096)` in ascending order with balanced
    `retain`/`release` (`netRetain` unchanged) and leaves all pages outside both
    ranges untouched. -/
private theorem rearrange_apply_swap_spec
    (m0 : RearrangeModel) (a b : mapping.UserPage) (count : Std.Usize)
    (ha : ArchAbi.Spec.validUserPage a.bv)
    (hb : ArchAbi.Spec.validUserPage b.bv)
    (hca : count.val > 0 → validUserOffset a (count.val - 1))
    (hcb : count.val > 0 → validUserOffset b (count.val - 1))
    (hdisj : ∀ va, ¬ (inPageRange a.val count.val va ∧ inPageRange b.val count.val va)) :
    mapping.rearrange_apply RearrangeModel.ops m0 a b count true ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      res.2.netRetain = m0.netRetain ∧
      (∀ k, k < count.val →
        res.2.entries (a.val + k * 4096) = m0.entries (b.val + k * 4096) ∧
        res.2.entries (b.val + k * 4096) = m0.entries (a.val + k * 4096)) ∧
      (∀ va, ¬ inPageRange a.val count.val va → ¬ inPageRange b.val count.val va →
        res.2.entries va = m0.entries va) ⦄ := by
  unfold mapping.rearrange_apply mapping.rearrange_apply_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, step) : RearrangeModel × Std.Usize) => count.val - step.val)
    (inv := fun ((m1, step) : RearrangeModel × Std.Usize) =>
      step.val ≤ count.val ∧
      m1.netRetain = m0.netRetain ∧
      (∀ k, k < step.val →
        m1.entries (a.val + k * 4096) = m0.entries (b.val + k * 4096) ∧
        m1.entries (b.val + k * 4096) = m0.entries (a.val + k * 4096)) ∧
      (∀ va, ¬ inPageRange a.val step.val va → ¬ inPageRange b.val step.val va →
        m1.entries va = m0.entries va))
  · rintro ⟨m1, step_u⟩ ⟨hstep, hnr, hdone, hout⟩
    unfold mapping.rearrange_apply_loop.body
    dsimp only
    by_cases hlt : step_u < count
    · simp only [hlt, ↓reduceIte, Std.bind_ok]
      have hstep_lt : step_u.val < count.val := by scalar_tac
      have hvo_a : validUserOffset a step_u.val :=
        validUserOffset_mono ha (hca (by omega)) (by omega)
      have hvo_b : validUserOffset b step_u.val :=
        validUserOffset_mono hb (hcb (by omega)) (by omega)
      have hoff_a := userPage_offset_spec a step_u
      step as ⟨ra, _, hok_a, _⟩
      obtain ⟨pa, rfl, hpa_val⟩ := hok_a hvo_a
      simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
      have hoff_b := userPage_offset_spec b step_u
      step as ⟨rb, _, hok_b, _⟩
      obtain ⟨pb, rfl, hpb_val⟩ := hok_b hvo_b
      simp only [Std.bind_ok, RearrangeModel.ops]
      step as ⟨step2, hstep2⟩
      have h1 : (1#usize).val = 1 := by scalar_tac
      have hstep2_val : step2.val = step_u.val + 1 := by omega
      have hpa_ne_pb : pa.val ≠ pb.val := by
        intro heq
        apply hdisj pa.val
        exact ⟨(inPageRange_iff _ _ _).mpr ⟨step_u.val, hstep_lt, hpa_val⟩,
               (inPageRange_iff _ _ _).mpr ⟨step_u.val, hstep_lt, by rw [heq, hpb_val]⟩⟩
      have hpa_orig : m1.entries pa.val = m0.entries (a.val + step_u.val * 4096) := by
        rw [hpa_val]
        apply hout
        · rw [inPageRange_iff]; rintro ⟨k, hk, heq⟩; omega
        · rw [inPageRange_iff]; rintro ⟨k, hk, heq⟩
          exact hdisj (a.val + step_u.val * 4096)
            ⟨(inPageRange_iff _ _ _).mpr ⟨step_u.val, hstep_lt, rfl⟩,
             (inPageRange_iff _ _ _).mpr ⟨k, by omega, heq⟩⟩
      have hpb_orig : m1.entries pb.val = m0.entries (b.val + step_u.val * 4096) := by
        rw [hpb_val]
        apply hout
        · rw [inPageRange_iff]; rintro ⟨k, hk, heq⟩
          exact hdisj (b.val + step_u.val * 4096)
            ⟨(inPageRange_iff _ _ _).mpr ⟨k, by omega, heq⟩,
             (inPageRange_iff _ _ _).mpr ⟨step_u.val, hstep_lt, rfl⟩⟩
        · rw [inPageRange_iff]; rintro ⟨k, hk, heq⟩; omega
      refine ⟨by omega, by omega, ?_, ?_, by omega⟩
      · intro k hk
        by_cases hkeq : k = step_u.val
        · subst hkeq
          rw [← hpa_orig, ← hpb_orig]
          simp only [← hpa_val, ← hpb_val, hpa_ne_pb, ↓reduceIte]
          exact ⟨trivial, trivial⟩
        · have hne_aa : a.val + k * 4096 ≠ pa.val := by omega
          have hne_ab : a.val + k * 4096 ≠ pb.val := by
            intro heq
            exact hdisj (a.val + k * 4096)
              ⟨(inPageRange_iff _ _ _).mpr ⟨k, by omega, rfl⟩,
               (inPageRange_iff _ _ _).mpr ⟨step_u.val, hstep_lt, by rw [heq, hpb_val]⟩⟩
          have hne_ba : b.val + k * 4096 ≠ pa.val := by
            intro heq
            exact hdisj (b.val + k * 4096)
              ⟨(inPageRange_iff _ _ _).mpr ⟨step_u.val, hstep_lt, by rw [heq, hpa_val]⟩,
               (inPageRange_iff _ _ _).mpr ⟨k, by omega, rfl⟩⟩
          have hne_bb : b.val + k * 4096 ≠ pb.val := by omega
          simp only [hne_aa, hne_ab, hne_ba, hne_bb, ↓reduceIte]
          exact hdone k (by omega)
      · intro va hna hnb
        have hne_a : va ≠ pa.val := by
          intro heq; apply hna; rw [inPageRange_iff]
          exact ⟨step_u.val, by omega, by rw [heq, hpa_val]⟩
        have hne_b : va ≠ pb.val := by
          intro heq; apply hnb; rw [inPageRange_iff]
          exact ⟨step_u.val, by omega, by rw [heq, hpb_val]⟩
        simp only [hne_a, hne_b, ↓reduceIte]
        apply hout
        · intro hin; apply hna; rw [inPageRange_iff] at hin ⊢
          rcases hin with ⟨k, hk, rfl⟩; exact ⟨k, by omega, rfl⟩
        · intro hin; apply hnb; rw [inPageRange_iff] at hin ⊢
          rcases hin with ⟨k, hk, rfl⟩; exact ⟨k, by omega, rfl⟩
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have heq : step_u.val = count.val := by scalar_tac
      rw [heq] at hdone hout
      exact ⟨trivial, hnr, hdone, hout⟩
  · exact ⟨by simp, rfl, by intro k hk; simp at hk, fun _ _ _ => rfl⟩

/-- End-to-end disjoint swap theorem for real Rust `mapping::rearrange` (`swap = true`),
    including balanced `retain`/`release` (`netRetain` unchanged). -/
theorem rearrange_swap_spec
    (m : RearrangeModel) (a b : mapping.UserPage) (count : Std.Usize)
    (ha : ArchAbi.Spec.validUserPage a.bv)
    (hb : ArchAbi.Spec.validUserPage b.bv)
    (hca : count.val > 0 → validUserOffset a (count.val - 1))
    (hcb : count.val > 0 → validUserOffset b (count.val - 1))
    (hdisj : ∀ va, ¬ (inPageRange a.val count.val va ∧ inPageRange b.val count.val va))
    (hno_fail : m.failPrepAt = none) :
    mapping.rearrange RearrangeModel.ops m a b count true ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      res.2.netRetain = m.netRetain ∧
      (∀ k, k < count.val →
        res.2.entries (a.val + k * 4096) = m.entries (b.val + k * 4096) ∧
        res.2.entries (b.val + k * 4096) = m.entries (a.val + k * 4096)) ∧
      (∀ va, ¬ inPageRange a.val count.val va → ¬ inPageRange b.val count.val va →
        res.2.entries va = m.entries va) ⦄ := by
  by_cases h0 : count = 0#usize
  · subst h0
    have hz := rearrange_zero_or_same m a b 0#usize true (Or.inl rfl)
    step as ⟨res, hres⟩
    subst hres
    dsimp only
    have hc0 : (0#usize).val = 0 := by scalar_tac
    exact ⟨rfl, rfl, by intro k hk; omega, fun _ _ _ => rfl⟩
  · have hpos : count.val > 0 := by scalar_tac
    have hab : a ≠ b := by
      intro heq; subst heq
      exact hdisj a.val ⟨(inPageRange_iff _ _ _).mpr ⟨0, hpos, by simp⟩,
                         (inPageRange_iff _ _ _).mpr ⟨0, hpos, by simp⟩⟩
    unfold mapping.rearrange
    simp only [h0, ↓reduceIte]
    step as ⟨last, hlast⟩
    have hlast_val : last.val = count.val - 1 := by
      have h1 : (1#usize).val = 1 := by scalar_tac
      omega
    have hoff_a := userPage_offset_spec a last
    step as ⟨ra, _, hok_a, _⟩
    obtain ⟨pa, rfl, _⟩ := hok_a (by rw [hlast_val]; exact hca hpos)
    simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
    have hoff_b := userPage_offset_spec b last
    step as ⟨rb, _, hok_b, _⟩
    obtain ⟨pb, rfl, _⟩ := hok_b (by rw [hlast_val]; exact hcb hpos)
    simp only [userPage_eq_spec, Std.bind_ok, decide_eq_true_eq, hab, ↓reduceIte]
    have hprep := rearrange_prepare_spec m a b count true ha hb hca hcb
    step as ⟨r_prep, ops1, hops1, hprep_ok, _⟩
    subst ops1
    rw [hprep_ok (fun _ _ => by simp [hno_fail])]
    simp only [Std.bind_ok]
    exact rearrange_apply_swap_spec m a b count ha hb hca hcb hdisj

-- ============================================================================
-- Backend Conformance Contracts (Zero Custom Axioms)
-- ============================================================================

/-- Conformance obligation for `EditMappings`: running the extracted
    `mapping.edit_range` on backend `inst` refines running it on
    `EditModel.ops freshFrame`. -/
abbrev EditConformsBody (B : Type) (inst : mapping.EditMappings B)
    (toModel : B → EditModel)
    (freshFrame : Nat → page_entry.PhysicalFrame) : Prop :=
  ∀ (b : B) (start : mapping.UserPage) (count : Std.Usize)
    (op : mapping.Edit) (zero : page_entry.PhysicalFrame)
    (P : core.result.Result Unit mapping.MappingFailure → EditModel → Prop),
    mapping.edit_range (EditModel.ops freshFrame)
      (toModel b) start count op zero ⦃ mres => P mres.1 mres.2 ⦄ →
    mapping.edit_range inst b start count op zero ⦃ res => P res.1 (toModel res.2) ⦄

/-- Conformance obligation for `Rearrange`: running the extracted
    `mapping.rearrange` on backend `inst` refines running it on
    `RearrangeModel.ops`. -/
abbrev RearrangeConformsBody (B : Type) (inst : mapping.Rearrange B)
    (toModel : B → RearrangeModel) : Prop :=
  ∀ (b : B) (a dst : mapping.UserPage) (count : Std.Usize) (swap : Bool)
    (P : core.result.Result Unit mapping.MappingError → RearrangeModel → Prop),
    mapping.rearrange RearrangeModel.ops
      (toModel b) a dst count swap ⦃ mres => P mres.1 mres.2 ⦄ →
    mapping.rearrange inst b a dst count swap ⦃ res => P res.1 (toModel res.2) ⦄

/-- Proves that both backend conformance contracts are satisfiable (consistent):
    `EditModel` and `RearrangeModel` satisfy them identically using ZERO custom
    axioms. -/
theorem mapping_contracts_satisfiable :
    (∃ (B : Type) (inst : mapping.EditMappings B) (toModel : B → EditModel)
       (freshFrame : Nat → page_entry.PhysicalFrame),
      EditConformsBody B inst toModel freshFrame) ∧
    (∃ (B : Type) (inst : mapping.Rearrange B) (toModel : B → RearrangeModel),
      RearrangeConformsBody B inst toModel) := by
  let zeroFrame : page_entry.PhysicalFrame := Array.repeat 5#usize 0#u8
  refine ⟨⟨EditModel,
      EditModel.ops (fun _ => zeroFrame),
      id, fun _ => zeroFrame, fun _ _ _ _ _ _ h => h⟩,
    ⟨RearrangeModel,
      RearrangeModel.ops,
      id, fun _ _ _ _ _ _ h => h⟩⟩

end ArchAbi.MappingProofs
