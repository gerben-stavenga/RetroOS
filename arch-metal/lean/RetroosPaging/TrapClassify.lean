import Aeneas
import RetroosPaging.TrapCore
import ArchAbi.Headline

/-!
  # Ring-3 trap classification (`arch-metal/src/trap_core.rs`)

  `traps::guest_trap` is glue: it reads the CPU state, calls the extracted
  `trap_core::classify`, and performs the action for the returned class. This
  file proves, with no axioms, that the classification

  * is total: it never panics or fails, for any 64-bit vector, mode and flags;
  * services every hardware interrupt as one;
  * reports CPU exceptions and soft interrupts with their exact vector, keeps
    `INT3`/`INTO` (the only user-raisable exception vectors) as soft
    interrupts, and keeps `SYSCALL` (synthetic vector 256) distinct from every
    `INT n`;
  * reflects a ring-3 soft interrupt back to ring 3 (`Reflect`, never the
    kernel) exactly for an unstepped user-range `INT n` from 32-bit code, and
    keeps 64-bit, VM86 and stepped ones as kernel soft interrupts;
  * only runs the sensitive-instruction monitor for a non-64-bit `#GP`, and
    only resumes without the kernel
    (stale TF) for a 64-bit `#DB`;
  * reaches `Impossible` (the glue's panic) exactly for vectors above 256,
    which `entry.asm` never produces.
-/

open Aeneas Aeneas.Std Result trap_core

namespace RetroosPaging.TrapClassify

/-- What `classify` promises about its result `c` for vector `v`. -/
def ClassifySpec (v : Nat) (mode : TrapMode) (hw st : Bool) (c : TrapClass) : Prop :=
  (hw = true → c = .HardwareIrq) ∧
  (hw = false → (c = .Impossible ↔ 256 < v)) ∧
  (c = .Syscall ↔ hw = false ∧ v = 256) ∧
  (c = .PageFault ↔ hw = false ∧ v = 14) ∧
  (c = .ToggleVm86 ↔ hw = false ∧ v = 0xDF) ∧
  (∀ e, c = .Exception e → e.val = v ∧ v ≤ 0x13 ∧ v ≠ 3 ∧ v ≠ 4) ∧
  (∀ e, c = .SoftInt e → e.val = v ∧ (v = 3 ∨ v = 4 ∨ (0x13 < v ∧ v ≤ 255))) ∧
  (hw = false → 0x13 < v → v ≤ 255 → v ≠ 0xDF → ∃ e, c = .SoftInt e ∨ c = .Reflect e) ∧
  (c = .Monitor ↔ hw = false ∧ v = 13 ∧ mode ≠ .Mode64) ∧
  (c = .ClearStaleTf → v = 1 ∧ mode = .Mode64) ∧
  (∀ e, c = .Reflect e → e.val = v ∧ 0x13 < v ∧ v < 0xDF ∧ v ≠ 0x80 ∧ mode = .Mode32 ∧ st = false) ∧
  (hw = false → 0x13 < v → v < 0xDF → v ≠ 0x80 → mode = .Mode32 → st = false → ∃ e, c = .Reflect e)

private theorem cast_u8_val (v : U64) (h : v.val ≤ 255) :
    (UScalar.cast .U8 v).val = v.val :=
  UScalar.cast_val_mod_pow_of_inBounds_eq _ _ (by simp [UScalarTy.numBits]; omega)

private theorem ne_of_val {v : U64} {n : U64} (h : v.val ≠ n.val) : ¬ v = n :=
  fun e => h (by rw [e])

/-- The extracted `trap_core::classify` is total and meets `ClassifySpec`. -/
@[retroos_headline]
theorem classify_spec (v : U64) (mode : TrapMode) (hw st : Bool) :
    ∃ c, classify v mode hw st = ok c ∧ ClassifySpec v.val mode hw st c := by
  unfold classify VEC_DEBUG VEC_GP VEC_PF TOGGLE_VM86 VEC_BREAKPOINT VEC_OVERFLOW
    LAST_EXCEPTION SYSCALL LAST_IDT_VECTOR USER_INT_FIRST USER_INT_END LINUX_INT
  cases hw
  case true => exact ⟨_, rfl, by simp [ClassifySpec]⟩
  case false =>
  simp only [Bool.false_eq_true, ↓reduceIte, lift]
  by_cases h1 : v.val = 1
  · have e : v = 1#u64 := by scalar_tac
    subst e
    cases mode <;> exact ⟨_, rfl, by simp [ClassifySpec]⟩
  simp only [ne_of_val (n := 1#u64) (by simpa using h1), ↓reduceIte]
  by_cases h13 : v.val = 13
  · have e : v = 13#u64 := by scalar_tac
    subst e
    cases mode <;> exact ⟨_, rfl, by simp [ClassifySpec]⟩
  simp only [ne_of_val (n := 13#u64) (by simpa using h13), ↓reduceIte]
  by_cases h14 : v.val = 14
  · have e : v = 14#u64 := by scalar_tac
    subst e
    exact ⟨_, rfl, by simp [ClassifySpec]⟩
  simp only [ne_of_val (n := 14#u64) (by simpa using h14), ↓reduceIte]
  by_cases hdf : v.val = 223
  · have e : v = 223#u64 := by scalar_tac
    subst e
    exact ⟨_, rfl, by simp [ClassifySpec]⟩
  simp only [ne_of_val (n := 223#u64) (by simpa using hdf), ↓reduceIte]
  by_cases h3 : v.val = 3
  · have e : v = 3#u64 := by scalar_tac
    subst e
    refine ⟨.SoftInt (UScalar.cast .U8 3#u64), by simp, ?_⟩
    have hc := cast_u8_val 3#u64 (by simp)
    simp only [ClassifySpec]
    refine ⟨by simp, by simp, by simp, by simp, by simp, by simp, ?_, ?_, by simp, by simp, by simp, by simp⟩
    · rintro e ⟨⟩; simp_all
    · intros; simp_all
  simp only [ne_of_val (n := 3#u64) (by simpa using h3), ↓reduceIte]
  by_cases h4 : v.val = 4
  · have e : v = 4#u64 := by scalar_tac
    subst e
    refine ⟨.SoftInt (UScalar.cast .U8 4#u64), by simp, ?_⟩
    have hc := cast_u8_val 4#u64 (by simp)
    simp only [ClassifySpec]
    refine ⟨by simp, by simp, by simp, by simp, by simp, by simp, ?_, ?_, by simp, by simp, by simp, by simp⟩
    · rintro e ⟨⟩; simp_all
    · intros; simp_all
  simp only [ne_of_val (n := 4#u64) (by simpa using h4), ↓reduceIte]
  by_cases hex : v.val ≤ 19
  · simp only [show v ≤ 19#u64 from by scalar_tac, ↓reduceIte]
    refine ⟨.Exception (UScalar.cast .U8 v), by simp, ?_⟩
    have hc := cast_u8_val v (by omega)
    simp only [ClassifySpec]
    refine ⟨by simp, by simp; omega, by simp; omega, by simp; omega, by simp; omega,
      ?_, by simp, ?_, by simp; omega, by simp, by simp, ?_⟩
    · rintro e ⟨⟩; omega
    · intros; omega
    · intros; omega
  simp only [show ¬ v ≤ 19#u64 from by scalar_tac, ↓reduceIte]
  by_cases h256 : v.val = 256
  · have e : v = 256#u64 := by scalar_tac
    subst e
    exact ⟨_, rfl, by simp [ClassifySpec]⟩
  simp only [ne_of_val (n := 256#u64) (by simpa using h256), ↓reduceIte]
  have hv : ¬ v.val ≤ 19 := hex
  -- The user-range reflection test, then the remaining direct-IDT soft
  -- interrupts and the impossible vectors.
  have leaf : ∀ c, (c = .Impossible ↔ 255 < v.val) →
      (∀ e, c = .SoftInt e → e.val = v.val ∧ v.val ≤ 255) →
      (∀ e, c = .Reflect e → e.val = v.val ∧ 0x13 < v.val ∧ v.val < 0xDF ∧ v.val ≠ 0x80 ∧
        mode = .Mode32 ∧ st = false) →
      (v.val ≤ 255 → ∃ e, c = .SoftInt e ∨ c = .Reflect e) →
      (v.val < 0xDF → v.val ≠ 0x80 → mode = .Mode32 → st = false → ∃ e, c = .Reflect e) →
      (c ≠ .HardwareIrq ∧ c ≠ .Syscall ∧ c ≠ .PageFault ∧ c ≠ .ToggleVm86 ∧
        (∀ e, c ≠ .Exception e) ∧ c ≠ .Monitor ∧ c ≠ .ClearStaleTf) →
      ClassifySpec v.val mode false st c := by
    intro c hi hs hr he hrx ⟨n1, n2, n3, n4, n5, n6, n7⟩
    simp only [ClassifySpec]
    refine ⟨by simp, fun _ => hi.trans ⟨fun h => by omega, fun h => by omega⟩,
      by simp [n2]; omega, by simp [n3]; omega,
      by simp [n4]; omega, fun e h => absurd h (n5 e), ?_, fun _ _ h2 _ => he h2,
      ⟨fun h => absurd h n6, fun ⟨_, h, _⟩ => absurd h h13⟩, fun h => absurd h n7, hr,
      fun _ _ h1 h2 h3 h4 => hrx h1 h2 h3 h4⟩
    rintro e rfl
    obtain ⟨h1, h2⟩ := hs e rfl
    exact ⟨h1, Or.inr (Or.inr ⟨by omega, h2⟩)⟩
  by_cases hidt : v.val ≤ 255
  · have hc := cast_u8_val v hidt
    have hle : v ≤ 255#u64 := by scalar_tac
    by_cases hr : 0x13 < v.val ∧ v.val < 0xDF ∧ v.val ≠ 0x80 ∧ mode = .Mode32 ∧ st = false
    · obtain ⟨_, h2, h3, rfl, rfl⟩ := hr
      have h128 : v ≠ 128#u64 := ne_of_val (by simpa using h3)
      simp only [show 20#u64 ≤ v from by scalar_tac, show v < 223#u64 from by scalar_tac,
        bne_iff_ne, ne_eq, h128, not_false_eq_true, is_mode32, bind_ok, ↓reduceIte,
        Bool.false_eq_true, hle]
      refine ⟨_, rfl, leaf _ (by simp; omega) (by simp) (by rintro e ⟨⟩; simp_all)
        (fun _ => ⟨_, Or.inr rfl⟩) (fun _ _ _ _ => ⟨_, rfl⟩) (by simp)⟩
    · refine ⟨.SoftInt (UScalar.cast .U8 v), ?_, leaf _ (by simp; omega) (by rintro e ⟨⟩; simp_all)
        (by simp) (fun _ => ⟨_, Or.inl rfl⟩) (fun h1 h2 h3 h4 => absurd ⟨by omega, h1, h2, h3, h4⟩ hr)
        (by simp)⟩
      cases mode <;> cases st <;>
        simp only [is_mode32, bind_ok, hle, ↓reduceIte, Bool.false_eq_true,
          bne_iff_ne, ne_eq] <;>
        split_ifs <;> first
          | rfl
          | (exfalso; apply hr; refine ⟨by omega, by scalar_tac, ?_, rfl, rfl⟩
             intro e; apply ‹¬ v = 128#u64›; scalar_tac)
  · have hgt : ¬ v ≤ 255#u64 := by scalar_tac
    refine ⟨.Impossible, ?_, leaf _ (by simp; omega) (by simp) (by simp) (by omega) (by omega) (by simp)⟩
    cases mode <;> cases st <;>
      simp only [is_mode32, bind_ok, hgt, ↓reduceIte, Bool.false_eq_true,
        bne_iff_ne, ne_eq] <;>
      split_ifs <;> first | rfl | (exfalso; scalar_tac)

end RetroosPaging.TrapClassify
