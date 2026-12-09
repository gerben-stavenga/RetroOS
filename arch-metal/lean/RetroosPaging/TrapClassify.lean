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
    kernel) exactly for a user-range `INT n` from 32-bit code, and keeps
    64-bit and VM86 ones as kernel soft interrupts;
  * routes a non-64-bit `#GP` from registers (`gp_route`), never decoding it;
  * interprets no TF: `#DB` is an ordinary exception in every mode, which
    the glue hands to the personality;
  * reaches `Impossible` (the glue's panic) exactly for vectors above 256,
    which `entry.asm` never produces.
-/

open Aeneas Aeneas.Std Result trap_core

namespace RetroosPaging.TrapClassify

/-- What `classify` promises about its result `c` for vector `v`. -/
def ClassifySpec (v : Nat) (mode : TrapMode) (hw : Bool) (c : TrapClass) : Prop :=
  (hw = true → c = .HardwareIrq) ∧
  (hw = false → (c = .Impossible ↔ 256 < v)) ∧
  (c = .Syscall ↔ hw = false ∧ (v = 3 ∨ v = 256)) ∧
  (c = .PageFault ↔ hw = false ∧ v = 14) ∧
  (c = .ToggleVm86 ↔ hw = false ∧ v = 0xDF) ∧
  (∀ e, c = .Exception e → e.val = v ∧ v ≤ 255 ∧ v ≠ 3 ∧ v ≠ 14 ∧ v ≠ 0xDF) ∧
  (c = .Gp ↔ hw = false ∧ v = 13 ∧ mode ≠ .Mode64) ∧
  (hw = false → v = 1 → ∃ e, c = .Exception e) ∧
  (∀ e, c = .Reflect e → e.val = v ∧ 0x13 < v ∧ v < 0xDF ∧ mode = .Mode32) ∧
  (hw = false → 0x13 < v → v < 0xDF → mode = .Mode32 → ∃ e, c = .Reflect e)

private theorem cast_u8_val (v : U64) (h : v.val ≤ 255) :
    (UScalar.cast .U8 v).val = v.val :=
  UScalar.cast_val_mod_pow_of_inBounds_eq _ _ (by simp [UScalarTy.numBits]; omega)

private theorem ne_of_val {v : U64} {n : U64} (h : v.val ≠ n.val) : ¬ v = n :=
  fun e => h (by rw [e])

/-- The extracted `trap_core::classify` is total and meets `ClassifySpec`. -/
@[retroos_headline]
theorem classify_spec (v : U64) (mode : TrapMode) (hw : Bool) :
    ∃ c, classify v mode hw = ok c ∧ ClassifySpec v.val mode hw c := by
  unfold classify VEC_GP VEC_PF TOGGLE_VM86 VEC_BREAKPOINT
    LAST_EXCEPTION SYSCALL LAST_IDT_VECTOR USER_INT_FIRST USER_INT_END
  cases hw
  case true => exact ⟨_, rfl, by simp [ClassifySpec]⟩
  case false =>
  simp only [Bool.false_eq_true, ↓reduceIte, lift]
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
    exact ⟨_, rfl, by simp [ClassifySpec]⟩
  simp only [ne_of_val (n := 3#u64) (by simpa using h3), ↓reduceIte]
  by_cases h256 : v.val = 256
  · have e : v = 256#u64 := by scalar_tac
    subst e
    exact ⟨_, rfl, by simp [ClassifySpec]⟩
  simp only [ne_of_val (n := 256#u64) (by simpa using h256), ↓reduceIte]
  by_cases hex : v.val ≤ 19
  · simp only [show v ≤ 19#u64 from by scalar_tac, ↓reduceIte]
    refine ⟨.Exception (UScalar.cast .U8 v), by simp, ?_⟩
    have hc := cast_u8_val v (by omega)
    simp only [ClassifySpec]
    refine ⟨by simp, by simp; omega, by simp; omega, by simp; omega, by simp; omega,
      ?_, by simp; omega, fun _ _ => ⟨_, rfl⟩, by simp, ?_⟩
    · rintro e ⟨⟩; omega
    · intros; omega
  simp only [show ¬ v ≤ 19#u64 from by scalar_tac, ↓reduceIte]
  by_cases hidt : v.val ≤ 255
  · have hc := cast_u8_val v hidt
    have hle : v ≤ 255#u64 := by scalar_tac
    by_cases hr : 0x13 < v.val ∧ v.val < 0xDF ∧ mode = .Mode32
    · obtain ⟨_, h2, rfl⟩ := hr
      simp only [show 20#u64 ≤ v from by scalar_tac, show v < 223#u64 from by scalar_tac,
        is_mode32, bind_ok, ↓reduceIte, hle]
      refine ⟨.Reflect (UScalar.cast .U8 v), rfl, ?_⟩
      simp only [ClassifySpec]
      refine ⟨by simp, by simp; omega, by simp; omega, by simp; omega, by simp; omega,
        by simp, by simp; omega, by intros; omega, ?_, fun _ _ _ _ => ⟨_, rfl⟩⟩
      rintro e ⟨⟩; simp_all
    · refine ⟨.Exception (UScalar.cast .U8 v), ?_, ?_⟩
      · cases mode <;>
          simp only [is_mode32, bind_ok, hle, ↓reduceIte, Bool.false_eq_true] <;>
          split_ifs <;> first
            | rfl
            | (exfalso; apply hr; exact ⟨by omega, by scalar_tac, rfl⟩)
      · simp only [ClassifySpec]
        refine ⟨by simp, by simp; omega, by simp; omega, by simp; omega, by simp; omega,
          ?_, by simp; omega, by intros; omega, by simp, ?_⟩
        · rintro e ⟨⟩; omega
        · intro _ h1 h2 h3; exact absurd ⟨h1, h2, h3⟩ hr
  · have hgt : ¬ v ≤ 255#u64 := by scalar_tac
    refine ⟨.Impossible, ?_, ?_⟩
    · cases mode <;>
        simp only [is_mode32, bind_ok, hgt, ↓reduceIte, Bool.false_eq_true] <;>
        split_ifs <;> first | rfl | (exfalso; scalar_tac)
    · simp only [ClassifySpec]
      refine ⟨by simp, by simp; omega, by simp; omega, by simp; omega, by simp; omega,
        by simp, by simp; omega, by intros; omega, by simp, by intros; omega⟩

/-- What `gp_route` promises: it is total and never reflects a `#GP` to
  arch-ring3 unless the code is a client's and the error code is zero. -/
def GpRouteSpec (err : Nat) (client : Bool) (r : GpRoute) : Prop :=
  r = .Reflect → client = true ∧ err = 0

@[local step] private theorem u64_shr_3 (x : Std.U64) : (x >>> 3#i32) ⦃ _ => True ⦄ := by step*

/-- The extracted `trap_core::gp_route` is total and meets `GpRouteSpec`. -/
@[retroos_headline]
theorem gp_route_spec (err : U64) (vif_vip client : Bool) :
    gp_route err vif_vip client ⦃ r => GpRouteSpec err.val client r ⦄ := by
  unfold gp_route
  simp only [lift]
  split_ifs <;> step* <;> simp_all [GpRouteSpec]

end RetroosPaging.TrapClassify
