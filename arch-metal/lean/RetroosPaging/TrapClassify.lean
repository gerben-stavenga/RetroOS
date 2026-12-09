import Aeneas
import RetroosPaging.TrapCore
import ArchAbi.Headline

/-!
  # Ring-3 guest trap routing (`arch-x86/src/trap.rs`)

  `glue/traps.rs::guest_trap` is a thin shell: it reads the CPU state, calls
  the extracted `trap_core::route_guest_trap`, and applies the returned
  `GuestTrapAction`. This file proves, with no axioms, that `route_guest_trap`:

  * is total: it never panics or fails, for any 64-bit vector, mode, error
    code, flags, and code-segment classification;
  * services every hardware interrupt (`0xE0..=0xFE`) as `HardwareIrq`;
  * routes `#PF` (14) to `PageFault`, `0xDF` to `ToggleVm86`, and `INT3` (3) /
    `SYSCALL` (256) to `Syscall`;
  * never reflects a `#GP` to the ring-3 `#GP` handler (`ReflectGp`) unless
    `vector = 13`, `mode ≠ Mode64`, `flat_code = false`, and `err_code = 0`;
  * reflects a non-`#GP` soft interrupt (`ReflectSoftInt v false`) iff
    `0x13 < vector < 0xDF` and `mode = Mode32`;
  * routes `#DB` (1) as an ordinary `ReflectException` in every mode;
  * reaches `Impossible` iff `vector > 256` (which `entry.asm` never produces).
-/

open Aeneas Aeneas.Std Result trap_core

namespace RetroosPaging.TrapClassify

/-- What `route_guest_trap` promises about its returned `GuestTrapAction`. -/
def RouteSpec (v : Nat) (mode : arch_abi.UserMode) (err : Nat) (flat : Bool)
    (a : GuestTrapAction) : Prop :=
  let hw := 0xE0 ≤ v ∧ v ≤ 0xFE
  (hw → ∃ irq, a = .HardwareIrq irq ∧ irq.val = v) ∧
  (a = .Impossible ↔ 256 < v) ∧
  (a = .Syscall ↔ v = 3 ∨ v = 256) ∧
  (a = .PageFault ↔ v = 14) ∧
  (a = .ToggleVm86 ↔ v = 0xDF) ∧
  (a = .ReflectGp → v = 13 ∧ mode ≠ .Mode64 ∧ flat = false ∧ err = 0) ∧
  (v = 1 → ∃ t, a = .ReflectException t 1#u8) ∧
  (∀ e, a = .ReflectSoftInt e false → e.val = v ∧ 0x13 < v ∧ v < 0xDF ∧ mode = .Mode32) ∧
  (0x13 < v → v < 0xDF → mode = .Mode32 → ∃ e, a = .ReflectSoftInt e false ∧ e.val = v)

@[local step]
private theorem u64_shr_3 (x : Std.U64) : (x >>> 3#i32) ⦃ _ => True ⦄ := by step*

@[local step]
private theorem classify_target_total (mode : arch_abi.UserMode) (vec : Std.U8) (flat : Bool) :
    classify_user_exception_target mode vec flat ⦃ _ => True ⦄ := by
  unfold classify_user_exception_target
  cases mode <;> split_ifs <;> simp only [WP.spec_ok]

@[local step]
private theorem is_hw_irq_spec_local (v : Std.U64) :
    is_hw_irq v ⦃ b => b = true ↔ 0xE0 ≤ v.val ∧ v.val ≤ 0xFE ⦄ := by
  unfold is_hw_irq HW_IRQ_FIRST HW_IRQ_LAST
  split_ifs <;> simp only [WP.spec_ok] <;> constructor <;> intros <;> scalar_tac

@[local step]
private theorem is_mode32_spec_local (mode : arch_abi.UserMode) :
    is_mode32 mode ⦃ b => b = true ↔ mode = .Mode32 ⦄ := by
  cases mode <;> simp [is_mode32, WP.spec_ok]

@[local step]
private theorem is_mode64_spec_local (mode : arch_abi.UserMode) :
    is_mode64 mode ⦃ b => b = true ↔ mode = .Mode64 ⦄ := by
  cases mode <;> simp [is_mode64, WP.spec_ok]

/-- The extracted `trap_core::route_guest_trap` is total and meets `RouteSpec`. -/
@[retroos_headline]
theorem route_guest_trap_spec (v : U64) (mode : arch_abi.UserMode)
    (err rflags : U64) (flat : Bool) :
    route_guest_trap v mode err rflags flat ⦃ a => RouteSpec v.val mode err.val flat a ⦄ := by
  unfold route_guest_trap VEC_GP VEC_PF arch_abi.TOGGLE_VM86_VECTOR VEC_BREAKPOINT
    LAST_EXCEPTION SYSCALL LAST_IDT_VECTOR arch_abi.USER_INT_VEC_START arch_abi.USER_INT_VEC_END
    arch_abi.eflags.VIF_FLAG arch_abi.eflags.VIP_FLAG
  step as ⟨_, _, _⟩
  step as ⟨_, _, _⟩
  step as ⟨_, _, _⟩
  step as ⟨vif_vip, _⟩
  step as ⟨hw, hhw⟩
  by_cases hwt : hw = true
  · simp only [hwt, ↓reduceIte]
    have hrange := hhw.mp hwt
    step as ⟨i, hi⟩
    simp only [RouteSpec]
    refine ⟨fun _ => ⟨i, rfl, by scalar_tac⟩, by simp; omega, by simp; omega,
      by simp; omega, by simp; omega, by simp, by intros; omega, by simp, by intros; omega⟩
  · simp only [hwt, Bool.false_eq_true, ↓reduceIte]
    have hnohw : ¬(0xE0 ≤ v.val ∧ v.val ≤ 0xFE) := fun h => hwt (hhw.mpr h)
    by_cases h13 : v = 13#u64
    · subst h13
      simp only [↓reduceIte]
      step as ⟨m64, hm64⟩
      by_cases hm64t : m64 = true
      · simp only [hm64t, ↓reduceIte, WP.spec_ok]
        simp [RouteSpec]
      · have hne64 : mode ≠ .Mode64 := fun h => hm64t (hm64.mpr h)
        simp only [hm64t, Bool.false_eq_true, ↓reduceIte]
        step as ⟨i, _, _⟩
        step as ⟨i1, _, _⟩
        by_cases hsoft : i1 = ERR_IDT
        · simp only [hsoft, ↓reduceIte]
          step*
          simp [RouteSpec]
        · simp only [hsoft, ↓reduceIte]
          step as ⟨i2, _, _⟩
          by_cases hvif : i2 = vif_vip
          · simp only [hvif, ↓reduceIte, WP.spec_ok]
            simp [RouteSpec]
          · simp only [hvif, ↓reduceIte]
            by_cases herr : err = 0#u64
            · simp only [herr, ↓reduceIte]
              by_cases hflat : flat = true
              · simp only [hflat, ↓reduceIte]
                step*
                simp [RouteSpec]
              · simp only [hflat, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
                simp [RouteSpec, hne64]
            · simp only [herr, ↓reduceIte]
              step*
              simp [RouteSpec]
    · simp only [h13, ↓reduceIte]
      by_cases h14 : v = 14#u64
      · subst h14
        simp only [↓reduceIte, WP.spec_ok]
        simp [RouteSpec]
      · simp only [h14, ↓reduceIte]
        step as ⟨c_df, hc_df⟩
        have hc_df_eq : c_df = 223#u64 := by scalar_tac
        subst hc_df_eq
        by_cases hdf : v = 223#u64
        · subst hdf
          simp only [↓reduceIte, WP.spec_ok]
          simp [RouteSpec]
        · simp only [hdf, ↓reduceIte]
          by_cases h3 : v = 3#u64
          · subst h3
            simp only [↓reduceIte, WP.spec_ok]
            simp [RouteSpec]
          · simp only [h3, ↓reduceIte]
            by_cases h256 : v = 256#u64
            · subst h256
              simp only [↓reduceIte, WP.spec_ok]
              simp [RouteSpec]
            · simp only [h256, ↓reduceIte]
              have hv3 : v.val ≠ 3 := fun h => h3 (by scalar_tac)
              have hv14 : v.val ≠ 14 := fun h => h14 (by scalar_tac)
              have hvdf : v.val ≠ 223 := fun h => hdf (by scalar_tac)
              have hv256 : v.val ≠ 256 := fun h => h256 (by scalar_tac)
              by_cases hex : v ≤ 19#u64
              · simp only [hex, ↓reduceIte]
                step as ⟨v8, hv8⟩
                step as ⟨t⟩
                simp only [RouteSpec]
                refine ⟨by omega, by simp; scalar_tac, by simp; omega, by simp; omega,
                  by simp; omega, by simp, ?_, by simp, by intros; scalar_tac⟩
                intro hv1
                have hv8_1 : v8 = 1#u8 := by scalar_tac
                exact ⟨t, by rw [hv8_1]⟩
              · simp only [hex, ↓reduceIte]
                step as ⟨c_start, hc_start⟩
                have hc_start_eq : c_start = 20#u64 := by scalar_tac
                subst hc_start_eq
                by_cases hge20 : v ≥ 20#u64
                · simp only [hge20, ↓reduceIte]
                  step as ⟨c_end, hc_end⟩
                  have hc_end_eq : c_end = 223#u64 := by scalar_tac
                  subst hc_end_eq
                  by_cases hltdf : v < 223#u64
                  · simp only [hltdf, ↓reduceIte]
                    step as ⟨m32, hm32⟩
                    by_cases hm32t : m32 = true
                    · simp only [hm32t, ↓reduceIte]
                      have hm32eq := hm32.mp hm32t
                      step as ⟨v8, hv8⟩
                      simp only [RouteSpec]
                      refine ⟨by omega, by simp; scalar_tac, by simp; omega, by simp; omega,
                        by simp; omega, by simp, by intro; scalar_tac, ?_, ?_⟩
                      · rintro e ⟨⟩; exact ⟨by scalar_tac, by scalar_tac, by scalar_tac, hm32eq⟩
                      · intros; exact ⟨v8, rfl, by scalar_tac⟩
                    · simp only [hm32t, Bool.false_eq_true, ↓reduceIte]
                      have hnem32 : mode ≠ .Mode32 := fun h => hm32t (hm32.mpr h)
                      have hle255 : v ≤ 255#u64 := by scalar_tac
                      simp only [hle255, ↓reduceIte]
                      step as ⟨v8, hv8⟩
                      step as ⟨t⟩
                      simp only [RouteSpec]
                      refine ⟨by omega, by simp; scalar_tac, by simp; omega, by simp; omega,
                        by simp; omega, by simp, by intro; scalar_tac, by simp,
                        fun _ _ h => absurd h hnem32⟩
                  · simp only [hltdf, ↓reduceIte]
                    by_cases hle255 : v ≤ 255#u64
                    · simp only [hle255, ↓reduceIte]
                      step as ⟨v8, hv8⟩
                      step as ⟨t⟩
                      simp only [RouteSpec]
                      refine ⟨fun h => absurd h hnohw, by simp; scalar_tac, by simp; omega,
                        by simp; omega, by simp; omega, by simp, by intro; scalar_tac,
                        by simp, by intros; scalar_tac⟩
                    · simp only [hle255, ↓reduceIte, WP.spec_ok, RouteSpec]
                      refine ⟨fun h => absurd h hnohw, by simp; scalar_tac, by simp; omega,
                        by simp; omega, by simp; omega, by simp, by intro; scalar_tac,
                        by simp, by intros; scalar_tac⟩
                · exfalso; scalar_tac

end RetroosPaging.TrapClassify
