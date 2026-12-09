import Aeneas
import RetroosPaging.TrapCore
import RetroosPaging.TrapClassify
import RetroosPaging.DescriptorsCore
import RetroosPaging.Ring3Isolation
import RetroosPaging.Ring0Trap

/-!
# Ring-0 Trap, Reflection, MSR Whitelist & Vector Normalization (`TrapGlue.lean`)

Proves properties directly on the Aeneas-extracted Rust functions in
`arch-x86/src/trap_core.rs` (called by `traps.rs` and `entry_frame.rs`):

1. **`is_hw_irq_spec`**: `0xE0..=0xFE` is strictly disjoint from exceptions,
   user soft-ints, `TOGGLE_VM86`, `SPURIOUS_IRQ`, and `SYSCALL`.
2. **`normalize_vector_never_impossible`**: `entry_frame::canonicalize`
   (`normalize_vector_core`) always yields a vector in `0..=256`, so
   `trap_core::classify` can NEVER return `TrapClass.Impossible`.
3. **`is_allowed_ring1_msr_spec`**: Ring-1 `RDMSR`/`WRMSR` is restricted to
   x2APIC (`0x800..=0x83F`) and `IA32_TSC_DEADLINE` (`0x6E0`), rejecting
   `EFER`, `STAR`/`LSTAR`/`CSTAR`/`SFMASK`, `FS_BASE`/`GS_BASE`/`KERNEL_GS_BASE`,
   `SYSENTER_*`, `APIC_BASE`, and `PAT`.
4. **`classify_user_exception_target_spec`**: exact exception landing routing.
5. **`reflect_user_trap_frame_guest_exit_safe`**: 32-bit trap reflection always
   clears `TF|DF|NT|RF|AC|VM`, sets Ring-3 segments, and passes `guest_exit_core`
   with `IOPL = 1, IF = 1`.
6. **`reflect_user_exception64_guest_exit_safe`**: 64-bit exception reflection
   clears `TF|DF|NT|RF|AC` and passes `guest_exit_core` with `IOPL = 1, IF = 1`.
7. **`try_toggle_vm86_guest_exit_safe`**: PM16 → VM86 toggle enforces
   `!is_vm86 ∧ base < 1 MiB ∧ base % 16 = 0`, bounds `cs/rip/rsp < 64 KiB`,
   sets `VM = 1`, and passes `guest_exit_core` with `IOPL = 1, IF = 1`.

Zero `sorry`s, zero RetroOS axioms.
-/

open Aeneas Aeneas.Std Result trap_core
open RetroosPaging.TrapClassify
open RetroosPaging.IntelCpu
open RetroosPaging.Ring3Isolation
open RetroosPaging.Ring0Trap

namespace RetroosPaging.TrapGlue

-- ============================================================================
-- 1. Hardware IRQ range & Vector Normalization
-- ============================================================================

/-- `is_hw_irq` matches `0xE0..=0xFE` and is disjoint from exceptions,
    user soft-ints, `TOGGLE_VM86`, `SPURIOUS_IRQ`, and `SYSCALL`. -/
theorem is_hw_irq_spec (v : Std.U64) :
    is_hw_irq v ⦃ b =>
      (b = true ↔ 0xE0 ≤ v.val ∧ v.val ≤ 0xFE) ∧
      (b = true → v.val > 0x13 ∧ v.val ≠ 0xDF ∧ v.val ≠ 0xFF ∧ v.val ≠ 256) ⦄ := by
  unfold is_hw_irq HW_IRQ_FIRST HW_IRQ_LAST
  split_ifs <;> simp only [WP.spec_ok] <;> constructor <;>
    (try constructor) <;> intros <;> scalar_tac

/-- After `normalize_vector_core` (called by `entry_frame::canonicalize`),
    every vector lies in `0..=256` and `trap_core::classify` NEVER returns `Impossible`. -/
theorem normalize_vector_never_impossible (raw : Std.U64) (mode : TrapMode) (hw : Bool) :
    normalize_vector_core raw ⦃ v =>
      v.val ≤ 256 ∧
      (raw.val = 256 → v.val = 256) ∧
      (raw.val ≠ 256 → v.val ≤ 255) ∧
      ∃ c, classify v mode hw = ok c ∧ c ≠ TrapClass.Impossible ⦄ := by
  unfold normalize_vector_core SYSCALL LAST_IDT_VECTOR
  by_cases h256 : raw = 256#u64
  · simp only [h256, ↓reduceIte, WP.spec_ok]
    obtain ⟨c, hcl, hspec⟩ := classify_spec 256#u64 mode hw
    refine ⟨by decide, fun _ => rfl, fun h => absurd rfl h, c, hcl, ?_⟩
    cases hw with
    | true => rw [hspec.1 rfl]; intro h; cases h
    | false => intro h; have := (hspec.2.1 rfl).mp h; scalar_tac
  · simp only [h256, ↓reduceIte, WP.spec_ok]
    have hv_le : (raw &&& 255#u64).val ≤ 255 := by
      have : (raw &&& 255#u64).bv ≤ 255#64 := by
        simp only [UScalar.bv_and]; change (raw.bv &&& 255#64) ≤ 255#64; bv_decide
      simpa [BitVec.le_def] using this
    obtain ⟨c, hcl, hspec⟩ := classify_spec (raw &&& 255#u64) mode hw
    refine ⟨by omega, fun h => absurd (UScalar.eq_of_val_eq h) h256, fun _ => hv_le, c, hcl, ?_⟩
    cases hw with
    | true => rw [hspec.1 rfl]; intro h; cases h
    | false => intro h; have := (hspec.2.1 rfl).mp h; omega

-- ============================================================================
-- 2. Ring-1 MSR Whitelist
-- ============================================================================

/-- `is_allowed_ring1_msr` admits ONLY x2APIC (`0x800..=0x83F`) and
    `IA32_TSC_DEADLINE` (`0x6E0`), blocking all privileged x86 control MSRs. -/
theorem is_allowed_ring1_msr_spec (msr : Std.U32) :
    is_allowed_ring1_msr msr ⦃ b =>
      (b = true ↔ (0x800 ≤ msr.val ∧ msr.val ≤ 0x83F) ∨ msr.val = 0x6E0) ∧
      (msr.val = 0xC0000080 → b = false) ∧ -- IA32_EFER
      (msr.val = 0xC0000081 → b = false) ∧ -- IA32_STAR
      (msr.val = 0xC0000082 → b = false) ∧ -- IA32_LSTAR
      (msr.val = 0xC0000083 → b = false) ∧ -- IA32_CSTAR
      (msr.val = 0xC0000084 → b = false) ∧ -- IA32_FMASK
      (msr.val = 0xC0000100 → b = false) ∧ -- IA32_FS_BASE
      (msr.val = 0xC0000101 → b = false) ∧ -- IA32_GS_BASE
      (msr.val = 0xC0000102 → b = false) ∧ -- IA32_KERNEL_GS_BASE
      (msr.val = 0x174      → b = false) ∧ -- IA32_SYSENTER_CS
      (msr.val = 0x175      → b = false) ∧ -- IA32_SYSENTER_ESP
      (msr.val = 0x176      → b = false) ∧ -- IA32_SYSENTER_EIP
      (msr.val = 0x1B       → b = false) ∧ -- IA32_APIC_BASE
      (msr.val = 0x277      → b = false)   -- IA32_PAT
      ⦄ := by
  unfold is_allowed_ring1_msr
  split_ifs <;> simp only [WP.spec_ok] <;>
    refine ⟨⟨?_, ?_⟩, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    intros <;> scalar_tac

-- ============================================================================
-- 3. Exception Target Classification
-- ============================================================================

/-- Exact routing of `classify_user_exception_target`. -/
theorem classify_user_exception_target_spec (mode : TrapMode) (vector : Std.U8) (is_flat : Bool) :
    classify_user_exception_target mode vector is_flat ⦃ t =>
      (mode = TrapMode.Mode64 → t = ExceptionTarget.Unhandled64) ∧
      (mode = TrapMode.Vm86   → t = ExceptionTarget.ExcDispatch32) ∧
      (mode = TrapMode.Mode32 → vector.val = 1 → t = ExceptionTarget.ExcDispatch32) ∧
      (mode = TrapMode.Mode32 → is_flat = false → t = ExceptionTarget.ExcDispatch32) ∧
      (mode = TrapMode.Mode32 → vector.val ≠ 1 → is_flat = true → t = ExceptionTarget.Unhandled32) ⦄ := by
  unfold classify_user_exception_target
  cases mode with
  | Mode64 => simp [WP.spec_ok]
  | Vm86   => simp [WP.spec_ok]
  | Mode32 =>
    by_cases h1 : vector = 1#u8
    · subst h1; simp [WP.spec_ok]
    · cases is_flat <;> simp [h1, WP.spec_ok]
      intro h; exact absurd (UScalar.eq_of_val_eq h) h1

-- ============================================================================
-- 4. Ring-3 Reflection & VM86 Toggle Compose Safely with `guest_exit_core`
-- ============================================================================

/-- Helper: any `(cs, rflags)` with `(cs &&& 3) = 3` or `(rflags &&& VM) ≠ 0`
    is accepted by `descriptors_core::guest_exit_core` with `IOPL = 1, IF = 1`. -/
private theorem guest_exit_core_some_of_ring3_or_vm86
    (cs rflags : Std.U64) (hardware_vif : Bool)
    (h : (rflags.bv &&& 0x20000#64) ≠ 0#64 ∨ (cs.bv &&& 3#64) = 3#64) :
    descriptors_core.guest_exit_core cs rflags hardware_vif ⦃ r =>
      ∃ rf', r = some rf' ∧ rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄ := by
  unfold descriptors_core.guest_exit_core descriptors_core.VM_FLAG_U64
  simp only [lift, Std.bind_ok]
  step as ⟨i, hi_eq, hi_bv⟩
  by_cases hvm : (rflags &&& i) != 0#u64
  · simp only [hvm, ↓reduceIte]
    have hsan := sanitize_ring3_rflags_core_spec rflags hardware_vif
    step as ⟨rf', hiopl, hif⟩
    exact ⟨rf', rfl, hiopl, hif⟩
  · simp only [hvm, Bool.false_eq_true, ↓reduceIte]
    have hvm0 : (rflags.bv &&& 0x20000#64) = 0#64 := by
      have h0 : rflags &&& i = 0#u64 := UScalar.eq_of_val_eq (by simpa [bne_iff_ne] using hvm)
      have := congrArg UScalar.bv h0
      rw [UScalar.bv_and, hi_bv] at this
      exact this
    have hcs3 : (cs.bv &&& 3#64) = 3#64 := h.resolve_left (fun hc => hc hvm0)
    have hcs_eq : cs &&& 3#u64 = 3#u64 := UScalar.eq_of_val_eq (by
      have := congrArg BitVec.toNat hcs3
      simpa [UScalar.bv_and] using this)
    simp only [hcs_eq, ↓reduceIte]
    have hsan := sanitize_ring3_rflags_core_spec rflags hardware_vif
    step as ⟨rf', hiopl, hif⟩
    exact ⟨rf', rfl, hiopl, hif⟩

/-- 32-bit trap reflection (`reflect_user_trap_frame_core`) sets Ring-3 segments,
    clears `TF | DF | NT | RF | AC | VM` + upper 32 bits, and ALWAYS passes
    `guest_exit_core` with `IOPL = 1, IF = 1`. -/
theorem reflect_user_trap_frame_guest_exit_safe
    (rflags entry user_cs user_ds arch_stack_top : Std.U64) (hardware_vif : Bool)
    (hring3 : (user_cs.bv &&& 3#64) = 3#64) :
    reflect_user_trap_frame_core rflags entry user_cs user_ds arch_stack_top ⦃ out =>
      out.cs = user_cs ∧
      out.ss = user_ds ∧
      out.rip = entry ∧
      out.rsp = arch_stack_top ∧
      (out.rflags.bv &&& 0x0007_4500#64) = 0#64 ∧
      (out.rflags.bv &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 ∧
      descriptors_core.guest_exit_core out.cs out.rflags hardware_vif ⦃ r =>
        ∃ rf', r = some rf' ∧ rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄ ⦄ := by
  unfold reflect_user_trap_frame_core CLEAR_TRAP32_RFLAGS
  simp only [lift, Std.bind_ok, WP.spec_ok]
  refine ⟨trivial, trivial, trivial, trivial, ?_, ?_, ?_⟩
  · simp only [UScalar.bv_and, UScalar.bv_not]
    change ((rflags.bv &&& (~~~0x0007_4500#64 &&& 0xFFFF_FFFF#64)) &&& 0x0007_4500#64) = 0#64
    bv_decide
  · simp only [UScalar.bv_and, UScalar.bv_not]
    change ((rflags.bv &&& (~~~0x0007_4500#64 &&& 0xFFFF_FFFF#64)) &&& 0xFFFF_FFFF_0000_0000#64) = 0#64
    bv_decide
  · exact guest_exit_core_some_of_ring3_or_vm86 user_cs _ hardware_vif (Or.inr hring3)

/-- 64-bit exception reflection (`reflect_user_exception64_rflags_core`) clears
    `TF | DF | NT | RF | AC`, and with any Ring-3 `user_cs64` ALWAYS passes
    `guest_exit_core` with `IOPL = 1, IF = 1`. -/
theorem reflect_user_exception64_guest_exit_safe
    (rflags user_cs64 : Std.U64) (hardware_vif : Bool)
    (hring3 : (user_cs64.bv &&& 3#64) = 3#64) :
    reflect_user_exception64_rflags_core rflags ⦃ rf =>
      (rf.bv &&& 0x0005_4500#64) = 0#64 ∧
      descriptors_core.guest_exit_core user_cs64 rf hardware_vif ⦃ r =>
        ∃ rf', r = some rf' ∧ rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄ ⦄ := by
  unfold reflect_user_exception64_rflags_core CLEAR_EXC64_RFLAGS
  simp only [lift, Std.bind_ok, WP.spec_ok]
  refine ⟨?_, guest_exit_core_some_of_ring3_or_vm86 user_cs64 _ hardware_vif (Or.inr hring3)⟩
  simp only [UScalar.bv_and, UScalar.bv_not]
  change ((rflags.bv &&& ~~~0x0005_4500#64) &&& 0x0005_4500#64) = 0#64
  bv_decide

/-- PM16 → VM86 toggle (`try_toggle_vm86_core`) enforces `!is_vm86`, `seg_base < 1 MiB`,
    paragraph alignment, 16-bit `cs/rip/rsp`, `ss = 0`, `VM = 1`, and ALWAYS passes
    `guest_exit_core` with `IOPL = 1, IF = 1`. -/
theorem try_toggle_vm86_guest_exit_safe
    (is_vm86 : Bool) (seg_base : Std.U32) (rip rsp rflags : Std.U64) (hardware_vif : Bool) :
    try_toggle_vm86_core is_vm86 seg_base rip rsp rflags ⦃ res =>
      (res.isSome ↔ is_vm86 = false ∧ seg_base.val < 0x10_0000 ∧ (seg_base.bv &&& 0xF#32) = 0#32) ∧
      ∀ out, res = some out →
        out.cs.val < 0x10000 ∧
        out.rip.val < 0x10000 ∧
        out.rsp.val < 0x10000 ∧
        out.ss.val = 0 ∧
        (out.rflags.bv &&& 0x20000#64) = 0x20000#64 ∧
        descriptors_core.guest_exit_core out.cs out.rflags hardware_vif ⦃ r =>
          ∃ rf', r = some rf' ∧ rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄ ⦄ := by
  unfold try_toggle_vm86_core EFLAGS_VM
  simp only [lift]
  cases is_vm86 with
  | true => simp [WP.spec_ok]
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    by_cases hge : seg_base ≥ 0x100000#u32
    · simp only [hge, ↓reduceIte, WP.spec_ok]
      refine ⟨⟨(fun h => by cases h), fun ⟨_, hlt, _⟩ => by scalar_tac⟩, fun _ h => by cases h⟩
    · simp only [hge, ↓reduceIte, Std.bind_ok]
      by_cases hne : (seg_base &&& 15#u32) != 0#u32
      · simp only [hne, ↓reduceIte, WP.spec_ok]
        refine ⟨⟨(fun h => by cases h), fun ⟨_, _, h0⟩ => ?_⟩, fun _ h => by cases h⟩
        have hlo0 : seg_base &&& 15#u32 = 0#u32 := UScalar.eq_of_val_eq (by
          have := congrArg BitVec.toNat h0; simpa [UScalar.bv_and] using this)
        simp [hlo0] at hne
      · simp only [hne, Bool.false_eq_true, ↓reduceIte]
        have hlo0 : (seg_base.bv &&& 0xF#32) = 0#32 := by
          have h0 : seg_base &&& 15#u32 = 0#u32 := UScalar.eq_of_val_eq (by simpa [bne_iff_ne] using hne)
          have := congrArg UScalar.bv h0
          simpa [UScalar.bv_and] using this
        have hlt : seg_base.val < 0x10_0000 := by scalar_tac
        have hshr : (seg_base >>> 4#i32) ⦃ sh => sh.val = seg_base.val / 16 ⦄ := by step*
        step as ⟨sh, hsh_val⟩
        refine ⟨⟨fun _ => ⟨hlt, hlo0⟩, fun _ => rfl⟩, ?_⟩
        rintro out ⟨⟩
        have hcs_lt : (UScalar.cast .U64 sh).val < 0x10000 := by
          have h1 : sh.val < 0x10000 := by omega
          simpa [UScalar.cast_val_mod_pow_of_inBounds_eq] using h1
        have hrip_lt : (rip &&& 65535#u64).val < 0x10000 := by
          have : (rip &&& 65535#u64).bv < 0x10000#64 := by
            simp only [UScalar.bv_and]; change (rip.bv &&& 65535#64) < 0x10000#64; bv_decide
          simpa [BitVec.lt_def] using this
        have hrsp_lt : (rsp &&& 65535#u64).val < 0x10000 := by
          have : (rsp &&& 65535#u64).bv < 0x10000#64 := by
            simp only [UScalar.bv_and]; change (rsp.bv &&& 65535#64) < 0x10000#64; bv_decide
          simpa [BitVec.lt_def] using this
        let rfVm : Std.U64 := rflags ||| 0x20000#u64
        have hvm1 : (rfVm.bv &&& 0x20000#64) = 0x20000#64 := by
          have hor : rfVm.bv = rflags.bv ||| 0x20000#64 := rfl
          rw [hor]; bv_decide
        refine ⟨hcs_lt, hrip_lt, hrsp_lt, rfl, hvm1, ?_⟩
        exact guest_exit_core_some_of_ring3_or_vm86 (UScalar.cast .U64 sh) rfVm hardware_vif
          (Or.inl (by rw [hvm1]; decide))

end RetroosPaging.TrapGlue
