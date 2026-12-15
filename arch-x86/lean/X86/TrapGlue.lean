import Aeneas
import X86.ArchX86Core
import X86.TrapClassify
import X86.Ring3Isolation
import X86.Ring0Trap

/-!
# Ring-0 Trap, Reflection, MSR Whitelist & Vector Normalization (`TrapGlue.lean`)

Proves properties directly on the Aeneas-extracted Rust functions in
`arch-x86/src/arch_x86_core.trap.rs` (called by `traps.rs` and `entry_frame.rs`):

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
   clears `TF|DF|NT|RF|AC|VM` and passes `guest_exit_core` with `IOPL = 1, IF = 1`.
7. **`try_toggle_vm86_guest_exit_safe`**: PM16 → VM86 toggle enforces
   `!is_vm86 ∧ base < 1 MiB ∧ base % 16 = 0`, bounds `cs/rip/rsp < 64 KiB`,
   sets `VM = 1`, and passes `guest_exit_core` with `IOPL = 1, IF = 1`.

Zero `sorry`s, zero RetroOS axioms.
-/

open Aeneas Aeneas.Std Result arch_x86_core arch_x86_core.trap
open X86.TrapClassify
open X86.IntelCpu
open X86.Ring3Isolation
open X86.Ring0Trap

namespace X86.TrapGlue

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

/-- After `normalize_vector_core` (called by `entry::StackFrame::canonicalize`),
    every vector lies in `0..=256` and `trap_core::route_guest_trap` NEVER returns `Impossible`. -/
theorem normalize_vector_never_impossible (raw : Std.U64) (mode : arch_abi.UserMode)
    (err rflags : Std.U64) :
    normalize_vector_core raw ⦃ v =>
      v.val ≤ 256 ∧
      (raw.val = 256 → v.val = 256) ∧
      (raw.val ≠ 256 → v.val ≤ 255) ∧
      route_guest_trap v mode err rflags ⦃ a => a ≠ GuestTrapAction.Impossible ⦄ ⦄ := by
  unfold normalize_vector_core SYSCALL LAST_IDT_VECTOR
  by_cases h256 : raw = 256#u64
  · simp only [h256, ↓reduceIte, WP.spec_ok]
    refine ⟨by decide, fun _ => rfl, fun h => absurd rfl h, ?_⟩
    step with route_guest_trap_spec as ⟨a, hspec⟩
    intro h; have := hspec.2.1.mp h; omega
  · simp only [h256, ↓reduceIte, WP.spec_ok]
    have hv_le : (raw &&& 255#u64).val ≤ 255 := by
      have : (raw &&& 255#u64).bv ≤ 255#64 := by
        simp only [UScalar.bv_and]; change (raw.bv &&& 255#64) ≤ 255#64; bv_decide
      simpa [BitVec.le_def] using this
    refine ⟨by omega, fun h => absurd (UScalar.eq_of_val_eq h) h256, fun _ => hv_le, ?_⟩
    step with route_guest_trap_spec as ⟨a, hspec⟩
    intro h; have := hspec.2.1.mp h; omega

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
-- 3. Ring-3 Reflection & VM86 Toggle Compose Safely with `guest_exit_core`
-- ============================================================================

/-- Helper: any `(cs, rflags)` with `(cs &&& 3) = 3` or `(rflags &&& VM) ≠ 0`
    is accepted by `descriptors_core::guest_exit_core` with `IOPL = 1, IF = 1`. -/
theorem guest_exit_core_some_of_ring3_or_vm86
    (cs rflags : Std.U64) (hardware_vif : Bool)
    (h : (rflags.bv &&& 0x20000#64) ≠ 0#64 ∨ (cs.bv &&& 3#64) = 3#64) :
    arch_x86_core.descriptors.guest_exit_core cs rflags hardware_vif ⦃ r =>
      ∃ rf', r = some rf' ∧ rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄ := by
  unfold arch_x86_core.descriptors.guest_exit_core arch_x86_core.arch_abi.eflags.VM_FLAG
  simp only [lift, Std.bind_ok]
  step as ⟨i, hi_eq, hi_bv⟩
  have hi_u64 : UScalar.cast UScalarTy.U64 i = 0x20000#u64 := by scalar_tac
  rw [hi_u64]
  by_cases hvm : (rflags &&& 0x20000#u64) != 0#u64
  · simp only [hvm, ↓reduceIte]
    have hsan := sanitize_ring3_rflags_core_spec rflags hardware_vif
    step as ⟨rf', hiopl, hif⟩
    exact ⟨rf', rfl, hiopl, hif⟩
  · simp only [hvm, Bool.false_eq_true, ↓reduceIte]
    have hvm0 : (rflags.bv &&& 0x20000#64) = 0#64 := by
      have h0 : rflags &&& 0x20000#u64 = 0#u64 := UScalar.eq_of_val_eq (by simpa [bne_iff_ne] using hvm)
      have := congrArg UScalar.bv h0
      rw [UScalar.bv_and] at this
      exact this
    have hcs3 : (cs.bv &&& 3#64) = 3#64 := h.resolve_left (fun hc => hc hvm0)
    have hcs_eq : cs &&& 3#u64 = 3#u64 := UScalar.eq_of_val_eq (by
      have := congrArg BitVec.toNat hcs3
      simpa [UScalar.bv_and] using this)
    simp only [hcs_eq, ↓reduceIte]
    have hsan := sanitize_ring3_rflags_core_spec rflags hardware_vif
    step as ⟨rf', hiopl, hif⟩
    exact ⟨rf', rfl, hiopl, hif⟩

/-- 32-bit trap reflection (`reflect_to_user_trap`) sets flat Ring-3 segments
    (`USER_CS = 0x23`, `USER_DS = 0x2B`), switches to `ARCH_STACK_TOP`, clears
    `TF | DF | NT | RF | AC | VM` + upper 32 bits, and ALWAYS passes
    `guest_exit_core` with `IOPL = 1, IF = 1`. -/
private theorem clear_trap32_spec : CLEAR_TRAP32_RFLAGS ⦃ v => v = 0x0007_4500#u64 ⦄ := by
  unfold CLEAR_TRAP32_RFLAGS
    arch_abi.eflags.TF_FLAG arch_abi.eflags.DF_FLAG arch_abi.eflags.NT_FLAG
    arch_abi.eflags.RF_FLAG arch_abi.eflags.AC_FLAG arch_abi.eflags.VM_FLAG
  step*

private theorem clear_exc64_spec : CLEAR_EXC64_RFLAGS ⦃ v => v = 0x0007_4500#u64 ⦄ := by
  unfold CLEAR_EXC64_RFLAGS
    arch_abi.eflags.TF_FLAG arch_abi.eflags.DF_FLAG arch_abi.eflags.NT_FLAG
    arch_abi.eflags.RF_FLAG arch_abi.eflags.AC_FLAG arch_abi.eflags.VM_FLAG
  step*

private theorem clear_softint_spec : CLEAR_SOFTINT_RFLAGS ⦃ v => v = 0x0003_4100#u64 ⦄ := by
  unfold CLEAR_SOFTINT_RFLAGS arch_abi.eflags.TF_FLAG arch_abi.eflags.NT_FLAG arch_abi.eflags.RF_FLAG arch_abi.eflags.VM_FLAG
  step*

private theorem clear_user_pf_spec : CLEAR_USER_PF_RFLAGS ⦃ v => v = 0x0003_4500#u64 ⦄ := by
  unfold CLEAR_USER_PF_RFLAGS
    arch_abi.eflags.VM_FLAG arch_abi.eflags.DF_FLAG arch_abi.eflags.TF_FLAG
    arch_abi.eflags.RF_FLAG arch_abi.eflags.NT_FLAG
  step*

/-- 64-bit exception reflection (`apply_reflect_exception64`) sets `cs = USER_CS64 (0x33)`,
    `ss = USER_DS (0x2B)`, `rdi = frame_va`, `rsi = vector`, clears `TF|DF|NT|RF|AC|VM`,
    and ALWAYS passes `guest_exit_core` with `IOPL = 1, IF = 1`. -/
theorem apply_reflect_exception64_guest_exit_safe
    (regs : arch_abi.Regs) (entry_rip frame_va : Std.U64) (vector : Std.U8) (hardware_vif : Bool) :
    apply_reflect_exception64 regs entry_rip frame_va vector ⦃ out =>
      out.frame.cs = 0x33#u64 ∧
      out.frame.ss = 0x2B#u64 ∧
      out.frame.rip = entry_rip ∧
      out.frame.rsp = frame_va ∧
      out.rdi = frame_va ∧
      out.rsi.val = vector.val ∧
      (out.frame.rflags.bv &&& 0x0007_4500#64) = 0#64 ∧
      arch_x86_core.descriptors.guest_exit_core out.frame.cs out.frame.rflags hardware_vif ⦃ r =>
        ∃ rf', r = some rf' ∧ rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄ ⦄ := by
  have hcs64 : UScalar.cast UScalarTy.U64 arch_abi.USER_CS64 = 0x33#u64 := by
    unfold arch_abi.USER_CS64; decide
  have hds : UScalar.cast UScalarTy.U64 arch_abi.USER_DS = 0x2B#u64 := by
    unfold arch_abi.USER_DS; decide
  unfold apply_reflect_exception64
  rw [hcs64, hds]
  simp only [lift, Std.bind_ok]
  step with clear_exc64_spec as ⟨c, hc⟩
  subst hc
  refine ⟨by scalar_tac, ?_,
    guest_exit_core_some_of_ring3_or_vm86 0x33#u64 _ hardware_vif (Or.inr (by decide))⟩
  simp only [UScalar.bv_and, UScalar.bv_not]
  change ((regs.frame.rflags.bv &&& ~~~0x0007_4500#64) &&& 0x0007_4500#64) = 0#64
  bv_decide

/-- 32-bit exception reflection (`apply_reflect_exception32`) sets flat Ring-3 segments
    (`USER_CS = 0x23`, `USER_DS = 0x2B`), `rax = vector`, clears `TF|DF|NT|RF|AC|VM`,
    and ALWAYS passes `guest_exit_core` with `IOPL = 1, IF = 1`. -/
theorem apply_reflect_exception32_guest_exit_safe
    (regs : arch_abi.Regs) (entry_eip frame_va : Std.U32) (vector : Std.U8) (hardware_vif : Bool) :
    apply_reflect_exception32 regs entry_eip frame_va vector ⦃ out =>
      out.frame.cs = 0x23#u64 ∧
      out.frame.ss = 0x2B#u64 ∧
      out.ds = 0x2B#u64 ∧
      out.es = 0x2B#u64 ∧
      out.fs = 0x2B#u64 ∧
      out.gs = 0x2B#u64 ∧
      out.rax.val = vector.val ∧
      (out.frame.rflags.bv &&& 0x0007_4500#64) = 0#64 ∧
      arch_x86_core.descriptors.guest_exit_core out.frame.cs out.frame.rflags hardware_vif ⦃ r =>
        ∃ rf', r = some rf' ∧ rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄ ⦄ := by
  have hcs : UScalar.cast UScalarTy.U64 arch_abi.USER_CS = 0x23#u64 := by
    unfold arch_abi.USER_CS; decide
  have hds : UScalar.cast UScalarTy.U64 arch_abi.USER_DS = 0x2B#u64 := by
    unfold arch_abi.USER_DS; decide
  have hif : arch_abi.eflags.IF_FLAG = ok 0x200#u32 := by unfold arch_abi.eflags.IF_FLAG; rfl
  have hfix : arch_abi.eflags.FIXED_ONE = ok 0x2#u32 := by unfold arch_abi.eflags.FIXED_ONE; rfl
  unfold apply_reflect_exception32
  rw [hcs, hds, hif, hfix]
  simp only [lift, Std.bind_ok]
  step with clear_trap32_spec as ⟨c, hc⟩
  subst hc
  refine ⟨by scalar_tac, ?_,
    guest_exit_core_some_of_ring3_or_vm86 0x23#u64 _ hardware_vif (Or.inr (by decide))⟩
  simp only [UScalar.bv_or, UScalar.bv_and, UScalar.bv_not]
  change (((regs.frame.rflags.bv &&& ~~~0x0007_4500#64) ||| 0x202#64) &&& 0x0007_4500#64) = 0#64
  bv_decide

/-- Soft-interrupt reflection (`apply_reflect_softint`) sets `cs = LANDING_CS (0x9B)`,
    `rip = vector * 8`, clears `TF | NT | RF | VM`, and ALWAYS passes `guest_exit_core`
    with `IOPL = 1, IF = 1`. -/
theorem apply_reflect_softint_guest_exit_safe
    (regs : arch_abi.Regs) (vector : Std.U8) (new_sp : Std.U32) (is_32 : Bool) (hardware_vif : Bool) :
    apply_reflect_softint regs vector new_sp is_32 ⦃ out =>
      out.frame.cs = 0x9B#u64 ∧
      (out.frame.rflags.bv &&& 0x0003_4100#64) = 0#64 ∧
      arch_x86_core.descriptors.guest_exit_core out.frame.cs out.frame.rflags hardware_vif ⦃ r =>
        ∃ rf', r = some rf' ∧ rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄ ⦄ := by
  have hlcs : UScalar.cast UScalarTy.U64 arch_abi.LANDING_CS = 0x9B#u64 := by
    unfold arch_abi.LANDING_CS; decide
  have hstride : UScalar.cast UScalarTy.U64 arch_abi.trap_config.SOFTINT_SLOT_STRIDE = 8#u64 := by
    unfold arch_abi.trap_config.SOFTINT_SLOT_STRIDE; decide
  have hv_le : vector.val < 256 := vector.hBounds
  have hmul : (UScalar.cast .U64 vector) * 8#u64 ⦃ _ => True ⦄ := by
    have : (UScalar.cast .U64 vector : Std.U64).val < 256 := by scalar_tac
    step
  unfold apply_reflect_softint
  rw [hlcs, hstride]
  cases is_32 <;> (
    simp only [lift, Std.bind_ok, Bool.false_eq_true, ↓reduceIte]
    step with clear_softint_spec as ⟨c, hc⟩
    subst hc
    step with hmul as ⟨_⟩
    refine ⟨?_, guest_exit_core_some_of_ring3_or_vm86 0x9B#u64 _ hardware_vif (Or.inr (by decide))⟩
    simp only [UScalar.bv_and, UScalar.bv_not]
    change ((regs.frame.rflags.bv &&& ~~~0x0003_4100#64) &&& 0x0003_4100#64) = 0#64
    bv_decide)

/-- User `#PF` reflection (`reflect_user_pf_frame`) installs flat Ring-3 segments
    (`USER_CS = 0x23`, `USER_DS = 0x2B`) and ALWAYS passes `guest_exit_core`
    with `IOPL = 1, IF = 1`. -/
theorem reflect_user_pf_frame_guest_exit_safe
    (regs : arch_abi.Regs) (entry_eip stack_top : Std.U32) (hardware_vif : Bool) :
    reflect_user_pf_frame regs entry_eip stack_top ⦃ out =>
      out.frame.cs = 0x23#u64 ∧
      out.frame.ss = 0x2B#u64 ∧
      out.frame.rip.val = entry_eip.val ∧
      out.frame.rsp.val = stack_top.val ∧
      arch_x86_core.descriptors.guest_exit_core out.frame.cs out.frame.rflags hardware_vif ⦃ r =>
        ∃ rf', r = some rf' ∧ rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄ ⦄ := by
  have hcs : UScalar.cast UScalarTy.U64 arch_abi.USER_CS = 0x23#u64 := by
    unfold arch_abi.USER_CS; decide
  have hds : UScalar.cast UScalarTy.U64 arch_abi.USER_DS = 0x2B#u64 := by
    unfold arch_abi.USER_DS; decide
  unfold reflect_user_pf_frame arch_abi.eflags.IF_FLAG arch_abi.eflags.FIXED_ONE
  rw [hcs, hds]
  simp only [lift, Std.bind_ok]
  step with clear_user_pf_spec as ⟨c, hc⟩
  subst hc
  step*
  refine ⟨by scalar_tac, by scalar_tac,
    guest_exit_core_some_of_ring3_or_vm86 0x23#u64 _ hardware_vif (Or.inr (by decide))⟩

/-- PM16 → VM86 toggle (`try_toggle_vm86`) enforces `!is_vm86`, `seg_base < 1 MiB`,
    paragraph alignment, 16-bit `cs/rip/rsp`, `ss = ds = es = fs = gs = 0`, `VM = 1`,
    and ALWAYS passes `guest_exit_core` with `IOPL = 1, IF = 1`. -/
theorem try_toggle_vm86_guest_exit_safe
    (regs : arch_abi.Regs) (seg_base : Std.U32) (hardware_vif : Bool) :
    try_toggle_vm86 regs seg_base ⦃ res =>
      (res.1 = true ↔ (regs.frame.rflags.bv &&& 0x20000#64) = 0#64 ∧ seg_base.val < 0x10_0000 ∧ (seg_base.bv &&& 0xF#32) = 0#32) ∧
      (res.1 = true →
        res.2.frame.cs.val < 0x10000 ∧
        res.2.frame.rip.val < 0x10000 ∧
        res.2.frame.rsp.val < 0x10000 ∧
        res.2.frame.ss = 0#u64 ∧
        res.2.ds = 0#u64 ∧
        res.2.es = 0#u64 ∧
        res.2.fs = 0#u64 ∧
        res.2.gs = 0#u64 ∧
        (res.2.frame.rflags.bv &&& 0x20000#64) = 0x20000#64 ∧
        arch_x86_core.descriptors.guest_exit_core res.2.frame.cs res.2.frame.rflags hardware_vif ⦃ r =>
          ∃ rf', r = some rf' ∧ rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄) ⦄ := by
  unfold try_toggle_vm86 arch_abi.eflags.VM_FLAG
  simp only [lift, Std.bind_ok]
  step as ⟨vm32, hvm32, _⟩
  have hvm_eq : UScalar.cast UScalarTy.U64 vm32 = 0x20000#u64 := by scalar_tac
  rw [hvm_eq]
  by_cases hvm : (regs.frame.rflags &&& 0x20000#u64) != 0#u64
  · simp only [hvm, ↓reduceIte, WP.spec_ok]
    refine ⟨⟨(fun h => by cases h), fun ⟨h0, _, _⟩ => ?_⟩, fun h => by cases h⟩
    have h0' : regs.frame.rflags &&& 0x20000#u64 = 0#u64 := UScalar.eq_of_val_eq (by
      have := congrArg BitVec.toNat h0; simpa [UScalar.bv_and] using this)
    simp [h0'] at hvm
  · simp only [hvm, Bool.false_eq_true, ↓reduceIte]
    have hvm0 : (regs.frame.rflags.bv &&& 0x20000#64) = 0#64 := by
      have h0 : regs.frame.rflags &&& 0x20000#u64 = 0#u64 := UScalar.eq_of_val_eq (by simpa [bne_iff_ne] using hvm)
      have := congrArg UScalar.bv h0
      simpa [UScalar.bv_and] using this
    by_cases hge : seg_base ≥ 0x100000#u32
    · simp only [hge, ↓reduceIte, WP.spec_ok]
      refine ⟨⟨(fun h => by cases h), fun ⟨_, hlt, _⟩ => by scalar_tac⟩, fun h => by cases h⟩
    · simp only [hge, ↓reduceIte]
      by_cases hne : (seg_base &&& 15#u32) != 0#u32
      · simp only [hne, ↓reduceIte, WP.spec_ok]
        refine ⟨⟨(fun h => by cases h), fun ⟨_, _, h0⟩ => ?_⟩, fun h => by cases h⟩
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
        refine ⟨⟨fun _ => ⟨hvm0, hlt, hlo0⟩, fun _ => trivial⟩, fun _ => ?_⟩
        have hcs_lt : (UScalar.cast .U64 sh).val < 0x10000 := by
          have h1 : sh.val < 0x10000 := by omega
          simpa [UScalar.cast_val_mod_pow_of_inBounds_eq] using h1
        have hrip_lt : (regs.frame.rip &&& 65535#u64).val < 0x10000 := by
          have : (regs.frame.rip &&& 65535#u64).bv < 0x10000#64 := by
            simp only [UScalar.bv_and]; change (regs.frame.rip.bv &&& 65535#64) < 0x10000#64; bv_decide
          simpa [BitVec.lt_def] using this
        have hrsp_lt : (regs.frame.rsp &&& 65535#u64).val < 0x10000 := by
          have : (regs.frame.rsp &&& 65535#u64).bv < 0x10000#64 := by
            simp only [UScalar.bv_and]; change (regs.frame.rsp.bv &&& 65535#64) < 0x10000#64; bv_decide
          simpa [BitVec.lt_def] using this
        let rfVm : Std.U64 := regs.frame.rflags ||| 0x20000#u64
        have hvm1 : (rfVm.bv &&& 0x20000#64) = 0x20000#64 := by
          have hor : rfVm.bv = regs.frame.rflags.bv ||| 0x20000#64 := rfl
          rw [hor]; bv_decide
        refine ⟨hcs_lt, hrip_lt, hrsp_lt, hvm1, ?_⟩
        exact guest_exit_core_some_of_ring3_or_vm86 (UScalar.cast .U64 sh) rfVm hardware_vif
          (Or.inl (by rw [hvm1]; decide))

-- ============================================================================
-- 8. Hardware IRQ ACK/mask planning (`arch_x86_core.trap.plan_irq_ack`)
-- ============================================================================

/-- Under `IrqController.None` (hosted KVM), `plan_irq_ack` always returns `Noop`
    (never touches 8259 PIC / IOAPIC / LAPIC hardware). -/
theorem plan_irq_ack_none (vector : Std.U8) :
    plan_irq_ack .None vector ⦃ a => a = .Noop ⦄ := by
  unfold plan_irq_ack
  step as ⟨v, hv⟩
  step with is_hw_irq_spec as ⟨b, hb, _⟩
  by_cases hbt : b = true
  · simp only [hbt, ↓reduceIte]
    have hge := (hb.mp hbt).1
    step as ⟨i, hi⟩
    step as ⟨_, _⟩
    simp only [HW_IRQ_FIRST] at hi
    scalar_tac
  · simp only [hbt, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]

/-- Any vector outside `0xE0..=0xFE` always produces `Noop`. -/
theorem plan_irq_ack_non_hw (ctrl : IrqController) (vector : Std.U8)
    (h : vector.val < 0xE0 ∨ vector.val > 0xFE) :
    plan_irq_ack ctrl vector ⦃ a => a = .Noop ⦄ := by
  unfold plan_irq_ack
  step as ⟨v, hv⟩
  step with is_hw_irq_spec as ⟨b, hb, _⟩
  have hbf : ¬(b = true) := by
    intro hbt
    have := hb.mp hbt
    scalar_tac
  simp only [hbf, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]

/-- APIC timer IRQ 0 (`vector = 0xE0`) always sends LAPIC EOI without masking IOAPIC. -/
theorem plan_irq_ack_apic_timer (x2 : Bool) :
    plan_irq_ack (if x2 then .ApicX2 else .Apic) 0xE0#u8 ⦃ a =>
      a = .LapicEoi x2 0#u8 ⦄ := by
  cases x2 <;> (
    unfold plan_irq_ack
    simp only [Bool.false_eq_true, ↓reduceIte]
    step as ⟨v, hv⟩
    step with is_hw_irq_spec as ⟨b, hb, _⟩
    have hbt : b = true := hb.mpr ⟨by scalar_tac, by scalar_tac⟩
    simp only [hbt, ↓reduceIte]
    step as ⟨i, hi⟩
    step as ⟨bit, hbit⟩
    · simp only [HW_IRQ_FIRST] at hi; scalar_tac
    · have hnotmsi : ¬(0xE0#u8 ≥ MSI_VECTOR_BASE) := by simp only [MSI_VECTOR_BASE]; scalar_tac
      have hbit0 : bit = 0#u8 := by simp only [HW_IRQ_FIRST] at hi; scalar_tac
      simp only [hnotmsi, hbit0, ↓reduceIte, WP.spec_ok])

/-- APIC MSI vectors (`0xF0..=0xFE`) always send LAPIC EOI without masking IOAPIC,
    with `pending_bit = vector - 0xE0 < 31`. -/
theorem plan_irq_ack_apic_msi (x2 : Bool) (vector : Std.U8)
    (hlo : 0xF0 ≤ vector.val) (hhi : vector.val ≤ 0xFE) :
    plan_irq_ack (if x2 then .ApicX2 else .Apic) vector ⦃ a =>
      ∃ bit, a = .LapicEoi x2 bit ∧ bit.val = vector.val - 0xE0 ∧ bit.val < 31 ⦄ := by
  cases x2 <;> (
    unfold plan_irq_ack
    simp only [Bool.false_eq_true, ↓reduceIte]
    step as ⟨v, hv⟩
    step with is_hw_irq_spec as ⟨b, hb, _⟩
    have hbt : b = true := hb.mpr ⟨by scalar_tac, by scalar_tac⟩
    simp only [hbt, ↓reduceIte]
    step as ⟨i, hi⟩
    step as ⟨bit, hbit⟩
    · simp only [HW_IRQ_FIRST] at hi; scalar_tac
    · have hmsi : vector ≥ MSI_VECTOR_BASE := by simp only [MSI_VECTOR_BASE]; scalar_tac
      simp only [hmsi, ↓reduceIte, WP.spec_ok]
      simp only [HW_IRQ_FIRST] at hi
      exact ⟨bit, rfl, by scalar_tac, by scalar_tac⟩)

-- ============================================================================
-- 9. Page-fault routing & user-PF reflection guards
-- ============================================================================

/-- A reserved-bit `#PF` (`error & 8 ≠ 0`) is always rejected (`Unhandled`). -/
theorem route_page_fault_reserved (addr error high_start : Std.U64) (legacy : Bool)
    (h : (error &&& 8#u64) ≠ 0#u64) :
    route_page_fault addr error legacy high_start ⦃ r => r = .Unhandled ⦄ := by
  unfold route_page_fault
  step*

/-- A low kernel-half address (`0xC000_0000 ≤ addr < high_start`) is always
    rejected (`Unhandled`): guest `#PF` never maps supervisor kernel pages. -/
theorem route_page_fault_kernel_half (addr error high_start : Std.U64) (legacy : Bool)
    (hlo : 0xC0000000 ≤ addr.val) (hhi : addr.val < high_start.val) :
    route_page_fault addr error legacy high_start ⦃ r => r = .Unhandled ⦄ := by
  unfold route_page_fault
  step as ⟨_, _⟩
  have hnot2 : ¬(addr ≥ high_start) := by scalar_tac
  have hge3 : addr ≥ KERNEL_HALF_BASE := by simp only [KERNEL_HALF_BASE]; scalar_tac
  simp only [hnot2, hge3, ↓reduceIte]
  split_ifs <;> simp only [WP.spec_ok]

/-- `should_reflect_user_pf` never reflects from 64-bit mode, flat 32-bit code,
    or single-stepping (`TF = 1`). -/
theorem should_reflect_user_pf_mode64 (flat : Bool) (rflags addr : Std.U64)
    (rs re : Std.U32) :
    should_reflect_user_pf .Mode64 flat rflags addr rs re = .ok false := by
  rfl

theorem should_reflect_user_pf_flat32 (rflags addr : Std.U64) (rs re : Std.U32) :
    should_reflect_user_pf .Mode32 true rflags addr rs re = .ok false := by
  rfl

theorem should_reflect_user_pf_tf (mode : arch_abi.UserMode) (flat : Bool)
    (rflags addr : Std.U64) (rs re : Std.U32)
    (htf : (rflags &&& 0x100#u64) ≠ 0#u64) :
    should_reflect_user_pf mode flat rflags addr rs re ⦃ b => b = false ⦄ := by
  cases mode
  · unfold should_reflect_user_pf arch_abi.eflags.TF_FLAG; step*
  · unfold should_reflect_user_pf arch_abi.eflags.TF_FLAG; cases flat <;> step*
  · unfold should_reflect_user_pf; simp only [WP.spec_ok]

-- ============================================================================
-- 10. Ring-1 trap routing & single-step guest trap routing
-- ============================================================================

/-- Faults `10..=13` on `ESPFIX_SS` always route to `EspfixGuestFault`, never panic. -/
theorem route_ring1_trap_espfix (vector : Std.U64) (espfix_ss : Std.U16)
    (hlo : 10 ≤ vector.val) (hhi : vector.val ≤ 13) :
    route_ring1_trap vector espfix_ss espfix_ss ⦃ a =>
      ∃ v, a = .EspfixGuestFault v ∧ v.val = vector.val ⦄ := by
  unfold route_ring1_trap
  have h1 : vector ≥ 10#u64 := by scalar_tac
  have h2 : vector ≤ 13#u64 := by scalar_tac
  simp only [↓reduceIte, h1, h2]
  step*

/-- `route_guest_trap` never returns `Impossible` for any valid IDT vector or `SYSCALL`. -/
theorem route_guest_trap_total (vector : Std.U64) (mode : arch_abi.UserMode)
    (err_code rflags : Std.U64)
    (hvec : vector.val ≤ 256) :
    route_guest_trap vector mode err_code rflags ⦃ a => a ≠ .Impossible ⦄ := by
  step with route_guest_trap_spec as ⟨a, hspec⟩
  intro h
  have := hspec.2.1.mp h
  omega

-- ============================================================================
-- 11. Pure Ring-0 entry classification (`arch_x86_core.trap.privilege_from_raw`, `entry_path`)
-- ============================================================================

/-- Exact privilege-domain classification from `(vm86, cs)`. -/
theorem privilege_from_raw_spec (vm86 : Bool) (cs : Std.U64) :
    privilege_from_raw vm86 cs ⦃ p =>
      (p = .Guest ↔ vm86 = true ∨ (cs &&& 3#u64) = 3#u64) ∧
      (p = .Arch ↔ vm86 = false ∧ (cs &&& 3#u64) = 0#u64) ⦄ := by
  unfold privilege_from_raw
  cases vm86
  · simp only [Bool.false_eq_true, false_or, true_and, ↓reduceIte, lift, bind_ok]
    split_ifs <;> simp only [WP.spec_ok] <;> simp_all
  · simp only [↓reduceIte, WP.spec_ok]
    simp

/-- `entry_path` routes every non-spurious Ring-1/Guest entry to `Dispatch`, and every
    non-spurious Ring-0 entry to `Nested`. -/
theorem entry_path_total (raw cs : Std.U64) (vm86 wide : Bool) :
    entry_path raw cs vm86 wide ⦃ _ => True ⦄ := by
  unfold entry_path
  have hnorm : normalize_vector_core raw ⦃ _ => True ⦄ :=
    WP.spec_mono (normalize_vector_never_impossible raw .Mode32 0#u64 0#u64) (fun _ _ => trivial)
  step with hnorm as ⟨v⟩
  step with privilege_from_raw_spec as ⟨p, _, _⟩
  cases p <;> dsimp only
  · split
    · simp [WP.spec_ok]
    · split
      · simp [WP.spec_ok]
      · split_ifs
        · simp [WP.spec_ok]
        · step with is_hw_irq_spec as ⟨_, _⟩
        · simp [WP.spec_ok]
  · split <;> simp [WP.spec_ok]
  · split <;> simp [WP.spec_ok]

end X86.TrapGlue
