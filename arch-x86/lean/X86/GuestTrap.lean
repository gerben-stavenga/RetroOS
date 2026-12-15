import X86.Reflection
import X86.TrapClassify

/-! Composition of the extracted guest arm. The proofs follow the binds
    in the generated program, including both calls to return_to_kernel. -/
namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

/- Control flow of the extracted guest trap. The dispatch arms only
    supply progress and local effects. Guest classification follows from
    the existing reflection and VM86 proofs over the Rust implementation. -/
set_option maxHeartbeats 2000000 in
theorem trapStep (hw : HwSpec M kf vb kcs uis) (core : CoreSteps M) (r : Regs)
    (pre : Snapshot s h st e) (bound : r.int_num.val < 256)
    (ready : Ready st) (admitted : GuestFrame r.frame) :
    ∃ o h' st' e' r', dispatch.guest_trap M.hwInst M.eInst h st e r = ok (o, h', st', e', r') ∧
      Moves s h st e h' st' e' ∧ (o = .Resume → GuestFrame r'.frame) := by
  suffices dispatch.guest_trap M.hwInst M.eInst h st e r ⦃ x =>
      Moves s h st e x.2.1 x.2.2.1 x.2.2.2.1 ⦄ by
    obtain ⟨⟨o, h', st', e', r'⟩, run, moves⟩ := successful this
    refine ⟨_, _, _, _, _, run, moves, ?_⟩
    rintro rfl
    have initial := X86.TrapGlue.guest_exit_core_some_of_ring3_or_vm86 _ _ false admitted
    have final := X86.CoreProofs.guest_trap_resume_guest_exit_safe M.hwInst M.eInst h st e r
      h' st' e' r' false initial run
    obtain ⟨_, exitEq, rf, rfl, _⟩ := successful final
    have accepts := guest_exit_core_spec r'.frame.cs r'.frame.rflags false
    rw [exitEq, WP.spec_ok] at accepts
    exact (accepts rf rfl).1
  obtain ⟨mode, modeEq⟩ := regs_mode_ok r
  obtain ⟨act, route, facts⟩ := successful
    (X86.TrapClassify.route_guest_trap_spec r.int_num mode r.err_code r.frame.rflags)
  unfold dispatch.guest_trap
  simp only [modeEq, route, Std.bind_ok]
  cases act with
  | Impossible => exact False.elim (Nat.lt_asymm bound (facts.2.1.mp rfl))
  | ReturnIrq | Syscall => simp only [WP.spec_ok]; exact pre.stay
  | HardwareIrq v =>
    obtain ⟨_, ack, moves⟩ := irq_ack hw v pre
    simp only [ack, Std.bind_ok, WP.spec_ok]
    exact moves
  | ReflectSoftInt v adv =>
    obtain ⟨_, _, _, _, _, run, moved⟩ := reflect_softint_ok hw core r v adv pre
    simp only [run, WP.spec_ok]
    exact moved
  | ReflectException v =>
    by_cases debug : v = 1#u8
    · obtain ⟨status, read⟩ := hw.dr6 pre
      obtain ⟨h1, clear, m1⟩ := hw.clearDr6 pre
      obtain ⟨_, _, _, _, _, run, m2⟩ := reflect_or_escalate_ok hw core r v status 0#u64 m1.post
      simp only [debug, ↓reduceIte, read, clear, Std.bind_ok, Std.uncurry_apply_pair]
      subst v
      rw [run, WP.spec_ok]
      exact m1.thenDo m2
    · obtain ⟨_, _, _, _, _, run, moved⟩ :=
        reflect_or_escalate_ok hw core r v (UScalar.cast .U32 r.err_code) 0#u64 pre
      simp only [debug, ↓reduceIte, lift, Std.bind_ok, Std.uncurry_apply_pair, run, WP.spec_ok]
      exact moved
  | ToggleVm86 =>
    obtain ⟨vm, vmeq⟩ := regs_is_vm86_ok r
    obtain ⟨cs, code⟩ := regs_code_seg_ok r
    obtain ⟨base, addr, _⟩ := successful (segment_base hw cs pre)
    simp only [vmeq, code, addr, Std.bind_ok]
    have baseOk : (if vm then ok 0#u32 else ok base) = ok (if vm then 0#u32 else base) := by
      cases vm <;> rfl
    rw [baseOk, Std.bind_ok]
    obtain ⟨⟨b, r'⟩, toggle, _⟩ := successful
      (X86.TrapGlue.try_toggle_vm86_guest_exit_safe r (if vm then 0#u32 else base) false)
    rw [toggle, Std.bind_ok]
    dsimp only [Std.uncurry]
    split
    · rw [WP.spec_ok]; exact pre.stay
    · obtain ⟨_, _, _, _, _, run, moved⟩ :=
        reflect_softint_ok hw core r' arch_abi.TOGGLE_VM86_VECTOR false pre
      rw [run, WP.spec_ok]
      exact moved
  | PageFault =>
    have hcf := ready.can_fault
    obtain ⟨compat, cmp⟩ : ∃ b, paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
        st.paging.mode .Compat = ok b := by
      unfold paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
      exact ⟨_, rfl⟩
    obtain ⟨addr, cr2⟩ := hw.cr2 compat pre
    obtain ⟨vm, vmEq⟩ := regs_is_vm86_ok r
    simp only [hcf, massert, ↓reduceIte, cmp, cr2, vmEq, Std.bind_ok, lift]
    cases vm <;> simp only [Bool.false_eq_true, ↓reduceIte]
    all_goals
      first
      | obtain ⟨o, h1, st1, e1, run, m1⟩ := try_handle_page_fault_ok hw core addr r.err_code true pre ready
        rw [run, Std.bind_ok]
      | obtain ⟨o, h1, st1, e1, run, m1⟩ := try_handle_page_fault_ok hw core addr r.err_code
          ((r.frame.cs &&& 4#u64) != 0#u64) pre ready
        rw [run, Std.bind_ok]
      dsimp only [Std.uncurry]
      split
      · rw [WP.spec_ok]; exact m1
      · obtain ⟨b, h2, st2, e2, r2, reflect, m2⟩ := try_reflect_user_pf_ok hw core r addr m1.post
        rw [reflect, Std.bind_ok]
        dsimp only [Std.uncurry]
        split
        · rw [WP.spec_ok]; exact m1.thenDo m2
        · obtain ⟨_, _, _, _, _, escalate, m3⟩ :=
            reflect_or_escalate_ok hw core r2 14#u8 (UScalar.cast .U32 r2.err_code) addr m2.post
          rw [escalate, WP.spec_ok]
          exact (m1.thenDo m2).thenDo m3

end X86.RealDispatch
