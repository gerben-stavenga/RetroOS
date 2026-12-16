import X86.DispatchHelpers

/-! Interrupt acknowledgement over the hardware trait. -/
namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

theorem successful {α : Type} {m : Result α} {p : α → Prop}
    (spec : m ⦃ p ⦄) : ∃ a, m = ok a ∧ p a := by
  cases run : m with
  | ret a => rw [run, WP.spec_ok] at spec; exact ⟨a, rfl, spec⟩
  | vis ev k => rw [run] at spec; exact False.elim ((WP.spec_vis ev k).mp spec)
  | div => rw [run] at spec; exact False.elim (WP.spec_div.mp spec)

private theorem plan_total (ctrl : trap.IrqController) (v : Std.U8) :
    trap.plan_irq_ack ctrl v ⦃ a =>
      match a with
      | .PicMaskAndEoi port .. => port.val = 32 ∨ port.val = 160
      | _ => True ⦄ := by
  unfold trap.plan_irq_ack trap.MSI_VECTOR_BASE trap.HW_IRQ_FIRST
    trap.PIC_MASTER_CMD trap.PIC_SLAVE_CMD
  step as ⟨vec, cast⟩
  step with X86.TrapGlue.is_hw_irq_spec as ⟨b, range, _⟩
  by_cases hit : b = true
  · have bounds := range.mp hit
    simp only [hit, ↓reduceIte]
    cases ctrl <;> step*
  · simp [hit, WP.spec_ok]

private theorem lapic (hw : HwSpec M kf vb kcs uis pae) (x2 : Bool) (pre : Snapshot s h st e) :
    ∃ h', dispatch.lapic_eoi M.hwInst.InterruptHardwareInst h x2 = ok h' ∧
      Moves s h st e h' st e := by
  unfold dispatch.lapic_eoi
  cases x2
  · exact hw.eoi pre
  · exact hw.x2eoi pre

theorem irq_ack (hw : HwSpec M kf vb kcs uis pae) (v : Std.U8) (pre : Snapshot s h st e) :
    ∃ h', dispatch.ack_and_queue_irq M.hwInst.InterruptHardwareInst h v = ok h' ∧
      Moves s h st e h' st e := by
  obtain ⟨ctrl, ctl⟩ := hw.controller pre
  obtain ⟨a, plan, bound⟩ := successful (plan_total ctrl v)
  unfold dispatch.ack_and_queue_irq
  simp only [ctl, plan, Std.bind_ok]
  cases a with
  | Noop => exact ⟨_, rfl, pre.stay⟩
  | LapicEoi x2 bit =>
    obtain ⟨_, ack, m1⟩ := lapic hw x2 pre
    obtain ⟨_, queue, m2⟩ := hw.queue bit m1.post
    exact ⟨_, by simp only [ack, Std.bind_ok, queue], m1.thenDo m2⟩
  | IoapicMaskAndLapicEoi reg x2 bit =>
    obtain ⟨entry, _, read, m1⟩ := hw.readIO reg pre
    have mask : (1#u32 <<< 16#i32) = ok 65536#u32 := by rfl
    obtain ⟨_, write, m2⟩ := hw.writeIO reg (entry ||| 65536#u32) m1.post
    obtain ⟨_, ack, m3⟩ := lapic hw x2 m2.post
    obtain ⟨_, queue, m4⟩ := hw.queue bit m3.post
    exact ⟨_, by simp only [read, mask, write, ack, queue, Std.bind_ok, lift, Std.uncurry_apply_pair],
      m1.thenDo m2 |>.thenDo m3 |>.thenDo m4⟩
  | PicMaskAndEoi port irq master check bit =>
    have add : (port + 1#u16) ⦃ d => d.val = port.val + 1 ⦄ := by
      dsimp only at bound
      have : port.val + 1 ≤ U16.max := by rcases bound with b | b <;> scalar_tac
      step*
    obtain ⟨data, plus, dataVal⟩ := successful add
    have pport : PicPort port := by dsimp only at bound; unfold PicPort; omega
    have dport : PicPort data := by dsimp only at bound; unfold PicPort; omega
    have send : ∃ h', (if master then M.hwInst.InterruptHardwareInst.outb h trap.PIC_MASTER_CMD
        dispatch.ack_and_queue_irq.EOI else ok h) = ok h' ∧ Moves s h st e h' st e := by
      cases master
      · exact ⟨_, rfl, pre.stay⟩
      · exact hw.outb _ _ pre (by unfold PicPort trap.PIC_MASTER_CMD; decide)
    obtain ⟨h1, sent, m1⟩ := send
    simp only [sent, Std.bind_ok]
    have finish : ∀ {h2}, Moves s h st e h2 st e →
        ∃ h', (do
          let (mask, h3) ← M.hwInst.InterruptHardwareInst.inb h2 data
          let h4 ← M.hwInst.InterruptHardwareInst.outb h3 data (mask ||| irq)
          let h5 ← M.hwInst.InterruptHardwareInst.outb h4 port dispatch.ack_and_queue_irq.EOI
          M.hwInst.InterruptHardwareInst.queue_irq h5 bit) = ok h' ∧ Moves s h st e h' st e := by
      intro h2 m2
      obtain ⟨mask, _, read, m3⟩ := hw.inb data m2.post dport
      obtain ⟨_, write, m4⟩ := hw.outb data (mask ||| irq) m3.post dport
      obtain ⟨_, ack, m5⟩ := hw.outb port dispatch.ack_and_queue_irq.EOI m4.post pport
      obtain ⟨_, queued, m6⟩ := hw.queue bit m5.post
      exact ⟨_, by simp only [read, write, ack, queued, Std.uncurry_apply_pair, Std.bind_ok],
        m2.thenDo m3 |>.thenDo m4 |>.thenDo m5 |>.thenDo m6⟩
    cases check with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, plus, Std.bind_ok, lift]
      exact finish m1
    | true =>
      obtain ⟨status, h2, read, m2⟩ := hw.inb port m1.post pport
      simp only [↓reduceIte, read, plus, Std.bind_ok, lift, Std.uncurry_apply_pair]
      split
      · exact ⟨_, rfl, m1.thenDo m2⟩
      · exact finish (m1.thenDo m2)

/-! ## Return-frame preparation (`segments.prepare_return`) -/

/-- `r` succeeds with a hardware state reached by an accounted move. -/
def EndsIn (s : Start M) (h : M.H) (st : State) (e : Tables M) {β : Type}
    (r : Result (M.H × β)) : Prop :=
  ∃ a b, r = ok (a, b) ∧ Moves s h st e a st e

theorem EndsIn.ite {β : Type} {c : Prop} [Decidable c] {x y : Result (M.H × β)}
    (hx : EndsIn s h st e x) (hy : EndsIn s h st e y) :
    EndsIn s h st e (if c then x else y) := by
  split <;> assumption

theorem prepare_ok (hw : HwSpec M kf vb kcs uis pae) (f : arch_abi.Frame64) (wide : Bool)
    (pre : Snapshot s h st e) :
    ∃ final prepared, segments.prepare_return M.hwInst.segmentsSegmentHardwareInst h f wide =
      ok (final, prepared) ∧ Moves s h st e final st e := by
  obtain ⟨cid, cidEq, cidLt⟩ := hw.coreId pre
  obtain ⟨ret0, retEq⟩ := hw.espfixReturn pre
  have hcid0 : (UScalar.cast .Usize cid).val = cid.val := by simp
  have W := fun slot => hw.espfix (s := s) (st := st) (e := e) (UScalar.cast .Usize cid) slot pre
    (by rw [hcid0]; exact cidLt)
  choose wf weq wm using W
  have R := fun slot => hw.espfixReturn (wm slot).post
  choose rv req using R
  have D := fun sel => successful (descriptor hw sel pre)
  choose dv deq _ using D
  obtain ⟨ssv, ss, _⟩ := successful (show x86_defs.ESPFIX_SS ⦃ _ => True ⦄ by
    unfold x86_defs.ESPFIX_SS descriptors.GDT_ESPFIX_SS; step*)
  obtain ⟨off, mulEq, offVal⟩ := successful
    (UScalar.mul_spec (x := UScalar.cast .Usize cid) (y := segments.ESPFIX_SLOT_BYTES)
      (by simp [segments.ESPFIX_SLOT_BYTES]; scalar_tac))
  have hc : (UScalar.cast .U32 off).val ≤ off.val := by
    rw [UScalar.cast_val_eq]; exact Nat.mod_le _ _
  have hcid : (UScalar.cast .Usize cid).val = cid.val := by simp
  obtain ⟨off4, addEq, _⟩ := successful
    (UScalar.add_spec (x := UScalar.cast .U32 off) (y := 4#u32)
      (by simp only [segments.ESPFIX_SLOT_BYTES] at offVal; scalar_tac))
  have sh54 : (1#u64 <<< 54#i32 : Result Std.U64) = ok 18014398509481984#u64 := by
    simp [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar]
    rfl
  have sh53 : (1#u64 <<< 53#i32 : Result Std.U64) = ok 9007199254740992#u64 := by
    simp [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar]
    rfl
  have vm : arch_abi.eflags.VM_FLAG = ok 131072#u32 := by unfold arch_abi.eflags.VM_FLAG; rfl
  have nt : arch_abi.eflags.NT_FLAG = ok 16384#u32 := by unfold arch_abi.eflags.NT_FLAG; rfl
  have iff : arch_abi.eflags.IF_FLAG = ok 512#u32 := by unfold arch_abi.eflags.IF_FLAG; rfl
  have tf : arch_abi.eflags.TF_FLAG = ok 256#u32 := by unfold arch_abi.eflags.TF_FLAG; rfl
  show EndsIn s h st e (segments.prepare_return M.hwInst.segmentsSegmentHardwareInst h f wide)
  unfold segments.prepare_return
  simp only [lift, Std.bind_ok, cidEq, ss, mulEq, addEq, sh54, sh53, vm, nt, iff, tf, retEq,
    weq, req, deq]
  repeat' apply EndsIn.ite
  all_goals first
    | exact ⟨_, _, rfl, pre.stay⟩
    | exact ⟨_, _, rfl, wm _⟩

end X86.RealDispatch
