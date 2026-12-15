import X86.DispatchHelpers

/-! Interrupt acknowledgement over the hardware trait. -/
namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16}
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
      | .PicMaskAndEoi port .. => port.val < 65535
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

private theorem lapic (hw : HwSpec M kf vb kcs uis) (x2 : Bool) (pre : Snapshot s h st e) :
    ∃ h', dispatch.lapic_eoi M.hwInst.InterruptHardwareInst h x2 = ok h' ∧
      Moves s h st e h' st e := by
  unfold dispatch.lapic_eoi
  cases x2
  · exact hw.eoi pre
  · exact hw.x2eoi pre

theorem irq_ack (hw : HwSpec M kf vb kcs uis) (v : Std.U8) (pre : Snapshot s h st e) :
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
    have add : (port + 1#u16) ⦃ _ => True ⦄ := by
      dsimp only at bound
      step*
    obtain ⟨data, plus, _⟩ := successful add
    have send : ∃ h', (if master then M.hwInst.InterruptHardwareInst.outb h trap.PIC_MASTER_CMD
        dispatch.ack_and_queue_irq.EOI else ok h) = ok h' ∧ Moves s h st e h' st e := by
      cases master
      · exact ⟨_, rfl, pre.stay⟩
      · exact hw.outb _ _ pre
    obtain ⟨h1, sent, m1⟩ := send
    simp only [sent, Std.bind_ok]
    have finish : ∀ {h2}, Moves s h st e h2 st e →
        ∃ h', (do
          let (mask, h3) ← M.hwInst.InterruptHardwareInst.inb h2 data
          let h4 ← M.hwInst.InterruptHardwareInst.outb h3 data (mask ||| irq)
          let h5 ← M.hwInst.InterruptHardwareInst.outb h4 port dispatch.ack_and_queue_irq.EOI
          M.hwInst.InterruptHardwareInst.queue_irq h5 bit) = ok h' ∧ Moves s h st e h' st e := by
      intro h2 m2
      obtain ⟨mask, _, read, m3⟩ := hw.inb data m2.post
      obtain ⟨_, write, m4⟩ := hw.outb data (mask ||| irq) m3.post
      obtain ⟨_, ack, m5⟩ := hw.outb port dispatch.ack_and_queue_irq.EOI m4.post
      obtain ⟨_, queued, m6⟩ := hw.queue bit m5.post
      exact ⟨_, by simp only [read, write, ack, queued, Std.uncurry_apply_pair, Std.bind_ok],
        m2.thenDo m3 |>.thenDo m4 |>.thenDo m5 |>.thenDo m6⟩
    cases check with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, plus, Std.bind_ok, lift]
      exact finish m1
    | true =>
      obtain ⟨status, h2, read, m2⟩ := hw.inb port m1.post
      simp only [↓reduceIte, read, plus, Std.bind_ok, lift, Std.uncurry_apply_pair]
      split
      · exact ⟨_, rfl, m1.thenDo m2⟩
      · exact finish (m1.thenDo m2)

end X86.RealDispatch
