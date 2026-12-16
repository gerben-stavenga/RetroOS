import X86.ModelHardware
import X86.GuestDispatch

/-!
  Concrete Ring-0 Dispatcher and Concrete `PageHardware` Witness (`RealDispatch.lean`)
  ====================================================================================

  Connects the composed extracted guest arm (`X86.GuestDispatch.transition`) to
  `X86.SystemIsolation.Ring0Outcome` and `Ax3aBody`, with a concrete hardware witness in
  `ModelHardware.lean`.
-/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.PagingIsolation X86.SystemIsolation
open X86.SelfMap (SelfMapped)
open scoped Classical

/-- The concrete Ring-0 dispatcher driven by the extracted `dispatch.dispatch`
    and `segments.prepare_return`. -/
noncomputable def realX86Ring0Dispatch (M : X86HwModel) (cpu : UnifiedCpuState) (vec : Nat) :
    Ring0Outcome :=
  let (hw, st, regs, vm86, wide, req) := M.liftInput cpu vec
  match (dispatch.dispatch M.hwInst M.eInst hw st regs trap.Privilege.Guest vm86 wide req).match with
  | .vis _ _ => .failed .visible
  | .div => .failed .diverged
  | .ok (to64, hw', st', regs', _) =>
    match (segments.prepare_return M.hwInst.segmentsSegmentHardwareInst hw' regs'.frame to64).match with
    | .vis _ _ => .failed .visible
    | .div => .failed .diverged
    | .ok (final, prepared) =>
      let f := M.returnFrame final prepared to64
      let after : UnifiedCpuState := M.view cpu final st'
      if GuestFrame f then .viaPaging after f.cs f.rflags
      else if KernelFrame f then
        .viaKernel (M.kernelHandler
          { after with cpl := 1, rflags := f.rflags.bv, cs := f.cs.bv.setWidth 16 } vec)
      else .failed .invalidReturn

/-- Memory after a successful run of the extracted dispatcher. -/
noncomputable def X86HwModel.after (M : X86HwModel) (cpu : UnifiedCpuState) (vec : Nat) :
    UnifiedCpuState :=
  let (hw, st, regs, vm86, wide, req) := M.liftInput cpu vec
  match (dispatch.dispatch M.hwInst M.eInst hw st regs trap.Privilege.Guest vm86 wide req).match with
  | .ok (to64, hw', st', regs', _) =>
    match (segments.prepare_return M.hwInst.segmentsSegmentHardwareInst hw' regs'.frame to64).match with
    | .ok (final, _) => M.view cpu final st'
    | _ => cpu
  | _ => cpu

/-- Outcome classification for `realX86Ring0Dispatch`: every trap from a
    `ResumeSafe` state either hands off to the Ring-1 kernel handler or returns
    to Ring 3 via `.viaPaging`, from a state that still satisfies the ring-3
    invariant with the same IDT, and with an admitted frame. -/
theorem dispatch_cases (M : X86HwModel) {kf : BitVec 64 → Prop} {vb : BitVec 32}
    {kcs uis : BitVec 16} {pae : Bool} (spec : HwSpec M kf vb kcs uis pae)
    (cpu : UnifiedCpuState) (vec : Nat) (safe : ResumeSafe cpu kf vb kcs uis pae) :
    (∃ f,
      realX86Ring0Dispatch M cpu vec =
        .viaKernel (M.kernelHandler
          { M.after cpu vec with
            cpl := 1, rflags := f.rflags.bv, cs := f.cs.bv.setWidth 16 } vec) ∧
      KernelFrame f ∧ UnifiedRing3Inv (M.after cpu vec) kf vb kcs uis ∧
      (M.after cpu vec).idt = cpu.idt) ∨
    (∃ cs rf,
      realX86Ring0Dispatch M cpu vec = .viaPaging (M.after cpu vec) cs rf ∧
      UnifiedRing3Inv (M.after cpu vec) kf vb kcs uis ∧ (M.after cpu vec).idt = cpu.idt ∧
      SelfMapped pae (M.after cpu vec) ∧
      ∃ raw hv, descriptors.guest_exit_core cs raw hv = ok (some rf)) := by
  have h := transition spec cpu vec safe
  rcases liftEq : M.liftInput cpu vec with ⟨hw, st, regs, vm86, wide, req⟩
  rw [liftEq] at h
  obtain ⟨_, _, _, _, _, _, _, _, to64, hw', st', ents', regs', back, final, prepared,
    run, prep, frame, cls, steps, _, coupledF⟩ := h
  have hEq : M.after cpu vec = M.view cpu final st' := by
    simp [X86HwModel.after, liftEq, run, prep]
  have hall := steps.sound spec.primitive safe.1
  rw [← hEq] at hall
  by_cases hg : GuestFrame regs'.frame
  · right
    have exitSafe := X86.CoreProofs.dispatch_guest_exit_safe M.hwInst M.eInst hw st regs
      .Guest vm86 wide req to64 hw' st' regs' back run hg
    refine ⟨regs'.frame.cs, regs'.frame.rflags, ?_, hall.1, hall.2,
      by rw [hEq]; exact coupled_selfMapped coupledF spec.kind, exitSafe.1⟩
    simp [realX86Ring0Dispatch, liftEq, run, prep, frame, hg, hEq]
  · left
    have hk : KernelFrame regs'.frame := cls.resolve_left hg
    refine ⟨regs'.frame, ?_, hk, hall⟩
    simp [realX86Ring0Dispatch, liftEq, run, prep, frame, hg, hk, hEq]

/-- `realX86Ring0Dispatch` satisfies `Ax3aBody` whenever `HwSpec` holds. -/
theorem realX86Ring0Dispatch_satisfies_ax3a (M : X86HwModel) (kf : BitVec 64 → Prop)
    (vb : BitVec 32) (kcs uis : BitVec 16) (pae : Bool)
    (spec : HwSpec M kf vb kcs uis pae) :
    Ax3aBody kf vb kcs uis pae (realX86Ring0Dispatch M) := by
  refine ⟨?_, ?_, ?_⟩
  · intro cpu vec why safe hfail
    rcases dispatch_cases M spec cpu vec safe with ⟨_, h, _, _⟩ | ⟨_, _, h, _, _⟩ <;>
      rw [h] at hfail <;> cases hfail
  · intro cpu vec effs cs rf' safe hres
    rcases dispatch_cases M spec cpu vec safe with ⟨_, h, _, _⟩ | ⟨_, _, h, _, _⟩ <;>
      rw [h] at hres <;> cases hres
  · intro cpu vec after cs rf' safe hpag
    rcases dispatch_cases M spec cpu vec safe with ⟨_, h, _, _⟩ | ⟨cs0, rf0, h, hinv, hidt, hsm, hadm⟩
    · rw [h] at hpag; cases hpag
    · rw [h] at hpag
      cases hpag
      exact ⟨hinv, hidt, hsm, hadm⟩

end X86.RealDispatch
