import X86.Interrupts
import X86.FaultContext
import X86.UserAccess
import X86.LowFault
import X86.TrapGlue

/-!
  Discharging the three user-space reflection helpers in `dispatch.rs`:
  - `dispatch.reflect_or_escalate_exception`
  - `dispatch.reflect_softint_via_landing_cs`
  - `dispatch.try_reflect_user_pf`

  Each helper reduces to pure frame planning/serialization plus
  `write_user_bytes_ok` or `write_fault_context_ok`.
-/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

theorem NonLong.mode {r : Regs} (sel : NonLong r) : arch_abi.Regs.mode r ≠ ok .Mode64 := by
  have cs : UScalar.cast .U64 arch_abi.USER_CS64 = 0x33#u64 := by unfold arch_abi.USER_CS64; decide
  have vm : arch_abi.eflags.VM_FLAG = ok 131072#u32 := by unfold arch_abi.eflags.VM_FLAG; rfl
  rcases sel with sel | set
  · simp only [arch_abi.Regs.mode, lift, Std.bind_ok, cs, sel, ↓reduceIte, vm]
    split <;> intro eq <;> cases map_ok_inj eq
  · rw [vm86_mode r set]
    intro eq; cases map_ok_inj eq

private theorem trapFrame32_from_regs_ok (r : Regs) (v : U8) (err cr2 : U32) :
    ∃ f, arch_abi.trap_config.TrapFrame32.from_regs r v err cr2 = ok f := by
  unfold arch_abi.trap_config.TrapFrame32.from_regs
  simp only [lift, Std.bind_ok]
  exact ⟨_, rfl⟩

private theorem trapFrame32_to_bytes_loop_ok (words : Array U32 19#usize)
    (out : Array U8 76#usize) (i : Usize) :
    ∃ a, arch_abi.trap_config.TrapFrame32.to_bytes_loop words out i = ok a := by
  have aux : ∀ (n : Nat) (out : Array U8 76#usize) (i : Usize), 19 - i.val ≤ n →
      ∃ a, arch_abi.trap_config.TrapFrame32.to_bytes_loop words out i = ok a := by
    intro n
    induction n with
    | zero =>
      intro out i hn
      rw [arch_abi.trap_config.TrapFrame32.to_bytes_loop, loop]
      dsimp only
      unfold arch_abi.trap_config.TrapFrame32.to_bytes_loop.body
      have hge : ¬ (i < 19#usize) := by scalar_tac
      simp [hge]
    | succ n ih =>
      intro out i hn
      rw [arch_abi.trap_config.TrapFrame32.to_bytes_loop, loop]
      dsimp only
      have hbody : arch_abi.trap_config.TrapFrame32.to_bytes_loop.body words out i ⦃ cf =>
          match cf with
          | .done _ => True
          | .cont (_, i') => i'.val = i.val + 1 ⦄ := by
        unfold arch_abi.trap_config.TrapFrame32.to_bytes_loop.body
        by_cases hlt : i < 19#usize
        · simp only [hlt, ↓reduceIte]
          step*
        · simp [hlt]
      obtain ⟨cf, hcf, hpost⟩ := successful hbody
      rw [hcf, Std.bind_ok]
      cases cf with
      | done a => exact ⟨a, rfl⟩
      | cont p => exact ih p.1 p.2 (by dsimp at hpost; omega)
  exact aux (19 - i.val) out i le_rfl

private theorem trapFrame32_to_bytes_ok (f : arch_abi.trap_config.TrapFrame32) :
    ∃ a, arch_abi.trap_config.TrapFrame32.to_bytes f = ok a := by
  unfold arch_abi.trap_config.TrapFrame32.to_bytes
  exact trapFrame32_to_bytes_loop_ok _ _ _

private theorem in_stack_page_ok (rsp sp : U64) :
    ∃ b, arch_abi.trap_config.in_stack_page rsp sp = ok b := by
  unfold arch_abi.trap_config.in_stack_page
  split
  · simp only [lift, Std.bind_ok]; exact ⟨_, rfl⟩
  · exact ⟨_, rfl⟩

private theorem plan_exception_reflection_ok (r : Regs) (cfg : arch_abi.trap_config.UserTrapConfig) :
    ∃ plan, trap.plan_exception_reflection r cfg = ok plan ∧ (∀ ip sp, plan = .Reflect64 ip sp → arch_abi.Regs.mode r = ok .Mode64) := by
  suffices trap.plan_exception_reflection r cfg ⦃ plan => ∀ ip sp, plan = .Reflect64 ip sp → arch_abi.Regs.mode r = ok .Mode64 ⦄ by
    obtain ⟨p, hp, post⟩ := successful this; exact ⟨p, hp, post⟩
  obtain ⟨m, hm⟩ := regs_mode_ok r
  have vm : arch_abi.eflags.VM_FLAG = ok 131072#u32 := by unfold arch_abi.eflags.VM_FLAG; rfl
  obtain ⟨sz64v, sz64, _⟩ := successful (show arch_abi.trap_config.TRAP_FRAME64_STACK_SIZE ⦃ _ => True ⦄ by
    unfold arch_abi.trap_config.TRAP_FRAME64_STACK_SIZE; step*)
  obtain ⟨sz32v, sz32, _⟩ := successful (show arch_abi.trap_config.TRAP_FRAME32_STACK_SIZE ⦃ _ => True ⦄ by
    unfold arch_abi.trap_config.TRAP_FRAME32_STACK_SIZE arch_abi.trap_config.TRAP_FRAME32_BYTES; step*)
  unfold trap.plan_exception_reflection
  simp only [hm, Std.bind_ok]
  cases m <;> simp only [trap.is_mode64, Bool.false_eq_true, ↓reduceIte, Std.bind_ok, vm, lift]
  · cases cfg.handler32 with
    | none => simp [WP.spec_ok]
    | some p =>
      rcases p with ⟨eip, sp⟩
      dsimp only
      by_cases hvm : (r.frame.rflags &&& UScalar.cast .U64 131072#u32 != 0#u64) = true
      · simp [hvm, sz32, WP.spec_ok]
      · by_cases hds : UScalar.cast .U16 r.frame.ss = arch_abi.USER_DS
        · obtain ⟨b, hb⟩ := in_stack_page_ok (r.frame.rsp &&& 4294967295#u64) (UScalar.cast .U64 sp)
          cases b <;> simp [hvm, hds, hb, sz32, WP.spec_ok]
        · simp [hvm, hds, sz32, WP.spec_ok]
  · cases cfg.handler32 with
    | none => simp [WP.spec_ok]
    | some p =>
      rcases p with ⟨eip, sp⟩
      dsimp only
      by_cases hvm : (r.frame.rflags &&& UScalar.cast .U64 131072#u32 != 0#u64) = true
      · simp [hvm, sz32, WP.spec_ok]
      · by_cases hds : UScalar.cast .U16 r.frame.ss = arch_abi.USER_DS
        · obtain ⟨b, hb⟩ := in_stack_page_ok (r.frame.rsp &&& 4294967295#u64) (UScalar.cast .U64 sp)
          cases b <;> simp [hvm, hds, hb, sz32, WP.spec_ok]
        · simp [hvm, hds, sz32, WP.spec_ok]
  · cases cfg.handler64 with
    | none => simp [WP.spec_ok]
    | some p =>
      rcases p with ⟨rip, sp⟩
      dsimp only
      obtain ⟨b, hb⟩ := in_stack_page_ok r.frame.rsp sp
      cases b <;> simp [hb, sz64, WP.spec_ok]

/-- `dispatch.reflect_or_escalate_exception`
    succeeds with an accounted move using only `HwSpec.regsBytes` and
    `write_user_bytes_ok`. -/
theorem reflect_or_escalate_ok (hw : HwSpec M kf vb kcs uis pae)
    (r : Regs) (v : U8) (err : U32) (addr : U64) (pre : Snapshot s h st e) (hd : st.supply.core.fault_depth = 0#usize) :
    ∃ o h' st' e' r',
      dispatch.reflect_or_escalate_exception M.hwInst M.eInst h st e r v err addr =
        ok (o, h', st', e', r') ∧ Moves s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize ∧ (NonLong r → NonLong r') := by
  obtain ⟨plan, hplan, only64⟩ := plan_exception_reflection_ok r st.user_trap_config
  have hclos : ∃ o r',
      dispatch.reflect_or_escalate_exception.closure.Insts.CoreOpsFunctionFnTupleMut7RegsOutcome.call
        M.hwInst M.eInst (v, err, addr) r = ok (o, r') ∧ r'.frame = r.frame := by
    unfold dispatch.reflect_or_escalate_exception.closure.Insts.CoreOpsFunctionFnTupleMut7RegsOutcome.call
    simp only [lift, Std.bind_ok]
    exact ⟨_, _, rfl, rfl⟩
  obtain ⟨o0, r0, hclosEq, same⟩ := hclos
  unfold dispatch.reflect_or_escalate_exception
  simp only [hplan, Std.bind_ok]
  cases plan with
  | Escalate =>
    simp only [hclosEq, Std.bind_ok]
    exact ⟨_, _, _, _, _, rfl, pre.stay, hd, by unfold NonLong; rw [same]; exact id⟩
  | Reflect32 entry_eip frame_va =>
    obtain ⟨tf, htf⟩ := trapFrame32_from_regs_ok r v err (UScalar.cast .U32 addr)
    obtain ⟨arr, harr⟩ := trapFrame32_to_bytes_ok tf
    obtain ⟨b, h1, st1, e1, hwr, hm⟩ :=
      write_user_bytes_moves hw (Std.core.convert.num.FromU64U32.from frame_va) (Array.to_slice arr) pre hd
    simp only [lift, Std.bind_ok, htf, harr]
    rw [hwr, Std.bind_ok]
    simp only [Std.uncurry_apply_pair]
    cases b with
    | true =>
      obtain ⟨r1, hr1, frame⟩ := successful
        (X86.TrapGlue.apply_reflect_exception32_guest_exit_safe r entry_eip frame_va v false)
      simp only [↓reduceIte, hr1, Std.bind_ok]
      exact ⟨_, _, _, _, _, rfl, hm.1, hm.2, by intro _; left; rw [frame.1]; decide⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, hclosEq, Std.bind_ok]
      exact ⟨_, _, _, _, _, rfl, hm.1, hm.2, by unfold NonLong; rw [same]; exact id⟩
  | Reflect64 entry_rip frame_va =>
    let r64 := { r with
      cr2 := addr
      int_num := Std.core.convert.num.FromU64U8.from v
      err_code := Std.core.convert.num.FromU64U32.from err }
    obtain ⟨bs, hbs, _⟩ := hw.regsBytes r64
    obtain ⟨b, h1, st1, e1, hwr, hm⟩ := write_user_bytes_moves hw frame_va bs pre hd
    simp only [lift, Std.bind_ok]
    rw [hbs, Std.bind_ok, hwr, Std.bind_ok]
    simp only [Std.uncurry_apply_pair]
    cases b with
    | true =>
      obtain ⟨r1, hr1, _⟩ := successful
        (X86.TrapGlue.apply_reflect_exception64_guest_exit_safe r64 entry_rip frame_va v false)
      simp only [↓reduceIte]
      rw [hr1, Std.bind_ok]
      exact ⟨_, _, _, _, _, rfl, hm.1, hm.2, fun sel => (sel.mode (only64 _ _ rfl)).elim⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact ⟨_, _, _, _, _, rfl, hm.1, hm.2, fun sel => (sel.mode (only64 _ _ rfl)).elim⟩

private theorem plan_softint_push_ok (r : Regs) (ss_base : U32) (is_32 adv : Bool) :
    ∃ new_sp lin ret_eip, trap.plan_softint_push r ss_base is_32 adv = ok (new_sp, lin, ret_eip) := by
  unfold trap.plan_softint_push
  cases adv <;> cases is_32 <;> simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok] <;>
    exact ⟨_, _, _, rfl⟩

/-- VM86 cannot use SS as a protected-mode stack selector, even when a
    landing stub is configured. Route it through the exception path. -/
theorem vm86_softint (M : X86HwModel) (h : M.H) (st : State) (e : Tables M)
    (r : Regs) (v : U8) (adv : Bool) (set : r.frame.rflags.bv &&& 0x20000#64 ≠ 0#64) :
    dispatch.reflect_softint_via_landing_cs M.hwInst M.eInst h st e r v adv =
      dispatch.reflect_or_escalate_exception M.hwInst M.eInst h st e r 13#u8
        (UScalar.cast .U32 r.err_code) 0#u64 := by
  have isVm : arch_abi.Regs.is_vm86 r = ok true := by
    unfold arch_abi.Regs.is_vm86
    rw [vm86_mode r set, Std.bind_ok]
    simp [arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq]
  unfold dispatch.reflect_softint_via_landing_cs
  rw [isVm, Std.bind_ok]
  simp only [↓reduceIte, lift, Std.bind_ok]

/-- `dispatch.reflect_softint_via_landing_cs`
    succeeds with an accounted move using `segment_base`, `segment_is_32`,
    `write_user_bytes_ok`, and `reflect_or_escalate_ok`. -/
theorem reflect_softint_ok (hw : HwSpec M kf vb kcs uis pae)
    (r : Regs) (v : U8) (adv : Bool) (pre : Snapshot s h st e) (hd : st.supply.core.fault_depth = 0#usize) :
    ∃ o h' st' e' r',
      dispatch.reflect_softint_via_landing_cs M.hwInst M.eInst h st e r v adv =
        ok (o, h', st', e', r') ∧ Moves s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize ∧ (NonLong r → NonLong r') := by
  suffices dispatch.reflect_softint_via_landing_cs M.hwInst M.eInst h st e r v adv ⦃ x =>
      Moves s h st e x.2.1 x.2.2.1 x.2.2.2.1 ∧ x.2.2.1.supply.core.fault_depth = 0#usize ∧ (NonLong r → NonLong x.2.2.2.2) ⦄ by
    obtain ⟨⟨o, h', st', e', r'⟩, hrun, hm⟩ := successful this
    exact ⟨o, h', st', e', r', hrun, hm⟩
  unfold dispatch.reflect_softint_via_landing_cs
  obtain ⟨vm, hvm⟩ := regs_is_vm86_ok r
  rw [hvm, Std.bind_ok]
  split
  · obtain ⟨_, _, _, _, _, hrun, hm⟩ :=
      reflect_or_escalate_ok hw r 13#u8 (UScalar.cast .U32 r.err_code) 0#u64 pre hd
    simp only [lift, Std.bind_ok, hrun, WP.spec_ok]
    exact hm
  cases hnone : Std.core.option.Option.is_none st.user_trap_config.softint_base with
  | true =>
    simp only [↓reduceIte, lift, Std.bind_ok]
    obtain ⟨_, _, _, _, _, hrun, hm⟩ :=
      reflect_or_escalate_ok hw r 13#u8 (UScalar.cast .U32 r.err_code) 0#u64 pre hd
    rw [hrun, WP.spec_ok]; exact hm
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok]
    obtain ⟨ss_base, hbase, _⟩ := successful (segment_base hw (UScalar.cast .U16 r.frame.ss) pre)
    obtain ⟨is_32, his32, _⟩ := successful (segment_is_32 hw (UScalar.cast .U16 r.frame.ss) pre)
    obtain ⟨new_sp, lin, ret_eip, hplan⟩ := plan_softint_push_ok r ss_base is_32 adv
    obtain ⟨san, hsan, _⟩ := successful
      (show descriptors.sanitize_ring3_rflags_core r.frame.rflags false ⦃ _ => True ⦄ by
        unfold descriptors.sanitize_ring3_rflags_core arch_abi.eflags.VIF_FLAG
          arch_abi.eflags.VIP_FLAG arch_abi.eflags.IF_FLAG descriptors.SHADOW_FLAGS_U64
          arch_abi.eflags.IOPL_MASK arch_abi.eflags.IOPL_SHIFT
        simp only [Bool.false_eq_true, ↓reduceIte]; step*)
    obtain ⟨cs, hcs⟩ := regs_code_seg_ok r
    simp only [hbase, his32, hplan, hsan, hcs, Std.bind_ok]
    step*
    obtain ⟨b1, h1, st1, e1, hwr, hm1⟩ := write_user_bytes_moves hw lin _ pre hd
    rw [hwr, Std.bind_ok]
    simp only [Std.uncurry_apply_pair]
    cases b1 with
    | true =>
      obtain ⟨r1, hr1, frame⟩ := successful
        (X86.TrapGlue.apply_reflect_softint_guest_exit_safe r v new_sp is_32 false)
      simp only [↓reduceIte, hr1, Std.bind_ok, WP.spec_ok]
      exact ⟨hm1.1, hm1.2, by intro _; left; rw [frame.1]; decide⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      obtain ⟨_, _, _, _, _, hrun2, hm2⟩ :=
        reflect_or_escalate_ok hw r 14#u8 0#u32 lin hm1.1.post hm1.2
      rw [hrun2, WP.spec_ok]
      exact ⟨hm1.1.thenDo hm2.1, hm2.2⟩

private theorem should_reflect_user_pf_ok (um : arch_abi.UserMode) (is_flat : Bool)
    (rflags addr : U64) (rs re : U32) :
    ∃ b, trap.should_reflect_user_pf um is_flat rflags addr rs re = ok b := by
  have tf : arch_abi.eflags.TF_FLAG = ok 256#u32 := by unfold arch_abi.eflags.TF_FLAG; rfl
  unfold trap.should_reflect_user_pf
  cases um <;> simp only [tf, lift, Std.bind_ok]
  · split
    · exact ⟨_, rfl⟩
    · split <;> exact ⟨_, rfl⟩
  · cases is_flat <;> simp only [Bool.false_eq_true, ↓reduceIte]
    · split
      · exact ⟨_, rfl⟩
      · split <;> exact ⟨_, rfl⟩
    · exact ⟨_, rfl⟩
  · exact ⟨_, rfl⟩

/-- `dispatch.try_reflect_user_pf`
    succeeds with an accounted move using `HwSpec.regsBytes` and
    `write_fault_context_ok`. -/
theorem try_reflect_user_pf_ok (hw : HwSpec M kf vb kcs uis pae)
    (r : Regs) (addr : U64) (pre : Snapshot s h st e) (hd : st.supply.core.fault_depth = 0#usize) :
    ∃ b h' st' e' r',
      dispatch.try_reflect_user_pf M.hwInst M.eInst h st e r addr =
        ok (b, h', st', e', r') ∧ Moves s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize ∧ (NonLong r → NonLong r') := by
  suffices dispatch.try_reflect_user_pf M.hwInst M.eInst h st e r addr ⦃ x =>
      Moves s h st e x.2.1 x.2.2.1 x.2.2.2.1 ∧ x.2.2.1.supply.core.fault_depth = 0#usize ∧ (NonLong r → NonLong x.2.2.2.2) ⦄ by
    obtain ⟨⟨b, h', st', e', r'⟩, hrun, hm⟩ := successful this
    exact ⟨b, h', st', e', r', hrun, hm⟩
  unfold dispatch.try_reflect_user_pf
  cases st.user_pf_handler with
  | none => simp only [WP.spec_ok]; exact ⟨pre.stay, hd, id⟩
  | some t =>
    rcases t with ⟨entry_eip, ctx_va, stack_top, range_start, range_end, rest⟩
    dsimp only []
    obtain ⟨is_vm, hvm⟩ := regs_is_vm86_ok r
    obtain ⟨cs, hcs⟩ := regs_code_seg_ok r
    obtain ⟨um, hum⟩ := regs_mode_ok r
    have hflat : ∃ is_flat,
        (if is_vm then ok false else do
          let i ← arch_abi.Regs.code_seg r
          match i with
          | 35#uscalar => ok true
          | 63#uscalar => ok true
          | 155#uscalar => ok true
          | _ => ok false) = ok is_flat := by
      cases is_vm
      · simp only [Bool.false_eq_true, ↓reduceIte, hcs, Std.bind_ok]
        split <;> exact ⟨_, rfl⟩
      · exact ⟨false, rfl⟩
    obtain ⟨is_flat, hflatEq⟩ := hflat
    obtain ⟨should, hshould⟩ := should_reflect_user_pf_ok um is_flat r.frame.rflags addr range_start range_end
    change (do
      let b ← arch_abi.Regs.is_vm86 r
      let is_flat ←
        if b = true then ok false
        else do
          let i ← arch_abi.Regs.code_seg r
          match i with
          | 35#uscalar => ok true
          | 63#uscalar => ok true
          | 155#uscalar => ok true
          | _ => ok false
      let um ← arch_abi.Regs.mode r
      let b1 ← trap.should_reflect_user_pf um is_flat r.frame.rflags addr range_start range_end
      if b1 = true then do
        let i ← lift (Std.core.convert.num.FromU64U32.from ctx_va)
        let s ← M.hwInst.regs_bytes { r with cr2 := addr }
        let (b2, hw1, state1, entries1) ← mapping.write_fault_context M.hwInst.PageHardwareInst M.eInst h st e i s
        if b2 = true then do
          let regs1 ← trap.reflect_user_pf_frame r entry_eip stack_top
          ok (true, hw1, state1, entries1, regs1)
        else ok (false, hw1, state1, entries1, r)
      else ok (false, h, st, e, r)) ⦃ x => Moves s h st e x.2.1 x.2.2.1 x.2.2.2.1 ∧ x.2.2.1.supply.core.fault_depth = 0#usize ∧ (NonLong r → NonLong x.2.2.2.2) ⦄
    rw [hvm, Std.bind_ok, hflatEq, Std.bind_ok, hum, Std.bind_ok, hshould, Std.bind_ok]
    cases should with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
      exact ⟨pre.stay, hd, id⟩
    | true =>
      obtain ⟨bs, hbs, len⟩ := hw.regsBytes { r with cr2 := addr }
      obtain ⟨b2, h1, st1, e1, hwr, hm⟩ :=
        write_fault_context_moves hw (Std.core.convert.num.FromU64U32.from ctx_va) bs (by
          change (UScalar.cast .U64 ctx_va).val < 2 ^ 32
          rw [UScalar.cast_val_eq]; scalar_tac) len pre hd
      simp only [↓reduceIte, lift, Std.bind_ok]
      rw [hbs, Std.bind_ok, hwr, Std.bind_ok]
      simp only [Std.uncurry_apply_pair]
      cases b2 with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
        exact ⟨hm.1, hm.2, id⟩
      | true =>
        obtain ⟨r1, hr1, frame⟩ := successful
          (X86.TrapGlue.reflect_user_pf_frame_guest_exit_safe r entry_eip stack_top false)
        simp only [↓reduceIte, hr1, Std.bind_ok, WP.spec_ok]
        exact ⟨hm.1, hm.2, by intro _; left; rw [frame.1]; decide⟩

private theorem route_page_fault_ok (addr err : U64) (legacy : Bool) (high_start : U64) :
    ∃ r, trap.route_page_fault addr err legacy high_start = ok r ∧
      (r = .Low → (UScalar.cast .Usize addr).val / 4096 < 786432) := by
  suffices trap.route_page_fault addr err legacy high_start ⦃ r =>
      r = .Low → (UScalar.cast .Usize addr).val / 4096 < 786432 ⦄ by
    obtain ⟨r, hr, hp⟩ := successful this; exact ⟨r, hr, hp⟩
  unfold trap.route_page_fault trap.KERNEL_HALF_BASE
  simp only [lift, Std.bind_ok]
  have hcast : addr.val < 3221225472 → (UScalar.cast .Usize addr).val / 4096 < 786432 := by
    intro hlt
    rw [UScalar.cast_val_eq]
    have hltU : addr.val < 2 ^ UScalarTy.Usize.numBits := by
      rcases System.Platform.numBits_eq with hb | hb <;> simp only [UScalarTy.numBits, hb] <;> omega
    rw [Nat.mod_eq_of_lt hltU]; omega
  repeat' split
  all_goals (simp only [WP.spec_ok]; intro h; cases h)
  all_goals (apply hcast; scalar_tac)

/-- `dispatch.try_handle_page_fault` succeeds
    with an accounted move using `HwSpec.{lock, sampleFault}`,
    `high_paging_fault_ok`, and `handle_low_pf_ok`. -/
theorem try_handle_page_fault_ok (hw : HwSpec M kf vb kcs uis pae)
    (addr err : U64) (legacy : Bool) (pre : Snapshot s h st e) (ready : Ready st) :
    ∃ o h' st' e',
      dispatch.try_handle_page_fault M.hwInst M.eInst h st e addr err legacy =
        ok (o, h', st', e') ∧ Moves s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
  suffices dispatch.try_handle_page_fault M.hwInst M.eInst h st e addr err legacy ⦃ x =>
      Moves s h st e x.2.1 x.2.2.1 x.2.2.2 ∧ x.2.2.1.supply.core.fault_depth = 0#usize ⦄ by
    obtain ⟨⟨o, h', st', e'⟩, hrun, hm⟩ := successful this
    exact ⟨o, h', st', e', hrun, hm⟩
  unfold dispatch.try_handle_page_fault
  obtain ⟨g, hlock⟩ := hw.lock pre
  obtain ⟨fs, hsample⟩ := hw.sampleFault pre
  have hstart : high_paging.START = ok 549755813888#u64 := by unfold high_paging.START; rfl
  obtain ⟨rt, hrt, hrtLow⟩ := route_page_fault_ok addr err legacy 549755813888#u64
  simp only [hlock, hsample, hstart, hrt, Std.bind_ok]
  cases rt with
  | Unhandled => simp only [WP.spec_ok]; exact ⟨pre.stay, ready.1⟩
  | High =>
    obtain ⟨b, h1, st1, e1, hf, hm⟩ := high_paging_fault_moves hw addr err pre ready
    simp only [hf, Std.bind_ok, Std.uncurry_apply_pair]
    cases b <;> simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok] <;> exact hm
  | Low =>
    obtain ⟨b, h1, st1, e1, hf, hm⟩ := handle_low_pf_moves hw (UScalar.cast .Usize addr) err legacy (hrtLow rfl) pre ready
    simp only [lift, Std.bind_ok, hf, Std.uncurry_apply_pair]
    cases b <;> simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok] <;> exact hm

end X86.RealDispatch
