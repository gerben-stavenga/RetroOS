import X86.GuestTrap
import X86.ModeToggle

/-! Composition of the extracted guest arm. The proofs follow the binds
    in the generated program, including both calls to return_to_kernel. -/
namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

theorem kernel_return (hw : HwSpec M kf vb kcs uis) (pre : Snapshot s h st e)
    (r : Regs) (event : arch_abi.event.X86KernelEvent) :
    ∃ h' r', dispatch.return_to_kernel M.hwInst h st r event = ok (h', r') ∧
      Moves s h st e h' st e ∧ KernelFrame r'.frame := by
  obtain ⟨h', save, moved⟩ := hw.save r pre
  suffices dispatch.return_to_kernel M.hwInst h st r event ⦃ res =>
      res.1 = h' ∧ res.2.frame = st.ring1_regs.frame ⦄ by
    obtain ⟨⟨_, r'⟩, run, rfl, frame⟩ := successful this
    exact ⟨_, r', run, moved, by rw [frame]; exact pre.kernel⟩
  unfold dispatch.return_to_kernel arch_abi.event.X86KernelEvent.encode
  cases event <;> simp only [save, Std.bind_ok, lift] <;> step*

private theorem exit_flags (f : arch_abi.Frame64) (hv : Bool)
    (valid : GuestFrame f ∨ KernelFrame f) :
    ∃ o, descriptors.guest_exit_core f.cs f.rflags hv = ok o ∧
      (GuestFrame { f with rflags := o.getD f.rflags } ∨ KernelFrame { f with rflags := o.getD f.rflags }) := by
  obtain ⟨o, run, spec⟩ := successful (guest_exit_core_spec f.cs f.rflags hv)
  refine ⟨o, run, ?_⟩
  cases o with
  | none => exact valid
  | some rf =>
    have cls := admitted_frame f.cs f.rflags hv rf run
    exact .inl (cls.imp_right (by intro h; bv_decide))

private theorem block {α β : Type} {m : Result α} {f : α → Result β}
    {goal : β → Prop} (post : α → Prop)
    (part : m ⦃ post ⦄) (rest : ∀ x, post x → f x ⦃ goal ⦄) :
    (Std.bind m f) ⦃ goal ⦄ := by
  obtain ⟨x, run, p⟩ := successful part
  rw [run, Std.bind_ok]
  exact rest x p

private theorem vcpu_bits : arch_abi.trap_config.VCPU_BITS = ok 1572864#u32 := by
  suffices arch_abi.trap_config.VCPU_BITS ⦃ n => n = 1572864#u32 ⦄ by
    obtain ⟨_, run, rfl⟩ := successful this
    exact run
  unfold arch_abi.trap_config.VCPU_BITS arch_abi.eflags.VIF_FLAG arch_abi.eflags.VIP_FLAG
  step*

private theorem kernel_not_long (r : Regs) (k : KernelFrame r.frame) :
    arch_abi.Regs.mode r ≠ ok .Mode64 := by
  apply NonLong.mode
  left
  intro eq
  have c := k.1
  rw [eq] at c
  unfold descriptors.RING1_CS at c
  exact absurd c (by decide)

set_option maxHeartbeats 3000000 in
theorem guest_dispatch (hw : HwSpec M kf vb kcs uis)
    (pre : Snapshot s h st e) (r : Regs) (vm wide : Bool) (req : call.Request M.E M.Fx)
    (ready : Ready st) (guestFrame : GuestFrame r.frame)
    (vec : r.int_num.val < 256) (mode : wide = true ↔ st.paging.mode = .Compat)
    (legacy : st.paging.mode = .Legacy → NonLong r) :
    dispatch.dispatch M.hwInst M.eInst h st e r trap.Privilege.Guest vm wide req ⦃ out =>
      let (_, h', st', e', r', back) := out
      Moves s h st e h' st' e' true ∧ (GuestFrame r'.frame ∨ KernelFrame r'.frame) ∧ back = req ⦄ := by
  obtain ⟨h1, t1, m1⟩ := hw.time .Guest pre
  obtain ⟨h2, p, e1, refresh, m2⟩ := refresh_mappings hw m1.post
  unfold dispatch.dispatch
  have gk : trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq .Guest .Kernel = ok false := by simp [trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq, trap.Privilege.read_discriminant]
  have gg : trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq .Guest .Guest = ok true := by simp [trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq, trap.Privilege.read_discriminant]
  simp only [gk, gg, Bool.false_eq_true, ↓reduceIte, Std.bind_ok, t1, refresh]
  refine block (fun (x : M.H × State × Tables M × Regs × call.Request M.E M.Fx) =>
    let (h', st', e', r', back) := x
    Moves s h2 { st with paging := p } e1 h' st' e' ∧ st'.supply.core.fault_depth = 0#usize ∧
    (GuestFrame r'.frame ∨ KernelFrame r'.frame) ∧ (st'.paging.mode = .Legacy → arch_abi.Regs.mode r' ≠ ok .Mode64) ∧ back = req) ?_ ?_
  · refine block (fun (x : M.H × State × Tables M × Regs) =>
      let (h', st', e', r') := x
      Moves s h2 { st with paging := p } e1 h' st' e' ∧ r'.int_num.val < 256 ∧ Ready st' ∧ (NonLong r → NonLong r') ∧ GuestFrame r'.frame) ?_ ?_
    · obtain ⟨b, vme⟩ := hw.vme m2.post
      have bits := vcpu_bits
      cases cfg : st.user_trap_config.vcpu_va with
      | none =>
        cases vm <;> cases b <;> simp only [vme, Bool.false_eq_true, ↓reduceIte,
          Std.bind_ok, WP.spec_ok] <;> exact ⟨m2.post.stay, vec, ready, id, guestFrame⟩
      | some va =>
        obtain ⟨val, h3, st3, e3, load, m3, reserve⟩ := load_user_vcpu_ok hw va m2.post ready.1
        cases vm <;> cases b <;> simp only [vme, Bool.false_eq_true, ↓reduceIte,
          Std.uncurry_apply_pair, Std.bind_ok, load, bits, lift, WP.spec_ok] <;>
          first
          | exact ⟨m2.post.stay, vec, ready, id, guestFrame⟩
          | refine ⟨m3, vec, reserve ready, ?_, ?_⟩
        all_goals
          try
            rintro (bad | set)
            · exact .inl bad
            right
            change ((r.frame.rflags.bv &&& ~~~1572864#64) ||| (val.bv &&& 1572864#32).setWidth 64) &&& 0x20000#64 ≠ 0#64
            bv_decide
        all_goals
          unfold GuestFrame at *
          simp only [Std.core.convert.num.FromU64U32.from, UScalar.bv_and, UScalar.bv_or,
            UScalar.bv_not]
          change ((r.frame.rflags.bv &&& ~~~1572864#64) ||| (val.bv &&& 1572864#32).setWidth 64) &&& 0x20000#64 ≠ 0#64 ∨ r.frame.cs.bv &&& 3#64 = 3#64
          bv_decide
    · rintro ⟨h3, st3, e3, r3⟩ ⟨m3, bound, reserve, keep, admitted⟩
      dsimp only [Std.uncurry]
      obtain ⟨h4, t4, m4⟩ := hw.time .Ring0ExitFrameIn m3.post
      obtain ⟨o, h5, st5, e5, r5, run, m5, d5, selector, resume⟩ := trapStep hw r3 m4.post bound reserve admitted
      simp only [Std.uncurry_apply_pair, t4, run, Std.bind_ok]
      refine block (fun (x : M.H × Regs) =>
        Moves s h5 st5 e5 x.1 st5 e5 ∧ (GuestFrame x.2.frame ∨ KernelFrame x.2.frame) ∧
        (st5.paging.mode = .Legacy → arch_abi.Regs.mode x.2 ≠ ok .Mode64)) ?_ ?_
      · cases o with
        | Resume => simp only [WP.spec_ok]; exact ⟨m5.post.stay, .inl (resume rfl), fun leg =>
            (selector (keep (legacy ((((m2.thenDo m3).thenDo m4).thenDo m5).stable rfl |>.symm.trans leg)))).mode⟩
        | ReturnToKernel ev =>
          obtain ⟨h6, r6, ret, m6, kernel⟩ := kernel_return hw m5.post r5 ev
          simp only [ret, WP.spec_ok]
          exact ⟨m6, .inr kernel, fun _ => kernel_not_long r6 kernel⟩
      · rintro ⟨h6, r6⟩ ⟨m6, cls, leg⟩
        dsimp only [Std.uncurry]
        obtain ⟨h7, t7, m7⟩ := hw.time .Ring0ExitDispatch m6.post
        simp only [t7, Std.bind_ok, WP.spec_ok]
        exact ⟨m3.thenDo m4 |>.thenDo m5 |>.thenDo m6 |>.thenDo m7, d5, cls, leg, trivial⟩
  · rintro ⟨ha, sa, ea, ra, back⟩ ⟨ma, da, cls, leg, rfl⟩
    dsimp only [Std.uncurry]
    have flag : arch_abi.eflags.VM_FLAG = ok 131072#u32 := by unfold arch_abi.eflags.VM_FLAG; rfl
    simp only [flag, lift, Std.bind_ok]
    step with X86.TrapGlue.privilege_from_raw_spec as ⟨priv, _, _⟩
    obtain ⟨guest, eq⟩ : ∃ b, trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq priv .Guest = ok b := by
      unfold trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
      exact ⟨_, rfl⟩
    simp only [eq, Std.bind_ok]
    refine block (fun (x : M.H × State × Regs) =>
      Moves s ha sa ea x.1 x.2.1 ea ∧ x.2.1.supply.core.fault_depth = 0#usize ∧ (GuestFrame x.2.2.frame ∨ KernelFrame x.2.2.frame) ∧
      (x.2.1.paging.mode = .Legacy → arch_abi.Regs.mode x.2.2 ≠ ok .Mode64)) ?_ ?_
    · cases guest with
      | false => simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]; exact ⟨ma.post.stay, da, cls, leg⟩
      | true =>
        obtain ⟨can, check⟩ := can_fault_ok sa.supply.core
        cases can with
        | true =>
          simp only [Std.uncurry_apply_pair, check, Std.bind_ok, ↓reduceIte, WP.spec_ok]
          exact ⟨ma.post.stay, da, cls, leg⟩
        | false =>
          obtain ⟨hb, rb, ret, mb, kernel⟩ := kernel_return hw ma.post ra .Irq
          simp only [Std.uncurry_apply_pair, check, ret, Std.bind_ok, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
          exact ⟨mb, da, .inr kernel, fun _ => kernel_not_long rb kernel⟩
    · rintro ⟨hb, sb, rb⟩ ⟨mb, db, valid, legB⟩
      dsimp only [Std.uncurry]
      obtain ⟨to64, hc, pc, ec, toggle, mc⟩ := toggle_mode_ok hw rb wide mb.post
        (by rw [((m2.thenDo ma).thenDo mb).stable rfl]; exact mode) legB
      obtain ⟨b, vme⟩ := hw.vme mc.post
      simp only [Std.uncurry_apply_pair, toggle, Std.bind_ok, vme]
      refine block (fun (_ : Bool) => True) ?_ ?_
      · split <;> simp [WP.spec_ok]
      · intro hv _
        obtain ⟨o, exitRun, final⟩ := exit_flags rb.frame hv valid
        simp only [exitRun, Std.bind_ok]
        refine block (fun (x : M.H × State × Tables M × Std.U64) =>
          Moves s hc { sb with paging := pc } ec x.1 x.2.1 x.2.2.1 ∧ x.2.2.2 = o.getD rb.frame.rflags) ?_ ?_
        · cases o with
          | none => simp only [WP.spec_ok]; exact ⟨mc.post.stay, rfl⟩
          | some flags =>
            cases hv with
            | true => simp only [↓reduceIte, WP.spec_ok]; exact ⟨mc.post.stay, rfl⟩
            | false =>
              cases cfg : sb.user_trap_config.vcpu_va with
              | none =>
                simp only [Std.uncurry_apply_pair, Bool.false_eq_true, ↓reduceIte, Std.bind_ok, WP.spec_ok]
                exact ⟨mc.post.stay, rfl⟩
              | some va =>
                have bits := vcpu_bits
                obtain ⟨hd, sd, ed, store, md⟩ :=
                  store_user_vcpu_ok hw va ((UScalar.cast .U32 rb.frame.rflags) &&& 1572864#u32) mc.post db
                simp only [Std.uncurry_apply_pair, Bool.false_eq_true, ↓reduceIte, Std.bind_ok, WP.spec_ok, bits, store]
                exact ⟨md, rfl⟩
        · rintro ⟨hd, sd, ed, rf⟩ ⟨md, rfl⟩
          dsimp only [Std.uncurry]
          obtain ⟨hf, tf, mf⟩ := hw.time .Ring0ExitFrameOut md.post
          simp only [tf, Std.bind_ok, WP.spec_ok]
          exact ⟨m1.thenDo m2 |>.thenDo ma |>.thenDo mb |>.thenDo mc |>.thenDo md |>.thenDo mf,
            final, trivial⟩


/-- The independent physical log from the executed calls. This observation
    does not read extractEffects, including after return preparation. -/
noncomputable def X86HwModel.observed (m : X86HwModel) (cpu : UnifiedCpuState) (vec : Nat) :
    List X86.PagingIsolation.PagingEffect :=
  let (h, st, e, r, vm, wide, req) := m.liftInput cpu vec
  match (dispatch.dispatch m.hwInst m.eInst h st e r .Guest vm wide req).match with
  | .ok (to64, h', st', e', r', _) =>
    match (segments.prepare_return m.hwInst.segmentsSegmentHardwareInst h' r'.frame to64).match with
    | .ok (final, _) => m.physicalLog final st' e'
    | _ => []
  | _ => []

/-- The former whole-transition premise, derived by composing local steps. -/
theorem transition (spec : HwSpec M kf vb kcs uis) :
    ∀ cpu vec, ResumeSafe cpu kf vb kcs uis →
    let (hw, st, ents, regs, vm86, wide, req) := M.liftInput cpu vec
    M.memory hw st ents = cpu.mem ∧ EntriesMatchCpu cpu M.eInst ents ∧
    regs.int_num.val = vec % 256 ∧ regs.frame.cs.bv.setWidth 16 = cpu.cs ∧
    regs.frame.rflags.bv = cpu.rflags ∧
    (vm86 = true ↔ cpu.rflags &&& 0x20000#64 ≠ 0#64) ∧
    (wide = true ↔ cpu.pagingMode = .long64) ∧
    ∃ to64 hw' st' ents' regs' back final prepared,
      dispatch.dispatch M.hwInst M.eInst hw st ents regs trap.Privilege.Guest vm86 wide req =
        ok (to64, hw', st', ents', regs', back) ∧
      segments.prepare_return M.hwInst.segmentsSegmentHardwareInst hw' regs'.frame to64 =
        ok (final, prepared) ∧
      M.returnFrame final prepared to64 = regs'.frame ∧
      (GuestFrame regs'.frame ∨ KernelFrame regs'.frame) ∧
      Faithful M.issues cpu { cpu with mem := M.memory final st' ents' }
        (M.observed cpu vec) (M.extractEffects final st' ents') ∧
      EntriesRecorded M.eInst (M.tableFrame final st' ents') ents ents'
        (M.memory final st' ents') (M.extractEffects final st' ents') ∧
      EntriesMatchCpu { cpu with mem := M.memory final st' ents' } M.eInst ents' := by
  intro cpu vec safe
  have start := spec.entry cpu vec safe
  rcases liftEq : M.liftInput cpu vec with ⟨h, st, e, r, vm, wide, req⟩
  rw [liftEq] at start
  obtain ⟨mem, empty, phys, pre, ready, num, cs, flags, vmEq, mode, aligned, legacy⟩ := start
  have admitted : GuestFrame r.frame := by
    unfold GuestFrame
    rw [flags]
    exact safe.1.guest_cs.imp_right (by rw [← cs]; intro low; bv_decide)
  obtain ⟨⟨to64, h', st', e', r', back⟩, run, steps, cls, _⟩ :=
    successful (guest_dispatch spec pre r vm wide req ready admitted (by rw [num]; omega) aligned legacy)
  obtain ⟨final, prepared, prep, last⟩ := prepare_ok spec r'.frame to64 steps.post
  have frame := spec.returnFrame safe liftEq run prep
  have init : (Start.mk cpu vec e : Start M).now h st e = cpu := by
    simp [Start.now, mem]
  obtain ⟨writes, logEq, physEq, replay⟩ := (steps.thenDo last).delta
  rw [empty, List.nil_append] at logEq
  rw [phys, List.nil_append] at physEq
  rw [init] at replay
  refine ⟨mem, by rw [← init]; exact pre.coupled, num, cs, flags, vmEq, mode,
    to64, h', st', e', r', back, final, prepared, run, prep, frame, cls,
    ⟨?_, ?_⟩, last.post.recorded, last.post.coupled⟩
  · simp [X86HwModel.observed, liftEq, run, prep, physEq, logEq]
  · rw [logEq]
    exact replay

end X86.RealDispatch
