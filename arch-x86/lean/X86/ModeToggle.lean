import X86.Interrupts
import X86.PagingSteps

/-!
  Discharging `dispatch.toggle_mode_if_needed` from the
  extracted mode-toggle helpers:
  - `live_paging.flush_tlb_for`
  - `live_paging.ensure_trampoline_mapped`
  - `live_paging.toggle_cr3`
  - `segments.toggle_mode`
  - `live_paging.clear_trampoline`
  - `dispatch.toggle_mode_if_needed`
-/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

private theorem ok_inj {α : Type} {a b : α} (h : (ok a : Result α) = ok b) : a = b := by
  have h1 : (ok a : Result α) ⦃ fun x => x = a ⦄ := by simp [WP.spec_ok]
  rw [h] at h1
  simp only [WP.spec_ok] at h1
  exact h1.symm

private theorem bind_eq_ok {α β : Type} {m : Result α} {f : α → Result β} {y : β}
    (h : Std.bind m f = ok y) : ∃ x, m = ok x ∧ f x = ok y := by
  cases m with
  | ret x =>
    rw [Std.bind_ok] at h
    exact ⟨x, rfl, h⟩
  | vis e k =>
    have h1 := congrArg Result.match h
    simp at h1
  | div =>
    have h1 := congrArg Result.match h
    simp at h1

private theorem root_base_ok (cpu : paging.CpuPaging) :
    ∃ r, paging.CpuPaging.root_base cpu = ok r ∧ r.val < 1048576 := by
  suffices paging.CpuPaging.root_base cpu ⦃ r => r.val < 1048576 ⦄ by
    obtain ⟨r, hr, hlt⟩ := successful this; exact ⟨r, hr, hlt⟩
  unfold paging.CpuPaging.root_base paging.CpuPaging.geometry
  have hg := X86.ModeAlignment.mode_geometry_core_spec cpu.mode
  step with hg as ⟨g, _, _, _, _, _, hrb⟩
  step with hrb as ⟨r, hr_leg, hr_nonleg⟩
  cases hmode : cpu.mode with
  | Legacy => have := hr_leg hmode; omega
  | Pae => have := hr_nonleg (by rw [hmode]; intro h; cases h); omega
  | Compat => have := hr_nonleg (by rw [hmode]; intro h; cases h); omega

private theorem sync_preserves_mode {p0 p : paging.CpuPaging} {es es' : Slice M.E} {bits : U32}
    {okFlag : Bool}
    (h : paging.sync_pae_hw_pdpt_core M.eInst p0 es bits = ok (okFlag, p, es')) :
    p.mode = p0.mode := by
  unfold paging.sync_pae_hw_pdpt_core at h
  obtain ⟨b, _, h⟩ := bind_eq_ok h
  cases b with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte] at h
    have := ok_inj h; cases this; rfl
  | true =>
    simp only [↓reduceIte] at h
    obtain ⟨root, _, h⟩ := bind_eq_ok h
    cases hm : p0.mode with
    | Legacy =>
      rw [hm] at h
      have := ok_inj h; cases this; exact hm
    | Pae =>
      rw [hm] at h
      obtain ⟨e1, _, h⟩ := bind_eq_ok h
      obtain ⟨⟨hp, ok1⟩, _, h⟩ := bind_eq_ok h
      have := ok_inj h; cases this; rfl
    | Compat =>
      rw [hm] at h
      obtain ⟨e1, _, h⟩ := bind_eq_ok h
      obtain ⟨⟨hp, ok1⟩, _, h⟩ := bind_eq_ok h
      have := ok_inj h; cases this; rfl

theorem flush_tlb_for_ok (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) :
    ∃ h' p es,
      live_paging.flush_tlb_for M.hwInst.PageHardwareInst M.eInst h st.paging (Array.to_slice e) =
        ok (h', p, es) ∧
      Logs s h st e h' { st with paging := p } (Array.from_slice e es) ∧
      p.mode = st.paging.mode := by
  obtain ⟨bits, hbits⟩ := hw.bits pre
  obtain ⟨p, es, hsync, m1⟩ := sync_pae_hw_pdpt_ok hw pre hbits st.paging rfl
  obtain ⟨h1, hflush, m2⟩ := hw.flush m1.post
  refine ⟨h1, p, es, ?_, m1.thenDo m2, sync_preserves_mode hsync⟩
  unfold live_paging.flush_tlb_for
  simp only [hbits, hsync, massert, ↓reduceIte, hflush, Std.bind_ok, Std.uncurry_apply_pair]

private theorem ensure_trampoline_mapped_ok (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) :
    ∃ saved h' p e',
      live_paging.ensure_trampoline_mapped M.hwInst.PageHardwareInst M.eInst h st.paging e =
        ok (saved, h', p, e') ∧
      Logs s h st e h' { st with paging := p } e' ∧
      p.mode = st.paging.mode := by
  obtain ⟨pae, hpae, _⟩ := hw.entryPae
  unfold live_paging.ensure_trampoline_mapped
  rw [hpae, Std.bind_ok]
  cases pae with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    exact ⟨0#u64, h, st.paging, e, rfl, pre.stay, rfl⟩
  | true =>
    obtain ⟨root, hroot, hrootLt⟩ := root_base_ok st.paging
    obtain ⟨t, ht, _⟩ := successful (Array.index_usize_spec e root (by scalar_tac))
    obtain ⟨saved, hsaved⟩ := hw.entryRaw t
    obtain ⟨tramp, htramp⟩ := hw.trampolinePage pre
    obtain ⟨t1, ht1⟩ := hw.entryNew tramp true false
    obtain ⟨_, h1, s1, hwr, m1⟩ := write_entry_ok hw root t1 pre hrootLt
    obtain ⟨h2, p2, s3, hfl, m2, hpm⟩ := flush_tlb_for_ok hw m1.post
    refine ⟨saved, h2, p2, Array.from_slice (Array.from_slice e s1) s3, ?_, m1.thenDo m2, hpm⟩
    simp only [↓reduceIte, hroot, ht, hsaved, htramp, ht1, Array.to_slice_mut, lift,
      Std.bind_ok, Std.uncurry_apply_pair, hwr, hfl]

private theorem clear_trampoline_ok (hw : HwSpec M kf vb kcs uis pae)
    (saved : U64) (pre : Snapshot s h st e) :
    ∃ h' p e',
      live_paging.clear_trampoline M.hwInst.PageHardwareInst M.eInst h st.paging e saved =
        ok (h', p, e') ∧
      Logs s h st e h' { st with paging := p } e' := by
  obtain ⟨pae, hpae, _⟩ := hw.entryPae
  unfold live_paging.clear_trampoline
  rw [hpae, Std.bind_ok]
  cases pae with
  | false =>
    obtain ⟨h1, p1, s1, hfl, m1, _⟩ := flush_tlb_for_ok hw pre
    refine ⟨h1, p1, Array.from_slice e s1, ?_, m1⟩
    simp only [Bool.false_eq_true, ↓reduceIte, Array.to_slice_mut, lift,
      Std.bind_ok, Std.uncurry_apply_pair, hfl]
  | true =>
    obtain ⟨root, hroot, hrootLt⟩ := root_base_ok st.paging
    obtain ⟨t, ht⟩ := hw.entryFromRaw saved
    obtain ⟨_, h1, s1, hwr, m1⟩ := write_entry_ok hw root t pre hrootLt
    obtain ⟨h2, p2, s3, hfl, m2, _⟩ := flush_tlb_for_ok hw m1.post
    refine ⟨h2, p2, Array.from_slice (Array.from_slice e s1) s3, ?_, m1.thenDo m2⟩
    simp only [↓reduceIte, hroot, ht, Array.to_slice_mut, lift,
      Std.bind_ok, Std.uncurry_apply_pair, hwr, hfl]

private theorem physical_page_in_ok (hw : HwSpec M kf vb kcs uis pae)
    (entries : Tables M) (vaddr : Usize) (hva : vaddr.val / 4096 < 1048576) :
    ∃ p, live_paging.physical_page_in M.eInst entries vaddr = ok p ∧ p.val < 2 ^ 52 := by
  unfold live_paging.physical_page_in
  obtain ⟨idx, hidx, hidxVal⟩ := successful
    (show (vaddr / arch_abi.PAGE_SIZE) ⦃ i => i.val = vaddr.val / 4096 ⦄ by
      unfold arch_abi.PAGE_SIZE; step*)
  obtain ⟨t, ht, _⟩ := successful (Array.index_usize_spec entries idx (by scalar_tac))
  obtain ⟨p, hp, hplt⟩ := hw.entryPage t
  exact ⟨p, by simp only [hidx, ht, hp, Std.bind_ok], by omega⟩

private theorem toggle_cr3_ok (hw : HwSpec M kf vb kcs uis pae) (want64 : Bool)
    (pre : Snapshot s h st e) :
    ∃ cr3, live_paging.toggle_cr3 M.hwInst.PageHardwareInst M.eInst h st.paging e want64 = ok cr3 := by
  unfold live_paging.toggle_cr3
  cases want64 with
  | true =>
    unfold live_paging.pml4_phys
    obtain ⟨va, hva, hvaLt⟩ := hw.pml4Address pre
    obtain ⟨p, hp, hplt⟩ := physical_page_in_ok hw e va hvaLt
    have hps : (UScalar.cast .U64 arch_abi.PAGE_SIZE).val = 4096 := by
      unfold arch_abi.PAGE_SIZE
      rw [UScalar.cast_val_eq]
      rcases System.Platform.numBits_eq with hb | hb <;>
        simp only [UScalarTy.numBits] <;> decide
    obtain ⟨prod, hmul, _⟩ := successful
      (UScalar.mul_spec (x := p) (y := UScalar.cast .U64 arch_abi.PAGE_SIZE) (by scalar_tac))
    simp only [↓reduceIte, hva, hp, lift, Std.bind_ok, hmul]
    exact ⟨_, rfl⟩
  | false =>
    unfold live_paging.hw_pdpt_phys
    obtain ⟨va, hva, hvaLt⟩ := hw.pdptAddress pre
    obtain ⟨p, hp, hplt⟩ := physical_page_in_ok hw e va hvaLt
    have hps : (UScalar.cast .U64 arch_abi.PAGE_SIZE).val = 4096 := by
      unfold arch_abi.PAGE_SIZE
      rw [UScalar.cast_val_eq]
      rcases System.Platform.numBits_eq with hb | hb <;>
        simp only [UScalarTy.numBits] <;> decide
    obtain ⟨prod, hmul, hprodVal⟩ := successful
      (UScalar.mul_spec (x := p) (y := UScalar.cast .U64 arch_abi.PAGE_SIZE) (by scalar_tac))
    obtain ⟨rem, hrem, hremVal⟩ := successful
      (show (va % arch_abi.PAGE_SIZE) ⦃ r => r.val < 4096 ⦄ by
        unfold arch_abi.PAGE_SIZE; step*)
    have hrem64 : (UScalar.cast .U64 rem).val < 4096 := by
      rw [UScalar.cast_val_eq]
      exact lt_of_le_of_lt (Nat.mod_le _ _) hremVal
    obtain ⟨sum, hadd, _⟩ := successful
      (UScalar.add_spec (x := prod) (y := UScalar.cast .U64 rem) (by scalar_tac))
    simp only [Bool.false_eq_true, ↓reduceIte, hva, hp, lift, Std.bind_ok, hmul, hrem, hadd]
    exact ⟨_, rfl⟩

private theorem segments_toggle_mode_ok (hw : HwSpec M kf vb kcs uis pae)
    (new_cr3 : U32) (pre : Snapshot s h st e) (hpae : st.paging.mode ≠ .Legacy) :
    ∃ h' p',
      segments.toggle_mode M.hwInst.segmentsSegmentHardwareInst h st.paging new_cr3 = ok (h', p') ∧
      Logs s h st e h' { st with paging := p' } e true := by
  obtain ⟨restIf, hif⟩ := hw.interruptsEnabled pre
  obtain ⟨h1, hcli, m1⟩ := hw.cli pre
  obtain ⟨h2, hsw, m2⟩ := hw.switchMode new_cr3 m1.post
  obtain ⟨efer, hefer⟩ := hw.rdmsr x86_defs.EFER_MSR m2.post
  have hisPae : paging.CpuPaging.is_pae st.paging = ok true := by
    unfold paging.CpuPaging.is_pae core.cmp.PartialEq.ne.trait_default core.cmp.PartialEq.ne.default
    cases hm : st.paging.mode
    · exact absurd hm hpae
    · simp [paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq, paging.CoreCpuMode.read_discriminant]
    · simp [paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq, paging.CoreCpuMode.read_discriminant]
  have hlma : x86_defs.efer.LMA = ok 1024#u64 := by
    suffices x86_defs.efer.LMA ⦃ x => x = 1024#u64 ⦄ by
      obtain ⟨_, h, rfl⟩ := successful this; exact h
    unfold x86_defs.efer.LMA; step*
  unfold segments.toggle_mode
  simp only [hif, hcli, hsw, hefer, hisPae, massert, ↓reduceIte, hlma, lift, Std.bind_ok]
  generalize hact : ((efer &&& 1024#u64) != 0#u64) = active
  have hset : paging.CpuPaging.set_long_mode_active st.paging active =
      ok { st.paging with mode := if active then .Compat else .Pae } := by
    unfold paging.CpuPaging.set_long_mode_active
    cases active <;> rfl
  have m3 := hw.modeActive active m2.post
  rw [hset, Std.bind_ok]
  cases active with
  | true =>
    simp only [↓reduceIte, segments.load_long_mode_descriptors]
    obtain ⟨h4, hidt, m4⟩ := hw.loadIdt64 m3.post
    obtain ⟨h5, htss, m5⟩ := hw.loadTask descriptors.GDT_TSS64_LO descriptors.TSS64_SEL m4.post
    obtain ⟨h6, hclr, m6⟩ := hw.clearRspHigh m5.post
    simp only [hidt, htss, hclr, Std.bind_ok]
    cases restIf with
    | true =>
      obtain ⟨h7, hsti, m7⟩ := hw.sti m6.post
      simp only [↓reduceIte, hsti, Std.bind_ok]
      exact ⟨_, _, rfl, ((((m1.thenLogs m2).thenLogs m3).thenMoves m4).thenMoves m5).thenMoves (m6.thenDo m7)⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact ⟨_, _, rfl, ((((m1.thenLogs m2).thenLogs m3).thenMoves m4).thenMoves m5).thenMoves m6⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, segments.load_prot_mode_descriptors]
    obtain ⟨h4, hidt, m4⟩ := hw.loadIdt32 m3.post
    obtain ⟨h5, htss, m5⟩ := hw.loadTask descriptors.GDT_TSS32 descriptors.TSS32_SEL m4.post
    simp only [hidt, htss, Std.bind_ok]
    cases restIf with
    | true =>
      obtain ⟨h6, hsti, m6⟩ := hw.sti m5.post
      simp only [↓reduceIte, hsti, Std.bind_ok]
      exact ⟨_, _, rfl, ((((m1.thenLogs m2).thenLogs m3).thenMoves m4).thenMoves m5).thenMoves m6⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact ⟨_, _, rfl, (((m1.thenLogs m2).thenLogs m3).thenMoves m4).thenMoves m5⟩

/-- `dispatch.toggle_mode_if_needed` succeeds
    with an accounted move. -/
theorem toggle_mode_ok (hw : HwSpec M kf vb kcs uis pae)
    (r : Regs) (wide : Bool) (pre : Snapshot s h st e)
    (halign : wide = true ↔ st.paging.mode = .Compat)
    (hleg : st.paging.mode = .Legacy → arch_abi.Regs.mode r ≠ ok .Mode64) :
    ∃ to64 h' p e',
      dispatch.toggle_mode_if_needed M.hwInst M.eInst h st.paging e r wide =
        ok (to64, h', p, e') ∧
      Logs s h st e h' { st with paging := p } e' true := by
  obtain ⟨mg, hmg, hmgLong⟩ := successful (show paging.mode_geometry_core st.paging.mode ⦃ g =>
      g.is_long = true ↔ st.paging.mode = .Compat ⦄ by
    unfold paging.mode_geometry_core; cases st.paging.mode <;> simp [WP.spec_ok])
  have hwideEq : wide = mg.is_long := by
    cases wide <;> cases hml : mg.is_long <;> simp_all
  obtain ⟨um, hum⟩ := regs_mode_ok r
  have hwant : ∃ w, arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq um .Mode64 = ok w ∧
      (w = true ↔ um = .Mode64) := by
    unfold arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
    cases um <;> exact ⟨_, rfl, by simp [arch_abi.UserMode.read_discriminant]⟩
  obtain ⟨want64, hwantEq, hwantIff⟩ := hwant
  have hvm : ∃ v, arch_abi.Regs.is_vm86 r = ok v ∧ (v = true ↔ um = .VM86) := by
    unfold arch_abi.Regs.is_vm86 arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
    rw [hum, Std.bind_ok]
    cases um <;> exact ⟨_, rfl, by simp [arch_abi.UserMode.read_discriminant]⟩
  obtain ⟨isVm, hvmEq, hvmIff⟩ := hvm
  have hdec : ∃ dec, paging.decide_mode_toggle_core st.paging.mode want64 isVm = ok (some dec) ∧
      (dec.need_toggle = true → st.paging.mode ≠ .Legacy) := by
    unfold paging.decide_mode_toggle_core
    cases hm : st.paging.mode with
    | Legacy =>
      have hwF : want64 = false := by
        cases h : want64
        · rfl
        · exfalso; exact hleg hm (by rw [hum, hwantIff.mp h])
      simp [hwF]
    | Pae =>
      cases hw : want64 with
      | true =>
        have hvmF : isVm = false := by
          cases h : isVm
          · rfl
          · have h1 := hwantIff.mp hw; have h2 := hvmIff.mp h; rw [h1] at h2; cases h2
        simp [hvmF]
      | false => cases isVm <;> simp
    | Compat =>
      cases hw : want64 with
      | true =>
        have hvmF : isVm = false := by
          cases h : isVm
          · rfl
          · have h1 := hwantIff.mp hw; have h2 := hvmIff.mp h; rw [h1] at h2; cases h2
        simp [hvmF]
      | false => cases isVm <;> simp
  obtain ⟨dec, hdecEq, hdecPae⟩ := hdec
  unfold dispatch.toggle_mode_if_needed
  simp only [hmg, hwideEq, ↓reduceIte, hum, hwantEq, hvmEq, hdecEq, Std.bind_ok,
    Std.core.option.Option.expect, ofOption]
  cases hneed : dec.need_toggle with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    exact ⟨dec.to_64, h, st.paging, e, rfl, ⟨by simp, pre⟩⟩
  | true =>
    have hpae : st.paging.mode ≠ .Legacy := hdecPae hneed
    obtain ⟨h1, p1, s1, hfl1, m1, hpm1⟩ := flush_tlb_for_ok hw pre
    obtain ⟨saved, h2, p2, e2, hetr, m2, hpm2⟩ := ensure_trampoline_mapped_ok hw m1.post
    obtain ⟨cr3, hcr3⟩ := toggle_cr3_ok hw dec.to_64 m2.post
    obtain ⟨h3, p3, htog, m3⟩ := segments_toggle_mode_ok hw cr3 m2.post (by rw [hpm2, hpm1]; exact hpae)
    obtain ⟨h4, p4, e4, hclr, m4⟩ := clear_trampoline_ok hw saved m3.post
    refine ⟨dec.to_64, h4, p4, e4, ?_, ((m1.thenDo m2).thenDo m3).thenDo m4⟩
    simp only [↓reduceIte, Array.to_slice_mut, lift, Std.bind_ok, Std.uncurry_apply_pair,
      hfl1, hetr, hcr3, htog, hclr]

theorem toggle_mode_moves (hw : HwSpec M kf vb kcs uis pae)
    (r : Regs) (wide : Bool) (pre : Snapshot s h st e)
    (halign : wide = true ↔ st.paging.mode = .Compat)
    (hleg : st.paging.mode = .Legacy → arch_abi.Regs.mode r ≠ ok .Mode64) :
    ∃ to64 h' p e',
      dispatch.toggle_mode_if_needed M.hwInst M.eInst h st.paging e r wide =
        ok (to64, h', p, e') ∧
      Moves s h st e h' { st with paging := p } e' true := by
  obtain ⟨to64, h', p, e', run, m⟩ := toggle_mode_ok hw r wide pre halign hleg
  exact ⟨to64, h', p, e', run, hw.core.toggleMode r wide pre run m⟩

end X86.RealDispatch
