import X86.PagingSteps
/-! Refreshing the kernel mappings and looking up segment descriptors. -/
namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

theorem refresh_mappings (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) :
    ∃ h' p e', live_paging.refresh_kernel_mappings_for M.hwInst.PageHardwareInst M.eInst
      h st.paging e = ok (h', p, e') ∧ Logs s h st e h' { st with paging := p } e' := by
  obtain ⟨i, gen⟩ := hw.generation pre
  simp only [live_paging.refresh_kernel_mappings_for, gen, Std.bind_ok]
  split
  · exact ⟨_, _, _, rfl, pre.stay⟩
  obtain ⟨g, lock⟩ := hw.lock pre
  obtain ⟨h1, reload, m1⟩ := hw.reload pre
  obtain ⟨j, gen1⟩ := hw.generation m1.post
  obtain ⟨b, bits⟩ := hw.bits m1.post
  obtain ⟨p, es, sync, m2⟩ := sync_pae_hw_pdpt_ok hw m1.post bits { st.paging with kernel_generation := j } rfl
  obtain ⟨h2, flush, m3⟩ := hw.flush m2.post
  refine ⟨h2, p, _, ?_, m1.thenLogs (m2.thenMoves m3)⟩
  simp only [lock, reload, gen1, Std.bind_ok, lift, Array.to_slice_mut,
    live_paging.flush_tlb_for, bits, sync, Std.uncurry_apply_pair, massert, flush, ↓reduceIte]

theorem descriptor (hw : HwSpec M kf vb kcs uis pae) (sel : Std.U16) (pre : Snapshot s h st e) :
    segments.read_descriptor M.hwInst.segmentsSegmentHardwareInst h sel ⦃ _ => True ⦄ := by
  have gdt : ∀ slot, slot < descriptors.GDT_ENTRIES →
      M.hwInst.segmentsSegmentHardwareInst.read_gdt h slot ⦃ _ => True ⦄ := by
    intro slot lt
    obtain ⟨_, run⟩ := hw.gdt slot pre lt
    simp [run]
  have ldt : ∀ off, M.hwInst.segmentsSegmentHardwareInst.read_ldt h off ⦃ _ => True ⦄ := by
    intro off
    obtain ⟨_, run⟩ := hw.ldt off pre
    simp [run]
  obtain ⟨v, run⟩ := hw.gdt descriptors.GDT_LDT pre (by unfold descriptors.GDT_LDT descriptors.GDT_ENTRIES; scalar_tac)
  simp only [segments.read_descriptor, run, lift, Std.bind_ok, core.convert.num.FromU32U16.from]
  split
  · step* <;> apply gdt <;> scalar_tac
  · unfold segments.descriptor_base
    step*
    split <;> step*
    all_goals first | exact ldt _ | (have := (sel &&& ~~~7#u16).bv.isLt; simp only [UScalar.val, BitVec.toNat_setWidth, U32.max, U32.numBits, UScalarTy.numBits, UScalar.ofNatCore_bv, BitVec.toNat_ofNat] at *; omega)

theorem segment_base (hw : HwSpec M kf vb kcs uis pae) (sel : Std.U16) (pre : Snapshot s h st e) :
    segments.seg_base M.hwInst.segmentsSegmentHardwareInst h sel ⦃ _ => True ⦄ := by
  unfold segments.seg_base segments.descriptor_base
  step with descriptor hw sel pre
  step*

theorem segment_is_32 (hw : HwSpec M kf vb kcs uis pae) (sel : Std.U16) (pre : Snapshot s h st e) :
    segments.seg_is_32 M.hwInst.segmentsSegmentHardwareInst h sel ⦃ _ => True ⦄ := by
  unfold segments.seg_is_32
  split
  · simp [WP.spec_ok]
  · step with descriptor hw sel pre
    have sh54 : (1#u64 <<< 54#i32 : Result Std.U64) = ok 18014398509481984#u64 := by
      simp [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar]; rfl
    simp only [sh54, lift, Std.bind_ok, WP.spec_ok]

theorem refresh_mappings_moves (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) :
    ∃ h' p e', live_paging.refresh_kernel_mappings_for M.hwInst.PageHardwareInst M.eInst
      h st.paging e = ok (h', p, e') ∧ Moves s h st e h' { st with paging := p } e' := by
  obtain ⟨h', p, e', run, m⟩ := refresh_mappings hw pre
  exact ⟨h', p, e', run, hw.core.refreshMappings pre run m⟩

end X86.RealDispatch
