import X86.TempWindow

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M} {va : Usize} {r : BitVec 64}

theorem resultWitness {α : Type} {m : Result α} {P : α → Prop} (hm : m ⦃ P ⦄) :
    ∃ x, m = ok x ∧ P x := by
  cases run : m with
  | ret x => rw [run, WP.spec_ok] at hm; exact ⟨x, rfl, hm⟩
  | vis ev k => rw [run] at hm; exact False.elim ((WP.spec_vis ev k).mp hm)
  | div => rw [run] at hm; exact False.elim (WP.spec_div.mp hm)

private theorem read_le_u64_ok (b : Slice U8) (off : Usize) (h : off.val + 7 < b.length) :
    ∃ v, paging.read_le_u64 b off = ok v := by
  have hspec : paging.read_le_u64 b off ⦃ _ => True ⦄ := by
    unfold paging.read_le_u64; step*
  obtain ⟨v, hv, _⟩ := resultWitness hspec
  exact ⟨v, hv⟩

theorem write_le_u64_ok (b : Slice U8) (off : Usize) (v : U64) (h : off.val + 7 < b.length) :
    ∃ b', paging.write_le_u64 b off v = ok b' ∧ b'.length = b.length := by
  have hspec : paging.write_le_u64 b off v ⦃ b' => b'.length = b.length ⦄ := by
    unfold paging.write_le_u64; step*
    all_goals (simp_all; first | done | omega)
  exact resultWitness hspec

theorem high_read_table_ok (hw : HwSpec M kf vb kcs uis pae)
    (binding : BufferSpec M.window va) (format : M.E = paging.Entry64) (fmt : HEq M.eInst SelfMap.E64)
    (frame : U64) (index : Usize) (hidx : index.val < 512) (pre : Snapshot s h st e)
    (layout : LayoutAt s h st va r) :
    ∃ v h' e',
      paging.high_read_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h frame index =
        ok (v, h') ∧
      Logs s h st e h' st e' ∧ LayoutAt s h' st va r ∧
      (∀ f, Apart (M.view s.cpu h st) r f → Apart (M.view s.cpu h' st) r f) := by
  unfold paging.high_read_table
  obtain ⟨saved, buf, back, _, hsw1, m1⟩ := high_temp_swap_in_safe hw binding format fmt frame pre layout
  obtain ⟨off, hoff, hoffVal⟩ := resultWitness (UScalar.mul_spec (x := index) (y := 8#usize) (by scalar_tac))
  obtain ⟨v, hv⟩ := read_le_u64_ok (Array.to_slice buf) off (by simp [Array.to_slice]; scalar_tac)
  obtain ⟨l1,p1,mode,cr⟩ := m1 buf (.inl rfl)
  obtain ⟨_, a, back1, e', hsw2, m2⟩ := high_temp_swap_in_safe hw binding format fmt saved l1.post p1
  obtain ⟨l2,p2,mode2,cr2⟩ := m2 a (.inl rfl)
  refine ⟨v, back1 a, e', ?_, l1.thenDo l2, p2, by intro f; unfold Apart; rw [mode2,cr2,mode,cr]; exact id⟩
  simp only [hsw1, hoff, lift, hv, hsw2, Std.bind_ok, Std.uncurry_apply_pair]

theorem high_write_table_ok (hw : HwSpec M kf vb kcs uis pae)
    (binding : BufferSpec M.window va) (format : M.E = paging.Entry64) (fmt : HEq M.eInst SelfMap.E64)
    (frame : U64) (index : Usize) (entry : paging.Entry64)
    (hidx : index.val < 512) (pre : Snapshot s h st e)
    (layout : LayoutAt s h st va r)
    (fits : frame.val < 2^40) (safe : Apart (M.view s.cpu h st) r frame.bv) :
    ∃ h' e',
      paging.high_write_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h frame index entry =
        ok h' ∧
      Logs s h st e h' st e' ∧ LayoutAt s h' st va r ∧
      (∀ f, Apart (M.view s.cpu h st) r f → Apart (M.view s.cpu h' st) r f) := by
  unfold paging.high_write_table
  obtain ⟨saved, buf, back, _, hsw1, m1⟩ := high_temp_swap_in_safe hw binding format fmt frame pre layout
  obtain ⟨off, hoff, hoffVal⟩ := resultWitness (UScalar.mul_spec (x := index) (y := 8#usize) (by scalar_tac))
  obtain ⟨s1, hs1, _⟩ := write_le_u64_ok (Array.to_slice buf) off entry (by simp [Array.to_slice]; scalar_tac)
  let buf1 := Array.from_slice buf s1
  obtain ⟨l1,p1,mode,cr⟩ := m1 buf1 (.inr ⟨fits,safe⟩)
  obtain ⟨_, a, back1, e', hsw2, m2⟩ := high_temp_swap_in_safe hw binding format fmt saved l1.post p1
  obtain ⟨l2,p2,mode2,cr2⟩ := m2 a (.inl rfl)
  refine ⟨back1 a, e', ?_, l1.thenDo l2, p2, by intro f; unfold Apart; rw [mode2,cr2,mode,cr]; exact id⟩
  simp only [hsw1, hoff, lift, Array.to_slice_mut, hs1, hsw2,
    Std.bind_ok, Std.uncurry_apply_pair, buf1]

private theorem high_fill_table_loop_ok (fill : paging.Entry64) (buf : Array U8 4096#usize) :
    ∃ buf', paging.high_fill_table_loop fill buf 0#usize = ok buf' := by
  have hspec : paging.high_fill_table_loop fill buf 0#usize ⦃ _ => True ⦄ := by
    unfold paging.high_fill_table_loop
    apply loop.spec_decr_nat
      (measure := fun ((_, _, i) : paging.Entry64 × Array U8 4096#usize × Usize) => 512 - i.val)
      (inv := fun ((_, _, i) : paging.Entry64 × Array U8 4096#usize × Usize) => i.val ≤ 512)
    · rintro ⟨f, b, i⟩ hile
      unfold paging.high_fill_table_loop.body
      dsimp only
      by_cases hlt : i < 512#usize
      · obtain ⟨off, hoff, hoffVal⟩ := resultWitness (UScalar.mul_spec (x := i) (y := 8#usize) (by scalar_tac))
        obtain ⟨s1, hs1, _⟩ := write_le_u64_ok (Array.to_slice b) off f (by simp [Array.to_slice]; scalar_tac)
        obtain ⟨i1, hi1, _⟩ := resultWitness (UScalar.add_spec (x := i) (y := 1#usize) (by scalar_tac))
        simp only [hlt, ↓reduceIte, lift, Array.to_slice_mut, hoff, hs1, hi1, Std.bind_ok,
          Std.uncurry_apply_pair, WP.spec_ok]
        exact ⟨by scalar_tac, by scalar_tac⟩
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
    · scalar_tac
  obtain ⟨buf', hbuf', _⟩ := resultWitness hspec
  exact ⟨buf', hbuf'⟩

theorem high_fill_table_ok (hw : HwSpec M kf vb kcs uis pae)
    (binding : BufferSpec M.window va) (format : M.E = paging.Entry64) (fmt : HEq M.eInst SelfMap.E64)
    (frame : U64) (fill : paging.Entry64) (pre : Snapshot s h st e)
    (layout : LayoutAt s h st va r)
    (fits : frame.val < 2^40) (safe : Apart (M.view s.cpu h st) r frame.bv) :
    ∃ h' e',
      paging.high_fill_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h frame fill =
        ok h' ∧
      Logs s h st e h' st e' ∧ LayoutAt s h' st va r ∧
      (∀ f, Apart (M.view s.cpu h st) r f → Apart (M.view s.cpu h' st) r f) := by
  unfold paging.high_fill_table
  obtain ⟨saved, buf, back, _, hsw1, m1⟩ := high_temp_swap_in_safe hw binding format fmt frame pre layout
  obtain ⟨buf1, hloop⟩ := high_fill_table_loop_ok fill buf
  obtain ⟨l1,p1,mode,cr⟩ := m1 buf1 (.inr ⟨fits,safe⟩)
  obtain ⟨_, a, back1, e', hsw2, m2⟩ := high_temp_swap_in_safe hw binding format fmt saved l1.post p1
  obtain ⟨l2,p2,mode2,cr2⟩ := m2 a (.inl rfl)
  refine ⟨back1 a, e', ?_, l1.thenDo l2, p2, by intro f; unfold Apart; rw [mode2,cr2,mode,cr]; exact id⟩
  simp only [hsw1, hloop, hsw2, Std.bind_ok, Std.uncurry_apply_pair]

theorem high_copy_phys_page_ok (hw : HwSpec M kf vb kcs uis pae)
    (binding : BufferSpec M.window va) (format : M.E = paging.Entry64) (fmt : HEq M.eInst SelfMap.E64)
    (src dst : U64) (pre : Snapshot s h st e)
    (layout : LayoutAt s h st va r)
    (fits : dst.val < 2^40) (safe : Apart (M.view s.cpu h st) r dst.bv) :
    ∃ h' e',
      paging.high_copy_phys_page (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h src dst =
        ok h' ∧
      Logs s h st e h' st e' ∧ LayoutAt s h' st va r ∧
      (∀ f, Apart (M.view s.cpu h st) r f → Apart (M.view s.cpu h' st) r f) := by
  unfold paging.high_copy_phys_page
  obtain ⟨saved, buf, back, _, hsw1, m1⟩ := high_temp_swap_in_safe hw binding format fmt src pre layout
  let tmp := Array.repeat 4096#usize 0#u8
  have hs2_spec : core.slice.Slice.copy_from_slice core.marker.CopyU8 (Array.to_slice tmp) (Array.to_slice buf) ⦃ _ => True ⦄ := by
    step*
  obtain ⟨s2, hs2, _⟩ := resultWitness hs2_spec
  let tmp1 := Array.from_slice tmp s2
  obtain ⟨l1,p1,mode,cr⟩ := m1 buf (.inl rfl)
  obtain ⟨_, buf1, back1, _, hsw2, m2⟩ := high_temp_swap_in_safe hw binding format fmt dst l1.post p1
  have hs5_spec : core.slice.Slice.copy_from_slice core.marker.CopyU8 (Array.to_slice buf1) (Array.to_slice tmp1) ⦃ _ => True ⦄ := by
    step*
  obtain ⟨s5, hs5, _⟩ := resultWitness hs5_spec
  let buf2 := Array.from_slice buf1 s5
  obtain ⟨l2,p2,mode2,cr2⟩ := m2 buf2 (.inr ⟨fits,by unfold Apart; rw [mode,cr]; exact safe⟩)
  obtain ⟨_, a, back2, e', hsw3, m3⟩ := high_temp_swap_in_safe hw binding format fmt saved l2.post p2
  obtain ⟨l3,p3,mode3,cr3⟩ := m3 a (.inl rfl)
  refine ⟨back2 a, e', ?_, l1.thenDo (l2.thenDo l3), p3, by
    intro f; unfold Apart; rw [mode3,cr3,mode2,cr2,mode,cr]; exact id⟩
  simp only [hsw1, hsw2, hsw3, lift, Array.to_slice_mut, hs2, hs5,
    Std.bind_ok, Std.uncurry_apply_pair, tmp, tmp1, buf2]

/-- In the fault path a successful reserve pop provides both the physical
    width and the separation required by the extracted table fill. The
    supply returned by takePage has not yet been committed to the CPU. -/
theorem reserve_fill_safe (hw : HwSpec M kf vb kcs uis pae)
    (binding : BufferSpec M.window va) (format : M.E = paging.Entry64) (fmt : HEq M.eInst SelfMap.E64)
    (fill : paging.Entry64) (pre : Snapshot s h st e) (layout : LayoutAt s h st va r)
    (owned : ReserveSafe (M.view s.cpu h st) kf st.supply.core.reserve)
    (depth : st.supply.core.fault_depth ≠ 0#usize) (pos : 1 ≤ st.supply.core.reserve.count.val) :
    ∃ frame next h' e',
      takePage st.supply st.input = ok (some frame, next, st.input) ∧
      FreeFrame (M.view s.cpu h st) kf frame.bv ∧
      ReserveSafe (M.view s.cpu h st) kf next.core.reserve ∧
      SupplyBounds next st.input ∧
      paging.high_fill_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h frame fill =
        ok h' ∧ Logs s h st e h' st e' ∧ LayoutAt s h' st va r := by
  obtain ⟨frame,next,take,free,remaining,_,bounds⟩ := take_isolated pre.bounds owned depth pos
  unfold LayoutAt at layout
  have fits := free.fits
  rw [layout.path.root.wide, ite_eq_left rfl] at fits
  obtain ⟨h',e',run,logs,path,_⟩ := high_fill_table_ok hw binding format fmt frame fill pre layout
    fits (free.apart layout.path.root)
  exact ⟨frame,next,h',e',take,free,remaining,bounds,run,logs,path⟩

theorem high_table_core_loop_ok (hw : HwSpec M kf vb kcs uis pae)
    (binding : BufferSpec M.window va) (format : M.E = paging.Entry64) (fmt : HEq M.eInst SelfMap.E64)
    (retain : RetainLocal M.window) (old_page page : U64) (pre : Snapshot s h st e)
    (layout : LayoutAt s h st va r)
    (fo : old_page.val < 2^40) (fp : page.val < 2^40)
    (ao : Apart (M.view s.cpu h st) r old_page.bv) (ap : Apart (M.view s.cpu h st) r page.bv) :
    ∃ h' e',
      paging.high_table_core_loop
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h old_page page 0#usize = ok h' ∧
      Logs s h st e h' st e' ∧ LayoutAt s h' st va r ∧
      (∀ f, Apart (M.view s.cpu h st) r f → Apart (M.view s.cpu h' st) r f) := by
  let Inv := fun curH => ∃ obs, Logs s h st e curH st obs ∧ LayoutAt s curH st va r ∧
    (∀ f, Apart (M.view s.cpu h st) r f → Apart (M.view s.cpu curH st) r f)
  have hspec : paging.high_table_core_loop
      arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
      (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h old_page page 0#usize ⦃ h' =>
        Inv h' ⦄ := by
    unfold paging.high_table_core_loop
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : M.H × Usize) => 512 - i.val)
      (inv := fun ((curH, i) : M.H × Usize) => i.val ≤ 512 ∧ Inv curH)
    · rintro ⟨curH, i⟩ ⟨hile, cur⟩
      unfold paging.high_table_core_loop.body
      dsimp only
      by_cases hlt : i < 512#usize
      · obtain ⟨_,mcur,pc,ac⟩ := cur
        obtain ⟨child, h1, _, hrd, m1,p1,a1⟩ := high_read_table_ok hw binding format fmt
          old_page i (by scalar_tac) mcur.post pc
        have howns : ∃ b, paging.Entry64.owns_frame child = ok b := by
          have hs : paging.Entry64.owns_frame child ⦃ _ => True ⦄ := by
            unfold paging.Entry64.owns_frame paging.flags.PRESENT paging.flags.FOREIGN paging.flags.NO_ACCESS
            step*
          obtain ⟨b, hb, _⟩ := resultWitness hs; exact ⟨b, hb⟩
        obtain ⟨b, hb⟩ := howns
        have hclr : ∃ c1, paging.Entry64.clear_hw_writable child = ok c1 := by
          have hs : paging.Entry64.clear_hw_writable child ⦃ _ => True ⦄ := by
            unfold paging.Entry64.clear_hw_writable paging.flags.READ_WRITE; step*
          obtain ⟨c1, hc1, _⟩ := resultWitness hs; exact ⟨c1, hc1⟩
        obtain ⟨c1, hc1⟩ := hclr
        obtain ⟨i1, hi1, _⟩ := resultWitness (UScalar.add_spec (x := i) (y := 1#usize) (by scalar_tac))
        simp only [hlt, ↓reduceIte, hrd, hb, Std.bind_ok, Std.uncurry_apply_pair]
        cases b with
        | false =>
          obtain ⟨h2, _, hwr, m2,p2,a2⟩ := high_write_table_ok hw binding format fmt
            page i child (by scalar_tac) m1.post p1 fp (a1 _ (ac _ ap))
          simp only [Bool.false_eq_true, ↓reduceIte, hwr, hi1, Std.bind_ok,
            Std.uncurry_apply_pair, WP.spec_ok]
          exact ⟨⟨by scalar_tac, _, mcur.thenDo (m1.thenDo m2),p2,fun f x => a2 f (a1 f (ac f x))⟩, by scalar_tac⟩
        | true =>
          have hpn : ∃ pn, paging.Entry64.page_num c1 = ok pn := by
            have hs : paging.Entry64.page_num c1 ⦃ _ => True ⦄ := by
              unfold paging.Entry64.page_num; step*
            obtain ⟨pn, hpn, _⟩ := resultWitness hs; exact ⟨pn, hpn⟩
          obtain ⟨pn, hpn⟩ := hpn
          obtain ⟨bret, hR, hret, mR⟩ := hw.supplyRetain pn m1.post
          obtain ⟨view,tlb⟩ := retain s.cpu st h1 pn bret hR m1.post.valid hret
          dsimp only [X86HwModel.window] at view tlb
          have pr : LayoutAt s hR st va r := by unfold LayoutAt; rw [view,tlb]; exact p1
          obtain ⟨h2, _, hwrOld, m2,p2,a2⟩ := high_write_table_ok hw binding format fmt
            old_page i c1 (by scalar_tac) mR.post pr fo (by rw [view]; exact a1 _ (ac _ ao))
          obtain ⟨h3, _, hwrNew, m3,p3,a3⟩ := high_write_table_ok hw binding format fmt
            page i c1 (by scalar_tac) m2.post p2 fp (a2 _ (by rw [view]; exact a1 _ (ac _ ap)))
          simp only [↓reduceIte, hc1, hpn, hret, hwrOld, hwrNew, hi1, Std.bind_ok,
            Std.uncurry_apply_pair, WP.spec_ok]
          exact ⟨⟨by scalar_tac, _, mcur.thenDo (m1.thenDo (mR.logs.thenDo (m2.thenDo m3))),
            p3,fun f x => a3 f (a2 f (by rw [view]; exact a1 f (ac f x)))⟩, by scalar_tac⟩
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
        exact cur
    · exact ⟨by scalar_tac, e, pre.stay.logs,layout,fun _ => id⟩
  obtain ⟨h', hrun, hm⟩ := resultWitness hspec
  obtain ⟨obs,post⟩ := hm
  exact ⟨h',obs,hrun,post⟩

end X86.RealDispatch
