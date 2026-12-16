import X86.EntryProofs
import X86.HighWindow

/-!
  Physical window safety through table allocation, copying and retirement.
-/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.LiveEntries X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M} {va : Usize} {r : BitVec 64}

/-- Ownership is recorded against the CPU at fault entry. Only the remaining
    prefix of that original reserve may be used. Window writes can change
    the current page tree, so we transport separation from its two roots
    separately from the initial ownership evidence. -/
structure FaultWindow (s : Start M) (h : M.H) (st : State) (va : Usize) (r : BitVec 64)
    (base : UnifiedCpuState) (kf : BitVec 64 → Prop) : Prop where
  layout : LayoutAt s h st va r
  root : RootWin base r
  owned : ReserveSafe base kf st.supply.core.reserve
  apart : ∀ f, Apart base r f → Apart (M.view s.cpu h st) r f

variable {base : UnifiedCpuState}

theorem FaultWindow.update (w : FaultWindow s h st va r base kf) {h' : M.H}
    (path : LayoutAt s h' st va r)
    (keep : ∀ f, Apart (M.view s.cpu h st) r f → Apart (M.view s.cpu h' st) r f) :
    FaultWindow s h' st va r base kf :=
  ⟨path, w.root, w.owned, fun f x => keep f (w.apart f x)⟩

theorem FaultWindow.pop (w : FaultWindow s h st va r base kf)
    (loc : SupplyLocal M.window) (pre : Snapshot s h st e)
    (depth : st.supply.core.fault_depth ≠ 0#usize) (pos : 1 ≤ st.supply.core.reserve.count.val) :
    ∃ page next, takePage st.supply st.input = ok (some page, next, st.input) ∧
      next.core.fault_depth = st.supply.core.fault_depth ∧
      next.core.reserve.count.val = st.supply.core.reserve.count.val - 1 ∧
      next.core.fault_pages_current.val = st.supply.core.fault_pages_current.val + 1 ∧
      SupplyBounds next st.input ∧ page.val < 2^40 ∧ Apart base r page.bv ∧
      FaultWindow s h {st with supply := next, input := st.input} va r base kf := by
  obtain ⟨p,n,run,hd,hr,hc,_,bounds,hit,kept⟩ := take_reserve_exact pre.bounds depth pos
  obtain ⟨q,m,run',free,own,_,_⟩ := take_isolated pre.bounds w.owned depth pos
  have eq := Result.ok_injective (run.symm.trans run')
  simp only [Prod.mk.injEq, Option.some.injEq, and_true] at eq
  obtain ⟨rfl,rfl⟩ := eq
  have fit := free.fits
  rw [w.root.wide, ite_eq_left rfl] at fit
  have view := loc.supply s.cpu h st n pre.valid
  dsimp only [X86HwModel.window] at view
  refine ⟨p,n,run,hd,hr,hc,bounds,fit,free.apart w.root,?_,w.root,own,?_⟩
  · unfold LayoutAt; rw [view]; exact w.layout
  · rw [view]; exact w.apart

theorem page_num_fits {entry p : U64} (hpn : paging.Entry64.page_num entry = ok p) :
    p.val < 2^40 := by
  have hs := X86.Proofs.entry64_page_num_spec entry
  rw [hpn, WP.spec_ok] at hs
  change p.bv < 0x10000000000#64
  rw [hs]
  generalize entry.bv = x
  clear * - x
  bv_decide

theorem release_page_high_ok (hw : HwSpec M kf vb kcs uis pae)
    (binding : BufferSpec M.window va) (format : M.E = paging.Entry64) (fmt : HEq M.eInst SelfMap.E64)
    (loc : SupplyLocal M.window) (w : FaultWindow s h st va r base kf)
    (page : U64) (fits : page.val < 2^40) (apart : Apart (M.view s.cpu h st) r page.bv)
    (pre : Snapshot s h st e) :
    ∃ sup' h' obs,
      paging.release_page_high
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) st.supply h page = ok (sup', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current = st.supply.core.fault_pages_current ∧
      Logs s h st e h' { st with supply := sup' } obs ∧
      FaultWindow s h' { st with supply := sup' } va r base kf := by
  unfold paging.release_page_high
  obtain ⟨b, h1, hrel, m1⟩ := hw.supplyRelease page pre
  simp only [hrel, Std.bind_ok, Std.uncurry_apply_pair]
  obtain ⟨v1,t1⟩ := loc.release s.cpu st h page b h1 pre.valid hrel
  dsimp only [X86HwModel.window] at v1 t1
  cases b with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    refine ⟨st.supply, h1, e, rfl, rfl, Nat.le_refl _, rfl, m1.logs, ?_, w.root, w.owned, ?_⟩
    · unfold LayoutAt; rw [v1,t1]; exact w.layout
    · rw [v1]; exact w.apart
  | true =>
    simp only [↓reduceIte]
    obtain ⟨n, hret⟩ := supply_retire_eq st.supply page
    let sc := { st.supply.core with returned_head := page, returned_count := n }
    have m1b := hw.setSupplyCore sc m1.post (.retire page hret)
    have v2 := (loc.supply s.cpu h1 st {st.supply with core := sc} m1.post.valid).trans v1
    dsimp only [X86HwModel.window] at v2
    obtain ⟨saved,buf,back,_,hsw1,m2⟩ := high_temp_swap_in_safe hw binding format fmt page m1b.post
      (va := va) (r := r) (by unfold LayoutAt; rw [v2,t1]; exact w.layout)
    obtain ⟨s1, hs1, _⟩ := write_le_u64_ok (Array.to_slice buf) 0#usize st.supply.core.returned_head
      (by simp [Array.to_slice])
    let buf1 := Array.from_slice buf s1
    obtain ⟨l2,p2,m2p,c2⟩ := m2 buf1 (.inr ⟨fits,by rw [v2]; exact apart⟩)
    obtain ⟨_,a,back1,obs,hsw2,m3⟩ := high_temp_swap_in_safe hw binding format fmt saved l2.post p2
    obtain ⟨l3,p3,m3p,c3⟩ := m3 a (.inl rfl)
    refine ⟨{ st.supply with core := sc }, back1 a, obs, ?_, rfl, Nat.le_refl _, rfl,
      (m1.thenDo m1b).thenLogs (l2.thenDo l3), p3,w.root,w.owned,by
        intro f x; unfold Apart; rw [m3p,c3,m2p,c2,v2]; exact w.apart f x⟩
    simp only [hret, hsw1, lift, Array.to_slice_mut, hs1, hsw2,
      Std.bind_ok, Std.uncurry_apply_pair, buf1]
    rfl

theorem high_table_core_ok (hw : HwSpec M kf vb kcs uis pae)
    (binding : BufferSpec M.window va) (format : M.E = paging.Entry64) (fmt : HEq M.eInst SelfMap.E64)
    (loc : SupplyLocal M.window) (w : FaultWindow s h st va r base kf)
    (entry : paging.Entry64) (pre : Snapshot s h st e)
    (old : paging.Entry64.is_present entry = ok true →
      ∀ p, paging.Entry64.page_num entry = ok p → Apart base r p.bv)
    (hdepth : st.supply.core.fault_depth ≠ 0#usize)
    (hres : 1 ≤ st.supply.core.reserve.count.val) :
    ∃ p sup' inp' entry' h' obs,
      paging.high_table_core
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) st.supply st.input entry h =
        ok (some p, sup', inp', entry', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      Logs s h st e h' { st with supply := sup', input := inp' } obs ∧
      FaultWindow s h' {st with supply := sup', input := inp'} va r base kf ∧
      p.val < 2^40 ∧ Apart base r p.bv := by
  unfold paging.high_table_core
  have hpres : ∃ b, paging.Entry64.is_present entry = ok b := by
    have hs : paging.Entry64.is_present entry ⦃ _ => True ⦄ := by
      unfold paging.Entry64.is_present paging.flags.PRESENT; step*
    obtain ⟨b, hb, _⟩ := resultWitness hs; exact ⟨b, hb⟩
  obtain ⟨b, hb⟩ := hpres
  rw [hb, Std.bind_ok]
  obtain ⟨page,sup1,htake,hd1,hres1,hcur1,bounds,fp,ap,w1⟩ := w.pop loc pre hdepth hres
  have m1 := hw.allocated pre htake bounds
  cases b with
  | false =>
    obtain ⟨h1,obs,hfill,m2,p2,a2⟩ := high_fill_table_ok hw binding format fmt page entry
      m1.post w1.layout fp (w1.apart _ ap)
    have hsh : ∃ s1, (page <<< 12#i32) = ok s1 := by
      have hs : (page <<< 12#i32) ⦃ _ => True ⦄ := by step*
      obtain ⟨s1, hs1, _⟩ := resultWitness hs; exact ⟨s1, hs1⟩
    obtain ⟨s1, hs1⟩ := hsh
    have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
    have hrw : paging.flags.READ_WRITE = ok 2#u64 := by unfold paging.flags.READ_WRITE; rfl
    have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
    simp only [Bool.false_eq_true, ↓reduceIte, htake, hfill, hs1, hp, hrw, hu, lift,
      Std.bind_ok, Std.uncurry_apply_pair]
    exact ⟨page, sup1, st.input, _, h1, obs, rfl, hd1, by omega, by omega, m1.thenLogs m2,w1.update p2 a2,fp,ap⟩
  | true =>
    have hpn : ∃ pn, paging.Entry64.page_num entry = ok pn := by
      have hs : paging.Entry64.page_num entry ⦃ _ => True ⦄ := by
        unfold paging.Entry64.page_num; step*
      obtain ⟨pn, hpn, _⟩ := resultWitness hs; exact ⟨pn, hpn⟩
    obtain ⟨old_page, hpn⟩ := hpn
    obtain ⟨refs, hrefs⟩ := hw.supplyRefs old_page pre
    simp only [↓reduceIte, hpn, hrefs, Std.bind_ok]
    by_cases hgt : refs > 1#u32
    · have fo := page_num_fits hpn
      have ao := old hb old_page hpn
      obtain ⟨h1,_,hfill,m2,p2,a2⟩ := high_fill_table_ok hw binding format fmt page 0#u64
        m1.post w1.layout fp (w1.apart _ ap)
      obtain ⟨h2,_,hloop,m3,p3,a3⟩ := high_table_core_loop_ok hw binding format fmt loc.retain
        old_page page m2.post p2 fo fp (a2 _ (w1.apart _ ao)) (a2 _ (w1.apart _ ap))
      obtain ⟨sup3,h3,obs,hrel,hd3,hres3,hcur3,m4,w4⟩ := release_page_high_ok hw binding format fmt
        loc ((w1.update p2 a2).update p3 a3) old_page fo (a3 _ (a2 _ (w1.apart _ ao))) m3.post
      have hsh : ∃ s1, (page <<< 12#i32) = ok s1 := by
        have hs : (page <<< 12#i32) ⦃ _ => True ⦄ := by step*
        obtain ⟨s1, hs1, _⟩ := resultWitness hs; exact ⟨s1, hs1⟩
      obtain ⟨s1, hs1⟩ := hsh
      have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
      have hrw : paging.flags.READ_WRITE = ok 2#u64 := by unfold paging.flags.READ_WRITE; rfl
      have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
      simp only [hgt, ↓reduceIte, htake, hfill, hloop, hrel, hs1, hp, hrw, hu, lift,
        Std.bind_ok, Std.uncurry_apply_pair]
      refine ⟨page, sup3, st.input, _, h3, obs, rfl, ?_, ?_, ?_,
        m1.thenLogs (m2.thenDo (m3.thenDo m4)), w4, fp, ap⟩
      · exact hd3.trans hd1
      · simp only at hres3; omega
      · simp only at hcur3; simp only [hcur3]; omega
    · have hwr : ∃ e1, paging.Entry64.with_hw_writable entry = ok e1 := by
        have hs : paging.Entry64.with_hw_writable entry ⦃ _ => True ⦄ := by
          unfold paging.Entry64.with_hw_writable paging.flags.READ_WRITE; step*
        obtain ⟨e1, he1, _⟩ := resultWitness hs; exact ⟨e1, he1⟩
      obtain ⟨e1, he1⟩ := hwr
      simp only [hgt, ↓reduceIte, he1, Std.bind_ok]
      exact ⟨old_page, st.supply, st.input, e1, h, e, rfl, rfl, by omega, by omega, pre.stay,w,page_num_fits hpn,old hb _ hpn⟩

end X86.RealDispatch
