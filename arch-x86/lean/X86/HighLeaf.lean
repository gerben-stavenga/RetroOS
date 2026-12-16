import X86.FaultPath

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M} {va : Usize} {r : BitVec 64} {base : UnifiedCpuState}

private theorem cow_high_leaf_pf_ok (hw : HwSpec M kf vb kcs uis pae)
    (device : WindowHardware M.window va) (w : FaultWindow s h st va r base kf)
    (e0 : paging.Entry64) (safe : Apart base r (X86.PageWalk.frame64 e0.bv)) (pre : Snapshot s h st e)
    (hdepth : st.supply.core.fault_depth ≠ 0#usize)
    (hres : 1 ≤ st.supply.core.reserve.count.val) :
    ∃ e' sup' inp' h' obs,
      pf.cow_high_leaf_pf
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) e0 st.supply st.input h =
        ok (e', sup', inp', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      Logs s h st e h' { st with supply := sup', input := inp' } obs ∧
      FaultWindow s h' { st with supply := sup', input := inp' } va r base kf := by
  unfold pf.cow_high_leaf_pf
  have hpn : ∃ pn, paging.Entry64.page_num e0 = ok pn := by
    have hs : paging.Entry64.page_num e0 ⦃ _ => True ⦄ := by unfold paging.Entry64.page_num; step*
    obtain ⟨pn, hpn, _⟩ := resultWitness hs; exact ⟨pn, hpn⟩
  obtain ⟨old_page, hpn⟩ := hpn
  have hfor : ∃ b, paging.Entry64.is_foreign e0 = ok b := by
    have hs : paging.Entry64.is_foreign e0 ⦃ _ => True ⦄ := by
      unfold paging.Entry64.is_foreign paging.flags.FOREIGN; step*
    obtain ⟨b, hb, _⟩ := resultWitness hs; exact ⟨b, hb⟩
  obtain ⟨b, hb⟩ := hfor
  have hremap : ∀ p, ∃ r, paging.Entry.remap_writable_entry.default
      paging.Entry64.Insts.Arch_x86_corePagingEntry e0 p = ok r := by
    intro p
    have hs : paging.Entry.remap_writable_entry.default
        paging.Entry64.Insts.Arch_x86_corePagingEntry e0 p ⦃ _ => True ⦄ := by
      unfold paging.Entry.remap_writable_entry.default
        paging.Entry64.Insts.Arch_x86_corePagingEntry
        paging.flags.FOREIGN paging.flags.READ_WRITE
      dsimp only
      unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
        paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
        paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae
      simp only [↓reduceIte, Std.bind_ok, lift]
      step*
    obtain ⟨r, hr, _⟩ := resultWitness hs; exact ⟨r, hr⟩
  have hwhw : ∀ x, ∃ y, paging.Entry64.with_hw_writable x = ok y := by
    intro x
    have hs : paging.Entry64.with_hw_writable x ⦃ _ => True ⦄ := by
      unfold paging.Entry64.with_hw_writable paging.flags.READ_WRITE; step*
    obtain ⟨y, hy, _⟩ := resultWitness hs; exact ⟨y, hy⟩
  rw [hpn, Std.bind_ok, hb, Std.bind_ok]
  obtain ⟨page, sup1, htake, hd1, hres1, hcur1, bounds, fit, sep, w1⟩ :=
    w.pop device.supply pre hdepth hres
  have m1 := hw.allocated pre htake bounds
  cases b with
  | true =>
    obtain ⟨h1, obs, hcp, m2, p2, a2⟩ := high_copy_phys_page_ok hw device.buffer device.kind device.format
      old_page page m1.post w1.layout fit (w1.apart _ sep)
    obtain ⟨e02, he02⟩ := hremap page
    obtain ⟨ef, hef⟩ := hwhw e02
    simp only [↓reduceIte, htake, Std.core.option.Option.expect, ofOption, hcp, he02, hef,
      Std.bind_ok, Std.uncurry_apply_pair]
    exact ⟨ef, sup1, st.input, h1, obs, rfl, hd1, by omega, by omega, m1.thenLogs m2,w1.update p2 a2⟩
  | false =>
    obtain ⟨refs, hrefs⟩ := hw.supplyRefs old_page pre
    simp only [Bool.false_eq_true, ↓reduceIte, hrefs, Std.bind_ok]
    by_cases hgt : refs > 1#u32
    · obtain ⟨h1, obs, hcp, m2, p2, a2⟩ := high_copy_phys_page_ok hw device.buffer device.kind device.format
        old_page page m1.post w1.layout fit (w1.apart _ sep)
      have w2 := w1.update p2 a2
      obtain ⟨sup2, h2, obs2, hrel, hd2, hres2, hcur2, m3,w3⟩ := release_page_high_ok hw
        device.buffer device.kind device.format device.supply w2 old_page (page_num_fits hpn)
        (w2.apart _ (by rw [entry_frame hpn]; exact safe)) m2.post
      obtain ⟨e02, he02⟩ := hremap page
      obtain ⟨ef, hef⟩ := hwhw e02
      simp only [hgt, ↓reduceIte, htake, Std.core.option.Option.expect,
        ofOption, hcp, hrel, he02, hef, Std.bind_ok, Std.uncurry_apply_pair]
      exact ⟨ef, sup2, st.input, h2, obs2, rfl, hd2.trans hd1,
        by simp only at hres2; omega, by simp only [hcur2]; omega,
        m1.thenLogs (m2.thenDo m3),w3⟩
    · obtain ⟨ef, hef⟩ := hwhw e0
      simp only [hgt, ↓reduceIte, hef, Std.bind_ok, Std.uncurry_apply_pair]
      exact ⟨ef, st.supply, st.input, h, e, rfl, rfl, by omega, by omega, pre.stay,w⟩

theorem resolve_high_leaf_pf_ok (hw : HwSpec M kf vb kcs uis pae)
    (device : WindowHardware M.window va) (w : FaultWindow s h st va r base kf)
    (pt_frame : U64) (i0 : Usize) (write_access execute : Bool)
    (fits : pt_frame.val < 2^40) (apart : Apart base r pt_frame.bv)
    (child : ∀ v h', paging.high_read_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst)
      h pt_frame i0 = ok (v,h') → v ≠ 0#u64 → Apart base r (X86.PageWalk.frame64 v.bv))
    (hi0 : i0.val < 512) (pre : Snapshot s h st e)
    (hdepth : st.supply.core.fault_depth ≠ 0#usize)
    (hres : 1 ≤ st.supply.core.reserve.count.val) :
    ∃ o sup' inp' h' obs,
      pf.resolve_high_leaf_pf
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) pt_frame i0 write_access execute
        st.supply st.input h = ok (o, sup', inp', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      (∀ f, o = some f → f.val < 2 ^ 52) ∧
      Logs s h st e h' { st with supply := sup', input := inp' } obs := by
  unfold pf.resolve_high_leaf_pf
  obtain ⟨e0, h1, obs1, hrd, m1,path,keep⟩ := high_read_table_ok hw device.buffer device.kind
    device.format pt_frame i0 hi0 pre w.layout
  have w1 := w.update path keep
  have store := fun x => high_write_table_ok hw device.buffer device.kind device.format
    pt_frame i0
    x hi0 m1.post path fits (w1.apart _ apart)
  simp only [hrd, Std.bind_ok, Std.uncurry_apply_pair]
  by_cases hz : e0 = 0#u64
  · simp only [hz, ↓reduceIte]
    exact ⟨none, st.supply, st.input, h1, obs1, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1⟩
  · have safe := child _ _ hrd hz
    have hpres : ∃ b, paging.Entry64.is_present e0 = ok b := by
      have hs : paging.Entry64.is_present e0 ⦃ _ => True ⦄ := by
        unfold paging.Entry64.is_present paging.flags.PRESENT; step*
      obtain ⟨b, hb, _⟩ := resultWitness hs; exact ⟨b, hb⟩
    obtain ⟨b, hb⟩ := hpres
    simp only [hz, ↓reduceIte, hb, Std.bind_ok]
    cases b with
    | true =>
      have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
      have hsr : paging.flags.SOFT_RO = ok 512#u64 := by unfold paging.flags.SOFT_RO; rfl
      have hnx' : ∃ nx, paging.flags.NO_EXECUTE = ok nx := by
        have hs : paging.flags.NO_EXECUTE ⦃ _ => True ⦄ := by unfold paging.flags.NO_EXECUTE; step*
        obtain ⟨nx, hnx, _⟩ := resultWitness hs; exact ⟨nx, hnx⟩
      obtain ⟨nx, hnxEq⟩ := hnx'
      have hwr_entry : ∀ (x : paging.Entry64), ∃ b1,
          paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry x = ok b1 := by
        intro x
        have hs : paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry x ⦃ _ => True ⦄ := by
          unfold paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry
            paging.flags.READ_WRITE; step*
        obtain ⟨b1, hb1, _⟩ := resultWitness hs; exact ⟨b1, hb1⟩
      have hpn_ok : ∀ (x : paging.Entry64), ∃ pn, paging.Entry64.page_num x = ok pn ∧ pn.val < 2 ^ 52 := by
        intro x
        have hs : paging.Entry64.page_num x ⦃ pn => pn.val < 2 ^ 52 ⦄ := by
          unfold paging.Entry64.page_num; step*
        obtain ⟨pn, hpn, hlt⟩ := resultWitness hs; exact ⟨pn, hpn, hlt⟩
      simp only [↓reduceIte, hu, lift, Std.bind_ok]
      by_cases hu0 : (e0 &&& 4#u64) = 0#u64
      · obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e0
        simp only [hu0, ↓reduceIte, hwr, Std.bind_ok]
        exact ⟨none, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
      · simp only [hu0, ↓reduceIte]
        -- Helper for the write/read completion branch
        have hfinish : ∃ o sup' inp' h' obs,
            (do
              let (supply1, input1, hw2, e01) ←
                if write_access then do
                  let b1 ← paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry e0
                  if b1 then ok (st.supply, st.input, h1, e0)
                  else do
                    let (e02, supply2, input2, hw3) ←
                      pf.cow_high_leaf_pf
                        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
                        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) e0 st.supply st.input h1
                    ok (supply2, input2, hw3, e02)
                else ok (st.supply, st.input, h1, e0)
              let hw3 ← paging.high_write_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst)
                hw2 pt_frame i0 e01
              let i6 ← paging.Entry64.page_num e01
              ok (some i6, supply1, input1, hw3)) = ok (o, sup', inp', h') ∧
            sup'.core.fault_depth = st.supply.core.fault_depth ∧
            st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
            sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
            (∀ f, o = some f → f.val < 2 ^ 52) ∧
            Logs s h st e h' { st with supply := sup', input := inp' } obs := by
          cases write_access with
          | false =>
            obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e0
            obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e0
            simp only [Bool.false_eq_true, ↓reduceIte, hwr, hpn, Std.bind_ok, Std.uncurry_apply_pair]
            exact ⟨some pn, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega,
              (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo m2⟩
          | true =>
            obtain ⟨bw, hbw⟩ := hwr_entry e0
            cases bw with
            | true =>
              obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e0
              obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e0
              simp only [↓reduceIte, hbw, hwr, hpn, Std.bind_ok, Std.uncurry_apply_pair]
              exact ⟨some pn, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega,
                (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo m2⟩
            | false =>
              obtain ⟨e02, sup2, inp2, h2, _, hcow, hd2, hres2, hcur2, m2,w2⟩ :=
                cow_high_leaf_pf_ok hw device w1 e0 safe m1.post hdepth hres
              obtain ⟨h3, obs3, hwr, m3,_,_⟩ := high_write_table_ok hw device.buffer device.kind device.format
                pt_frame i0 e02 hi0 m2.post w2.layout fits (w2.apart _ apart)
              obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e02
              simp only [↓reduceIte, Bool.false_eq_true, hbw, hcow, hwr, hpn, Std.bind_ok,
                Std.uncurry_apply_pair]
              exact ⟨some pn, sup2, inp2, h3, obs3, rfl, hd2, hres2, hcur2,
                (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo (m2.thenDo m3)⟩
        cases write_access with
        | true =>
          simp only [↓reduceIte, hsr, Std.bind_ok]
          by_cases hro : (e0 &&& 512#u64) != 0#u64
          · obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e0
            simp only [hro, ↓reduceIte, hwr, Std.bind_ok]
            exact ⟨none, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
          · simp only [hro]
            cases execute with
            | true =>
              simp only [↓reduceIte, hnxEq, Std.bind_ok]
              by_cases hnxSet : (e0 &&& nx) != 0#u64
              · obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e0
                simp only [hnxSet, ↓reduceIte, hwr, Std.bind_ok]
                exact ⟨none, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
              · simp only [hnxSet]
                simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
            | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases execute with
          | true =>
            simp only [↓reduceIte, hnxEq, Std.bind_ok]
            by_cases hnxSet : (e0 &&& nx) != 0#u64
            · obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e0
              simp only [hnxSet, ↓reduceIte, hwr, Std.bind_ok]
              exact ⟨none, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
            · simp only [hnxSet]
              simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte]
            simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
    | false =>
      have hresFlag : ∃ rf, pf.RESERVED = ok rf := by
        have hs : pf.RESERVED ⦃ _ => True ⦄ := by unfold pf.RESERVED paging.flags.NO_ACCESS; step*
        obtain ⟨rf, hrf, _⟩ := resultWitness hs; exact ⟨rf, hrf⟩
      obtain ⟨rf, hrf⟩ := hresFlag
      simp only [Bool.false_eq_true, ↓reduceIte, hrf, lift, Std.bind_ok]
      by_cases hrfz : (e0 &&& rf) = 0#u64
      · simp only [hrfz, ↓reduceIte]
        exact ⟨none, st.supply, st.input, h1, obs1, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1⟩
      · have hblk : ∃ blk, pf.BLOCKED = ok blk := by
          have hs : pf.BLOCKED ⦃ _ => True ⦄ := by unfold pf.BLOCKED; step*
          obtain ⟨blk, hblk, _⟩ := resultWitness hs; exact ⟨blk, hblk⟩
        obtain ⟨blk, hblk⟩ := hblk
        simp only [hrfz, ↓reduceIte, hblk, Std.bind_ok]
        by_cases hblkSet : (e0 &&& blk) != 0#u64
        · simp only [hblkSet, ↓reduceIte]
          exact ⟨none, st.supply, st.input, h1, obs1, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1⟩
        · have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
          have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
          have hsr : paging.flags.SOFT_RO = ok 512#u64 := by unfold paging.flags.SOFT_RO; rfl
          have hnx' : ∃ nx, paging.flags.NO_EXECUTE = ok nx := by
            have hs : paging.flags.NO_EXECUTE ⦃ _ => True ⦄ := by unfold paging.flags.NO_EXECUTE; step*
            obtain ⟨nx, hnx, _⟩ := resultWitness hs; exact ⟨nx, hnx⟩
          obtain ⟨nx, hnxEq⟩ := hnx'
          have hwr_entry : ∀ (x : paging.Entry64), ∃ b1,
              paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry x = ok b1 := by
            intro x
            have hs : paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry x ⦃ _ => True ⦄ := by
              unfold paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry
                paging.flags.READ_WRITE; step*
            obtain ⟨b1, hb1, _⟩ := resultWitness hs; exact ⟨b1, hb1⟩
          have hpn_ok : ∀ (x : paging.Entry64), ∃ pn, paging.Entry64.page_num x = ok pn ∧ pn.val < 2 ^ 52 := by
            intro x
            have hs : paging.Entry64.page_num x ⦃ pn => pn.val < 2 ^ 52 ⦄ := by
              unfold paging.Entry64.page_num; step*
            obtain ⟨pn, hpn, hlt⟩ := resultWitness hs; exact ⟨pn, hpn, hlt⟩
          let e7 := (e0 &&& ~~~rf) ||| 1#u64
          have safe7 : Apart base r (X86.PageWalk.frame64 e7.bv) := by
            have flag : rf = 1024#u64 := by
              have hr : pf.RESERVED = ok 1024#u64 := by unfold pf.RESERVED paging.flags.NO_ACCESS; rfl
              exact Result.ok_injective (hrf.symm.trans hr)
            have same : X86.PageWalk.frame64 e7.bv = X86.PageWalk.frame64 e0.bv := by
              unfold e7
              rw [flag]
              change (((e0.bv &&& ~~~1024#64) ||| 1#64) &&& 4503599627366400#64) >>> 12 =
                (e0.bv &&& 4503599627366400#64) >>> 12
              generalize e0.bv = x
              clear * - x
              bv_decide
            rw [same]; exact safe
          simp only [hblkSet, hp, hu, Std.bind_ok]
          by_cases hu0 : (e7 &&& 4#u64) = 0#u64
          · obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e7
            simp only [e7] at hu0 hwr
            simp only [hu0, ↓reduceIte, hwr, Std.bind_ok]
            exact ⟨none, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
          · have hfinish : ∃ o sup' inp' h' obs,
                (do
                  let (supply1, input1, hw2, e01) ←
                    if write_access then do
                      let b1 ← paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry e7
                      if b1 then ok (st.supply, st.input, h1, e7)
                      else do
                        let (e02, supply2, input2, hw3) ←
                          pf.cow_high_leaf_pf
                            arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
                            (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) e7 st.supply st.input h1
                        ok (supply2, input2, hw3, e02)
                    else ok (st.supply, st.input, h1, e7)
                  let hw3 ← paging.high_write_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst)
                    hw2 pt_frame i0 e01
                  let i6 ← paging.Entry64.page_num e01
                  ok (some i6, supply1, input1, hw3)) = ok (o, sup', inp', h') ∧
                sup'.core.fault_depth = st.supply.core.fault_depth ∧
                st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
                sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
                (∀ f, o = some f → f.val < 2 ^ 52) ∧
                Logs s h st e h' { st with supply := sup', input := inp' } obs := by
              cases write_access with
              | false =>
                obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e7
                obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e7
                simp only [Bool.false_eq_true, ↓reduceIte, hwr, hpn, Std.bind_ok, Std.uncurry_apply_pair]
                exact ⟨some pn, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega,
                  (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo m2⟩
              | true =>
                obtain ⟨bw, hbw⟩ := hwr_entry e7
                cases bw with
                | true =>
                  obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e7
                  obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e7
                  simp only [↓reduceIte, hbw, hwr, hpn, Std.bind_ok, Std.uncurry_apply_pair]
                  exact ⟨some pn, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega,
                    (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo m2⟩
                | false =>
                  obtain ⟨e02, sup2, inp2, h2, _, hcow, hd2, hres2, hcur2, m2,w2⟩ :=
                    cow_high_leaf_pf_ok hw device w1 e7 safe7 m1.post hdepth hres
                  obtain ⟨h3, obs3, hwr, m3,_,_⟩ := high_write_table_ok hw device.buffer device.kind device.format
                    pt_frame i0 e02 hi0 m2.post w2.layout fits (w2.apart _ apart)
                  obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e02
                  simp only [↓reduceIte, Bool.false_eq_true, hbw, hcow, hwr, hpn, Std.bind_ok,
                    Std.uncurry_apply_pair]
                  exact ⟨some pn, sup2, inp2, h3, obs3, rfl, hd2, hres2, hcur2,
                    (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo (m2.thenDo m3)⟩
            simp only [e7] at hu0 hfinish
            simp only [hu0, ↓reduceIte]
            cases write_access with
            | true =>
              simp only [↓reduceIte, hsr, Std.bind_ok]
              by_cases hro : (((e0 &&& ~~~rf) ||| 1#u64) &&& 512#u64) != 0#u64
              · obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e7
                simp only [e7] at hwr
                simp only [hro, ↓reduceIte, hwr, Std.bind_ok]
                exact ⟨none, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
              · simp only [hro]
                cases execute with
                | true =>
                  simp only [↓reduceIte, hnxEq, Std.bind_ok]
                  by_cases hnxSet : (((e0 &&& ~~~rf) ||| 1#u64) &&& nx) != 0#u64
                  · obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e7
                    simp only [e7] at hwr
                    simp only [hnxSet, ↓reduceIte, hwr, Std.bind_ok]
                    exact ⟨none, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
                  · simp only [hnxSet]
                    simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
                | false =>
                  simp only [Bool.false_eq_true, ↓reduceIte]
                  simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
            | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              cases execute with
              | true =>
                simp only [↓reduceIte, hnxEq, Std.bind_ok]
                by_cases hnxSet : (((e0 &&& ~~~rf) ||| 1#u64) &&& nx) != 0#u64
                · obtain ⟨h2, obs2, hwr, m2,_,_⟩ := store e7
                  simp only [e7] at hwr
                  simp only [hnxSet, ↓reduceIte, hwr, Std.bind_ok]
                  exact ⟨none, st.supply, st.input, h2, obs2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
                · simp only [hnxSet]
                  simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
              | false =>
                simp only [Bool.false_eq_true, ↓reduceIte]
                simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish

end X86.RealDispatch
