import X86.HighLeaf

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M} {va : Usize} {r : BitVec 64} {base : UnifiedCpuState}

private theorem cast_and_511_lt_512 (x : U64) : (UScalar.cast .Usize (x &&& 511#u64)).val < 512 := by
  have h1 : (x &&& 511#u64).val ≤ 511 := by
    change (x.bv &&& (511 : BitVec 64)).toNat ≤ 511
    have hle : (x.bv &&& (511 : BitVec 64)).toNat ≤ (511 : BitVec 64).toNat := Nat.and_le_right
    simpa using hle
  rw [UScalar.cast_val_eq]
  have hlt : (x &&& 511#u64).val < 2 ^ UScalarTy.Usize.numBits := by
    rcases System.Platform.numBits_eq with hb | hb <;> simp only [UScalarTy.numBits, hb] <;> omega
  rw [Nat.mod_eq_of_lt hlt]; omega

private theorem high_index {address a39 lo hi : U64}
    (hl : pf.HIGH_START = ok lo) (hh : pf.HIGH_END = ok hi)
    (low : ¬address < lo) (high : ¬address >= hi) (sh : (address >>> 39#i32) = ok a39) :
    0 < (UScalar.cast .Usize a39).val ∧ (UScalar.cast .Usize a39).val < 256 := by
  have l : lo.val = 549755813888 := by
    have hs : pf.HIGH_START ⦃ p => p.val = 549755813888 ⦄ := by unfold pf.HIGH_START; step*
    rwa [hl, WP.spec_ok] at hs
  have u : hi.val = 140737488355328 := by
    have hs : pf.HIGH_END ⦃ p => p.val = 140737488355328 ⦄ := by unfold pf.HIGH_END; step*
    rwa [hh, WP.spec_ok] at hs
  have hs : (address >>> 39#i32) ⦃ p => p.val = address.val >>> 39 ⦄ := by step*
  rw [sh, WP.spec_ok] at hs
  change ¬address.val < lo.val at low
  change ¬hi.val ≤ address.val at high
  rw [UScalar.cast_val_eq, hs, Nat.mod_eq_of_lt]
  · omega
  · rcases System.Platform.numBits_eq with hb | hb <;> simp only [UScalarTy.numBits, hb] <;> omega

theorem resolve_high_pf_core_ok (hw : HwSpec M kf vb kcs uis pae)
    (device : WindowHardware M.window va) (w : FaultWindow s h st va r base kf)
    (address : U64) (write_access execute : Bool) (pre : Snapshot s h st e)
    (safe : ¬RootAlias M base r address h st.supply st.input)
    (hdepth : st.supply.core.fault_depth ≠ 0#usize)
    (hres : 4 ≤ st.supply.core.reserve.count.val) :
    ∃ o sup' inp' h' obs,
      pf.resolve_high_pf_core
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst)
        address write_access execute st.supply st.input h = ok (o, sup', inp', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 4 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 4 ∧
      (∀ f, o = some f → f.val < 2 ^ 52) ∧
      Logs s h st e h' { st with supply := sup', input := inp' } obs := by
  unfold pf.resolve_high_pf_core
  have hstart : ∃ st0, pf.HIGH_START = ok st0 := by
    have hs : pf.HIGH_START ⦃ _ => True ⦄ := by unfold pf.HIGH_START; step*
    obtain ⟨st0, hst0, _⟩ := resultWitness hs; exact ⟨st0, hst0⟩
  have hend : ∃ en0, pf.HIGH_END = ok en0 := by
    have hs : pf.HIGH_END ⦃ _ => True ⦄ := by unfold pf.HIGH_END; step*
    obtain ⟨en0, hen0, _⟩ := resultWitness hs; exact ⟨en0, hen0⟩
  obtain ⟨st0, hst0⟩ := hstart
  obtain ⟨en0, hen0⟩ := hend
  rw [hst0, Std.bind_ok]
  by_cases hlt : address < st0
  · simp only [hlt, ↓reduceIte]
    exact ⟨none, st.supply, st.input, h, e, rfl, rfl, by omega, by omega, (by intro _ h; cases h), pre.stay⟩
  · simp only [hlt, ↓reduceIte, hen0, Std.bind_ok]
    by_cases hge : address >= en0
    · simp only [hge, ↓reduceIte]
      exact ⟨none, st.supply, st.input, h, e, rfl, rfl, by omega, by omega, (by intro _ h; cases h), pre.stay⟩
    · simp only [hge, ↓reduceIte]
      have hsh39 : ∃ a39, (address >>> 39#i32) = ok a39 := by
        have hs : (address >>> 39#i32) ⦃ _ => True ⦄ := by step*
        obtain ⟨a, ha, _⟩ := resultWitness hs; exact ⟨a, ha⟩
      have hsh30 : ∃ a30, (address >>> 30#i32) = ok a30 := by
        have hs : (address >>> 30#i32) ⦃ _ => True ⦄ := by step*
        obtain ⟨a, ha, _⟩ := resultWitness hs; exact ⟨a, ha⟩
      have hsh21 : ∃ a21, (address >>> 21#i32) = ok a21 := by
        have hs : (address >>> 21#i32) ⦃ _ => True ⦄ := by step*
        obtain ⟨a, ha, _⟩ := resultWitness hs; exact ⟨a, ha⟩
      have hsh12 : ∃ a12, (address >>> 12#i32) = ok a12 := by
        have hs : (address >>> 12#i32) ⦃ _ => True ⦄ := by step*
        obtain ⟨a, ha, _⟩ := resultWitness hs; exact ⟨a, ha⟩
      obtain ⟨a39, ha39⟩ := hsh39
      obtain ⟨a30, ha30⟩ := hsh30
      obtain ⟨a21, ha21⟩ := hsh21
      obtain ⟨a12, ha12⟩ := hsh12
      obtain ⟨e3, he3⟩ := hw.root (UScalar.cast .Usize a39) pre
      simp only [ha39, lift, Std.bind_ok, paging.HighTableOps.Blanket.read_root, he3]
      have idx := high_index hst0 hen0 hlt hge ha39
      have v3 := Visit.root (M := M) (sup := st.supply) (inp := st.input) ha39 rfl idx.1 idx.2 he3
      by_cases he3z : e3 = 0#u64
      · simp only [he3z, ↓reduceIte]
        exact ⟨none, st.supply, st.input, h, e, rfl, rfl, by omega, by omega, (by intro _ h; cases h), pre.stay⟩
      · obtain ⟨p3, sup1, inp1, e31, h1, _, ht3, hd1, hres1, hcur1, m1, w1, fit3, ap3⟩ :=
          high_table_core_ok hw device.buffer device.kind device.format
            device.supply w e3 pre
            (v3.safe safe he3z) hdepth (by omega)
        obtain ⟨h2, hwr3, m2,w2⟩ := w1.writeRoot hw device.store m1.post
          (UScalar.cast .Usize a39) e31 idx.1 idx.2
        obtain ⟨e2, h3, obs3, hrd2, m3,path3,keep3⟩ := high_read_table_ok hw device.buffer device.kind device.format
          p3 (UScalar.cast .Usize (a30 &&& 511#u64))
          (cast_and_511_lt_512 a30) m2.post w2.layout
        have w3 := w2.update path3 keep3
        have v2 := Visit.child (level := 2) (shift := 30#i32) v3 he3z ht3 hwr3
          (by decide) ⟨a30,ha30,rfl⟩ hrd2
        simp only [he3z, ↓reduceIte, ht3, Std.core.option.Option.expect, ofOption,
          paging.HighTableOps.Blanket.write_root, hwr3, ha30,
          hrd2, Std.bind_ok, Std.uncurry_apply_pair]
        by_cases he2z : e2 = 0#u64
        · simp only [he2z, ↓reduceIte]
          exact ⟨none, sup1, inp1, h3, obs3, rfl, hd1, by omega, by omega, (by intro _ h; cases h), m1.thenDo (m2.thenDo m3)⟩
        · obtain ⟨p2, sup2, inp2, e21, h4, _, ht2, hd2, hres2, hcur2, m4,w4,fit2,ap2⟩ :=
            high_table_core_ok hw device.buffer device.kind device.format
              device.supply w3 e2 m3.post
              (v2.safe safe he2z) (by simp only [hd1]; exact hdepth) (by simp only; omega)
          obtain ⟨h5, _, hwr2, m5,path5,keep5⟩ := high_write_table_ok hw device.buffer device.kind device.format
            p3 (UScalar.cast .Usize (a30 &&& 511#u64)) e21
            (cast_and_511_lt_512 a30) m4.post w4.layout fit3 (w4.apart _ ap3)
          have w5 := w4.update path5 keep5
          obtain ⟨e1, h6, obs6, hrd1, m6,path6,keep6⟩ := high_read_table_ok hw device.buffer device.kind device.format
            p2 (UScalar.cast .Usize (a21 &&& 511#u64))
            (cast_and_511_lt_512 a21) m5.post w5.layout
          have w6 := w5.update path6 keep6
          have v1 := Visit.child (level := 1) (shift := 21#i32) v2 he2z ht2 hwr2
            (by decide) ⟨a21,ha21,rfl⟩ hrd1
          simp only [he2z, ↓reduceIte, ht2, hwr2, ha21,
            hrd1, Std.bind_ok, Std.uncurry_apply_pair]
          by_cases he1z : e1 = 0#u64
          · simp only [he1z, ↓reduceIte]
            exact ⟨none, sup2, inp2, h6, obs6, rfl, hd2.trans hd1, by dsimp only at hres1 hres2; omega,
              by dsimp only at hcur1 hcur2; omega, (by intro _ h; cases h),
              m1.thenDo (m2.thenDo (m3.thenDo (m4.thenDo (m5.thenDo m6))))⟩
          · obtain ⟨p1, sup3, inp3, e11, h7, _, ht1, hd3, hres3, hcur3, m7,w7,fit1,ap1⟩ :=
              high_table_core_ok hw device.buffer device.kind device.format
                device.supply w6 e1 m6.post
                (v1.safe safe he1z) (by simp only [hd2, hd1]; exact hdepth)
                (by dsimp only at *; omega)
            obtain ⟨h8, _, hwr1, m8,path8,keep8⟩ := high_write_table_ok hw device.buffer device.kind device.format
              p2 (UScalar.cast .Usize (a21 &&& 511#u64)) e11
              (cast_and_511_lt_512 a21) m7.post w7.layout fit2 (w7.apart _ ap2)
            have w8 := w7.update path8 keep8
            obtain ⟨o, sup4, inp4, h9, obs9, hleaf, hd4, hres4, hcur4, hoLt, m9⟩ :=
              resolve_high_leaf_pf_ok hw device w8 p1 (UScalar.cast .Usize (a12 &&& 511#u64)) write_access execute
                fit1 ap1 (by
                  intro word out run nz
                  have v0 := Visit.child (level := 0) (shift := 12#i32) v1 he1z ht1 hwr1
                    (by decide) ⟨a12,ha12,rfl⟩ run
                  exact Classical.byContradiction fun bad =>
                    safe ⟨_,_,_,_,_,_,_,v0,nz,Or.inl rfl,bad⟩)
                (cast_and_511_lt_512 a12) m8.post
                (by simp only [hd3, hd2, hd1]; exact hdepth)
                (by dsimp only at *; omega)
            simp only [he1z, ↓reduceIte, ht1, hwr1, ha12, hleaf, Std.bind_ok, Std.uncurry_apply_pair]
            exact ⟨o, sup4, inp4, h9, obs9, rfl, hd4.trans (hd3.trans (hd2.trans hd1)),
              by dsimp only at *; omega,
              by dsimp only at *; omega, hoLt,
              m1.thenDo (m2.thenDo (m3.thenDo (m4.thenDo (m5.thenDo (m6.thenDo (m7.thenDo (m8.thenDo m9)))))))⟩

/-- Discharges `high_paging.fault`. -/
theorem high_paging_fault_ok (hw : HwSpec M kf vb kcs uis pae)
    (addr err : U64) (pre : Snapshot s h st e) (ready : Ready st)
    (input : high_paging.supported st.paging = ok true → ¬((err &&& 8#u64) != 0#u64) →
      ∃ va r, WindowHardware M.window va ∧ FaultInput s h st va r kf addr) :
    ∃ b h' st' e',
      high_paging.fault M.hwInst.PageHardwareInst M.eInst h st addr err =
        ok (b, h', st') ∧
      Logs s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
  unfold high_paging.fault
  obtain ⟨g, hlock⟩ := hw.lock pre
  have hsup : ∃ b, high_paging.supported st.paging = ok b := by
    unfold high_paging.supported paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
    cases st.paging.mode <;> exact ⟨_, rfl⟩
  obtain ⟨bsup, hbsup⟩ := hsup
  rw [hlock, Std.bind_ok, hbsup, Std.bind_ok]
  cases bsup with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    exact ⟨false, h, st, e, rfl, pre.stay, ready.1⟩
  | true =>
    simp only [↓reduceIte, lift, Std.bind_ok]
    by_cases hresBit : (err &&& 8#u64) != 0#u64
    · simp only [hresBit, ↓reduceIte]
      exact ⟨false, h, st, e, rfl, pre.stay, ready.1⟩
    · simp only [hresBit]
      unfold pf.handle_high_pf_guarded
      obtain ⟨hdepth0, hres6, _⟩ := ready
      have hadd : (0#usize + 1#usize : Result Usize) = ok 1#usize := by
        obtain ⟨x, hx, hxval⟩ := resultWitness (UScalar.add_spec (x := 0#usize) (y := 1#usize) (by scalar_tac))
        have : x = 1#usize := by apply UScalar.eq_of_val_eq; scalar_tac
        rwa [this] at hx
      have henter : arch_abi.backend.page_supply_core.SupplyCore.fault_enter st.supply.core =
          ok { st.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize } := by
        unfold arch_abi.backend.page_supply_core.SupplyCore.fault_enter
        simp [hdepth0, hadd]
      let sc1 := { st.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize }
      have mEnter := hw.setSupplyCore sc1 pre (.enter henter)
      obtain ⟨va,r,device,data⟩ := input hbsup hresBit
      have w : FaultWindow s h {st with supply := {st.supply with core := sc1}} va r
          (M.view s.cpu h st) kf := by
        have eq := device.supply.supply s.cpu h st {st.supply with core := sc1} pre.valid
        dsimp only [X86HwModel.window] at eq
        refine ⟨?_, (TempLayout.path data.layout).root, data.reserve, ?_⟩
        · unfold LayoutAt; rw [eq]; exact data.layout
        · rw [eq]; exact fun _ x => x
      obtain ⟨o, sup2, inp2, h1, obs, hresPf, hd2, hres2, hcur2, _, mPf⟩ :=
        resolve_high_pf_core_ok hw device w addr ((err &&& 2#u64) != 0#u64) ((err &&& 16#u64) != 0#u64)
          mEnter.post data.path (by simp [sc1]) (by simp [sc1]; omega)
      obtain ⟨h2, hfl, mFl⟩ := hw.flush mPf.post
      have hsub : (1#usize - 1#usize : Result Usize) = ok 0#usize := by
        obtain ⟨x, hx, hxval⟩ := resultWitness (UScalar.sub_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
        have : x = 0#usize := by apply UScalar.eq_of_val_eq; scalar_tac
        rwa [this] at hx
      have hexit : ∃ sc3, arch_abi.backend.page_supply_core.SupplyCore.fault_exit sup2.core = ok sc3 ∧ sc3.fault_depth = 0#usize := by
        unfold arch_abi.backend.page_supply_core.SupplyCore.fault_exit
          arch_abi.backend.page_supply_core.FAULT_PAGES
        have hd2Eq : sup2.core.fault_depth = 1#usize := by simpa [sc1] using hd2
        have hle6 : sup2.core.fault_pages_current <= 6#usize := by
          have : sup2.core.fault_pages_current.val ≤ 4 := by simpa [sc1] using hcur2
          scalar_tac
        simp [hd2Eq, hsub, massert, hle6]
        split <;> simp only [Std.bind_ok] <;> exact ⟨_, rfl, rfl⟩
      obtain ⟨sc3, hsc3, d3⟩ := hexit
      have mExit := hw.setSupplyCore sc3 mFl.post (.leave hsc3)
      have henterOps :
          arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.fault_enter
            st.supply = ok { st.supply with core := sc1 } := by
        unfold arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.fault_enter
        rw [henter, Std.bind_ok]
      have hexitOps :
          arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.fault_exit
            sup2 = ok { sup2 with core := sc3 } := by
        unfold arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.fault_exit
        rw [hsc3, Std.bind_ok]
      simp only [henterOps, hresPf, paging.HighTableOps.Blanket,
        paging.HighTableOps.Blanket.invalidate_tlb, hfl, hexitOps, Std.bind_ok,
        Std.uncurry_apply_pair]
      exact ⟨core.option.Option.is_some o, h2,
        { st with supply := { sup2 with core := sc3 }, input := inp2 }, obs, rfl,
        mEnter.thenLogs (mPf.thenMoves (mFl.thenDo mExit)), d3⟩

theorem high_paging_fault_moves (hw : HwSpec M kf vb kcs uis pae)
    (addr err : U64) (pre : Snapshot s h st e) (ready : Ready st)
    (input : high_paging.supported st.paging = ok true → ¬((err &&& 8#u64) != 0#u64) →
      ∃ va r, WindowHardware M.window va ∧ FaultInput s h st va r kf addr) :
    ∃ b h' st' e',
      high_paging.fault M.hwInst.PageHardwareInst M.eInst h st addr err =
        ok (b, h', st') ∧
      Moves s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
  obtain ⟨b, h', st', e', run, m, d⟩ := high_paging_fault_ok hw addr err pre ready input
  exact ⟨b, h', st', e', run, hw.core.highFault addr err pre run m, d⟩

end X86.RealDispatch
