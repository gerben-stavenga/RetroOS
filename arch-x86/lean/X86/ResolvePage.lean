import X86.MappingWrites
namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

private theorem frame_eq_total (a b : arch_abi.page_entry.PhysicalFrame) :
    ∃ x, arch_abi.page_entry.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq a b = ok x := by
  unfold arch_abi.page_entry.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq
    core.array.equality.PartialEqArray.eq
  split
  · generalize List.zip a.val b.val = xs
    induction xs with
    | nil => exact ⟨true, rfl⟩
    | cons pair rest ih =>
      rcases pair with ⟨x,y⟩
      obtain ⟨r, run⟩ := ih
      have ne : ∃ v, Std.core.cmp.PartialEqU8.ne x y = ok v := ⟨_, rfl⟩
      obtain ⟨v, eq⟩ := ne
      change liftFun2 Std.core.cmp.impls.PartialEqU8.ne x y = ok v at eq
      simp only [List.allM, eq, bind_tc_ok]
      simp only [liftFun2, bind_tc_ok] at run
      cases v <;> first | exact ⟨_, rfl⟩ | exact ⟨_, run⟩
  · exact ⟨false, rfl⟩

set_option maxHeartbeats 3000000 in
theorem resolve_user_page_in_ok (hw : HwSpec M kf vb kcs uis)
    (page : arch_abi.mapping.UserPage) (write : Bool)
    (hvalid : ValidUserPage page) (hd0 : st.supply.core.fault_depth = 0#usize) (pre : Snapshot s h st e) :
    ∃ r h' st' e',
      mapping.resolve_user_page_in M.hwInst.PageHardwareInst M.eInst h st e page write =
        ok (r, h', st', e') ∧
      Moves s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize ∧ (write = false → Ready st → Ready st') ∧
      (∀ base, r = .Ok base → base.val % 4096 = 0 ∧ base.val + 4095 ≤ Usize.max) := by
  unfold mapping.resolve_user_page_in arch_abi.mapping.UserPage.address
  obtain ⟨zero, hzero⟩ := mapping_zero_frame_ok hw pre
  have hhs : high_paging.START = ok 549755813888#u64 := by unfold high_paging.START; rfl
  simp only [hzero, hhs, Std.bind_ok]
  by_cases hhi : page ≥ 549755813888#u64
  · -- High path (`page >= 512 GiB`)
    obtain ⟨r, h1, e1, hrr, m1⟩ := high_paging_read_run_ok hw zero page 1#usize pre
    simp only [hhi, ↓reduceIte, lift, Array.to_slice_mut,  Std.bind_ok,
      core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
    simp only [Std.uncurry_apply_pair]
    rw [hrr, Std.bind_ok]
    simp only [Std.uncurry_apply_pair]
    cases r with
    | Err err =>
      exact ⟨.Err err, h1, st, e1, by simp [core.convert.FromSame.from, from_slice_to_slice_map], m1, hd0,
        fun _ hr => hr, by intro _ h; cases h⟩
    | Ok p =>
      rcases p with ⟨entry, cnt⟩
      -- Helper for high-path write resolution
      have hhighWrite : ∃ res h' st' e',
          (do
            let b ← arch_abi.backend.page_supply_core.SupplyCore.can_fault st.supply.core
            if b then do
              let sc ← arch_abi.backend.page_supply_core.SupplyCore.fault_enter st.supply.core
              let (o, hw2, state1, entries2) ←
                high_paging.resolve M.hwInst.PageHardwareInst M.eInst h1
                  { st with supply := { st.supply with core := sc } } e1 page true false
              let sc1 ← arch_abi.backend.page_supply_core.SupplyCore.fault_exit state1.supply.core
              match o with
              | none => ok (core.result.Result.Err arch_abi.mapping.X86MappingError.InvalidAddress, hw2, { state1 with supply := { state1.supply with core := sc1 } }, entries2)
              | some f =>
                let (s2, to_slice_mut_back1) ← lift (Array.to_slice_mut entries2)
                let (hw3, cp, s3) ← live_paging.flush_tlb_for M.hwInst.PageHardwareInst M.eInst hw2 state1.paging s2
                let entries3 := to_slice_mut_back1 s3
                let (s4, to_slice_mut_back2) ← lift (Array.to_slice_mut entries3)
                let (i2, hw4, s5) ← live_paging.sync_high_user_alias_in M.hwInst.PageHardwareInst M.eInst hw3 s4 f
                ok (core.result.Result.Ok i2, hw4, { state1 with paging := cp, supply := { state1.supply with core := sc1 } },
                  to_slice_mut_back2 s5)
            else ok (core.result.Result.Err arch_abi.mapping.X86MappingError.NeedPages, h1, st, e1)) = ok (res, h', st', e') ∧
          Moves s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize ∧
          (∀ base, res = .Ok base → base.val % 4096 = 0 ∧ base.val + 4095 ≤ Usize.max) := by
        obtain ⟨bcf, hbcf⟩ := can_fault_ok st.supply.core
        simp only [hbcf, Std.bind_ok]
        cases bcf with
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          exact ⟨.Err .NeedPages, h1, st, e1, rfl, m1, hd0, by intro _ h; cases h⟩
        | true =>
          simp only [↓reduceIte]
          have hres6 : 6 ≤ st.supply.core.reserve.count.val := by
            unfold arch_abi.backend.page_supply_core.SupplyCore.can_fault arch_abi.backend.page_supply_core.ReserveCore.len arch_abi.backend.page_supply_core.FAULT_PAGES at hbcf
            simp only [hd0, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, Std.bind_ok] at hbcf
            have tst := map_ok_inj hbcf
            simp only [decide_eq_true_eq] at tst
            change 6 ≤ (UScalar.cast .Usize st.supply.core.reserve.count).val at tst
            rw [UScalar.cast_val_eq] at tst
            exact le_trans tst (Nat.mod_le _ _)
          have hfe : arch_abi.backend.page_supply_core.SupplyCore.fault_enter st.supply.core =
              ok { st.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize } := by
            unfold arch_abi.backend.page_supply_core.SupplyCore.fault_enter
            have hadd : st.supply.core.fault_depth + 1#usize = ok 1#usize := by
              rw [hd0]
              obtain ⟨x, hx, hv⟩ := ok_of_spec_map (UScalar.add_spec (x := 0#usize) (y := 1#usize) (by scalar_tac))
              have : x = 1#usize := by apply UScalar.eq_of_val_eq; scalar_tac
              rwa [this] at hx
            simp only [hd0, ↓reduceIte, Std.bind_ok]
            rw [← hd0, hadd, Std.bind_ok]
          let stEnter : State := { st with supply := { st.supply with core :=
            { st.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize } } }
          have mEnter : Moves s h1 st e1 h1 stEnter e1 := hw.setSupplyCore _ m1.post
          obtain ⟨o, sup2, inp2, h2, hres, hd2, _, hcur2, hoLt, m2⟩ :=
            resolve_high_pf_core_ok hw page true false mEnter.post (by dsimp [stEnter]; scalar_tac) (by dsimp [stEnter]; omega)
          have hhiRes : high_paging.resolve M.hwInst.PageHardwareInst M.eInst h1 stEnter e1 page true false =
              ok (o, h2, { stEnter with supply := sup2, input := inp2 }, e1) := by
            unfold high_paging.resolve
            simp only [hres, Std.bind_ok, Std.uncurry_apply_pair]
          have hfex : ∃ sc1, arch_abi.backend.page_supply_core.SupplyCore.fault_exit sup2.core = ok sc1 ∧ sc1.fault_depth = 0#usize := by
            unfold arch_abi.backend.page_supply_core.SupplyCore.fault_exit
              arch_abi.backend.page_supply_core.FAULT_PAGES
            have hd2Eq : sup2.core.fault_depth = 1#usize := by simpa [stEnter] using hd2
            have hsub : sup2.core.fault_depth - 1#usize = ok 0#usize := by
              rw [hd2Eq]
              obtain ⟨x, hx, hv⟩ := ok_of_spec_map (UScalar.sub_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
              have : x = 0#usize := by apply UScalar.eq_of_val_eq; scalar_tac
              rwa [this] at hx
            have hle6 : sup2.core.fault_pages_current <= 6#usize := by
              have : sup2.core.fault_pages_current.val ≤ 4 := by simpa [stEnter] using hcur2
              scalar_tac
            simp only [↓reduceIte, Std.bind_ok, hsub, massert, hle6]
            split <;> simp only [Std.bind_ok] <;> exact ⟨_, rfl, rfl⟩
          obtain ⟨sc1, hsc1, d⟩ := hfex
          have mExit : Moves s h2 { stEnter with supply := sup2, input := inp2 } e1
              h2 { stEnter with supply := { sup2 with core := sc1 }, input := inp2 } e1 :=
            hw.setSupplyCore sc1 m2.post
          unfold stEnter at hhiRes
          simp only [hfe, hhiRes, hsc1, Std.bind_ok, Std.uncurry_apply_pair]
          cases o with
          | none =>
            exact ⟨.Err .InvalidAddress, h2,
              { stEnter with supply := { sup2 with core := sc1 }, input := inp2 }, e1,
              rfl, m1.thenDo (mEnter.thenDo (m2.thenDo mExit)), d, by intro _ h; cases h⟩
          | some f =>
            obtain ⟨hw3, cp, e3, hfl, m3, _⟩ := low_flush_tlb_ok hw mExit.post
            unfold paging.PagingOps.Blanket.flush_tlb at hfl
            dsimp only [stEnter] at hfl
            obtain ⟨alias_va, hw4, e4, hsync, m4, hamod, hamax⟩ :=
              sync_high_user_alias_in_ok hw f (hoLt f rfl) m3.post
            refine ⟨.Ok alias_va, hw4,
              { stEnter with paging := cp, supply := { sup2 with core := sc1 }, input := inp2 }, e4,
              ?_, m1.thenDo (mEnter.thenDo (m2.thenDo (mExit.thenDo (m3.thenDo m4)))), d,
              by intro base hb; injection hb with hb; subst hb; exact ⟨hamod, hamax⟩⟩
            simp only [lift, Array.to_slice_mut, hfl, from_slice_to_slice_map, hsync,
              Std.bind_ok, Std.uncurry_apply_pair]
            rfl
      cases entry with
      | Absent | Intercepted | NoAccess _ =>
        exact ⟨.Err .InvalidAddress, h1, st, e1, by simp [from_slice_to_slice_map], m1, hd0,
          fun _ hr => hr, by intro _ h; cases h⟩
      | ReadOnly m =>
        cases write with
        | true =>
          exact ⟨.Err .InvalidAddress, h1, st, e1, by simp [from_slice_to_slice_map], m1, hd0,
            (fun h _ => by cases h), by intro _ h; cases h⟩
        | false =>
          obtain ⟨pf, fnum, hpf, hfnum, hfnumLt⟩ := valid_backing_frame_lt (m := m)
          obtain ⟨alias_va, h2, e2, hsync, m2, hamod, hamax⟩ :=
            sync_high_user_alias_in_ok hw fnum hfnumLt m1.post
          refine ⟨.Ok alias_va, h2, st, e2, ?_, m1.thenDo m2, hd0, fun _ hr => hr,
            by intro base hb; injection hb with hb; subst hb; exact ⟨hamod, hamax⟩⟩
          simp only [Bool.false_eq_true, ↓reduceIte, hpf, hfnum,
            from_slice_to_slice_map, hsync, Std.bind_ok, Std.uncurry_apply_pair]
      | Writable m | CopyOnWrite m =>
        cases write with
        | true =>
          obtain ⟨res, h', st', e', hhw, hm, depth, hb⟩ := hhighWrite
          refine ⟨res, h', st', e', ?_, hm, depth, (fun h _ => by cases h), hb⟩
          simpa only [↓reduceIte, from_slice_to_slice_map, lift, Array.to_slice_mut, Std.bind_ok, Std.uncurry_apply_pair] using! hhw
        | false =>
          obtain ⟨pf, fnum, hpf, hfnum, hfnumLt⟩ := valid_backing_frame_lt (m := m)
          obtain ⟨alias_va, h2, e2, hsync, m2, hamod, hamax⟩ :=
            sync_high_user_alias_in_ok hw fnum hfnumLt m1.post
          refine ⟨.Ok alias_va, h2, st, e2, ?_, m1.thenDo m2, hd0, fun _ hr => hr,
            by intro base hb; injection hb with hb; subst hb; exact ⟨hamod, hamax⟩⟩
          simp only [Bool.false_eq_true, ↓reduceIte, hpf, hfnum,
            from_slice_to_slice_map, hsync, Std.bind_ok, Std.uncurry_apply_pair]
  · -- Low path (`page < 512 GiB`, so `page < 3 GiB`)
    have hlow : page.val < 3221225472 := by
      rcases hvalid.2 with hl | ⟨hge, _⟩
      · exact hl
      · exfalso; apply hhi; scalar_tac
    obtain ⟨bdir, hbdir⟩ := direct_page_map_ok hw e page write
    simp only [hhi, ↓reduceIte, hbdir, Std.bind_ok]
    cases bdir with
    | true =>
      have hcastVal : (UScalar.cast .Usize page).val = page.val := by
        rw [UScalar.cast_val_eq]
        rcases System.Platform.numBits_eq with hb | hb <;>
          simp only [UScalarTy.numBits, hb] <;> omega
      have hbaseOk : (UScalar.cast .Usize page).val % 4096 = 0 ∧
          (UScalar.cast .Usize page).val + 4095 ≤ Usize.max := by
        rw [hcastVal]; refine ⟨hvalid.1, ?_⟩
        exact Nat.le_trans (by omega : page.val + 4095 ≤ 4294967295) usize_max_ge_4g_map
      exact ⟨.Ok (UScalar.cast .Usize page), h, st, e, by simp [lift], pre.stay, hd0,
        fun _ hr => hr, by intro base hb; injection hb with hb; subst hb; exact hbaseOk⟩
    | false =>
      obtain ⟨r, hr⟩ := read_low_page_core_ok (h := h) (st := st) (e := e) hw zero page hlow
      simp only [Bool.false_eq_true, ↓reduceIte, lift, hr, Std.bind_ok,
        core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
      cases r with
      | Err err =>
        exact ⟨.Err err, h, st, e, by simp [core.convert.FromSame.from], pre.stay, hd0, fun _ hr => hr, by intro _ hb; cases hb⟩
      | Ok val =>
        have hcastVal : (UScalar.cast .Usize page).val = page.val := by
          rw [UScalar.cast_val_eq]
          rcases System.Platform.numBits_eq with hb | hb <;>
            simp only [UScalarTy.numBits, hb] <;> omega
        have hbaseOk : (UScalar.cast .Usize page).val % 4096 = 0 ∧
            (UScalar.cast .Usize page).val + 4095 ≤ Usize.max := by
          rw [hcastVal]; refine ⟨hvalid.1, ?_⟩
          exact Nat.le_trans (by omega : page.val + 4095 ≤ 4294967295) usize_max_ge_4g_map
        cases val with
        | Absent | Intercepted | NoAccess _ =>
          exact ⟨.Err .InvalidAddress, h, st, e, by simp [bind_tc_ok], pre.stay, hd0, fun _ hr => hr, by intro _ hb; cases hb⟩
        | ReadOnly m =>
          cases write with
          | true =>
            exact ⟨.Err .InvalidAddress, h, st, e, by simp, pre.stay, hd0, (fun hw _ => by cases hw),
              by intro _ hb; cases hb⟩
          | false =>
            have hfr : ∃ pf, arch_abi.page_entry.X86Backing.frame m.backing = ok pf := by
              cases m.backing <;> exact ⟨_, rfl⟩
            obtain ⟨pf, hpf⟩ := hfr
            obtain ⟨b, hb⟩ := frame_eq_total pf zero
            simp only [Bool.false_eq_true, ↓reduceIte, hpf, hb, Std.bind_ok]
            cases b with
            | true =>
              obtain ⟨zva, hzva, _, hzmod, hzmax⟩ := hw.zeroAddress pre
              exact ⟨.Ok zva, h, st, e, by simp [hzva], pre.stay, hd0, fun _ hr => hr,
                by intro base hb; injection hb with hb; subst hb; exact ⟨hzmod, hzmax⟩⟩
            | false =>
              exact ⟨.Ok (UScalar.cast .Usize page), h, st, e, by simp, pre.stay, hd0,
                fun _ hr => hr, by intro base hb; injection hb with hb; subst hb; exact hbaseOk⟩
        | Writable m | CopyOnWrite m =>
          cases write with
          | false =>
            have hfr : ∃ pf, arch_abi.page_entry.X86Backing.frame m.backing = ok pf := by
              cases m.backing <;> exact ⟨_, rfl⟩
            obtain ⟨pf, hpf⟩ := hfr
            obtain ⟨b, hb⟩ := frame_eq_total pf zero
            simp only [Bool.false_eq_true, ↓reduceIte, hpf, hb, Std.bind_ok]
            cases b with
            | true =>
              obtain ⟨zva, hzva, _, hzmod, hzmax⟩ := hw.zeroAddress pre
              exact ⟨.Ok zva, h, st, e, by simp [hzva], pre.stay, hd0, fun _ hr => hr,
                by intro base hb; injection hb with hb; subst hb; exact ⟨hzmod, hzmax⟩⟩
            | false =>
              exact ⟨.Ok (UScalar.cast .Usize page), h, st, e, by simp, pre.stay, hd0,
                fun _ hr => hr, by intro base hb; injection hb with hb; subst hb; exact hbaseOk⟩
          | true =>
            obtain ⟨r, h1, st1, e1, prep, m1, d1, _, idx⟩ := prepare_low_write_ok hw page zero m hlow pre
            simp only [↓reduceIte, prep, Std.bind_ok, Std.uncurry_apply_pair]
            cases r with
            | Err err =>
              exact ⟨.Err err, _, _, _, by simp [core.convert.FromSame.from], m1, d1.trans hd0,
                (fun h _ => by cases h), by intro _ h; cases h⟩
            | Ok i =>
              obtain ⟨w, h2, st2, e2, wr, m2, d2, _⟩ := make_low_writable_ok hw i (idx i rfl) m1.post
              obtain ⟨h3, cp, e3, fl, m3, _⟩ := low_flush_tlb_ok hw m2.post
              unfold paging.PagingOps.Blanket.flush_tlb at fl
              simp only [wr, Array.to_slice_mut, fl, Std.bind_ok, Std.uncurry_apply_pair, from_slice_to_slice_map]
              cases w with
              | false => exact ⟨.Err .NeedPages, _, _, _, by simp, m1.thenDo (m2.thenDo m3),
                  d2.trans (d1.trans hd0), (fun h _ => by cases h), by intro _ h; cases h⟩
              | true => exact ⟨.Ok (UScalar.cast .Usize page), _, _, _, by simp, m1.thenDo (m2.thenDo m3),
                  d2.trans (d1.trans hd0), (fun h _ => by cases h), by intro base eq; cases eq; exact hbaseOk⟩

end X86.RealDispatch
