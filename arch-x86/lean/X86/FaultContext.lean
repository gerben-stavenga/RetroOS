import X86.ResolvePage
namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

private theorem live_paging_transfer_ok (hw : HwSpec M kf vb kcs uis pae)
    (page : U64) (offset buffer len : Usize) (write : Bool) (pre : Snapshot s h st e) :
    ∃ b h' e',
      live_paging.transfer M.hwInst.PageHardwareInst M.eInst h (Array.to_slice e)
        page offset buffer len write = ok (b, h', Array.to_slice e') ∧
      Logs s h st e h' st e' := by
  unfold live_paging.transfer
  simp only [lift, Std.bind_ok]
  cases hadd : Usize.checked_add buffer len with
  | none => exact ⟨false, h, e, rfl, pre.stay⟩
  | some end_ =>
    have hvb : ∃ bv, live_paging.valid_buffer M.hwInst.PageHardwareInst h buffer end_ = ok bv := by
      unfold live_paging.valid_buffer
      obtain ⟨tva, htva, _, _, htmax⟩ := hw.tempAddress pre
      rw [htva, Std.bind_ok]
      by_cases hge : buffer ≥ x86_defs.KERNEL_BASE
      · obtain ⟨t1, ht1, _⟩ := ok_of_spec_map
          (UScalar.add_spec (x := tva) (y := arch_abi.PAGE_SIZE) (by unfold arch_abi.PAGE_SIZE; scalar_tac))
        simp only [hge, ↓reduceIte, ht1, Std.bind_ok]
        split <;> exact ⟨_, rfl⟩
      · simp only [hge, ↓reduceIte]; exact ⟨false, rfl⟩
    obtain ⟨bv, hbv⟩ := hvb
    simp only [hbv, Std.bind_ok]
    cases bv with
    | false => exact ⟨false, h, e, rfl, pre.stay⟩
    | true =>
      by_cases hoff : offset >= arch_abi.PAGE_SIZE
      · simp only [↓reduceIte, hoff]; exact ⟨false, h, e, rfl, pre.stay⟩
      · obtain ⟨rem, hrem, _⟩ := ok_of_spec_map
          (UScalar.sub_spec (x := arch_abi.PAGE_SIZE) (y := offset) (by unfold arch_abi.PAGE_SIZE at *; scalar_tac))
        simp only [↓reduceIte, hoff, hrem, Std.bind_ok]
        by_cases hlen : len > rem
        · simp only [hlen, ↓reduceIte]; exact ⟨false, h, e, rfl, pre.stay⟩
        · obtain ⟨saved, h1, e1, hsw1, m1⟩ := live_temp_swap_in_ok hw page pre
          obtain ⟨h2, hcw, m2⟩ := hw.copyWindow offset buffer len write m1.post
          obtain ⟨_, h3, e2, hsw2, m3⟩ := live_temp_swap_in_ok hw saved m2.post
          refine ⟨true, h3, e2, ?_, m1.thenDo (m2.thenDo m3)⟩
          simp only [hlen, ↓reduceIte, hsw1, hcw, hsw2, Std.bind_ok, Std.uncurry_apply_pair]

private theorem mapping_resolve_ok (hw : HwSpec M kf vb kcs uis pae)
    (address : U64) (write : Bool) (hlowAddr : address.val < 3221225472)
    (pre : Snapshot s h st e) :
    ∃ o h' st' e',
      mapping.resolve M.hwInst.PageHardwareInst M.eInst h st e address write =
        ok (o, h', st', e') ∧
      st'.supply.core.fault_depth = st.supply.core.fault_depth ∧
      st'.supply.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 3 ∧
      Logs s h st e h' st' e' := by
  unfold mapping.resolve
  obtain ⟨r, hr, hrValid⟩ := userPage_new_valid (address &&& ~~~4095#u64)
  simp only [lift, hr, Std.bind_ok]
  cases r with
  | Err _ => exact ⟨none, h, st, e, rfl, rfl, by omega, pre.stay⟩
  | Ok page =>
    obtain ⟨hpEq, hvalid⟩ := hrValid page rfl
    have hlow : page.val < 3221225472 := by
      rw [hpEq]
      have hle : (address &&& ~~~4095#u64).val ≤ address.val := by
        show (address &&& ~~~4095#u64).bv.toNat ≤ address.bv.toNat
        rw [UScalar.bv_and, BitVec.toNat_and]; exact Nat.and_le_left
      omega
    obtain ⟨zero, hzero⟩ := mapping_zero_frame_ok hw pre
    obtain ⟨r1, hr1⟩ := read_low_page_core_ok (h := h) (st := st) (e := e) hw zero page hlow
    simp only [hzero, hr1, Std.bind_ok]
    cases r1 with
    | Err _ => exact ⟨none, h, st, e, rfl, rfl, by omega, pre.stay⟩
    | Ok entry =>
      cases entry with
      | Absent | Intercepted | NoAccess _ => exact ⟨none, h, st, e, rfl, rfl, by omega, pre.stay⟩
      | ReadOnly m =>
        cases write with
        | true => exact ⟨none, h, st, e, rfl, rfl, by omega, pre.stay⟩
        | false =>
          obtain ⟨pf, fnum, hpf, hfnum, _⟩ := valid_backing_frame_lt (m := m)
          exact ⟨some fnum, h, st, e, by simp [hpf, hfnum], rfl, by omega, pre.stay⟩
      | Writable m | CopyOnWrite m =>
        cases write with
        | false =>
          obtain ⟨pf, fnum, hpf, hfnum, _⟩ := valid_backing_frame_lt (m := m)
          exact ⟨some fnum, h, st, e, by simp [hpf, hfnum], rfl, by omega, pre.stay⟩
        | true =>
          obtain ⟨res, h1, st1, e1, run, m1, d1, c1, valid⟩ := prepare_low_write_ok hw page zero m hlow pre
          simp only [↓reduceIte, run, Std.bind_ok, Std.uncurry_apply_pair]
          cases res with
          | Err _ => exact ⟨_, _, _, _, rfl, d1, by omega, m1⟩
          | Ok idx =>
            have bound := valid idx rfl
            obtain ⟨b, h2, st2, e2, wr, m2, d2, c2⟩ := make_low_writable_ok hw idx bound m1.post
            simp only [wr, Std.bind_ok, Std.uncurry_apply_pair]
            cases b with
            | false => exact ⟨none, _, _, _, by simp, d2.trans d1, by omega, m1.thenDo m2⟩
            | true =>
              obtain ⟨t, ht, _⟩ := ok_of_spec_map (Array.index_usize_spec e2 idx (by simp; omega))
              obtain ⟨pg, pgEq, _⟩ := hw.entryPage t
              exact ⟨some pg, _, _, _, by simp [ht, pgEq], d2.trans d1, by omega, m1.thenDo m2⟩

private theorem copy_request_loop0_one_page_ok (hw : HwSpec M kf vb kcs uis pae)
    (addr len : U64) (to_user : Bool) (buf : Usize) (zero : arch_abi.page_entry.PhysicalFrame)
    (hsum : addr.val + len.val ≤ 3221225472) (hlen : len.val ≤ 4096)
    (offset : U64) (hoff : offset.val ≤ len.val)
    (haligned : offset.val < len.val → (addr.val + offset.val) % 4096 = 0)
    (pre : Snapshot s h st e) :
    ∃ code h' st' e',
      high_paging.copy_request_loop0 M.hwInst.PageHardwareInst M.eInst h st e
        addr len to_user buf true zero offset = ok (code, h', st', e') ∧
      st'.supply.core.fault_depth = st.supply.core.fault_depth ∧
      st'.supply.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 3 ∧
      Logs s h st e h' st' e' := by
  rw [high_paging.copy_request_loop0, loop_eq]
  dsimp only; rw [high_paging.copy_request_loop0.body]
  by_cases hlt : offset < len
  · obtain ⟨address, haddr, haddrVal⟩ := ok_of_spec_map
      (UScalar.add_spec (x := addr) (y := offset) (by scalar_tac))
    have haddrLow : address.val < 3221225472 := by scalar_tac
    obtain ⟨pg, h1, st1, e1, hres, hd1, hcur1, m1⟩ := mapping_resolve_ok hw address to_user haddrLow pre
    simp only [hlt, ↓reduceIte, haddr, hres, Std.bind_ok, Std.uncurry_apply_pair]
    cases pg with
    | none => exact ⟨(-14)#i32, h1, st1, e1, by simp only [Std.bind_ok], hd1, hcur1, m1⟩
    | some page1 =>
      have hat0 : (UScalar.cast .Usize (address &&& 4095#u64)) = 0#usize := by
        have h4095 : (4095#u64).val = 2 ^ 12 - 1 := by rfl
        have hmod : (address &&& 4095#u64).val = address.val % 4096 := by
          rw [show (address &&& 4095#u64).val = address.val &&& (4095#u64).val from by
            simp only [UScalar.val, UScalar.bv_and, BitVec.toNat_and],
            h4095, Nat.and_two_pow_sub_one_eq_mod]
        have hal := haligned (by scalar_tac)
        apply UScalar.eq_of_val_eq
        rw [UScalar.cast_val_eq, hmod, haddrVal, hal]; simp
      obtain ⟨i4, hi4, hi4Val⟩ := ok_of_spec_map (UScalar.sub_spec (x := len) (y := offset) (by scalar_tac))
      have hi5 : (4096#usize - 0#usize : Result Usize) = ok 4096#usize := by
        obtain ⟨x, hx, hv⟩ := ok_of_spec_map (UScalar.sub_spec (x := 4096#usize) (y := 0#usize) (by scalar_tac))
        have : x = 4096#usize := by apply UScalar.eq_of_val_eq; scalar_tac
        rwa [this] at hx
      have hmin : core.cmp.impls.OrdU64.min i4 (UScalar.cast .U64 4096#usize) = i4 := by
        have h4096 : (UScalar.cast .U64 4096#usize).val = 4096 := by
          rw [UScalar.cast_val_eq]
          rcases System.Platform.numBits_eq with hb | hb <;>
            simp only [UScalarTy.numBits] <;> decide
        unfold core.cmp.impls.OrdU64.min
        have hle : i4 ≤ UScalar.cast .U64 4096#usize := by scalar_tac
        split <;> scalar_tac
      simp only [lift, hat0, hi4, hi5, hmin, Std.bind_ok]
      cases hchk : Usize.checked_add buf (UScalar.cast .Usize offset) with
      | none => exact ⟨(-22)#i32, h1, st1, e1, by simp only [Std.bind_ok], hd1, hcur1, m1⟩
      | some buffer =>
        obtain ⟨b1, h2, e2, htr, m2⟩ :=
          live_paging_transfer_ok hw page1 0#usize buffer (UScalar.cast .Usize i4) to_user m1.post
        simp only [Array.to_slice_mut, htr, from_slice_to_slice_map, Std.bind_ok, Std.uncurry_apply_pair]
        cases b1 with
        | false => exact ⟨(-22)#i32, h2, st1, e2, by simp, hd1, hcur1, m1.thenDo m2⟩
        | true =>
          have hi4cast : UScalar.cast .U64 (UScalar.cast .Usize i4) = i4 := by
            apply UScalar.eq_of_val_eq
            rw [UScalar.cast_val_eq, UScalar.cast_val_eq]
            rcases System.Platform.numBits_eq with hb | hb <;>
              simp only [UScalarTy.numBits, hb] <;> omega
          obtain ⟨offset1, hoff1, hoff1Val⟩ := ok_of_spec_map
            (UScalar.add_spec (x := offset) (y := i4) (by scalar_tac))
          have hoffEq : offset1 = len := by apply UScalar.eq_of_val_eq; scalar_tac
          simp only [↓reduceIte, hi4cast, hoff1, hoffEq, Std.bind_ok]
          rw [loop_eq]
          dsimp only; rw [high_paging.copy_request_loop0.body]
          have hnot : ¬ len < len := lt_irrefl _
          simp only [hnot, ↓reduceIte, Std.bind_ok]
          exact ⟨0#i32, h2, st1, e2, rfl, hd1, hcur1, m1.thenDo m2⟩
  · simp only [hlt, ↓reduceIte, Std.bind_ok]
    exact ⟨0#i32, h, st, e, rfl, rfl, by omega, pre.stay⟩

private theorem copy_request_loop0_small_ok (hw : HwSpec M kf vb kcs uis pae)
    (addr len : U64) (to_user : Bool) (buf : Usize) (zero : arch_abi.page_entry.PhysicalFrame)
    (hsum : addr.val + len.val ≤ 3221225472) (hlen : len.val ≤ 4096)
    (pre : Snapshot s h st e) :
    ∃ code h' st' e',
      high_paging.copy_request_loop0 M.hwInst.PageHardwareInst M.eInst h st e
        addr len to_user buf true zero 0#u64 = ok (code, h', st', e') ∧
      st'.supply.core.fault_depth = st.supply.core.fault_depth ∧
      st'.supply.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 6 ∧
      Logs s h st e h' st' e' := by
  rw [high_paging.copy_request_loop0, loop_eq]
  dsimp only; rw [high_paging.copy_request_loop0.body]
  by_cases hlt : (0#u64 : U64) < len
  · have hadd0 : addr + 0#u64 = ok addr := by
      obtain ⟨x, hx, hv⟩ := ok_of_spec_map (UScalar.add_spec (x := addr) (y := 0#u64) (by scalar_tac))
      have : x = addr := by apply UScalar.eq_of_val_eq; scalar_tac
      rwa [this] at hx
    have haddrLow : addr.val < 3221225472 := by scalar_tac
    obtain ⟨pg, h1, st1, e1, hres, hd1, hcur1, m1⟩ := mapping_resolve_ok hw addr to_user haddrLow pre
    simp only [hlt, ↓reduceIte, hadd0, hres, Std.bind_ok, Std.uncurry_apply_pair]
    cases pg with
    | none => exact ⟨(-14)#i32, h1, st1, e1, by simp only [Std.bind_ok], hd1, by omega, m1⟩
    | some page1 =>
      have hatEq : (UScalar.cast .Usize (addr &&& 4095#u64)).val = addr.val % 4096 := by
        have h4095 : (4095#u64).val = 2 ^ 12 - 1 := by rfl
        have hmod : (addr &&& 4095#u64).val = addr.val % 4096 := by
          rw [show (addr &&& 4095#u64).val = addr.val &&& (4095#u64).val from by
            simp only [UScalar.val, UScalar.bv_and, BitVec.toNat_and],
            h4095, Nat.and_two_pow_sub_one_eq_mod]
        rw [UScalar.cast_val_eq, hmod]
        rcases System.Platform.numBits_eq with hb | hb <;>
          simp only [UScalarTy.numBits, hb] <;> omega
      have hsub0 : len - 0#u64 = ok len := by
        obtain ⟨x, hx, hv⟩ := ok_of_spec_map (UScalar.sub_spec (x := len) (y := 0#u64) (by scalar_tac))
        have : x = len := by apply UScalar.eq_of_val_eq; scalar_tac
        rwa [this] at hx
      obtain ⟨i5, hi5, hi5Val⟩ := ok_of_spec_map
        (UScalar.sub_spec (x := 4096#usize) (y := UScalar.cast .Usize (addr &&& 4095#u64)) (by scalar_tac))
      let count := UScalar.cast .Usize (core.cmp.impls.OrdU64.min len (UScalar.cast .U64 i5))
      have hi5_64 : (UScalar.cast .U64 i5).val = 4096 - addr.val % 4096 := by
        rw [UScalar.cast_val_eq]
        rcases System.Platform.numBits_eq with hb | hb <;>
          simp only [UScalarTy.numBits] <;> scalar_tac
      have hcountVal : count.val = min len.val (4096 - addr.val % 4096) := by
        have hminVal : (core.cmp.impls.OrdU64.min len (UScalar.cast .U64 i5)).val =
            min len.val (4096 - addr.val % 4096) := by
          unfold core.cmp.impls.OrdU64.min
          split <;> scalar_tac
        simp only [count, UScalar.cast_val_eq, hminVal]
        rcases System.Platform.numBits_eq with hb | hb <;>
          simp only [UScalarTy.numBits, hb] <;> omega
      simp only [lift, hsub0, hi5, Std.bind_ok]
      cases hchk : Usize.checked_add buf (UScalar.cast .Usize 0#u64) with
      | none => exact ⟨(-22)#i32, h1, st1, e1, by simp only [Std.bind_ok], hd1, by omega, m1⟩
      | some buffer =>
        obtain ⟨b1, h2, e2, htr, m2⟩ :=
          live_paging_transfer_ok hw page1 (UScalar.cast .Usize (addr &&& 4095#u64)) buffer count to_user m1.post
        simp only [count, Array.to_slice_mut, htr, from_slice_to_slice_map, Std.bind_ok, Std.uncurry_apply_pair]
        cases b1 with
        | false => exact ⟨(-22)#i32, h2, st1, e2, by simp, hd1, by omega, m1.thenDo m2⟩
        | true =>
          have hc64 : (UScalar.cast .U64 count).val = count.val := by
            rw [UScalar.cast_val_eq]
            rcases System.Platform.numBits_eq with hb | hb <;>
              simp only [UScalarTy.numBits] <;> omega
          obtain ⟨offset1, hoff1, hoff1Val⟩ := ok_of_spec_map
            (UScalar.add_spec (x := 0#u64) (y := UScalar.cast .U64 count) (by scalar_tac))
          have hoff1Le : offset1.val ≤ len.val := by scalar_tac
          have hoff1Al : offset1.val < len.val → (addr.val + offset1.val) % 4096 = 0 := by
            intro hlt1
            have : offset1.val = 4096 - addr.val % 4096 := by scalar_tac
            omega
          obtain ⟨code, h3, st3, e3, hnext, hd2, hcur2, m3⟩ :=
            copy_request_loop0_one_page_ok hw addr len to_user buf zero hsum hlen
              offset1 hoff1Le hoff1Al m2.post
          refine ⟨code, h3, st3, e3, ?_, hd2.trans hd1, by omega, m1.thenDo (m2.thenDo m3)⟩
          simp only [count, ↓reduceIte, hoff1, Std.bind_ok]
          unfold high_paging.copy_request_loop0 at hnext
          exact hnext
  · simp only [hlt, ↓reduceIte, Std.bind_ok]
    exact ⟨0#i32, h, st, e, rfl, rfl, by omega, pre.stay⟩

/-- `mapping.write_fault_context`
    succeeds with an accounted move whenever `va < 2^32` and `bs.length ≤ 4096`
    (which holds for every reflected page-fault `Regs` context). -/
theorem write_fault_context_ok (hw : HwSpec M kf vb kcs uis pae)
    (va : U64) (bs : Slice U8) (hva : va.val < 2 ^ 32) (hbs : bs.length ≤ 4096)
    (pre : Snapshot s h st e) (hd0 : st.supply.core.fault_depth = 0#usize) :
    ∃ b h' st' e',
      mapping.write_fault_context M.hwInst.PageHardwareInst M.eInst h st e va bs =
        ok (b, h', st', e') ∧
      Logs s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
  -- Helper for the slow path (`fault_enter` → `high_paging.request` → `fault_exit`).
  have hslow : ∀ {h1 : M.H} {e1 : Tables M}, Snapshot s h1 st e1 →
      ∃ b h' st' e',
        (do
          let sc ← arch_abi.backend.page_supply_core.SupplyCore.fault_enter st.supply.core
          let buf ← M.hwInst.PageHardwareInst.buffer_address h1 bs
          let i7 := Slice.len bs
          let i8 ← lift (UScalar.cast .U64 i7)
          let (i9, hw2, state2, entries2) ←
            high_paging.request M.hwInst.PageHardwareInst M.eInst h1
              { st with supply := { st.supply with core := sc } } e1
              { address := va, length := i8, to_user := true, buffer := buf, result := 0#i32 }
          let sc1 ← arch_abi.backend.page_supply_core.SupplyCore.fault_exit state2.supply.core
          ok (decide (i9 = 0#i32), hw2, { state2 with supply := { state2.supply with core := sc1 } }, entries2)) =
          ok (b, h', st', e') ∧
        Logs s h1 st e1 h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
    intro h1 e1 pre1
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
    obtain ⟨buf, hbuf⟩ := hw.bufferAddress bs pre1
    let stEnter : State := { st with supply := { st.supply with core :=
      { st.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize } } }
    have mEnter : Logs s h1 st e1 h1 stEnter e1 := (hw.setSupplyCore _ pre1 (.enter hfe)).logs
    obtain ⟨g, hlock⟩ := hw.lock mEnter.post
    have hlenVal : (UScalar.cast .U64 (Slice.len bs)).val = bs.length := by
      rw [UScalar.cast_val_eq]
      have hlen : (Slice.len bs).val = bs.length := by simp [Slice.len]
      rw [hlen]; scalar_tac
    have hcopy : ∃ code h2 st2 e2,
        high_paging.copy_request M.hwInst.PageHardwareInst M.eInst h1 stEnter e1
          { address := va, length := UScalar.cast .U64 (Slice.len bs), to_user := true,
            buffer := buf, result := 0#i32 } = ok (code, h2, st2, e2) ∧
        st2.supply.core.fault_depth = 1#usize ∧
        st2.supply.core.fault_pages_current.val ≤ 6 ∧
        Logs s h1 stEnter e1 h2 st2 e2 := by
      unfold high_paging.copy_request
      simp only [lift, Std.bind_ok]
      cases hchk : U64.checked_add va (UScalar.cast .U64 (Slice.len bs)) with
      | none => exact ⟨(-22)#i32, h1, stEnter, e1, rfl, rfl, by dsimp [stEnter]; scalar_tac, mEnter.post.stay⟩
      | some end_ =>
        have hadd : end_.val = va.val + (UScalar.cast .U64 (Slice.len bs)).val := by
          have eq := U64.checked_add_bv_spec va (UScalar.cast .U64 (Slice.len bs))
          rw [hchk] at eq
          exact eq.2.1

        by_cases hlowEnd : end_ ≤ 3221225472#u64
        · have hsum : va.val + (UScalar.cast .U64 (Slice.len bs)).val ≤ 3221225472 := by scalar_tac
          obtain ⟨zva, hzva, hzlt, _, _⟩ := hw.zeroAddress mEnter.post
          have hdiv : zva / arch_abi.PAGE_SIZE ⦃ idx => idx.val = zva.val / 4096 ⦄ := by
            unfold arch_abi.PAGE_SIZE; step*
          obtain ⟨zidx, hzidx, hzidxVal⟩ := ok_of_spec_map hdiv
          obtain ⟨zent, hzent, _⟩ := ok_of_spec_map (Array.index_usize_spec e1 zidx (by simp; omega))
          obtain ⟨zp, hzp, hzplt⟩ := hw.entryPage zent
          obtain ⟨zpf, hzpf⟩ := physicalFrame_new_ok zp hzplt
          obtain ⟨code, h2, st2, e2, hloop, hd2, hcur2, m2⟩ :=
            copy_request_loop0_small_ok hw va (UScalar.cast .U64 (Slice.len bs)) true buf zpf
              hsum (by omega) mEnter.post
          refine ⟨code, h2, st2, e2, ?_, hd2, by dsimp [stEnter] at hcur2; scalar_tac, m2⟩
          simp only [hlowEnd, ↓reduceIte, hzva, live_paging.physical_page_in, hzidx, hzent, hzp,
            hzpf, Std.bind_ok]
          exact hloop
        · have hhs : high_paging.START = ok 549755813888#u64 := by unfold high_paging.START; rfl
          have hvaLt : va < 549755813888#u64 := by scalar_tac
          simp only [hlowEnd, ↓reduceIte, hhs, hvaLt, Std.bind_ok]
          exact ⟨(-22)#i32, h1, stEnter, e1, rfl, rfl, by dsimp [stEnter]; scalar_tac, mEnter.post.stay⟩
    obtain ⟨code, h2, st2, e2, hcp, hd2, hcur2, m2⟩ := hcopy
    obtain ⟨h3, cp3, e3, hfl, m3, _⟩ := low_flush_tlb_ok hw m2.post
    have hreq : high_paging.request M.hwInst.PageHardwareInst M.eInst h1 stEnter e1
        { address := va, length := UScalar.cast .U64 (Slice.len bs), to_user := true,
          buffer := buf, result := 0#i32 } = ok (code, h3, { st2 with paging := cp3 }, e3) := by
      unfold high_paging.request
      unfold paging.PagingOps.Blanket.flush_tlb at hfl
      simp only [hlock, hcp, ↓reduceIte, lift, Array.to_slice_mut, hfl, from_slice_to_slice_map,
        Std.bind_ok, Std.uncurry_apply_pair]
    have hfex : ∃ sc1, arch_abi.backend.page_supply_core.SupplyCore.fault_exit st2.supply.core = ok sc1 ∧ sc1.fault_depth = 0#usize := by
      unfold arch_abi.backend.page_supply_core.SupplyCore.fault_exit
        arch_abi.backend.page_supply_core.FAULT_PAGES
      have hsub : st2.supply.core.fault_depth - 1#usize = ok 0#usize := by
        rw [hd2]
        obtain ⟨x, hx, hv⟩ := ok_of_spec_map (UScalar.sub_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
        have : x = 0#usize := by apply UScalar.eq_of_val_eq; scalar_tac
        rwa [this] at hx
      have hle6 : st2.supply.core.fault_pages_current <= 6#usize := by scalar_tac
      rw [hsub, Std.bind_ok]
      simp only [↓reduceIte, Std.bind_ok, massert, hle6]
      split <;> simp only [Std.bind_ok] <;> exact ⟨_, rfl, rfl⟩
    obtain ⟨sc1, hsc1, d⟩ := hfex
    have mExit : Logs s h3 { st2 with paging := cp3 } e3
        h3 { st2 with paging := cp3, supply := { st2.supply with core := sc1 } } e3 :=
      hw.setSupplyCore sc1 m3.post (.leave hsc1)
    refine ⟨decide (code = 0#i32), h3,
      { st2 with paging := cp3, supply := { st2.supply with core := sc1 } }, e3, ?_,
      mEnter.thenDo (m2.thenDo (m3.thenDo mExit)), d⟩
    simp only [hfe, hbuf, lift, stEnter, hreq, hsc1, Std.bind_ok, Std.uncurry_apply_pair]
  -- Now unfold `mapping.write_fault_context`
  unfold mapping.write_fault_context
  simp only [lift, Std.bind_ok]
  by_cases hltKb : va < UScalar.cast .U64 x86_defs.KERNEL_BASE
  · simp only [hltKb, ↓reduceIte]
    have h4095 : ((UScalar.cast .Usize va) &&& 4095#usize).val ≤ 4095 := by
      have hm : (4095#usize).val = 2 ^ 12 - 1 := by rfl
      rw [show ((UScalar.cast .Usize va) &&& 4095#usize).val =
          (UScalar.cast .Usize va).val &&& (4095#usize).val from by
        simp only [UScalar.val, UScalar.bv_and, BitVec.toNat_and],
        hm, Nat.and_two_pow_sub_one_eq_mod]
      omega
    obtain ⟨i4, hi4, hi4v⟩ := ok_of_spec_map
      (UScalar.sub_spec (x := 4096#usize) (y := (UScalar.cast .Usize va) &&& 4095#usize) (by scalar_tac))
    simp only [hi4, Std.bind_ok]
    by_cases hfits : Slice.len bs ≤ i4
    · simp only [hfits, ↓reduceIte]
      obtain ⟨r, hr, hrValid⟩ := userPage_new_valid (va &&& ~~~4095#u64)
      simp only [hr, Std.bind_ok]
      cases r with
      | Err _ => exact ⟨false, h, st, e, rfl, pre.stay, hd0⟩
      | Ok page =>
        obtain ⟨hpEq, _⟩ := hrValid page rfl
        have hlow : page.val < 3221225472 := by
          -- `UserPage.new` only returns `Ok` for `< 3 GiB` or `>= 512 GiB`, and `va < 2^32 < 512 GiB`.
          have hle : (va &&& ~~~4095#u64).val ≤ va.val := by
            show (va &&& ~~~4095#u64).bv.toNat ≤ va.bv.toNat
            rw [UScalar.bv_and, BitVec.toNat_and]; exact Nat.and_le_left
          rcases (hrValid page rfl).2.2 with hl | ⟨hge, _⟩
          · exact hl
          · rw [hpEq] at hge; omega
        obtain ⟨dir, hdir⟩ := direct_page_map_ok hw e page true
        simp only [hdir, Std.bind_ok]
        cases dir with
        | false =>
          obtain ⟨b, h', st', e', hsl, m2, d⟩ := hslow pre
          exact ⟨b, h', st', e', by simpa only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok] using hsl, m2, d⟩
        | true =>
          have hc := cast_u64_usize_small va (by have := direct_page_lt_kernel hdir; rw [hpEq, u64_page_val] at this; omega)
          have hoff : ((UScalar.cast .Usize va) &&& 4095#usize).val = va.val % 4096 := by
            have hm : (4095#usize).val = 2 ^ 12 - 1 := by rfl
            rw [show ((UScalar.cast .Usize va) &&& 4095#usize).val =
                (UScalar.cast .Usize va).val &&& (4095#usize).val from by
              simp only [UScalar.val, UScalar.bv_and, BitVec.toNat_and],
              hm, Nat.and_two_pow_sub_one_eq_mod, hc]
          have hbs : (Slice.len bs).val = bs.length := by simp [Slice.len]
          have hfv : (Slice.len bs).val ≤ i4.val := hfits
          have h4096 : (4096#usize).val = 4096 := by rfl
          have tgt := direct_page_target_u64 pre va page hpEq (Or.inl hlow) hdir bs.length (by omega)
          obtain ⟨h2, hcp, m2⟩ := hw.copyFrom (UScalar.cast .Usize va) bs pre tgt
          exact ⟨true, h2, st, e, by simp [hcp], m2, hd0⟩
    · simp only [hfits, ↓reduceIte]
      simpa only [lift, Std.bind_ok] using hslow pre
  · simp only [hltKb, ↓reduceIte]
    simpa only [lift, Std.bind_ok] using hslow pre

theorem write_fault_context_moves (hw : HwSpec M kf vb kcs uis pae)
    (va : U64) (bs : Slice U8) (hva : va.val < 2 ^ 32) (hbs : bs.length ≤ 4096)
    (pre : Snapshot s h st e) (hd0 : st.supply.core.fault_depth = 0#usize) :
    ∃ b h' st' e',
      mapping.write_fault_context M.hwInst.PageHardwareInst M.eInst h st e va bs =
        ok (b, h', st', e') ∧
      Moves s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
  obtain ⟨b, h', st', e', run, m, d⟩ := write_fault_context_ok hw va bs hva hbs pre hd0
  exact ⟨b, h', st', e', run, hw.core.writeFaultContext va bs pre run m, d⟩

end X86.RealDispatch
