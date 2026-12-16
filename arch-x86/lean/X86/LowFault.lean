import X86.HighFault

/-!
  Discharging `live_paging.handle_low_pf` from `ArchX86Core` + `HwSpec`.
  Also exports `cow_entry_core_ok` for reuse by `mapping.resolve_user_page_in`.
-/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

private theorem ok_of_spec_low {α : Type} {m : Result α} {P : α → Prop} (hm : m ⦃ P ⦄) :
    ∃ x, m = ok x ∧ P x := by
  cases run : m with
  | ret x => rw [run, WP.spec_ok] at hm; exact ⟨x, rfl, hm⟩
  | vis ev k => rw [run] at hm; exact False.elim ((WP.spec_vis ev k).mp hm)
  | div => rw [run] at hm; exact False.elim (WP.spec_div.mp hm)

private theorem to_slice_from_slice_low (arr : Tables M) (sl : Slice M.E) (hlen : sl.length = 1048576) :
    Array.to_slice (Array.from_slice arr sl) = sl := by
  simp [Array.from_slice, Array.to_slice, hlen]

private theorem from_slice_to_slice_low (arr arr' : Tables M) :
    Array.from_slice arr (Array.to_slice arr') = arr' := by
  simp [Array.from_slice, Array.to_slice]

private theorem usize_max_ge_4g : 4294967295 ≤ UScalar.max .Usize := by
  simp only [UScalar.max, UScalarTy.numBits]
  rcases System.Platform.numBits_eq with hb | hb <;> simp [hb]

private theorem write_le_u64_low (b : Slice U8) (off : Usize) (v : U64) (h : off.val + 7 < b.length) :
    ∃ b', paging.write_le_u64 b off v = ok b' ∧ b'.length = b.length := by
  have hspec : paging.write_le_u64 b off v ⦃ b' => b'.length = b.length ⦄ := by
    unfold paging.write_le_u64; step*
    all_goals (simp_all; first | done | omega)
  exact ok_of_spec_low hspec

private theorem entry32_new_raw_ok (p : U64) :
    ∃ r, (do
      let ent ← paging.Entry.new.default paging.Entry32.Insts.Arch_x86_corePagingEntry p true false
      paging.Entry32.Insts.Arch_x86_corePagingEntry.raw ent) = ok r ∧ (r &&& 4#u64) = 0#u64 := by
  obtain ⟨s1, hs1, _, hs1Bv⟩ := ok_of_spec_low (show (p <<< 12#i32) ⦃ x => x.val = p.val <<< 12 % U64.size ∧ x.bv = p.bv <<< 12 ⦄ by step*)
  have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
  have hrw : paging.flags.READ_WRITE = ok 2#u64 := by unfold paging.flags.READ_WRITE; rfl
  unfold paging.Entry.new.default paging.Entry32.Insts.Arch_x86_corePagingEntry
  dsimp only
  unfold paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw
    paging.Entry32.Insts.Arch_x86_corePagingEntry.raw
  simp only [hs1, hp, hrw, ↓reduceIte, Bool.false_eq_true, Std.bind_ok, lift]
  refine ⟨_, rfl, ?_⟩
  apply UScalar.eq_of_val_eq
  change (((UScalar.cast .U64 (UScalar.cast .U32 ((s1 ||| 1#u64) ||| 2#u64))).bv &&& (4#u64).bv)).toNat = (0#u64).bv.toNat
  have hb : ((UScalar.cast .U64 (UScalar.cast .U32 ((s1 ||| 1#u64) ||| 2#u64))).bv &&& (4#u64).bv) = (0#u64).bv := by
    simp only [UScalar.cast_bv_eq, UScalar.bv_or, hs1Bv]
    change (BitVec.setWidth 64 (BitVec.setWidth 32 (((p.bv <<< 12) ||| 1#64) ||| 2#64)) &&& 4#64) = 0#64
    bv_decide
  rw [hb]

private theorem entry64_new_raw_ok (p : U64) :
    ∃ r, (do
      let ent ← paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry p true false
      paging.Entry64.Insts.Arch_x86_corePagingEntry.raw ent) = ok r ∧ (r &&& 4#u64) = 0#u64 := by
  obtain ⟨s1, hs1, _, hs1Bv⟩ := ok_of_spec_low (show (p <<< 12#i32) ⦃ x => x.val = p.val <<< 12 % U64.size ∧ x.bv = p.bv <<< 12 ⦄ by step*)
  have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
  have hrw : paging.flags.READ_WRITE = ok 2#u64 := by unfold paging.flags.READ_WRITE; rfl
  unfold paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry
  dsimp only
  unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
    paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
  simp only [hs1, hp, hrw, ↓reduceIte, Bool.false_eq_true, Std.bind_ok, lift]
  refine ⟨_, rfl, ?_⟩
  apply UScalar.eq_of_val_eq
  change ((((s1 ||| 1#u64) ||| 2#u64)).bv &&& (4#u64).bv).toNat = (0#u64).bv.toNat
  have hb : ((((s1 ||| 1#u64) ||| 2#u64)).bv &&& (4#u64).bv) = (0#u64).bv := by
    simp only [UScalar.bv_or, hs1Bv]
    change ((((p.bv <<< 12) ||| 1#64) ||| 2#64) &&& 4#64) = 0#64
    bv_decide
  rw [hb]

theorem low_flush_tlb_ok (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) :
    ∃ h' p e',
      paging.PagingOps.Blanket.flush_tlb M.hwInst.PageHardwareInst M.eInst h st.paging (Array.to_slice e) =
        ok (h', p, Array.to_slice e') ∧
      Logs s h st e h' { st with paging := p } e' ∧
      p.mode = st.paging.mode := by
  obtain ⟨bits, hbits⟩ := hw.bits pre
  obtain ⟨p, e1, hsync, hmode, m1⟩ := sync_pae_hw_pdpt_arr_ok hw pre hbits st.paging rfl
  obtain ⟨h1, hfl, m2⟩ := hw.flush m1.post
  refine ⟨h1, p, e1, ?_, m1.thenDo m2, hmode⟩
  unfold paging.PagingOps.Blanket.flush_tlb live_paging.flush_tlb_for
  simp only [hbits, hsync, massert, ↓reduceIte, hfl, Std.bind_ok, Std.uncurry_apply_pair]

theorem low_temp_swap_in_ok (hw : HwSpec M kf vb kcs uis pae)
    (page : U64) (pre : Snapshot s h st e) :
    ∃ saved buf back e',
      paging.PagingOps.Blanket.temp_swap_in M.hwInst.PageHardwareInst M.eInst h (Array.to_slice e) page =
        ok ((saved, buf), back, Array.to_slice e') ∧
      ∀ buf', Logs s h st e (back buf') st e' := by
  unfold paging.PagingOps.Blanket.temp_swap_in live_paging.temp_swap_in
  obtain ⟨tva, htva, hlow, hlt, _⟩ := hw.tempAddress pre
  obtain ⟨vpage, hvpage, hvpageVal⟩ := ok_of_spec_low (show (tva / arch_abi.PAGE_SIZE) ⦃ v => v.val = tva.val / 4096 ⦄ by
    unfold arch_abi.PAGE_SIZE; step*)
  obtain ⟨isPae, hpae, _⟩ := hw.entryPae
  have hkfirst : paging.KERNEL_LEAF_FIRST = ok 788992#usize := by
    unfold paging.KERNEL_LEAF_FIRST arch_abi.LOW_MEM_BASE arch_abi.PAGE_SIZE
    have hs : (3231711232#usize / 4096#usize) ⦃ r => r = 788992#usize ⦄ := by step*
    obtain ⟨r, hr, rfl⟩ := ok_of_spec_low hs; exact hr
  have hge : 788992 ≤ vpage.val := by
    unfold arch_abi.LOW_MEM_BASE at hlow; scalar_tac
  have hvlt : vpage < paging.NUM_ENTRIES := by unfold paging.NUM_ENTRIES; scalar_tac
  have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
  have hrawStep : ∃ raw,
      (if isPae then do
        let e ← paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry page true false
        paging.Entry64.Insts.Arch_x86_corePagingEntry.raw e
      else do
        let e ← paging.Entry.new.default paging.Entry32.Insts.Arch_x86_corePagingEntry page true false
        paging.Entry32.Insts.Arch_x86_corePagingEntry.raw e) = ok raw ∧ (raw &&& 4#u64) = 0#u64 := by
    cases isPae with
    | true => simpa only [↓reduceIte] using entry64_new_raw_ok page
    | false => simpa only [Bool.false_eq_true, ↓reduceIte] using entry32_new_raw_ok page
  obtain ⟨raw, hraw, hrawU⟩ := hrawStep
  obtain ⟨ent, hent⟩ := hw.entryFromRaw (raw &&& 18446744073709551611#u64)
  have hkl : live_paging.kernel_leaf M.eInst vpage raw = ok { index := vpage, entry := ent } := by
    unfold live_paging.kernel_leaf paging.kernel_leaf paging.is_kernel_leaf
    simp [hkfirst, hge, hvlt, hu, lift, Std.core.option.Option.expect, ofOption]
    change (do let x ← M.eInst.from_raw (raw &&& 18446744073709551611#u64); ok ({ index := vpage, entry := x } : paging.KernelWrite M.E)) = _
    rw [hent]; simp
  obtain ⟨out, h1, e1, hwrLive, m1⟩ := write_entry_arr_ok hw vpage ent pre (by omega)
  obtain ⟨oldPage, holdPage, _⟩ := hw.entryPage out
  have hmax := usize_max_ge_4g
  have hvlt2 : vpage.val < 1048576 := by omega
  obtain ⟨va2, hva2, _⟩ := ok_of_spec_low (UScalar.mul_spec (x := vpage) (y := arch_abi.PAGE_SIZE) (by
    unfold arch_abi.PAGE_SIZE
    have hps : (4096#usize).val = 4096 := by scalar_tac
    rw [hps]; change vpage.val * 4096 ≤ UScalar.max .Usize; omega))
  obtain ⟨h2, hinv, m2⟩ := hw.invlpg va2 m1.post
  obtain ⟨buf, back, hbuf, mback⟩ := hw.tempBuffer m2.post
  refine ⟨oldPage, buf, back, e1, ?_, fun buf' => m1.thenLogs (m2.thenLogs (mback buf'))⟩
  simp only [htva, hvpage, hpae, hraw, hkl, live_paging.write_kernel,
    paging.KernelWrite.impl.index, paging.KernelWrite.impl.entry,
    hwrLive, holdPage, hva2, hinv, hbuf, Std.bind_ok, Std.uncurry_apply_pair]

private theorem copy_phys_page_low_ok (hw : HwSpec M kf vb kcs uis pae)
    (src dst : U64) (pre : Snapshot s h st e) :
    ∃ e' h',
      paging.copy_phys_page_low M.eInst (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
        (Array.to_slice e) h src dst = ok (Array.to_slice e', h') ∧
      Logs s h st e h' st e' := by
  unfold paging.copy_phys_page_low
  obtain ⟨saved, buf, back, e1, hsw1, m1⟩ := low_temp_swap_in_ok hw src pre
  let tmp := Array.repeat 4096#usize 0#u8
  have hs2_spec : core.slice.Slice.copy_from_slice core.marker.CopyU8 (Array.to_slice tmp) (Array.to_slice buf) ⦃ _ => True ⦄ := by step*
  obtain ⟨s2, hs2, _⟩ := ok_of_spec_low hs2_spec
  let tmp1 := Array.from_slice tmp s2
  obtain ⟨_, buf1, back1, e2, hsw2, m2⟩ := low_temp_swap_in_ok hw dst (m1 buf).post
  have hs5_spec : core.slice.Slice.copy_from_slice core.marker.CopyU8 (Array.to_slice buf1) (Array.to_slice tmp1) ⦃ _ => True ⦄ := by step*
  obtain ⟨s5, hs5, _⟩ := ok_of_spec_low hs5_spec
  let buf2 := Array.from_slice buf1 s5
  obtain ⟨_, a, back2, e3, hsw3, m3⟩ := low_temp_swap_in_ok hw saved (m2 buf2).post
  refine ⟨e3, back2 a, ?_, (m1 buf).thenDo ((m2 buf2).thenDo (m3 a))⟩
  simp only [hsw1, hsw2, hsw3, lift, Array.to_slice_mut, hs2, hs5,
    Std.bind_ok, Std.uncurry_apply_pair, tmp, tmp1, buf2]

theorem release_page_low_ok (hw : HwSpec M kf vb kcs uis pae)
    (page : U64) (pre : Snapshot s h st e) :
    ∃ e' sup' h',
      paging.release_page_low M.eInst
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
        (Array.to_slice e) st.supply h page = ok (Array.to_slice e', sup', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current = st.supply.core.fault_pages_current ∧
      Logs s h st e h' { st with supply := sup' } e' := by
  unfold paging.release_page_low
  obtain ⟨b, h1, hrel, m1⟩ := hw.supplyRelease page pre
  simp only [hrel, Std.bind_ok, Std.uncurry_apply_pair]
  cases b with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    exact ⟨e, st.supply, h1, rfl, rfl, Nat.le_refl _, rfl, m1.logs⟩
  | true =>
    simp only [↓reduceIte]
    obtain ⟨n, hret⟩ := supply_retire_eq st.supply page
    let sc := { st.supply.core with returned_head := page, returned_count := n }
    have m1b := hw.setSupplyCore sc m1.post (.retire page hret)
    obtain ⟨saved, buf, back, e1, hsw1, m2⟩ := low_temp_swap_in_ok hw page m1b.post
    obtain ⟨s1, hs1, _⟩ := write_le_u64_low (Array.to_slice buf) 0#usize st.supply.core.returned_head
      (by simp [Array.to_slice])
    let buf1 := Array.from_slice buf s1
    obtain ⟨_, a, back1, e2, hsw2, m3⟩ := low_temp_swap_in_ok hw saved (m2 buf1).post
    refine ⟨e2, { st.supply with core := sc }, back1 a, ?_, rfl, Nat.le_refl _, rfl,
      (m1.thenDo m1b).thenLogs ((m2 buf1).thenDo (m3 a))⟩
    simp only [hret, hsw1, lift, Array.to_slice_mut, hs1, hsw2,
      Std.bind_ok, Std.uncurry_apply_pair, buf1]
    rfl

private theorem share_and_copy_from_phys_low_ok (hw : HwSpec M kf vb kcs uis pae)
    (isPae : Bool) (hpae : M.eInst.is_pae = ok isPae)
    (old_phys : U64) (child_base : Usize) (pre : Snapshot s h st e)
    (hcb : child_base.val + (if isPae then 512 else 1024) ≤ 1048576) :
    ∃ e' h',
      paging.share_and_copy_from_phys_low M.eInst
        (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
        (Array.to_slice e) h old_phys child_base = ok (Array.to_slice e', h') ∧
      Logs s h st e h' st e' := by
  unfold paging.share_and_copy_from_phys_low
  obtain ⟨isPae', hpae', hepp⟩ := hw.entryPae
  have hpeq : isPae' = isPae := by
    have h1 : (ok isPae' : Result _) ⦃ x => x = isPae' ⦄ := by simp [WP.spec_ok]
    rw [← hpae', hpae, WP.spec_ok] at h1; exact h1.symm
  subst isPae'
  let n : Usize := if isPae then 512#usize else 1024#usize
  have hcbN : child_base.val + n.val ≤ 1048576 := by cases isPae <;> simp [n] at hcb ⊢ <;> omega
  have hsz : ∃ sz, (arch_abi.PAGE_SIZE / n) = ok sz ∧ sz.val = (if isPae then 8 else 4) ∧ n.val * sz.val = 4096 := by
    cases isPae with
    | true =>
      have hs : (arch_abi.PAGE_SIZE / 512#usize) ⦃ sz => sz.val = 8 ⦄ := by unfold arch_abi.PAGE_SIZE; step*
      obtain ⟨sz, hsz, hv⟩ := ok_of_spec_low hs
      exact ⟨sz, hsz, hv, by simp [n, hv]⟩
    | false =>
      have hs : (arch_abi.PAGE_SIZE / 1024#usize) ⦃ sz => sz.val = 4 ⦄ := by unfold arch_abi.PAGE_SIZE; step*
      obtain ⟨sz, hsz, hv⟩ := ok_of_spec_low hs
      exact ⟨sz, hsz, hv, by simp [n, hv]⟩
  obtain ⟨sz, hszEq, hszVal, hnsz⟩ := hsz
  obtain ⟨saved, buf, back, e1, hsw1, m1⟩ := low_temp_swap_in_ok hw old_phys pre
  have hloopSpec : paging.share_and_copy_from_phys_low_loop0 M.eInst
      (Array.to_slice e1) child_base n sz buf 0#usize ⦃ res =>
        ∃ e2, res.1 = Array.to_slice e2 ∧ ∀ h0, Snapshot s h0 st e1 → Logs s h0 st e1 h0 st e2 ⦄ := by
    unfold paging.share_and_copy_from_phys_low_loop0
    apply loop.spec_decr_nat
      (measure := fun ((_, _, i) : Slice M.E × Array U8 4096#usize × Usize) =>
        n.val - i.val)
      (inv := fun ((sl, _, i) : Slice M.E × Array U8 4096#usize × Usize) =>
        i.val ≤ n.val ∧
        ∃ curE, sl = Array.to_slice curE ∧ ∀ h0, Snapshot s h0 st e1 → Logs s h0 st e1 h0 st curE)
    · rintro ⟨sl, curBuf, i⟩ ⟨hile, curE, rfl, mcur⟩
      unfold paging.share_and_copy_from_phys_low_loop0.body; dsimp only
      by_cases hlt : i < n
      · have hilt : i.val < n.val := by scalar_tac
        have hszPos : 0 < sz.val := by cases isPae <;> simp at hszVal <;> omega
        have hoffBound : i.val * sz.val + sz.val ≤ 4096 := by
          have : (i.val + 1) * sz.val ≤ n.val * sz.val := Nat.mul_le_mul_right _ (by omega)
          nlinarith
        obtain ⟨off, hoff, hoffVal⟩ := ok_of_spec_low (UScalar.mul_spec (x := i) (y := sz) (by scalar_tac))
        obtain ⟨i1, hi1, hi1Val⟩ := ok_of_spec_low (UScalar.add_spec (x := off) (y := sz) (by scalar_tac))
        have hoffLe : off.val ≤ i1.val := by omega
        have hi1Le : i1.val ≤ 4096 := by omega
        have hidxSpec : core.array.Array.index (core.ops.index.IndexSlice
            (core.slice.index.SliceIndexRangeUsizeSlice U8)) curBuf { start := off, «end» := i1 } ⦃ sl8 =>
              sl8.length = sz.val ⦄ := by
          step as ⟨sl8, hsl8⟩
          have : sl8.length = i1.val - off.val := by
            have h4 : curBuf.val.length = 4096 := curBuf.property
            simp [hsl8, Slice.slice, List.slice, List.length_drop, List.length_take, h4]
            omega
          omega
        obtain ⟨sl8, hsl8, hsl8Len⟩ := ok_of_spec_low hidxSpec
        obtain ⟨ent, hent⟩ := hw.entryFromNeBytes sl8
          (fun hp => by
            have : isPae = true := by
              have h1 : (ok isPae : Result _) ⦃ x => x = isPae ⦄ := by simp [WP.spec_ok]
              rw [← hpae, hp, WP.spec_ok] at h1; exact h1.symm
            subst this; simp at hszVal; omega)
          (fun hp => by
            have : isPae = false := by
              have h1 : (ok isPae : Result _) ⦃ x => x = isPae ⦄ := by simp [WP.spec_ok]
              rw [← hpae, hp, WP.spec_ok] at h1; exact h1.symm
            subst this; simp at hszVal; omega)
        obtain ⟨bowns, howns⟩ := hw.entryOwns ent
        obtain ⟨i2, hi2, hi2Val⟩ := ok_of_spec_low (UScalar.add_spec (x := child_base) (y := i) (by scalar_tac))
        obtain ⟨i3, hi3, hi3Val⟩ := ok_of_spec_low (UScalar.add_spec (x := i) (y := 1#usize) (by scalar_tac))
        simp only [hlt, ↓reduceIte, hoff, hi1, hsl8, hent, howns, Std.bind_ok]
        cases bowns with
        | false =>
          have hi2Lt : i2.val < (Array.to_slice curE).length := by simp [Array.to_slice]; scalar_tac
          obtain ⟨sl', hsl', _, _⟩ := ok_of_spec_low (Slice.update_spec (Array.to_slice curE) i2 ent hi2Lt)
          have hupd : (Array.to_slice curE).update i2 ent = ok ((Array.to_slice curE).set i2 ent) := by
            simpa [Slice.update, hi2Lt] using hsl'
          have hsetLen : ((Array.to_slice curE).set i2 ent).length = 1048576 := by simp [Array.to_slice]
          have hts := to_slice_from_slice_low curE ((Array.to_slice curE).set i2 ent) hsetLen
          simp only [Bool.false_eq_true, ↓reduceIte, hi2, hupd, hi3, Std.bind_ok,
            Std.uncurry_apply_pair, WP.spec_ok]
          refine ⟨⟨by scalar_tac, Array.from_slice curE ((Array.to_slice curE).set i2 ent), hts.symm, ?_⟩, by scalar_tac⟩
          intro h0 hs0
          exact (mcur h0 hs0).thenDo (hw.setEntry i2 ent (mcur h0 hs0).post (by scalar_tac))
        | true =>
          obtain ⟨ent2, hent2⟩ := hw.entryClearHwWritable ent
          have himSpec : core.array.Array.index_mut (core.ops.index.IndexMutSlice
              (core.slice.index.SliceIndexRangeUsizeSlice U8)) curBuf { start := off, «end» := i1 } ⦃ res =>
                res.1.length = sz.val ⦄ := by
            step as ⟨s1, backBuf, hs1⟩
            simp [hs1]; omega
          obtain ⟨⟨s1, backBuf⟩, him, hs1Len⟩ := ok_of_spec_low himSpec
          obtain ⟨s2, hs2, _⟩ := hw.entryWriteNeBytes ent2 s1
            (fun hp => by
              have : isPae = true := by
                have h1 : (ok isPae : Result _) ⦃ x => x = isPae ⦄ := by simp [WP.spec_ok]
                rw [← hpae, hp, WP.spec_ok] at h1; exact h1.symm
              subst this; simp at hszVal; dsimp only at hs1Len; omega)
            (fun hp => by
              have : isPae = false := by
                have h1 : (ok isPae : Result _) ⦃ x => x = isPae ⦄ := by simp [WP.spec_ok]
                rw [← hpae, hp, WP.spec_ok] at h1; exact h1.symm
              subst this; simp at hszVal; dsimp only at hs1Len; omega)
          have hi2Lt : i2.val < (Array.to_slice curE).length := by simp [Array.to_slice]; scalar_tac
          obtain ⟨sl', hsl', _, _⟩ := ok_of_spec_low (Slice.update_spec (Array.to_slice curE) i2 ent2 hi2Lt)
          have hupd : (Array.to_slice curE).update i2 ent2 = ok ((Array.to_slice curE).set i2 ent2) := by
            simpa [Slice.update, hi2Lt] using hsl'
          have hsetLen : ((Array.to_slice curE).set i2 ent2).length = 1048576 := by simp [Array.to_slice]
          have hts := to_slice_from_slice_low curE ((Array.to_slice curE).set i2 ent2) hsetLen
          simp only [↓reduceIte, hent2, him, hs2, hi2, hupd, hi3, Std.bind_ok,
            Std.uncurry_apply_pair, WP.spec_ok]
          refine ⟨⟨by scalar_tac, Array.from_slice curE ((Array.to_slice curE).set i2 ent2), hts.symm, ?_⟩, by scalar_tac⟩
          intro h0 hs0
          exact (mcur h0 hs0).thenDo (hw.setEntry i2 ent2 (mcur h0 hs0).post (by scalar_tac))
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
        exact ⟨curE, rfl, mcur⟩
    · exact ⟨by scalar_tac, e1, rfl, fun _ hs => hs.stay⟩
  obtain ⟨⟨sl2, buf1⟩, hloop, e2, rfl, me2⟩ := ok_of_spec_low hloopSpec
  have m12 : Logs s h st e (back buf1) st e2 := (m1 buf1).thenDo (me2 (back buf1) (m1 buf1).post)
  obtain ⟨_, a, back1, e3, hsw2, m3⟩ := low_temp_swap_in_ok hw saved m12.post
  have m123 := m12.thenDo (m3 a)
  -- Second pass: retain every frame the child now shares (count bumps only).
  have hloop1Spec : paging.share_and_copy_from_phys_low_loop1 M.eInst
      (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
      (Array.to_slice e3) (back1 a) child_base n 0#usize ⦃ hF => Logs s h st e hF st e3 ⦄ := by
    unfold paging.share_and_copy_from_phys_low_loop1
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : M.H × Usize) => n.val - i.val)
      (inv := fun ((curH, i) : M.H × Usize) => i.val ≤ n.val ∧ Logs s h st e curH st e3)
    · rintro ⟨curH, i⟩ ⟨hile, mcur⟩
      unfold paging.share_and_copy_from_phys_low_loop1.body; dsimp only
      by_cases hlt : i < n
      · have hilt : i.val < n.val := by scalar_tac
        obtain ⟨i2, hi2, hi2Val⟩ := ok_of_spec_low (UScalar.add_spec (x := child_base) (y := i) (by scalar_tac))
        obtain ⟨i3, hi3, hi3Val⟩ := ok_of_spec_low (UScalar.add_spec (x := i) (y := 1#usize) (by scalar_tac))
        obtain ⟨ent, hent, _⟩ := ok_of_spec_low
          (Slice.index_usize_spec (Array.to_slice e3) i2 (by simp [Array.to_slice]; scalar_tac))
        obtain ⟨bowns, howns⟩ := hw.entryOwns ent
        simp only [hlt, ↓reduceIte, hi2, hent, howns, Std.bind_ok]
        cases bowns with
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, hi3, Std.bind_ok, WP.spec_ok]
          exact ⟨⟨by scalar_tac, mcur⟩, by scalar_tac⟩
        | true =>
          obtain ⟨p2, hp2, _⟩ := hw.entryPage ent
          obtain ⟨bret, hR, hret, mR⟩ := hw.supplyRetain p2 mcur.post
          simp only [↓reduceIte, hp2, hret, hi3, Std.bind_ok, Std.uncurry_apply_pair, WP.spec_ok]
          exact ⟨⟨by scalar_tac, mcur.thenDo mR.logs⟩, by scalar_tac⟩
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
        exact mcur
    · exact ⟨by scalar_tac, m123⟩
  obtain ⟨hF, hloop1, mF⟩ := ok_of_spec_low hloop1Spec
  refine ⟨e3, hF, ?_, mF⟩
  simp only [hepp, hszEq, hsw1, hloop, hsw2, hloop1, Std.bind_ok, Std.uncurry_apply_pair, n]

private theorem cow_leaf_gen_ok (hw : HwSpec M kf vb kcs uis pae)
    (idx : Usize) (hidx : idx.val < 1048576) (pre : Snapshot s h st e)
    (htake : ∀ old oldPhys refs bfor,
      Slice.index_usize (Array.to_slice e) idx = ok old →
      M.eInst.page old = ok oldPhys →
      M.hwInst.PageHardwareInst.arch_abibackendpage_supplyFrameRefsInst.references h oldPhys = ok refs →
      M.eInst.is_foreign_entry old = ok bfor →
      (refs ≠ 1#u32 ∨ bfor = true) →
      ∃ p sup' inp',
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page
          st.supply st.input = ok (some p, sup', inp') ∧
        sup'.core.fault_depth = st.supply.core.fault_depth ∧
        st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
        sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
        Logs s h st e h { st with supply := sup', input := inp' } e) :
    ∃ e' sup' inp' h',
      paging.cow_leaf M.eInst
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
        (Array.to_slice e) st.supply st.input h idx = ok (Array.to_slice e', sup', inp', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      Logs s h st e h' { st with supply := sup', input := inp' } e' := by
  unfold paging.cow_leaf
  obtain ⟨old, hold, _⟩ := ok_of_spec_low (Slice.index_usize_spec (Array.to_slice e) idx (by simp [Array.to_slice]; omega))
  obtain ⟨oldPhys, holdPhys, _⟩ := hw.entryPage old
  obtain ⟨refs, hrefs⟩ := hw.supplyRefs oldPhys pre
  obtain ⟨bfor, hfor⟩ := hw.entryForeign old
  have hcopyPath : (refs ≠ 1#u32 ∨ bfor = true) → ∃ e' sup' inp' h',
      (do
        let (o, supply1, input1) ←
          arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page
            st.supply st.input
        let new_phys ← core.option.Option.expect o (toStr "mapping has no supplied backing page")
        let (entries1, hw1) ← paging.copy_phys_page_low M.eInst
          (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst) (Array.to_slice e) h oldPhys new_phys
        let t ← M.eInst.remap_writable_entry old new_phys
        let (_, entries2, hw2) ← paging.write_entry M.eInst
          (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst) entries1 hw1 idx t
        let b1 ← M.eInst.owns_frame_entry old
        if b1 then do
          let (entries3, supply2, hw3) ← paging.release_page_low M.eInst
            arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
            (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst) entries2 supply1 hw2 oldPhys
          ok (entries3, supply2, input1, hw3)
        else ok (entries2, supply1, input1, hw2)) = ok (Array.to_slice e', sup', inp', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      Logs s h st e h' { st with supply := sup', input := inp' } e' := by
    intro hneed
    obtain ⟨newPhys, sup1, inp1, htake, hd1, hres1, hcur1, m1⟩ :=
      htake old oldPhys refs bfor hold holdPhys hrefs hfor hneed
    obtain ⟨e1, h1, hcp, m2⟩ := copy_phys_page_low_ok hw oldPhys newPhys m1.post
    obtain ⟨t, ht⟩ := hw.entryRemapWritable old newPhys
    obtain ⟨_, e2, h2, hwr, m3⟩ := paging_write_entry_arr_ok hw idx t m2.post hidx
    obtain ⟨bowns, howns⟩ := hw.entryOwns old
    simp only [htake, Std.core.option.Option.expect, ofOption, hcp, ht, hwr, howns,
      Std.bind_ok, Std.uncurry_apply_pair]
    cases bowns with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact ⟨e2, sup1, inp1, h2, rfl, hd1, by omega, by omega, m1.thenDo (m2.thenDo m3)⟩
    | true =>
      obtain ⟨e3, sup2, h3, hrel, hd2, hres2, hcur2, m4⟩ := release_page_low_ok hw oldPhys m3.post
      simp only [↓reduceIte, hrel, Std.bind_ok, Std.uncurry_apply_pair]
      exact ⟨e3, sup2, inp1, h3, rfl, hd2.trans hd1, by dsimp only at *; omega,
        by dsimp only at *; rw [hcur2]; omega, m1.thenDo (m2.thenDo (m3.thenDo m4))⟩
  simp only [hold, holdPhys, hrefs, Std.bind_ok]
  by_cases hr1 : refs = 1#u32
  · simp only [hr1, ↓reduceIte, hfor, Std.bind_ok]
    cases bfor with
    | true => simp only [↓reduceIte]; exact hcopyPath (Or.inr rfl)
    | false =>
      obtain ⟨t, ht⟩ := hw.entryWithHwWritable old
      obtain ⟨_, e1, h1, hwr, m1⟩ := paging_write_entry_arr_ok hw idx t pre hidx
      simp only [Bool.false_eq_true, ↓reduceIte, ht, hwr, Std.bind_ok, Std.uncurry_apply_pair]
      exact ⟨e1, st.supply, st.input, h1, rfl, rfl, by omega, by omega, m1⟩
  · simp only [hr1, ↓reduceIte]; exact hcopyPath (Or.inl hr1)

theorem cow_entry_core_gen_ok (hw : HwSpec M kf vb kcs uis pae)
    (isPae : Bool) (hpae : M.eInst.is_pae = ok isPae)
    (idx : Usize) (pre : Snapshot s h st e)
    (hidx : idx.val < 1048576)
    (hchild : paging.PAGE_TABLE_BASE_IDX.val ≤ idx.val →
      (idx.val - paging.PAGE_TABLE_BASE_IDX.val) * (if isPae then 512 else 1024) +
      (if isPae then 512 else 1024) ≤ 1048576)
    (htake : ∀ cur oldPhys refs bfor,
      Slice.index_usize (Array.to_slice e) idx = ok cur →
      M.eInst.page cur = ok oldPhys →
      M.hwInst.PageHardwareInst.arch_abibackendpage_supplyFrameRefsInst.references h oldPhys = ok refs →
      M.eInst.is_foreign_entry cur = ok bfor →
      (refs ≠ 1#u32 ∨ bfor = true) →
      ∃ p sup' inp',
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page
          st.supply st.input = ok (some p, sup', inp') ∧
        sup'.core.fault_depth = st.supply.core.fault_depth ∧
        st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
        sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
        Logs s h st e h { st with supply := sup', input := inp' } e) :
    ∃ p' e' sup' inp' h',
      paging.cow_entry_core M.eInst
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
        st.paging (Array.to_slice e) st.supply st.input h idx =
        ok (p', Array.to_slice e', sup', inp', h') ∧
      p'.mode = st.paging.mode ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      Logs s h st e h' { st with paging := p', supply := sup', input := inp' } e' := by
  unfold paging.cow_entry_core
  by_cases hltBase : idx < paging.PAGE_TABLE_BASE_IDX
  · obtain ⟨e1, sup1, inp1, h1, hcl, hd1, hres1, hcur1, m1⟩ := cow_leaf_gen_ok hw idx hidx pre htake
    obtain ⟨va, hva, _⟩ := ok_of_spec_low (UScalar.mul_spec (x := idx) (y := arch_abi.PAGE_SIZE) (by
      unfold arch_abi.PAGE_SIZE paging.PAGE_TABLE_BASE_IDX at *; scalar_tac))
    obtain ⟨h2, hinv, m2⟩ := hw.invlpg va m1.post
    have hinvOps : paging.PagingOps.Blanket.invlpg M.hwInst.PageHardwareInst M.eInst h1 idx = ok h2 := by
      unfold paging.PagingOps.Blanket.invlpg
      simp [hva, hinv]
    simp only [hltBase, ↓reduceIte, hcl, hinvOps, Std.bind_ok, Std.uncurry_apply_pair]
    exact ⟨st.paging, e1, sup1, inp1, h2, rfl, rfl, hd1, hres1, hcur1, m1.thenDo m2⟩
  · have hgeBase : paging.PAGE_TABLE_BASE_IDX.val ≤ idx.val := by scalar_tac
    have hcbBound := hchild hgeBase
    obtain ⟨cur, hcur, _⟩ := ok_of_spec_low (Slice.index_usize_spec (Array.to_slice e) idx (by simp [Array.to_slice]; omega))
    obtain ⟨oldPhys, holdPhys, _⟩ := hw.entryPage cur
    obtain ⟨refs, hrefs⟩ := hw.supplyRefs oldPhys pre
    obtain ⟨bfor, hfor⟩ := hw.entryForeign cur
    obtain ⟨isPae', hpae', hepp⟩ := hw.entryPae
    have hpeq : isPae' = isPae := by
      have h1 : (ok isPae' : Result _) ⦃ x => x = isPae' ⦄ := by simp [WP.spec_ok]
      rw [← hpae', hpae, WP.spec_ok] at h1; exact h1.symm
    subst isPae'
    let n : Usize := if isPae then 512#usize else 1024#usize
    have hcopyTable : (refs ≠ 1#u32 ∨ bfor = true) → ∃ p' e' sup' inp' h',
        (do
          let i1 ← idx - paging.PAGE_TABLE_BASE_IDX
          let i2 ← M.eInst.epp
          let child_base ← i1 * i2
          let i3 ← M.eInst.raw cur
          let i4 ← paging.flags.USER
          let user_bit ← lift (i3 &&& i4)
          let (o, supply1, input1) ←
            arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page
              st.supply st.input
          let new_p ← core.option.Option.expect o (toStr "COW has no supplied backing page")
          let i5 ← new_p <<< 12#i32
          let i6 ← paging.flags.PRESENT
          let i7 ← lift (i5 ||| i6)
          let i8 ← paging.flags.READ_WRITE
          let i9 ← lift (i7 ||| i8)
          let i10 ← lift (i9 ||| user_bit)
          let new_entry ← M.eInst.from_raw i10
          let (_, entries1, hw1) ← paging.write_entry M.eInst
            (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst) (Array.to_slice e) h idx new_entry
          let hw2 ← (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst).invalidate_tlb hw1
          let (entries2, hw3) ← paging.share_and_copy_from_phys_low M.eInst
            (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst) entries1 hw2 oldPhys child_base
          let b1 ← M.eInst.owns_frame_entry cur
          let (entries3, supply3, hw4) ←
            if b1 then
              paging.release_page_low M.eInst
                arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
                (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst) entries2 supply1 hw3 oldPhys
            else ok (entries2, supply1, hw3)
          let (hw5, cpu1, entries4) ← (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst).flush_tlb
            hw4 st.paging entries3
          ok (cpu1, entries4, supply3, input1, hw5)) = ok (p', Array.to_slice e', sup', inp', h') ∧
        p'.mode = st.paging.mode ∧
        sup'.core.fault_depth = st.supply.core.fault_depth ∧
        st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
        sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
        Logs s h st e h' { st with paging := p', supply := sup', input := inp' } e' := by
      intro hneed
      obtain ⟨i1, hi1, hi1Val⟩ := ok_of_spec_low (UScalar.sub_spec (x := idx) (y := paging.PAGE_TABLE_BASE_IDX) (by scalar_tac))
      have hmax := usize_max_ge_4g
      have hnVal : n.val = if isPae then 512 else 1024 := by cases isPae <;> simp [n]
      obtain ⟨cb, hcb, hcbVal⟩ := ok_of_spec_low (UScalar.mul_spec (x := i1) (y := n) (by
        have h1 : i1.val * n.val + n.val ≤ 1048576 := by
          have hi1Eq : i1.val = idx.val - paging.PAGE_TABLE_BASE_IDX.val := by scalar_tac
          rw [hi1Eq, hnVal]; exact hcbBound
        change i1.val * n.val ≤ UScalar.max .Usize; omega))
      obtain ⟨rawCur, hrawCur⟩ := hw.entryRaw cur
      have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
      have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
      have hrw : paging.flags.READ_WRITE = ok 2#u64 := by unfold paging.flags.READ_WRITE; rfl
      obtain ⟨newP, sup1, inp1, htake1, hd1, hres1, hcur1, m1⟩ :=
        htake cur oldPhys refs bfor hcur holdPhys hrefs hfor hneed
      have hsh : ∃ s1, (newP <<< 12#i32) = ok s1 := by
        have hs : (newP <<< 12#i32) ⦃ _ => True ⦄ := by step*
        obtain ⟨s1, hs1, _⟩ := ok_of_spec_low hs; exact ⟨s1, hs1⟩
      obtain ⟨s1, hs1⟩ := hsh
      obtain ⟨newEnt, hnewEnt⟩ := hw.entryFromRaw (((s1 ||| 1#u64) ||| 2#u64) ||| (rawCur &&& 4#u64))
      obtain ⟨_, e1, h1, hwr, m2⟩ := paging_write_entry_arr_ok hw idx newEnt m1.post hidx
      obtain ⟨h2, hfl1, m3⟩ := hw.flush m2.post
      have hinvTlb : paging.PagingOps.Blanket.invalidate_tlb M.hwInst.PageHardwareInst M.eInst h1 = ok h2 := hfl1
      have hcbOk : cb.val + (if isPae then 512 else 1024) ≤ 1048576 := by
        cases isPae <;> simp [n] at hcbBound hcbVal ⊢ <;> omega
      obtain ⟨e2, h3, hshare, m4⟩ := share_and_copy_from_phys_low_ok hw isPae hpae oldPhys cb m3.post hcbOk
      obtain ⟨bowns, howns⟩ := hw.entryOwns cur
      simp only [hi1, hepp, hcb, hrawCur, hu, lift, htake1, Std.core.option.Option.expect, ofOption,
        hs1, hp, hrw, hnewEnt, hwr, hinvTlb, hshare, howns, Std.bind_ok, Std.uncurry_apply_pair, n]
      cases bowns with
      | false =>
        obtain ⟨h5, p1, e4, hfl2, m5, hp1m⟩ := low_flush_tlb_ok hw m4.post
        simp only [Bool.false_eq_true, ↓reduceIte, hfl2, Std.bind_ok, Std.uncurry_apply_pair]
        exact ⟨p1, e4, sup1, inp1, h5, rfl, hp1m, hd1, by omega, by omega,
          m1.thenLogs (m2.thenLogs (m3.thenLogs (m4.thenDo m5)))⟩
      | true =>
        obtain ⟨e3, sup2, h4, hrel, hd2, hres2, hcur2, m5⟩ := release_page_low_ok hw oldPhys m4.post
        obtain ⟨h5, p1, e4, hfl2, m6, hp1m⟩ := low_flush_tlb_ok hw m5.post
        simp only [↓reduceIte, hrel, hfl2, Std.bind_ok, Std.uncurry_apply_pair]
        exact ⟨p1, e4, sup2, inp1, h5, rfl, hp1m, hd2.trans hd1,
          by dsimp only at *; omega, by dsimp only at *; rw [hcur2]; omega,
          m1.thenLogs (m2.thenLogs (m3.thenLogs (m4.thenDo (m5.thenDo m6))))⟩
    simp only [hltBase, ↓reduceIte, hcur, holdPhys, hrefs, Std.bind_ok]
    by_cases hr1 : refs = 1#u32
    · simp only [hr1, ↓reduceIte, hfor, Std.bind_ok]
      cases bfor with
      | true => simp only [↓reduceIte]; exact hcopyTable (Or.inr rfl)
      | false =>
        obtain ⟨t, ht⟩ := hw.entryWithHwWritable cur
        obtain ⟨_, e1, h1, hwr, m1⟩ := paging_write_entry_arr_ok hw idx t pre hidx
        obtain ⟨h2, hfl, m2⟩ := hw.flush m1.post
        have hinvTlb : paging.PagingOps.Blanket.invalidate_tlb M.hwInst.PageHardwareInst M.eInst h1 = ok h2 := hfl
        simp only [Bool.false_eq_true, ↓reduceIte, ht, hwr, hinvTlb, Std.bind_ok, Std.uncurry_apply_pair]
        exact ⟨st.paging, e1, st.supply, st.input, h2, rfl, rfl, rfl, by omega, by omega, m1.thenDo m2⟩
    · simp only [hr1, ↓reduceIte]; exact hcopyTable (Or.inl hr1)

theorem cow_entry_core_ok (hw : HwSpec M kf vb kcs uis pae)
    (isPae : Bool) (hpae : M.eInst.is_pae = ok isPae)
    (idx : Usize) (pre : Snapshot s h st e)
    (hidx : idx.val < 1048576)
    (hchild : paging.PAGE_TABLE_BASE_IDX.val ≤ idx.val →
      (idx.val - paging.PAGE_TABLE_BASE_IDX.val) * (if isPae then 512 else 1024) +
      (if isPae then 512 else 1024) ≤ 1048576)
    (hdepth : st.supply.core.fault_depth ≠ 0#usize)
    (hres : 1 ≤ st.supply.core.reserve.count.val) :
    ∃ p' e' sup' inp' h',
      paging.cow_entry_core M.eInst
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
        st.paging (Array.to_slice e) st.supply st.input h idx =
        ok (p', Array.to_slice e', sup', inp', h') ∧
      p'.mode = st.paging.mode ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      Logs s h st e h' { st with paging := p', supply := sup', input := inp' } e' :=
  cow_entry_core_gen_ok hw isPae hpae idx pre hidx hchild (fun _ _ _ _ _ _ _ _ _ => by
    obtain ⟨p, sup', inp', ht, hd, hr, hc, hm⟩ := hw.supplyTakePage pre hdepth hres
    exact ⟨p, sup', inp', ht, hd, by omega, by omega, hm⟩)

private theorem pf_new_entry_ok (hw : HwSpec M kf vb kcs uis pae)
    (ppage : U64) (rw user nx : Bool) :
    ∃ ent, pf.new_entry M.eInst ppage rw user nx = ok ent := by
  unfold pf.new_entry
  have hsh : ∃ s1, (ppage <<< 12#i32) = ok s1 := by
    have hs : (ppage <<< 12#i32) ⦃ _ => True ⦄ := by step*
    obtain ⟨s1, hs1, _⟩ := ok_of_spec_low hs; exact ⟨s1, hs1⟩
  obtain ⟨s1, hs1⟩ := hsh
  have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
  have hrw : paging.flags.READ_WRITE = ok 2#u64 := by unfold paging.flags.READ_WRITE; rfl
  have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
  have hnx : ∃ nxv, paging.flags.NO_EXECUTE = ok nxv := by
    have hs : paging.flags.NO_EXECUTE ⦃ _ => True ⦄ := by unfold paging.flags.NO_EXECUTE; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_low hs; exact ⟨v, hv⟩
  obtain ⟨nxv, hnxv⟩ := hnx
  simp only [hs1, hp, hrw, hu, hnxv, lift, Std.bind_ok]
  cases rw <;> cases user <;> cases nx <;>
    simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok] <;>
    exact hw.entryFromRaw _

private theorem prep_table_ok (hw : HwSpec M kf vb kcs uis pae)
    (isPae : Bool) (hpae : M.eInst.is_pae = ok isPae)
    (slot : Usize) (user : Bool) (zero_page : U64) (pre : Snapshot s h st e)
    (hslot : slot.val < 1048576)
    (hchild : paging.PAGE_TABLE_BASE_IDX.val ≤ slot.val →
      (slot.val - paging.PAGE_TABLE_BASE_IDX.val) * (if isPae then 512 else 1024) +
      (if isPae then 512 else 1024) ≤ 1048576)
    (hdepth : st.supply.core.fault_depth ≠ 0#usize)
    (hres : 1 ≤ st.supply.core.reserve.count.val) :
    ∃ p' e' sup' inp' h',
      pf.prep_table M.eInst
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
        st.paging (Array.to_slice e) st.supply st.input h slot user zero_page =
        ok (p', Array.to_slice e', sup', inp', h') ∧
      p'.mode = st.paging.mode ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      Logs s h st e h' { st with paging := p', supply := sup', input := inp' } e' := by
  unfold pf.prep_table
  obtain ⟨t, ht, _⟩ := ok_of_spec_low (Slice.index_usize_spec (Array.to_slice e) slot (by simp [Array.to_slice]; omega))
  obtain ⟨bp, hbp⟩ := hw.entryPresent t
  simp only [ht, hbp, Std.bind_ok]
  have hstep1 : ∃ p1 e1 h1,
      (if bp then ok (st.paging, Array.to_slice e, h)
       else do
         let t1 ← pf.new_entry M.eInst zero_page false user false
         let (_, entries2, hw2) ← paging.write_entry M.eInst
           (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst) (Array.to_slice e) h slot t1
         let (hw3, cpu2, entries3) ← (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst).flush_tlb
           hw2 st.paging entries2
         ok (cpu2, entries3, hw3)) = ok (p1, Array.to_slice e1, h1) ∧
      p1.mode = st.paging.mode ∧ Logs s h st e h1 { st with paging := p1 } e1 := by
    cases bp with
    | true => exact ⟨st.paging, e, h, rfl, rfl, pre.stay⟩
    | false =>
      obtain ⟨t1, ht1⟩ := pf_new_entry_ok hw zero_page false user false
      obtain ⟨_, e2, h2, hwr, m1⟩ := paging_write_entry_arr_ok hw slot t1 pre hslot
      obtain ⟨h3, p2, e3, hfl, m2, hp2m⟩ := low_flush_tlb_ok hw m1.post
      simp only [Bool.false_eq_true, ↓reduceIte, ht1, hwr, hfl, Std.bind_ok, Std.uncurry_apply_pair]
      exact ⟨p2, e3, h3, rfl, hp2m, m1.thenDo m2⟩
  obtain ⟨p1, e1, h1, hs1, hp1m, m1⟩ := hstep1
  obtain ⟨t1, ht1, _⟩ := ok_of_spec_low (Slice.index_usize_spec (Array.to_slice e1) slot (by simp [Array.to_slice]; omega))
  obtain ⟨bw, hbw⟩ := hw.entryWritable t1
  simp only [hs1, ht1, hbw, Std.bind_ok, Std.uncurry_apply_pair]
  cases bw with
  | true =>
    simp only [↓reduceIte]
    exact ⟨p1, e1, st.supply, st.input, h1, rfl, hp1m, rfl, by omega, by omega, m1⟩
  | false =>
    obtain ⟨p2, e2, sup2, inp2, h2, hcow, hp2m, hd2, hres2, hcur2, m2⟩ :=
      cow_entry_core_ok hw isPae hpae slot m1.post hslot hchild (by dsimp only; exact hdepth) (by dsimp only; exact hres)
    simp only [Bool.false_eq_true, ↓reduceIte, hcow]
    exact ⟨p2, e2, sup2, inp2, h2, rfl, hp2m.trans hp1m, hd2, hres2, hcur2, m1.thenDo m2⟩

private theorem resolve_low_pf_core_ok (hw : HwSpec M kf vb kcs uis pae)
    (index : Usize) (error : U64) (legacy : Bool) (zero_page : U64)
    (hidx : index.val < 786432) (pre : Snapshot s h st e)
    (hdepth : st.supply.core.fault_depth ≠ 0#usize)
    (hres : 3 ≤ st.supply.core.reserve.count.val) :
    ∃ b p' e' sup' inp' h',
      pf.resolve_low_pf_core M.eInst
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
        st.paging (Array.to_slice e) st.supply st.input h index error legacy zero_page =
        ok (b, p', Array.to_slice e', sup', inp', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 3 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 3 ∧
      Logs s h st e h' { st with paging := p', supply := sup', input := inp' } e' := by
  unfold pf.resolve_low_pf_core
  obtain ⟨isPae, hpae, hepp⟩ := hw.entryPae
  let n : Usize := if isPae then 512#usize else 1024#usize
  have hnNe : n.val ≠ 0 := by cases isPae <;> simp [n]
  obtain ⟨q, hq, hqVal⟩ := UScalar.div_spec (x := index) (y := n) hnNe
  have hqBound : q.val < (if isPae then 1536 else 768) := by
    cases isPae <;> simp [n] at hqVal ⊢ <;> omega
  have hbaseVal : paging.PAGE_TABLE_BASE_IDX.val = 786432 := by
    unfold paging.PAGE_TABLE_BASE_IDX; scalar_tac
  have hmax := usize_max_ge_4g
  obtain ⟨pd, hpd, hpdVal⟩ := ok_of_spec_low (UScalar.add_spec (x := paging.PAGE_TABLE_BASE_IDX) (y := q) (by
    change paging.PAGE_TABLE_BASE_IDX.val + q.val ≤ UScalar.max .Usize
    cases isPae <;> simp at hqBound <;> omega))
  have hpdChild : paging.PAGE_TABLE_BASE_IDX.val ≤ pd.val →
      (pd.val - paging.PAGE_TABLE_BASE_IDX.val) * (if isPae then 512 else 1024) +
      (if isPae then 512 else 1024) ≤ 1048576 := by
    intro _; cases isPae <;> simp at hqBound hpdVal ⊢ <;> omega
  have hpdLt : pd.val < 1048576 := by
    cases isPae <;> simp at hqBound <;> omega
  have hstep1 : ∃ p1 e1 sup1 inp1 h1,
      (if isPae then do
        let i1 ← pd / n
        let pdpt ← paging.PAGE_TABLE_BASE_IDX + i1
        let b1 ← core.cmp.PartialEq.ne.trait_default
          paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode st.paging.mode paging.CoreCpuMode.Pae
        pf.prep_table M.eInst
          arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
          (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
          st.paging (Array.to_slice e) st.supply st.input h pdpt b1 zero_page
      else ok (st.paging, Array.to_slice e, st.supply, st.input, h)) =
        ok (p1, Array.to_slice e1, sup1, inp1, h1) ∧
      sup1.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup1.core.reserve.count.val ∧
      sup1.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      Logs s h st e h1 { st with paging := p1, supply := sup1, input := inp1 } e1 := by
    cases isPae with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact ⟨st.paging, e, st.supply, st.input, h, rfl, rfl, by omega, by omega, pre.stay⟩
    | true =>
      obtain ⟨q2, hq2, hq2Val⟩ := UScalar.div_spec (x := pd) (y := n) hnNe
      have hq2Bound : q2.val < 1539 := by simp [n] at hq2Val hqBound ⊢; omega
      obtain ⟨pdpt, hpdpt, hpdptVal⟩ := ok_of_spec_low (UScalar.add_spec (x := paging.PAGE_TABLE_BASE_IDX) (y := q2) (by
        change paging.PAGE_TABLE_BASE_IDX.val + q2.val ≤ UScalar.max .Usize; omega))
      have hpdptLt : pdpt.val < 1048576 := by omega
      have hpdptChild : paging.PAGE_TABLE_BASE_IDX.val ≤ pdpt.val →
          (pdpt.val - paging.PAGE_TABLE_BASE_IDX.val) * (if true then 512 else 1024) +
          (if true then 512 else 1024) ≤ 1048576 := by
        intro _; simp; omega
      have hne : ∃ b1, core.cmp.PartialEq.ne.trait_default
          paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode st.paging.mode paging.CoreCpuMode.Pae = ok b1 := by
        cases st.paging.mode <;>
          exact ⟨_, by
            unfold core.cmp.PartialEq.ne.trait_default core.cmp.PartialEq.ne.default
              paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode
            dsimp only
            unfold paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
            simp [paging.CoreCpuMode.read_discriminant]; rfl⟩
      obtain ⟨b1, hb1⟩ := hne
      obtain ⟨p1, e1, sup1, inp1, h1, hpt, _, hd1, hres1, hcur1, m1⟩ :=
        prep_table_ok hw true hpae pdpt b1 zero_page pre hpdptLt hpdptChild hdepth (by omega)
      simp only [↓reduceIte, hq2, hpdpt, hb1, hpt, Std.bind_ok]
      exact ⟨p1, e1, sup1, inp1, h1, rfl, hd1, hres1, hcur1, m1⟩
  obtain ⟨p1, e1, sup1, inp1, h1, hs1, hd1, hres1, hcur1, m1⟩ := hstep1
  obtain ⟨p2, e2, sup2, inp2, h2, hs2, _, hd2, hres2, hcur2, m2⟩ :=
    prep_table_ok hw isPae hpae pd true zero_page m1.post hpdLt hpdChild
      (by dsimp only; rw [hd1]; exact hdepth) (by dsimp only; omega)
  obtain ⟨ent, hent, _⟩ := ok_of_spec_low (Slice.index_usize_spec (Array.to_slice e2) index (by simp [Array.to_slice]; omega))
  obtain ⟨bp, hbp⟩ := hw.entryPresent ent
  have hleafCheck : ∀ (pCur : paging.CpuPaging) (eCur : Tables M) (hCur : M.H) (entCur : M.E),
      Logs s h st e hCur { st with paging := pCur, supply := sup2, input := inp2 } eCur →
      ∃ b p' e' sup' inp' h',
        (do
          let raw ← M.eInst.raw entCur
          let i1 ← paging.flags.USER
          let i2 ← lift (raw &&& i1)
          if i2 = 0#u64 then ok (false, pCur, Array.to_slice eCur, sup2, inp2, hCur)
          else if isPae then do
            let i3 ← lift (error &&& 16#u64)
            if i3 != 0#u64 then do
              let i4 ← paging.flags.NO_EXECUTE
              let i5 ← lift (raw &&& i4)
              if i5 != 0#u64 then ok (false, pCur, Array.to_slice eCur, sup2, inp2, hCur)
              else do
                let i6 ← lift (error &&& 2#u64)
                if i6 != 0#u64 then do
                  let i7 ← paging.flags.SOFT_RO
                  let i8 ← lift (raw &&& i7)
                  if i8 != 0#u64 then ok (false, pCur, Array.to_slice eCur, sup2, inp2, hCur)
                  else do
                    let b2 ← M.eInst.hw_writable entCur
                    let (cpu3, entries3, supply3, input3, hw3) ←
                      if b2 then ok (pCur, Array.to_slice eCur, sup2, inp2, hCur)
                      else (paging.cow_entry_core M.eInst
                        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
                        (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
                        pCur (Array.to_slice eCur) sup2 inp2 hCur index)
                    let hw4 ← (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst).invlpg hw3 index
                    ok (true, cpu3, entries3, supply3, input3, hw4)
                else do
                  let hw3 ← (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst).invlpg hCur index
                  ok (true, pCur, Array.to_slice eCur, sup2, inp2, hw3)
            else do
              let i4 ← lift (error &&& 2#u64)
              if i4 != 0#u64 then do
                let i5 ← paging.flags.SOFT_RO
                let i6 ← lift (raw &&& i5)
                if i6 != 0#u64 then ok (false, pCur, Array.to_slice eCur, sup2, inp2, hCur)
                else do
                  let b2 ← M.eInst.hw_writable entCur
                  let (cpu3, entries3, supply3, input3, hw3) ←
                    if b2 then ok (pCur, Array.to_slice eCur, sup2, inp2, hCur)
                    else (paging.cow_entry_core M.eInst
                      arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
                      (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
                      pCur (Array.to_slice eCur) sup2 inp2 hCur index)
                  let hw4 ← (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst).invlpg hw3 index
                  ok (true, cpu3, entries3, supply3, input3, hw4)
              else do
                let hw3 ← (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst).invlpg hCur index
                ok (true, pCur, Array.to_slice eCur, sup2, inp2, hw3)
          else do
            let i3 ← lift (error &&& 2#u64)
            if i3 != 0#u64 then do
              let i4 ← paging.flags.SOFT_RO
              let i5 ← lift (raw &&& i4)
              if i5 != 0#u64 then ok (false, pCur, Array.to_slice eCur, sup2, inp2, hCur)
              else do
                let b2 ← M.eInst.hw_writable entCur
                let (cpu3, entries3, supply3, input3, hw3) ←
                  if b2 then ok (pCur, Array.to_slice eCur, sup2, inp2, hCur)
                  else (paging.cow_entry_core M.eInst
                    arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
                    (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
                    pCur (Array.to_slice eCur) sup2 inp2 hCur index)
                let hw4 ← (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst).invlpg hw3 index
                ok (true, cpu3, entries3, supply3, input3, hw4)
            else do
              let hw3 ← (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst).invlpg hCur index
              ok (true, pCur, Array.to_slice eCur, sup2, inp2, hw3)) =
          ok (b, p', Array.to_slice e', sup', inp', h') ∧
        sup'.core.fault_depth = st.supply.core.fault_depth ∧
        st.supply.core.reserve.count.val - 3 ≤ sup'.core.reserve.count.val ∧
        sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 3 ∧
        Logs s h st e h' { st with paging := p', supply := sup', input := inp' } e' := by
    intro pCur eCur hCur entCur mCur
    obtain ⟨raw, hraw⟩ := hw.entryRaw entCur
    have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
    have hsr : paging.flags.SOFT_RO = ok 512#u64 := by unfold paging.flags.SOFT_RO; rfl
    have hnx' : ∃ nxv, paging.flags.NO_EXECUTE = ok nxv := by
      have hs : paging.flags.NO_EXECUTE ⦃ _ => True ⦄ := by unfold paging.flags.NO_EXECUTE; step*
      obtain ⟨v, hv, _⟩ := ok_of_spec_low hs; exact ⟨v, hv⟩
    obtain ⟨nxv, hnxv⟩ := hnx'
    obtain ⟨vaIdx, hvaIdx, _⟩ := ok_of_spec_low (show (index * arch_abi.PAGE_SIZE) ⦃ _ => True ⦄ by
      unfold arch_abi.PAGE_SIZE; step*)
    have hwrStep : ∃ b p' e' sup' inp' h',
        (if (error &&& 2#u64) != 0#u64 then
          if (raw &&& 512#u64) != 0#u64 then ok (false, pCur, Array.to_slice eCur, sup2, inp2, hCur)
          else do
            let b2 ← M.eInst.hw_writable entCur
            let (cpu3, entries3, supply3, input3, hw3) ←
              if b2 then ok (pCur, Array.to_slice eCur, sup2, inp2, hCur)
              else (paging.cow_entry_core M.eInst
                arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
                (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
                pCur (Array.to_slice eCur) sup2 inp2 hCur index)
            let hw4 ← (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst).invlpg hw3 index
            ok (true, cpu3, entries3, supply3, input3, hw4)
        else do
          let hw3 ← (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst).invlpg hCur index
          ok (true, pCur, Array.to_slice eCur, sup2, inp2, hw3)) =
          ok (b, p', Array.to_slice e', sup', inp', h') ∧
        sup'.core.fault_depth = st.supply.core.fault_depth ∧
        st.supply.core.reserve.count.val - 3 ≤ sup'.core.reserve.count.val ∧
        sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 3 ∧
        Logs s h st e h' { st with paging := p', supply := sup', input := inp' } e' := by
      by_cases hwBit : (error &&& 2#u64) != 0#u64
      · simp only [hwBit, ↓reduceIte]
        by_cases hro : (raw &&& 512#u64) != 0#u64
        · simp only [hro, ↓reduceIte]
          exact ⟨false, pCur, eCur, sup2, inp2, hCur, rfl, hd2.trans hd1,
            by dsimp only at *; omega, by dsimp only at *; omega, mCur⟩
        · obtain ⟨bw, hbw⟩ := hw.entryWritable entCur
          simp only [hro, ↓reduceIte, hbw, Std.bind_ok]
          cases bw with
          | true =>
            obtain ⟨h3, hinv, m3⟩ := hw.invlpg vaIdx mCur.post
            have hinvOps : paging.PagingOps.Blanket.invlpg M.hwInst.PageHardwareInst M.eInst hCur index = ok h3 := by
              unfold paging.PagingOps.Blanket.invlpg; simp [hvaIdx, hinv]
            simp only [↓reduceIte, hinvOps, Std.bind_ok, Std.uncurry_apply_pair]
            exact ⟨true, pCur, eCur, sup2, inp2, h3, rfl, hd2.trans hd1,
              by dsimp only at *; omega, by dsimp only at *; omega, mCur.thenDo m3⟩
          | false =>
            have hidxNotTbl : paging.PAGE_TABLE_BASE_IDX.val ≤ index.val →
                (index.val - paging.PAGE_TABLE_BASE_IDX.val) * (if isPae then 512 else 1024) +
                (if isPae then 512 else 1024) ≤ 1048576 := by
              intro hge; omega
            obtain ⟨p3, e3, sup3, inp3, h3, hcow, _, hd3, hres3, hcur3, m3⟩ :=
              cow_entry_core_ok hw isPae hpae index mCur.post (by omega) hidxNotTbl
                (by dsimp only; rw [hd2, hd1]; exact hdepth) (by dsimp only at *; omega)
            obtain ⟨h4, hinv, m4⟩ := hw.invlpg vaIdx m3.post
            have hinvOps : paging.PagingOps.Blanket.invlpg M.hwInst.PageHardwareInst M.eInst h3 index = ok h4 := by
              unfold paging.PagingOps.Blanket.invlpg; simp [hvaIdx, hinv]
            simp only [Bool.false_eq_true, ↓reduceIte, hcow, hinvOps, Std.bind_ok, Std.uncurry_apply_pair]
            exact ⟨true, p3, e3, sup3, inp3, h4, rfl, hd3.trans (hd2.trans hd1),
              by dsimp only at *; omega, by dsimp only at *; omega, mCur.thenDo (m3.thenDo m4)⟩
      · obtain ⟨h3, hinv, m3⟩ := hw.invlpg vaIdx mCur.post
        have hinvOps : paging.PagingOps.Blanket.invlpg M.hwInst.PageHardwareInst M.eInst hCur index = ok h3 := by
          unfold paging.PagingOps.Blanket.invlpg; simp [hvaIdx, hinv]
        simp only [hwBit, ↓reduceIte, hinvOps, Std.bind_ok]
        exact ⟨true, pCur, eCur, sup2, inp2, h3, rfl, hd2.trans hd1,
          by dsimp only at *; omega, by dsimp only at *; omega, mCur.thenDo m3⟩
    simp only [hraw, hu, hsr, hnxv, lift, Std.bind_ok]
    by_cases hu0 : (raw &&& 4#u64) = 0#u64
    · simp only [hu0, ↓reduceIte]
      exact ⟨false, pCur, eCur, sup2, inp2, hCur, rfl, hd2.trans hd1,
        by dsimp only at *; omega, by dsimp only at *; omega, mCur⟩
    · simp only [hu0, ↓reduceIte]
      cases isPae with
      | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact hwrStep
      | true =>
        simp only [↓reduceIte]
        by_cases hexec : (error &&& 16#u64) != 0#u64
        · simp only [hexec, ↓reduceIte]
          by_cases hnxSet : (raw &&& nxv) != 0#u64
          · simp only [hnxSet, ↓reduceIte]
            exact ⟨false, pCur, eCur, sup2, inp2, hCur, rfl, hd2.trans hd1,
              by dsimp only at *; omega, by dsimp only at *; omega, mCur⟩
          · simp only [hnxSet, ↓reduceIte]; exact hwrStep
        · simp only [hexec, ↓reduceIte]; exact hwrStep
  simp only [hepp, hq, hpd, hpae, hs1, hs2, hent, hbp, Std.bind_ok, Std.uncurry_apply_pair, n]
  cases bp with
  | true =>
    simp only [↓reduceIte]
    exact hleafCheck p2 e2 h2 ent (m1.thenDo m2)
  | false =>
    obtain ⟨raw0, hraw0⟩ := hw.entryRaw ent
    simp only [Bool.false_eq_true, ↓reduceIte, hraw0, Std.bind_ok]
    by_cases hnz : raw0 != 0#u64
    · simp only [hnz, ↓reduceIte]
      exact ⟨false, p2, e2, sup2, inp2, h2, rfl, hd2.trans hd1,
        by dsimp only at *; omega, by dsimp only at *; omega, m1.thenDo m2⟩
    · let nxFlag : Bool := if isPae then (if p2.nx_enabled then !legacy else false) else false
      obtain ⟨ent1, hent1⟩ := pf_new_entry_ok hw zero_page false true nxFlag
      obtain ⟨_, e3, h3, hwr, m3⟩ := paging_write_entry_arr_ok hw index ent1 m2.post (by omega)
      have hnxStep : (if isPae then do
          let b2 ← if p2.nx_enabled then ok (decide (¬ legacy = true)) else ok false
          ok (p2, b2)
        else ok (p2, false)) = ok (p2, nxFlag) := by
        cases isPae <;> cases hnxEn : p2.nx_enabled <;> cases legacy <;> simp [nxFlag, hnxEn, Std.bind_ok]
      simp only [hnz, ↓reduceIte, hnxStep, hent1, hwr, Std.bind_ok, Std.uncurry_apply_pair]
      exact hleafCheck p2 e3 h3 ent1 (m1.thenDo (m2.thenDo m3))

/-- Discharges `live_paging.handle_low_pf`. -/
theorem handle_low_pf_ok (hw : HwSpec M kf vb kcs uis pae)
    (addr : Usize) (err : U64) (legacy : Bool)
    (haddr : addr.val / 4096 < 786432) (pre : Snapshot s h st e) (ready : Ready st) :
    ∃ b h' st' e',
      live_paging.handle_low_pf M.hwInst.PageHardwareInst M.eInst h st e addr err legacy =
        ok (b, h', st', e') ∧
      Logs s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
  unfold live_paging.handle_low_pf
  obtain ⟨index, hindex, hindexVal⟩ := ok_of_spec_low (show (addr / arch_abi.PAGE_SIZE) ⦃ v => v.val = addr.val / 4096 ⦄ by
    unfold arch_abi.PAGE_SIZE; step*)
  obtain ⟨zva, hzva, hzlt, _, _⟩ := hw.zeroAddress pre
  have hzp : ∃ zp, live_paging.physical_page_in M.eInst e zva = ok zp := by
    unfold live_paging.physical_page_in
    obtain ⟨idx, hidx, hidxVal⟩ := ok_of_spec_low (show (zva / arch_abi.PAGE_SIZE) ⦃ v => v.val = zva.val / 4096 ⦄ by
      unfold arch_abi.PAGE_SIZE; step*)
    obtain ⟨t, ht, _⟩ := ok_of_spec_low (Array.index_usize_spec e idx (by scalar_tac))
    obtain ⟨p, hp, _⟩ := hw.entryPage t
    simp only [hidx, ht, hp, Std.bind_ok]; exact ⟨p, rfl⟩
  obtain ⟨zp, hzp⟩ := hzp
  unfold pf.handle_low_pf_guarded
  obtain ⟨hdepth0, hres6, _⟩ := ready
  have hadd : (0#usize + 1#usize : Result Usize) = ok 1#usize := by
    obtain ⟨x, hx, hxval⟩ := ok_of_spec_low (UScalar.add_spec (x := 0#usize) (y := 1#usize) (by scalar_tac))
    have : x = 1#usize := by apply UScalar.eq_of_val_eq; scalar_tac
    rwa [this] at hx
  have henter : arch_abi.backend.page_supply_core.SupplyCore.fault_enter st.supply.core =
      ok { st.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize } := by
    unfold arch_abi.backend.page_supply_core.SupplyCore.fault_enter
    simp [hdepth0, hadd]
  let sc1 := { st.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize }
  have mEnter := hw.setSupplyCore sc1 pre (.enter henter)
  obtain ⟨b, p1, e1, sup2, inp2, h1, hresPf, hd2, hres2, hcur2, mPf⟩ :=
    resolve_low_pf_core_ok hw index err legacy zp (by omega) mEnter.post (by simp [sc1]) (by simp [sc1]; omega)
  have hsub : (1#usize - 1#usize : Result Usize) = ok 0#usize := by
    obtain ⟨x, hx, hxval⟩ := ok_of_spec_low (UScalar.sub_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
    have : x = 0#usize := by apply UScalar.eq_of_val_eq; scalar_tac
    rwa [this] at hx
  have hexit : ∃ sc3, arch_abi.backend.page_supply_core.SupplyCore.fault_exit sup2.core = ok sc3 ∧ sc3.fault_depth = 0#usize := by
    unfold arch_abi.backend.page_supply_core.SupplyCore.fault_exit
      arch_abi.backend.page_supply_core.FAULT_PAGES
    have hd2Eq : sup2.core.fault_depth = 1#usize := by simpa [sc1] using hd2
    have hle6 : sup2.core.fault_pages_current <= 6#usize := by
      have : sup2.core.fault_pages_current.val ≤ 3 := by simpa [sc1] using hcur2
      scalar_tac
    simp [hd2Eq, hsub, massert, hle6]
    split <;> simp only [Std.bind_ok] <;> exact ⟨_, rfl, rfl⟩
  obtain ⟨sc3, hsc3, d3⟩ := hexit
  have mExit := hw.setSupplyCore sc3 mPf.post (.leave hsc3)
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
  simp only [hindex, hzva, hzp, lift, Array.to_slice_mut, henterOps, hresPf, hexitOps,
    Std.bind_ok, Std.uncurry_apply_pair]
  refine ⟨b, h1, { st with paging := p1, supply := { sup2 with core := sc3 }, input := inp2 }, e1, ?_,
    mEnter.thenLogs (mPf.thenMoves mExit), d3⟩
  rw [from_slice_to_slice_low]

theorem handle_low_pf_moves (hw : HwSpec M kf vb kcs uis pae)
    (addr : Usize) (err : U64) (legacy : Bool)
    (haddr : addr.val / 4096 < 786432) (pre : Snapshot s h st e) (ready : Ready st) :
    ∃ b h' st' e',
      live_paging.handle_low_pf M.hwInst.PageHardwareInst M.eInst h st e addr err legacy =
        ok (b, h', st', e') ∧
      Moves s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
  obtain ⟨b, h', st', e', run, m, d⟩ := handle_low_pf_ok hw addr err legacy haddr pre ready
  exact ⟨b, h', st', e', run, hw.core.lowFault addr err legacy pre run m, d⟩

end X86.RealDispatch
