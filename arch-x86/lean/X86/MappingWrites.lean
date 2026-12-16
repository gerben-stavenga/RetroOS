import X86.MappingSteps
import X86.Proofs
namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

theorem prepare_low_write_ok (hw : HwSpec M kf vb kcs uis pae) (page : arch_abi.mapping.UserPage)
    (zero : arch_abi.page_entry.PhysicalFrame) (m : arch_abi.page_entry.Mapping)
    (hlow : page.val < 3221225472) (pre : Snapshot s h st e) :
    ∃ r h' st' e', mapping.prepare_low_write M.hwInst.PageHardwareInst M.eInst h st e page m
      { cpu := st.paging, zero } = ok (r, h', st', e') ∧
      Logs s h st e h' st' e' ∧ st'.supply.core.fault_depth = st.supply.core.fault_depth ∧
      st'.supply.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 2 ∧
      (∀ i, r = .Ok i → i.val < 786432) := by
  unfold mapping.prepare_low_write arch_abi.mapping.UserPage.address
  have hcastVal : (UScalar.cast .Usize page).val = page.val := by
    rw [UScalar.cast_val_eq]
    rcases System.Platform.numBits_eq with hb | hb <;>
      simp only [UScalarTy.numBits, hb] <;> omega
  obtain ⟨index, hindex, hindexVal⟩ :=
    UScalar.div_spec (x := UScalar.cast .Usize page) (y := 4096#usize) (by scalar_tac)
  have hidxLt786 : index.val < 786432 := by scalar_tac
  obtain ⟨r1, e1, ps, pi, hw1, cp1, hprep, mode, depth, used, m1⟩ :=
    prepare_tables_core_ok hw zero index hidxLt786 pre
  simp only [lift, hindex, Array.to_slice_mut, hprep, Std.bind_ok, Std.uncurry_apply_pair,
    from_slice_to_slice_map, core.result.Result.Insts.CoreOpsTry.branch,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
  have rollback := m1.thenDo (hw.setCpuPaging st.paging m1.post mode.symm)
  have valid : ∀ i, (core.result.Result.Ok index : core.result.Result Usize arch_abi.mapping.X86MappingError) =
      .Ok i → i.val < 786432 := by rintro i h; cases h; exact hidxLt786
  cases r1 with
  | Err err =>
    exact ⟨.Err err, _, _, _, by simp [core.convert.FromSame.from], rollback, depth, used, by intro i h; cases h⟩
  | Ok u =>
    obtain ⟨t, ht, _⟩ := ok_of_spec_map (Array.index_usize_spec e1 index (by simp; omega))
    obtain ⟨i, raw⟩ := hw.entryRaw t
    simp only [Std.bind_ok, ht, raw]
    split
    · obtain ⟨r, enc⟩ := mapping_encode_ok hw m1.post cp1 page (.CopyOnWrite m)
      rw [enc, Std.bind_ok]
      cases r with
      | Err err =>
        exact ⟨.Err err, _, _, _, by simp [core.convert.FromSame.from], rollback, depth, used, by intro i h; cases h⟩
      | Ok v =>
        obtain ⟨word, rawv⟩ := hw.entryRaw v
        obtain ⟨e2, ps2, h2, rep, d, _, curr, m2⟩ := replace_mapping_core_ok hw index word (by omega) m1.post
        refine ⟨.Ok index, _, _, _, ?_, m1.thenDo m2, d.trans depth, by rw [curr]; exact used, valid⟩
        simp only [rawv, rep, Std.bind_ok, Std.uncurry_apply_pair, from_slice_to_slice_map]
    · exact ⟨_, _, _, _, rfl, m1, depth, used, valid⟩

theorem recursive_low_bound (cpu : paging.CpuPaging) :
    ∃ i, paging.CpuPaging.recursive_idx cpu = ok i ∧ 786432 ≤ i.val := by
  unfold paging.CpuPaging.recursive_idx paging.CpuPaging.geometry paging.mode_geometry_core
  cases cpu.mode <;> simp only [Std.bind_ok]
  · obtain ⟨i, hi, h, _⟩ := ok_of_spec_map (X86.Proofs.recursive_idx_for_mode_spec 2#usize 1024#usize (.inl ⟨rfl, rfl⟩))
    exact ⟨i, hi, by rw [h ⟨rfl, rfl⟩]; decide⟩
  · obtain ⟨i, hi, _, h, _⟩ := ok_of_spec_map (X86.Proofs.recursive_idx_for_mode_spec 3#usize 512#usize (.inr (.inl ⟨rfl, rfl⟩)))
    exact ⟨i, hi, by rw [h ⟨.inl rfl, rfl⟩]; decide⟩
  · obtain ⟨i, hi, _, h, _⟩ := ok_of_spec_map (X86.Proofs.recursive_idx_for_mode_spec 4#usize 512#usize (.inr (.inr ⟨rfl, rfl⟩)))
    exact ⟨i, hi, by rw [h ⟨.inr rfl, rfl⟩]; decide⟩

theorem make_low_writable_ok (hw : HwSpec M kf vb kcs uis pae) (idx : Usize)
    (bound : idx.val < 786432) (pre : Snapshot s h st e) :
    ∃ b h' st' e', mapping.make_low_writable M.hwInst.PageHardwareInst M.eInst h st e idx =
      ok (b, h', st', e') ∧ Logs s h st e h' st' e' ∧
      st'.supply.core.fault_depth = st.supply.core.fault_depth ∧
      st'.supply.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 := by
  obtain ⟨t, ht, htEq⟩ := ok_of_spec_map (Array.index_usize_spec e idx (by simp; omega))
  obtain ⟨b, hb⟩ := hw.entryWritable t
  simp only [mapping.make_low_writable, ht, hb, Std.bind_ok]
  split
  · exact ⟨_, _, _, _, rfl, pre.stay, rfl, Nat.le_succ _⟩
  obtain ⟨isForeign, hf⟩ := hw.entryForeign t
  obtain ⟨pg, hpg, _⟩ := hw.entryPage t
  obtain ⟨refs, hrefs⟩ := hw.supplyRefs pg pre
  obtain ⟨avail, ha, take⟩ := hw.supplyPageAvailable pre
  unfold arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.page_available at ha
  obtain ⟨pae, hpae, _⟩ := hw.entryPae
  have guard : paging.PAGE_TABLE_BASE_IDX.val ≤ idx.val → False := by
    unfold paging.PAGE_TABLE_BASE_IDX; scalar_tac
  by_cases need : refs ≠ 1#u32 ∨ isForeign = true
  · cases avail with
    | false =>
      refine ⟨false, _, _, _, ?_, pre.stay.logs, rfl, Nat.le_succ _⟩
      cases isForeign <;> simp_all only [Bool.false_eq_true, or_false, ↓reduceIte,
        Std.bind_ok, Std.uncurry_apply_pair, bne_iff_ne]
      rw [ite_eq_left need]
    | true =>
      obtain ⟨p, sup, inp, get, d, res, cur, _, mv⟩ := take rfl
      obtain ⟨cp, es, ps, pi, h2, cow, _, depth, _, used, moved⟩ :=
        cow_entry_core_gen_ok hw pae hpae idx pre (by omega) (fun g => (guard g).elim)
          (fun _ _ _ _ _ _ _ _ _ => ⟨p, sup, inp, get, d, res, cur, mv⟩)
      obtain ⟨_, lock⟩ := hw.lock pre
      obtain ⟨i, recEq, lo⟩ := recursive_low_bound st.paging
      have lt : idx < i := by scalar_tac
      refine ⟨true, _, _, _, ?_, moved, depth, used⟩
      cases isForeign <;> simp_all only [Bool.false_eq_true, or_false, ↓reduceIte,
        Std.bind_ok, Std.uncurry_apply_pair, bne_iff_ne, lift, Array.to_slice_mut,
        live_paging.cow_entry, massert, from_slice_to_slice_map]
      rw [ite_eq_left need]
  · push Not at need
    obtain ⟨cp, es, ps, pi, h2, cow, _, depth, _, used, moved⟩ :=
      cow_entry_core_gen_ok hw pae hpae idx pre (by omega) (fun g => (guard g).elim) (by
        intro cur phys refs' f slot page refsEq fr req
        have eq : cur = t := by
          obtain ⟨a, run, eq⟩ := ok_of_spec_map (Slice.index_usize_spec (Array.to_slice e) idx (by simp [Array.to_slice]; omega))
          rw [slot] at run
          have same := map_ok_inj run
          rw [same, eq, htEq]; simp [Array.to_slice]
        subst cur
        rw [hpg] at page
        cases map_ok_inj page
        rw [hrefs] at refsEq
        rw [hf] at fr
        rw [← map_ok_inj refsEq, ← map_ok_inj fr] at req
        exact (req.elim (fun x => x need.1) (fun x => by simp [need.2] at x)).elim)
    obtain ⟨_, lock⟩ := hw.lock pre
    obtain ⟨i, recEq, lo⟩ := recursive_low_bound st.paging
    have lt : idx < i := by scalar_tac
    refine ⟨true, _, _, _, ?_, moved, depth, used⟩
    have ltv : idx.val < i.val := lt
    simp [hf, need.2, hpg, hrefs, need.1, lift, Array.to_slice_mut, live_paging.cow_entry, lock,
      recEq, massert, ltv, cow, from_slice_to_slice_map]

end X86.RealDispatch
