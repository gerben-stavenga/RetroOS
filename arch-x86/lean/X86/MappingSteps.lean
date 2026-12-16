import X86.HighFault
import X86.LowFault

/-! Extracted mapping reads, table preparation and entry replacement. -/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

private theorem isize_1_ne_0 : (1#isize ≠ 0#isize) := by scalar_tac
private theorem isize_2_ne_0 : (2#isize ≠ 0#isize) := by scalar_tac
private theorem isize_0_ne_2 : (0#isize ≠ 2#isize) := by scalar_tac
private theorem isize_1_ne_2 : (1#isize ≠ 2#isize) := by scalar_tac

theorem ok_of_spec_map {α : Type} {m : Result α} {P : α → Prop} (hm : m ⦃ P ⦄) :
    ∃ a, m = ok a ∧ P a := by
  cases run : m with
  | ret x => rw [run, WP.spec_ok] at hm; exact ⟨x, rfl, hm⟩
  | vis ev k => rw [run] at hm; exact False.elim ((WP.spec_vis ev k).mp hm)
  | div => rw [run] at hm; exact False.elim (WP.spec_div.mp hm)

theorem from_slice_to_slice_map (arr arr' : Tables M) :
    Array.from_slice arr (Array.to_slice arr') = arr' := by
  simp [Array.from_slice, Array.to_slice]

theorem usize_max_ge_4g_map : 4294967295 ≤ Usize.max := by
  rw [← UScalar.max_USize_eq]
  simp only [UScalar.max, UScalarTy.numBits]
  rcases System.Platform.numBits_eq with hb | hb <;> simp [hb]

theorem loop_eq {α β : Type} (body : α → Result (ControlFlow α β)) (x : α) :
    loop body x = (do
      let r ← body x
      match r with
      | ControlFlow.cont y => loop body y
      | ControlFlow.done r => ok r) :=
  Aeneas.Std.loop.eq_1 body x

private theorem entry32_new_raw_map (p : U64) :
    ∃ raw, (do
      let e ← paging.Entry.new.default paging.Entry32.Insts.Arch_x86_corePagingEntry p true false
      paging.Entry32.Insts.Arch_x86_corePagingEntry.raw e) = ok raw := by
  have hspec : ((do
      let e ← paging.Entry.new.default paging.Entry32.Insts.Arch_x86_corePagingEntry p true false
      paging.Entry32.Insts.Arch_x86_corePagingEntry.raw e) : Result U64) ⦃ _ => True ⦄ := by
    unfold paging.Entry.new.default paging.Entry32.Insts.Arch_x86_corePagingEntry
    dsimp only
    unfold paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw
      paging.Entry32.Insts.Arch_x86_corePagingEntry.raw
      paging.flags.PRESENT paging.flags.READ_WRITE paging.flags.USER
    simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, lift]
    step*
  obtain ⟨raw, hraw, _⟩ := ok_of_spec_map hspec; exact ⟨raw, hraw⟩

private theorem entry64_new_raw_map (p : U64) :
    ∃ raw, (do
      let e ← paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry p true false
      paging.Entry64.Insts.Arch_x86_corePagingEntry.raw e) = ok raw := by
  have hspec : ((do
      let e ← paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry p true false
      paging.Entry64.Insts.Arch_x86_corePagingEntry.raw e) : Result U64) ⦃ _ => True ⦄ := by
    unfold paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry
    dsimp only
    unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
      paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
      paging.flags.PRESENT paging.flags.READ_WRITE paging.flags.USER
    simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, lift]
    step*
  obtain ⟨raw, hraw, _⟩ := ok_of_spec_map hspec; exact ⟨raw, hraw⟩

theorem physicalFrame_new_ok (p : U64) (hp : p.val < 2 ^ 40) :
    ∃ pf, arch_abi.page_entry.PhysicalFrame.new p = ok (.Ok pf) := by
  have hspec : arch_abi.page_entry.PhysicalFrame.new p ⦃ r => ∃ pf, r = .Ok pf ⦄ := by
    unfold arch_abi.page_entry.PhysicalFrame.new
    have hnot : ¬ p ≥ 1099511627776#u64 := by scalar_tac
    simp only [hnot, ↓reduceIte, lift, Std.bind_ok]
    step*
  obtain ⟨r, hr, pf, hpf⟩ := ok_of_spec_map hspec
  exact ⟨pf, by rw [hr, hpf]⟩

theorem map_ok_inj {α : Type} {a b : α} (h : (ok a : Result α) = ok b) : a = b := by
  have hs : (ok a : Result α) ⦃ x => x = a ⦄ := by simp [WP.spec_ok]
  rw [h, WP.spec_ok] at hs
  exact hs.symm

private theorem physicalFrame_number_ok (pf : arch_abi.page_entry.PhysicalFrame) :
    ∃ n, arch_abi.page_entry.PhysicalFrame.number pf = ok n ∧ n.val < 2 ^ 52 := by
  have hspec : arch_abi.page_entry.PhysicalFrame.number pf ⦃ n => n.val < 2 ^ 52 ⦄ := by
    unfold arch_abi.page_entry.PhysicalFrame.number
    step*
    have hlt : ∀ (b0 b1 b2 b3 b4 : BitVec 8),
        ((BitVec.fromLEBytes [b0, b1, b2, b3, b4, 0#8, 0#8, 0#8]).cast (by simp) : BitVec 64).toNat < 2 ^ 52 := by
      intro b0 b1 b2 b3 b4
      have hbv : ((BitVec.fromLEBytes [b0, b1, b2, b3, b4, 0#8, 0#8, 0#8]).cast (by simp) : BitVec 64) < 4503599627370496#64 := by
        simp only [BitVec.fromLEBytes, List.length, BitVec.cast_eq]
        bv_decide
      exact BitVec.lt_def.mp hbv
    have hval : (core.num.U64.from_le_bytes (Array.make 8#usize [i, i1, i2, i3, i4, 0#u8, 0#u8, 0#u8])).val =
        ((BitVec.fromLEBytes [i.bv, i1.bv, i2.bv, i3.bv, i4.bv, 0#8, 0#8, 0#8]).cast (by simp) : BitVec 64).toNat := by
      rfl
    rw [hval]
    exact hlt i.bv i1.bv i2.bv i3.bv i4.bv
  exact ok_of_spec_map hspec

/-- A `UserPage` produced by `UserPage.new` is 4 KiB-aligned and lies in either
    the low user range (`< 3 GiB`) or the high user range (`[512 GiB, 128 TiB)`). -/
def ValidUserPage (page : arch_abi.mapping.UserPage) : Prop :=
  page.val % 4096 = 0 ∧
  (page.val < 3221225472 ∨ (549755813888 ≤ page.val ∧ page.val < 140737488355328))

theorem valid_backing_frame_lt {m : arch_abi.page_entry.Mapping} :
    ∃ pf n, arch_abi.page_entry.X86Backing.frame m.backing = ok pf ∧
      arch_abi.page_entry.PhysicalFrame.number pf = ok n ∧ n.val < 2 ^ 52 := by
  cases m.backing with
  | Owned f =>
    obtain ⟨n, hn, hlt⟩ := physicalFrame_number_ok f
    exact ⟨f, n, rfl, hn, hlt⟩
  | Borrowed f =>
    obtain ⟨n, hn, hlt⟩ := physicalFrame_number_ok f
    exact ⟨f, n, rfl, hn, hlt⟩

private theorem parent_index_for_epp_map_ok (idx epp : Usize)
    (hepp : epp = 512#usize ∨ epp = 1024#usize) (hidx : idx.val < 1048576) :
    ∃ p, paging.parent_index_for_epp idx epp = ok p ∧ p.val < 1048576 := by
  suffices paging.parent_index_for_epp idx epp ⦃ p => p.val < 1048576 ⦄ by
    obtain ⟨p, hp, hlt⟩ := ok_of_spec_map this; exact ⟨p, hp, hlt⟩
  unfold paging.parent_index_for_epp paging.PAGE_TABLE_BASE_IDX
  rcases hepp with rfl | rfl <;> step*

private theorem leaf_entry_fast_map_ok (hw : HwSpec M kf vb kcs uis pae)
    (entries : Tables M) (page_idx : Usize) (write : Bool)
    (hidx : page_idx.val < 1048576) :
    ∃ o, live_paging.leaf_entry_fast M.eInst entries page_idx write = ok o := by
  suffices live_paging.leaf_entry_fast M.eInst entries page_idx write ⦃ _ => True ⦄ by
    obtain ⟨o, ho, _⟩ := ok_of_spec_map this; exact ⟨o, ho⟩
  obtain ⟨pae, hpae, hepp⟩ := hw.entryPae
  have heppOr : (if pae then 512#usize else 1024#usize) = 512#usize ∨
      (if pae then 512#usize else 1024#usize) = 1024#usize := by
    cases pae <;> simp
  obtain ⟨p1, hp1, hp1lt⟩ := parent_index_for_epp_map_ok page_idx _ heppOr hidx
  have hP := fun x => hw.entryPresent x
  choose pv peq using hP
  have hW := fun x => hw.entryWritable x
  choose wv weq using hW
  unfold live_paging.leaf_entry_fast
  rw [hepp, Std.bind_ok, hp1, Std.bind_ok, hpae, Std.bind_ok]
  cases pae with
  | true =>
    simp only [↓reduceIte] at hepp hp1
    obtain ⟨p2, hp2, hp2lt⟩ := parent_index_for_epp_map_ok p1 512#usize (Or.inl rfl) hp1lt
    obtain ⟨e2, he2, _⟩ := ok_of_spec_map (Array.index_usize_spec entries p2 (by scalar_tac))
    obtain ⟨e1, he1, _⟩ := ok_of_spec_map (Array.index_usize_spec entries p1 (by scalar_tac))
    obtain ⟨e0, he0, _⟩ := ok_of_spec_map (Array.index_usize_spec entries page_idx (by scalar_tac))
    simp only [↓reduceIte, hp2, he2, he1, he0, peq, weq, Std.bind_ok]
    cases pv e2 <;> cases write <;> cases wv e2 <;> cases pv e1 <;> cases wv e1 <;>
      simp [WP.spec_ok]
  | false =>
    obtain ⟨e1, he1, _⟩ := ok_of_spec_map (Array.index_usize_spec entries p1 (by scalar_tac))
    obtain ⟨e0, he0, _⟩ := ok_of_spec_map (Array.index_usize_spec entries page_idx (by scalar_tac))
    simp only [Bool.false_eq_true, ↓reduceIte, he1, he0, peq, weq, Std.bind_ok]
    cases pv e1 <;> cases write <;> cases wv e1 <;> simp [WP.spec_ok]

theorem direct_page_map_ok (hw : HwSpec M kf vb kcs uis pae)
    (entries : Tables M) (page : arch_abi.mapping.UserPage) (write : Bool) :
    ∃ b, mapping.direct_page M.eInst entries page write = ok b := by
  unfold mapping.direct_page arch_abi.mapping.UserPage.address
  simp only [lift, Std.bind_ok]
  by_cases hge : page ≥ UScalar.cast .U64 x86_defs.KERNEL_BASE
  · simp only [hge, ↓reduceIte]; exact ⟨false, rfl⟩
  · simp only [hge, ↓reduceIte]
    have hlt : page.val < 3232759808 := by
      have hkb : (UScalar.cast .U64 x86_defs.KERNEL_BASE).val = 3232759808 := by
        unfold x86_defs.KERNEL_BASE
        rw [UScalar.cast_val_eq]
        rcases System.Platform.numBits_eq with hb | hb <;>
          simp only [UScalarTy.numBits] <;> decide
      scalar_tac
    have hcast : (UScalar.cast .Usize page).val = page.val := by
      rw [UScalar.cast_val_eq]
      rcases System.Platform.numBits_eq with hb | hb <;>
        simp only [UScalarTy.numBits, hb] <;> omega
    obtain ⟨idx, hidx, hidxVal⟩ := ok_of_spec_map
      (show (UScalar.cast .Usize page / arch_abi.PAGE_SIZE) ⦃ idx =>
        idx.val = (UScalar.cast .Usize page).val / 4096 ⦄ by
        unfold arch_abi.PAGE_SIZE; step*)
    have hidxLt : idx.val < 1048576 := by omega
    obtain ⟨o, ho⟩ := leaf_entry_fast_map_ok hw entries idx write hidxLt
    rw [hidx, Std.bind_ok, ho, Std.bind_ok]
    cases o with
    | none => exact ⟨false, rfl⟩
    | some leaf =>
      dsimp only
      obtain ⟨pres, hpres⟩ := hw.entryPresent leaf
      obtain ⟨raw, hraw⟩ := hw.entryRaw leaf
      obtain ⟨wr, hwr⟩ := hw.entryWritable leaf
      have huser : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
      simp only [hpres, hraw, huser, hwr, Std.bind_ok]
      cases pres <;> cases write <;> simp only [Bool.false_eq_true, ↓reduceIte] <;>
        (try split) <;> exact ⟨_, rfl⟩

theorem userPage_new_valid (addr : U64) :
    ∃ r, arch_abi.mapping.UserPage.new addr = ok r ∧
      (∀ p, r = .Ok p → p = addr ∧ ValidUserPage p) := by
  unfold arch_abi.mapping.UserPage.new
  simp only [lift, Std.bind_ok]
  have hmod : (addr &&& 4095#u64).val = addr.val % 4096 := by
    have h4095 : (4095#u64).val = 2 ^ 12 - 1 := by rfl
    rw [show (addr &&& 4095#u64).val = addr.val &&& (4095#u64).val from by
      simp only [UScalar.val, UScalar.bv_and, BitVec.toNat_and]]
    rw [h4095, Nat.and_two_pow_sub_one_eq_mod]
  split
  · exact ⟨_, rfl, by intro p hp; cases hp⟩
  · rename_i hne
    have halign : addr.val % 4096 = 0 := by
      have hz : (addr &&& 4095#u64).val = 0 := by
        have h0 : addr &&& 4095#u64 = 0#u64 := by
          by_contra h
          exact hne (by simp [bne_iff_ne, h])
        rw [h0]; rfl
      rw [← hmod, hz]
    split
    · rename_i hlt
      exact ⟨_, rfl, by intro p hp; cases hp; exact ⟨rfl, halign, Or.inl (by scalar_tac)⟩⟩
    · split
      · rename_i hge
        split
        · rename_i hlt
          exact ⟨_, rfl, by intro p hp; cases hp; exact ⟨rfl, halign, Or.inr ⟨by scalar_tac, by scalar_tac⟩⟩⟩
        · exact ⟨_, rfl, by intro p hp; cases hp⟩
      · exact ⟨_, rfl, by intro p hp; cases hp⟩

/-! ### 1. Pure helpers -/

theorem mapping_zero_frame_ok (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) :
    ∃ z, mapping.zero_frame M.hwInst.PageHardwareInst M.eInst h e = ok z := by
  unfold mapping.zero_frame live_paging.physical_page_in
  obtain ⟨zva, hzva, hzlt, _, _⟩ := hw.zeroAddress pre
  have hdiv : zva / arch_abi.PAGE_SIZE ⦃ idx => idx.val = zva.val / 4096 ⦄ := by
    unfold arch_abi.PAGE_SIZE; step*
  obtain ⟨idx, hidx, hidxVal⟩ := ok_of_spec_map hdiv
  obtain ⟨ent, hent, _⟩ := ok_of_spec_map (Array.index_usize_spec e idx (by scalar_tac))
  obtain ⟨zp, hzp, hzplt⟩ := hw.entryPage ent
  obtain ⟨zpf, hzpf⟩ := physicalFrame_new_ok zp hzplt
  simp only [hzva, hidx, hent, hzp, hzpf, Std.bind_ok]
  exact ⟨zpf, rfl⟩

private theorem mapping_core_parent_idx_ok (idx : Usize) (is_pae : Bool)
    (hidx : idx.val < 1048576) :
    ∃ p, mapping_core.parent_idx idx is_pae = ok p ∧
      p.val < 1048576 ∧
      (paging.PAGE_TABLE_BASE_IDX.val ≤ p.val →
        (p.val - paging.PAGE_TABLE_BASE_IDX.val) * (if is_pae then 512 else 1024) +
        (if is_pae then 512 else 1024) ≤ 1048576) := by
  suffices mapping_core.parent_idx idx is_pae ⦃ p =>
      p.val < 1048576 ∧
      (paging.PAGE_TABLE_BASE_IDX.val ≤ p.val →
        (p.val - paging.PAGE_TABLE_BASE_IDX.val) * (if is_pae then 512 else 1024) +
        (if is_pae then 512 else 1024) ≤ 1048576) ⦄ by
    obtain ⟨p, hp, hprop⟩ := ok_of_spec_map this; exact ⟨p, hp, hprop⟩
  unfold mapping_core.parent_idx mapping_core.PAGE_TABLE_BASE_IDX paging.PAGE_TABLE_BASE_IDX
  cases is_pae <;> (simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok]; step*; scalar_tac)

private theorem mapping_core_collect_parents_low_rec (idx : Usize) (is_pae : Bool)
    (hidx : idx.val < 786432) :
    ∃ chain count,
      mapping_core.collect_parents idx is_pae = ok (chain, count) ∧
      count.val ≤ 4 ∧
      (∀ j < count.val,
        (chain.val[j]!).val < 1048576 ∧
        (paging.PAGE_TABLE_BASE_IDX.val ≤ (chain.val[j]!).val →
          ((chain.val[j]!).val - paging.PAGE_TABLE_BASE_IDX.val) * (if is_pae then 512 else 1024) +
          (if is_pae then 512 else 1024) ≤ 1048576)) ∧
      (∀ j < count.val, 2 ≤ j → (chain.val[j]!).val = 787971) := by
  unfold mapping_core.collect_parents
  obtain ⟨p0, hp0, hp0lt, hp0ch⟩ := mapping_core_parent_idx_ok idx is_pae (by omega)
  have hp0Val : p0.val = (if is_pae then 786432 + idx.val / 512 else 786432 + idx.val / 1024) := by
    have hs : mapping_core.parent_idx idx is_pae ⦃ p =>
        p.val = (if is_pae then 786432 + idx.val / 512 else 786432 + idx.val / 1024) ⦄ := by
      unfold mapping_core.parent_idx mapping_core.PAGE_TABLE_BASE_IDX
      cases is_pae <;> (simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok]; step*)
    obtain ⟨p', hp', hval⟩ := ok_of_spec_map hs
    rw [hp0] at hp'; have hEq := map_ok_inj hp'; subst hEq; exact hval
  obtain ⟨p1, hp1, hp1lt, hp1ch⟩ := mapping_core_parent_idx_ok p0 is_pae hp0lt
  have hp1Val : p1.val = (if is_pae then 786432 + p0.val / 512 else 786432 + p0.val / 1024) := by
    have hs : mapping_core.parent_idx p0 is_pae ⦃ p =>
        p.val = (if is_pae then 786432 + p0.val / 512 else 786432 + p0.val / 1024) ⦄ := by
      unfold mapping_core.parent_idx mapping_core.PAGE_TABLE_BASE_IDX
      cases is_pae <;> (simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok]; step*)
    obtain ⟨p', hp', hval⟩ := ok_of_spec_map hs
    rw [hp1] at hp'; have hEq := map_ok_inj hp'; subst hEq; exact hval
  rw [hp0, Std.bind_ok]
  unfold mapping_core.collect_parents_loop
  rw [loop_eq]
  unfold mapping_core.collect_parents_loop.body
  have hlt0 : (0#usize : Usize) < 4#usize := by decide
  obtain ⟨⟨_, back0⟩, him0, hback0⟩ := ok_of_spec_map
    (Array.index_mut_usize_spec (Array.repeat 4#usize 0#usize) 0#usize (by decide))
  have hadd0 : (0#usize + 1#usize : Result Usize) = ok 1#usize := by
    obtain ⟨x, hx, hv⟩ := ok_of_spec_map (UScalar.add_spec (x := 0#usize) (y := 1#usize) (by scalar_tac))
    have : x = 1#usize := by apply UScalar.eq_of_val_eq; scalar_tac
    rwa [this] at hx
  have hne01 : p1 ≠ p0 := by
    intro heq; have hval : p1.val = p0.val := by rw [heq]
    cases is_pae <;> simp at hp0Val hp1Val <;> omega
  simp only [hlt0, ↓reduceIte, him0, hadd0, hp1, hne01, Std.bind_ok, Std.uncurry_apply_pair]
  let c1 := back0 p0
  rw [loop_eq]
  dsimp only
  have hlt1 : (1#usize : Usize) < 4#usize := by decide
  obtain ⟨⟨_, back1⟩, him1, hback1⟩ := ok_of_spec_map (Array.index_mut_usize_spec (back0 p0) 1#usize (by scalar_tac))
  have hadd1 : (1#usize + 1#usize : Result Usize) = ok 2#usize := by
    obtain ⟨x, hx, hv⟩ := ok_of_spec_map (UScalar.add_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
    have : x = 2#usize := by apply UScalar.eq_of_val_eq; scalar_tac
    rwa [this] at hx
  obtain ⟨p2, hp2, hp2lt, hp2ch⟩ := mapping_core_parent_idx_ok p1 is_pae hp1lt
  have hp2Val : p2.val = (if is_pae then 786432 + p1.val / 512 else 786432 + p1.val / 1024) := by
    have hs : mapping_core.parent_idx p1 is_pae ⦃ p =>
        p.val = (if is_pae then 786432 + p1.val / 512 else 786432 + p1.val / 1024) ⦄ := by
      unfold mapping_core.parent_idx mapping_core.PAGE_TABLE_BASE_IDX
      cases is_pae <;> (simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok]; step*)
    obtain ⟨p', hp', hval⟩ := ok_of_spec_map hs
    rw [hp2] at hp'; have hEq := map_ok_inj hp'; subst hEq; exact hval
  simp only [hlt1, ↓reduceIte, him1, hadd1, hp2, Std.bind_ok, Std.uncurry_apply_pair]
  let c2 := back1 p1
  cases is_pae with
  | false =>
    simp at hp0Val hp1Val hp2Val
    have hfix12 : p2 = p1 := by apply UScalar.eq_of_val_eq; omega
    simp only [hfix12, ↓reduceIte, Std.bind_ok]
    refine ⟨c2, 2#usize, rfl, by decide, ?_, by intro j hj h2; have : j < 2 := hj; omega⟩
    intro j hj
    have hrep : (Array.repeat 4#usize 0#usize).val = [0#usize, 0#usize, 0#usize, 0#usize] := rfl
    have hc1v : c1.val = [p0, 0#usize, 0#usize, 0#usize] := by
      have h1 := congrArg Array.val (congrFun hback0.2 p0)
      change c1.val = ((Array.repeat 4#usize 0#usize).set 0#usize p0).val at h1
      rw [h1, Array.set_val_eq, hrep]; rfl
    have hc2v : c2.val = [p0, p1, 0#usize, 0#usize] := by
      have h2 := congrArg Array.val (congrFun hback1.2 p1)
      change c2.val = (c1.set 1#usize p1).val at h2
      rw [h2, Array.set_val_eq, hc1v]; rfl
    have hjv : j = 0 ∨ j = 1 := by have : j < 2 := hj; omega
    rcases hjv with rfl | rfl
    · simp only [hc2v, List.getElem!_eq_getElem?_getD, List.getElem?_cons_zero, Option.getD_some]
      exact ⟨hp0lt, hp0ch⟩
    · simp only [hc2v, List.getElem!_eq_getElem?_getD, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.getD_some]
      exact ⟨hp1lt, hp1ch⟩
  | true =>
    simp at hp0Val hp1Val hp2Val
    have hne12 : p2 ≠ p1 := by
      intro heq; have hval : p2.val = p1.val := congrArg UScalar.val heq; omega
    simp only [hne12, ↓reduceIte, Std.bind_ok]
    rw [loop_eq]
    dsimp only
    have hlt2 : (2#usize : Usize) < 4#usize := by decide
    obtain ⟨⟨_, back2⟩, him2, hback2⟩ := ok_of_spec_map (Array.index_mut_usize_spec (back1 p1) 2#usize (by scalar_tac))
    have hadd2 : (2#usize + 1#usize : Result Usize) = ok 3#usize := by
      obtain ⟨x, hx, hv⟩ := ok_of_spec_map (UScalar.add_spec (x := 2#usize) (y := 1#usize) (by scalar_tac))
      have : x = 3#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      rwa [this] at hx
    obtain ⟨p3, hp3, _, _⟩ := mapping_core_parent_idx_ok p2 true hp2lt
    have hp3Val : p3.val = 786432 + p2.val / 512 := by
      have hs : mapping_core.parent_idx p2 true ⦃ p => p.val = 786432 + p2.val / 512 ⦄ := by
        unfold mapping_core.parent_idx mapping_core.PAGE_TABLE_BASE_IDX
        simp only [↓reduceIte, Std.bind_ok]; step*
      obtain ⟨p', hp', hval⟩ := ok_of_spec_map hs
      rw [hp3] at hp'; have hEq := map_ok_inj hp'; subst hEq; exact hval
    have hfix23 : p3 = p2 := by apply UScalar.eq_of_val_eq; omega
    simp only [hlt2, ↓reduceIte, him2, hadd2, hp3, hfix23, Std.bind_ok, Std.uncurry_apply_pair]
    let c3 := back2 p2
    have hrep : (Array.repeat 4#usize 0#usize).val = [0#usize, 0#usize, 0#usize, 0#usize] := rfl
    have hc1v : c1.val = [p0, 0#usize, 0#usize, 0#usize] := by
      have h1 := congrArg Array.val (congrFun hback0.2 p0)
      change c1.val = ((Array.repeat 4#usize 0#usize).set 0#usize p0).val at h1
      rw [h1, Array.set_val_eq, hrep]; rfl
    have hc2v : c2.val = [p0, p1, 0#usize, 0#usize] := by
      have h2 := congrArg Array.val (congrFun hback1.2 p1)
      change c2.val = (c1.set 1#usize p1).val at h2
      rw [h2, Array.set_val_eq, hc1v]; rfl
    have hc3v : c3.val = [p0, p1, p2, 0#usize] := by
      have h3 := congrArg Array.val (congrFun hback2.2 p2)
      change c3.val = (c2.set 2#usize p2).val at h3
      rw [h3, Array.set_val_eq, hc2v]; rfl
    refine ⟨c3, 3#usize, rfl, by decide, ?_, ?_⟩
    · intro j hj
      have hjv : j = 0 ∨ j = 1 ∨ j = 2 := by have : j < 3 := hj; omega
      rcases hjv with rfl | rfl | rfl
      · simp only [hc3v, List.getElem!_eq_getElem?_getD, List.getElem?_cons_zero, Option.getD_some]
        exact ⟨hp0lt, hp0ch⟩
      · simp only [hc3v, List.getElem!_eq_getElem?_getD, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.getD_some]
        exact ⟨hp1lt, hp1ch⟩
      · simp only [hc3v, List.getElem!_eq_getElem?_getD, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.getD_some]
        exact ⟨hp2lt, hp2ch⟩
    · intro j hj hge2
      have hj2 : j = 2 := by have : j < 3 := hj; omega
      subst hj2
      simp only [hc3v, List.getElem!_eq_getElem?_getD, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.getD_some]
      omega

private theorem mapping_core_pte_page_num_ok (raw : U64) (is_pae : Bool) :
    ∃ p, mapping_core.pte_page_num raw is_pae = ok p := by
  suffices mapping_core.pte_page_num raw is_pae ⦃ _ => True ⦄ by
    obtain ⟨p, hp, _⟩ := ok_of_spec_map this; exact ⟨p, hp⟩
  unfold mapping_core.pte_page_num mapping_core.ADDR_MASK_64 mapping_core.ADDR_MASK_32
  cases is_pae <;> (simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok]; step*)

private theorem mapping_core_decode_pte_raw_ok (raw : U64) (is_pae cow : Bool)
    (zero : arch_abi.page_entry.PhysicalFrame) :
    ∃ r, mapping_core.decode_pte_raw raw is_pae cow zero = ok r := by
  have hflags :
      (∃ v, mapping_core.PRESENT = ok v) ∧ (∃ v, mapping_core.FOREIGN = ok v) ∧
      (∃ v, mapping_core.NO_EXECUTE = ok v) ∧ (∃ v, mapping_core.WRITE_THROUGH = ok v) ∧
      (∃ v, mapping_core.CACHE_DISABLE = ok v) ∧ (∃ v, mapping_core.WRITE_COMBINE = ok v) ∧
      (∃ v, mapping_core.SOFT_RO = ok v) ∧ (∃ v, mapping_core.READ_WRITE = ok v) ∧
      (∃ v, mapping_core.NO_ACCESS = ok v) := by
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · have hs : mapping_core.PRESENT ⦃ _ => True ⦄ := by unfold mapping_core.PRESENT; step*
      obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
    · have hs : mapping_core.FOREIGN ⦃ _ => True ⦄ := by unfold mapping_core.FOREIGN; step*
      obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
    · have hs : mapping_core.NO_EXECUTE ⦃ _ => True ⦄ := by unfold mapping_core.NO_EXECUTE; step*
      obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
    · have hs : mapping_core.WRITE_THROUGH ⦃ _ => True ⦄ := by unfold mapping_core.WRITE_THROUGH; step*
      obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
    · have hs : mapping_core.CACHE_DISABLE ⦃ _ => True ⦄ := by unfold mapping_core.CACHE_DISABLE; step*
      obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
    · have hs : mapping_core.WRITE_COMBINE ⦃ _ => True ⦄ := by unfold mapping_core.WRITE_COMBINE; step*
      obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
    · have hs : mapping_core.SOFT_RO ⦃ _ => True ⦄ := by unfold mapping_core.SOFT_RO; step*
      obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
    · have hs : mapping_core.READ_WRITE ⦃ _ => True ⦄ := by unfold mapping_core.READ_WRITE; step*
      obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
    · have hs : mapping_core.NO_ACCESS ⦃ _ => True ⦄ := by unfold mapping_core.NO_ACCESS; step*
      obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  obtain ⟨⟨v1, hv1⟩, ⟨v2, hv2⟩, ⟨v3, hv3⟩, ⟨v4, hv4⟩, ⟨v5, hv5⟩, ⟨v6, hv6⟩, ⟨v7, hv7⟩, ⟨v8, hv8⟩, ⟨v9, hv9⟩⟩ := hflags
  suffices mapping_core.decode_pte_raw raw is_pae cow zero ⦃ _ => True ⦄ by
    obtain ⟨r, hr, _⟩ := ok_of_spec_map this; exact ⟨r, hr⟩
  unfold mapping_core.decode_pte_raw mapping_core.zero_mapping_with
    arch_abi.page_entry.Attributes.Insts.CoreDefaultDefault.default
    arch_abi.page_entry.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor
    core.result.Result.Insts.CoreOpsTry.branch
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
  obtain ⟨p, hp⟩ := mapping_core_pte_page_num_ok raw is_pae
  have hpf : ∃ rpf, arch_abi.page_entry.PhysicalFrame.new p = ok rpf := by
    by_cases hlt : p.val < 2 ^ 40
    · obtain ⟨pf, hpf⟩ := physicalFrame_new_ok p hlt; exact ⟨.Ok pf, hpf⟩
    · unfold arch_abi.page_entry.PhysicalFrame.new
      have hge : p ≥ 1099511627776#u64 := by scalar_tac
      simp [hge]
  obtain ⟨rpf, hrpf⟩ := hpf
  have hiteOk : ∀ {α : Type} (c : Prop) [Decidable c] (a b : α),
      (if c then ok a else ok b) = ok (if c then a else b) := fun c _ a b => by split <;> rfl
  simp only [hp, hrpf, hv1, hv2, hv3, hv4, hv5, hv6, hv7, hv8, hv9, lift, Std.bind_ok, hiteOk]
  cases rpf with
  | Err err =>
    have hconv : arch_abi.mapping.X86MappingError.Insts.CoreConvertFromEncodingError.from err =
        ok (arch_abi.mapping.X86MappingError.Encoding err) := rfl
    simp only [hconv, Std.bind_ok, bind_tc_ok]
    repeat' (first | (simp only [WP.spec_ok]) | split)
  | Ok _ =>
    simp only [Std.bind_ok, hiteOk]
    simp only [WP.spec_ok]

private theorem mapping_decode_entry64_ok (zero : arch_abi.page_entry.PhysicalFrame)
    (entry : paging.Entry64) (cow : Bool) :
    ∃ r, mapping.decode paging.Entry64.Insts.Arch_x86_corePagingEntry zero entry cow = ok r := by
  unfold mapping.decode
  dsimp only [paging.Entry64.Insts.Arch_x86_corePagingEntry]
  unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
    paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae
  simp only [Std.bind_ok]
  exact mapping_core_decode_pte_raw_ok entry true cow zero

private theorem high_paging_decode_uniform_ok (zero : arch_abi.page_entry.PhysicalFrame)
    (entry : paging.Entry64) :
    ∃ r, high_paging.decode_uniform zero entry = ok r := by
  have hres : ∃ v, high_paging.RESERVED = ok v := by
    have hs : high_paging.RESERVED ⦃ _ => True ⦄ := by unfold high_paging.RESERVED; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have hblk : ∃ v, high_paging.BLOCKED = ok v := by
    have hs : high_paging.BLOCKED ⦃ _ => True ⦄ := by unfold high_paging.BLOCKED; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have hpr : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
  obtain ⟨rv, hrv⟩ := hres
  obtain ⟨bv, hbv⟩ := hblk
  unfold high_paging.decode_uniform paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
    core.result.Result.Insts.CoreOpsTry.branch
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
  simp only [hrv, hbv, hpr, lift, Std.bind_ok]
  by_cases hz : entry = 0#u64
  · simp only [hz, ↓reduceIte]; exact ⟨_, rfl⟩
  · simp only [hz, ↓reduceIte]
    by_cases hr0 : (entry &&& rv) = 0#u64
    · simp only [hr0, ↓reduceIte]; exact ⟨_, rfl⟩
    · simp only [hr0, ↓reduceIte]
      obtain ⟨r, hr⟩ := mapping_decode_entry64_ok zero (((entry &&& ~~~rv) &&& ~~~bv) ||| 1#u64) false
      rw [hr, Std.bind_ok]
      cases r with
      | Err err =>
        simp only [core.convert.FromSame.from, Std.bind_ok, bind_tc_ok]; exact ⟨_, rfl⟩
      | Ok val =>
        simp only [Std.bind_ok, bind_tc_ok]
        by_cases hbn : (entry &&& bv) != 0#u64
        · simp only [hbn, ↓reduceIte]; cases val <;> exact ⟨_, rfl⟩
        · simp only [hbn]; exact ⟨_, rfl⟩

private theorem memory_physical_page_limit_for_ok (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) (cpu : paging.CpuPaging) :
    ∃ lim, memory.physical_page_limit_for M.hwInst.PageHardwareInst h cpu = ok lim := by
  unfold memory.physical_page_limit_for
    paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
    paging.CoreCpuMode.read_discriminant
  cases cpu.mode with
  | Legacy =>
    simp only [Std.bind_ok]
    suffices ((do let i ← 1#u64 <<< 32#i32; let i1 ← lift (UScalar.cast .U64 arch_abi.PAGE_SIZE); i / i1) : Result U64) ⦃ _ => True ⦄ by
      obtain ⟨lim, hlim, _⟩ := ok_of_spec_map this; exact ⟨lim, hlim⟩
    unfold arch_abi.PAGE_SIZE; step*
  | Pae | Compat =>
    obtain ⟨bits, hbits⟩ := hw.bits pre
    obtain ⟨hbLo, hbHi, _⟩ := hw.validPdpt pre hbits
    simp only [isize_1_ne_0, isize_2_ne_0, decide_false, Bool.false_eq_true, ↓reduceIte, Std.bind_ok, hbits]
    have hsh : (1#u64 <<< bits) ⦃ _ => True ⦄ := by step*
    obtain ⟨i1, hi1, _⟩ := ok_of_spec_map hsh
    have hdiv : (do let i2 ← lift (UScalar.cast .U64 arch_abi.PAGE_SIZE); i1 / i2) ⦃ _ => True ⦄ := by
      unfold arch_abi.PAGE_SIZE; step*
    obtain ⟨lim, hlim, _⟩ := ok_of_spec_map hdiv
    exact ⟨lim, by rw [hi1, Std.bind_ok]; exact hlim⟩

private theorem mapping_core_encode_pte_raw_ok (page : arch_abi.mapping.UserPage)
    (entry : arch_abi.page_entry.X86PageEntry) (is_pae nx : Bool) (lim : U64) :
    ∃ r, mapping_core.encode_pte_raw page entry is_pae nx lim = ok r := by
  have h1 : ∃ v, mapping_core.SOFT_RO = ok v := by
    have hs : mapping_core.SOFT_RO ⦃ _ => True ⦄ := by unfold mapping_core.SOFT_RO; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have h2 : ∃ v, mapping_core.CACHE_DISABLE = ok v := by
    have hs : mapping_core.CACHE_DISABLE ⦃ _ => True ⦄ := by unfold mapping_core.CACHE_DISABLE; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have h3 : ∃ v, mapping_core.PRESENT = ok v := by
    have hs : mapping_core.PRESENT ⦃ _ => True ⦄ := by unfold mapping_core.PRESENT; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have h4 : ∃ v, mapping_core.USER = ok v := by
    have hs : mapping_core.USER ⦃ _ => True ⦄ := by unfold mapping_core.USER; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have h5 : ∃ v, mapping_core.NO_EXECUTE = ok v := by
    have hs : mapping_core.NO_EXECUTE ⦃ _ => True ⦄ := by unfold mapping_core.NO_EXECUTE; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have h6 : ∃ v, mapping_core.FOREIGN = ok v := by
    have hs : mapping_core.FOREIGN ⦃ _ => True ⦄ := by unfold mapping_core.FOREIGN; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have h7 : ∃ v, mapping_core.WRITE_THROUGH = ok v := by
    have hs : mapping_core.WRITE_THROUGH ⦃ _ => True ⦄ := by unfold mapping_core.WRITE_THROUGH; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have h8 : ∃ v, mapping_core.WRITE_COMBINE = ok v := by
    have hs : mapping_core.WRITE_COMBINE ⦃ _ => True ⦄ := by unfold mapping_core.WRITE_COMBINE; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have h9 : ∃ v, mapping_core.READ_WRITE = ok v := by
    have hs : mapping_core.READ_WRITE ⦃ _ => True ⦄ := by unfold mapping_core.READ_WRITE; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have h10 : ∃ v, mapping_core.NO_ACCESS = ok v := by
    have hs : mapping_core.NO_ACCESS ⦃ _ => True ⦄ := by unfold mapping_core.NO_ACCESS; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have ham64 : ∃ v, (mapping_core.ADDR_MASK_64 >>> 12#i32 : Result U64) = ok v := by
    have hs : (mapping_core.ADDR_MASK_64 >>> 12#i32) ⦃ _ => True ⦄ := by unfold mapping_core.ADDR_MASK_64; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  have ham32 : ∃ v, (mapping_core.ADDR_MASK_32 >>> 12#i32 : Result U64) = ok v := by
    have hs : (mapping_core.ADDR_MASK_32 >>> 12#i32) ⦃ _ => True ⦄ := by unfold mapping_core.ADDR_MASK_32; step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  obtain ⟨v1, hv1⟩ := h1; obtain ⟨v2, hv2⟩ := h2; obtain ⟨v3, hv3⟩ := h3
  obtain ⟨v4, hv4⟩ := h4; obtain ⟨v5, hv5⟩ := h5; obtain ⟨v6, hv6⟩ := h6
  obtain ⟨v7, hv7⟩ := h7; obtain ⟨v8, hv8⟩ := h8; obtain ⟨v9, hv9⟩ := h9
  obtain ⟨v10, hv10⟩ := h10
  obtain ⟨m64, hm64⟩ := ham64; obtain ⟨m32, hm32⟩ := ham32
  have hcont : ∀ (a b : arch_abi.page_entry.Attributes), ∃ res, arch_abi.page_entry.Attributes.contains a b = ok res := by
    intro a b; unfold arch_abi.page_entry.Attributes.contains; simp only [lift, Std.bind_ok]; exact ⟨_, rfl⟩
  have h32 : ∃ v, (1#u64 <<< 32#i32 : Result U64) = ok v := by
    have hs : (1#u64 <<< 32#i32) ⦃ _ => True ⦄ := by step*
    obtain ⟨v, hv, _⟩ := ok_of_spec_map hs; exact ⟨v, hv⟩
  obtain ⟨v32, hv32⟩ := h32
  suffices mapping_core.encode_pte_raw page entry is_pae nx lim ⦃ _ => True ⦄ by
    obtain ⟨r, hr, _⟩ := ok_of_spec_map this; exact ⟨r, hr⟩
  unfold mapping_core.encode_pte_raw
  cases entry with
  | Absent | Intercepted =>
    cases is_pae <;>
    · simp only [↓reduceIte, Bool.false_eq_true, hv1, hv2, hv32, arch_abi.mapping.UserPage.address, Std.bind_ok]
      repeat' (first | (simp only [WP.spec_ok]) | split)
  | NoAccess m | ReadOnly m | Writable m | CopyOnWrite m =>
    obtain ⟨pf, fnum, hpf, hfnum, _⟩ := valid_backing_frame_lt (m := m)
    have hsh : ∃ s, (fnum <<< 12#i32) = ok s := by
      have hs : (fnum <<< 12#i32) ⦃ _ => True ⦄ := by step*
      obtain ⟨s, hs, _⟩ := ok_of_spec_map hs; exact ⟨s, hs⟩
    obtain ⟨s, hs⟩ := hsh
    obtain ⟨c1, hc1⟩ := hcont m.attributes arch_abi.page_entry.Attributes.EXECUTABLE
    obtain ⟨c2, hc2⟩ := hcont m.attributes arch_abi.page_entry.Attributes.WRITE_THROUGH
    obtain ⟨c3, hc3⟩ := hcont m.attributes arch_abi.page_entry.Attributes.CACHE_DISABLE
    obtain ⟨c4, hc4⟩ := hcont m.attributes arch_abi.page_entry.Attributes.PAT
    have hiteOk : ∀ {α : Type} (c : Prop) [Decidable c] (a b : α),
        (if c then ok a else ok b) = ok (if c then a else b) := fun c _ a b => by split <;> rfl
    have hbkOk : ∀ (bk : arch_abi.page_entry.X86Backing) (a b : U64),
        (match bk with | .Owned _ => ok a | .Borrowed _ => ok b) =
        ok (match bk with | .Owned _ => a | .Borrowed _ => b) := fun bk _ _ => by cases bk <;> rfl
    cases is_pae <;>
    · simp only [↓reduceIte, Bool.false_eq_true, hpf, hfnum, hm64, hm32, hs, hv32,
        arch_abi.mapping.UserPage.address,
        hv1, hv2, hv3, hv4, hv5, hv6, hv7, hv8, hv9, hv10, hc1, hc2, hc3, hc4,
        lift, Std.bind_ok, hiteOk]
      repeat' (first | (simp only [Std.bind_ok, WP.spec_ok]) | split)

theorem mapping_encode_ok (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) (cpu : paging.CpuPaging)
    (page : arch_abi.mapping.UserPage) (entry : arch_abi.page_entry.X86PageEntry) :
    ∃ r, mapping.encode M.hwInst.PageHardwareInst M.eInst h cpu page entry = ok r := by
  unfold mapping.encode paging.CpuPaging.is_pae paging.CpuPaging.impl.nx_enabled
    core.cmp.PartialEq.ne.trait_default core.cmp.PartialEq.ne.default
    core.result.Result.Insts.CoreOpsTry.branch
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
  dsimp only [paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode]
  unfold paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq paging.CoreCpuMode.read_discriminant
  obtain ⟨lim, hlim⟩ := memory_physical_page_limit_for_ok hw pre cpu
  simp only [hlim, Std.bind_ok]
  cases cpu.mode <;>
  · simp only [isize_1_ne_0, isize_2_ne_0, decide_true, decide_false,
      Std.bind_ok, bind_tc_ok]
    obtain ⟨r, hr⟩ := mapping_core_encode_pte_raw_ok page entry _ cpu.nx_enabled lim
    rw [hr, Std.bind_ok]
    cases r with
    | Err err => simp only [core.convert.FromSame.from, Std.bind_ok]; exact ⟨_, rfl⟩
    | Ok val =>
      obtain ⟨d, hd⟩ := hw.entryDefault
      obtain ⟨e1, he1⟩ := hw.entrySetRaw d val
      simp only [hd, he1, Std.bind_ok]
      exact ⟨_, rfl⟩

/-! ### 2. Read & temp-window helpers -/

theorem live_temp_swap_in_ok (hw : HwSpec M kf vb kcs uis pae)
    (page : U64) (pre : Snapshot s h st e) :
    ∃ saved h' e',
      live_paging.temp_swap_in M.hwInst.PageHardwareInst M.eInst h (Array.to_slice e) page =
        ok (saved, h', Array.to_slice e') ∧
      Logs s h st e h' st e' := by
  unfold live_paging.temp_swap_in
  obtain ⟨tva, htva, hlo, hlt, _⟩ := hw.tempAddress pre
  have hdiv : tva / arch_abi.PAGE_SIZE ⦃ vpage => vpage.val = tva.val / 4096 ⦄ := by
    unfold arch_abi.PAGE_SIZE; step*
  obtain ⟨vpage, hvpage, hvpageVal⟩ := ok_of_spec_map hdiv
  obtain ⟨pae, hpae, _⟩ := hw.entryPae
  have hraw : ∃ raw, (if pae then do
      let e0 ← paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry page true false
      paging.Entry64.Insts.Arch_x86_corePagingEntry.raw e0
    else do
      let e0 ← paging.Entry.new.default paging.Entry32.Insts.Arch_x86_corePagingEntry page true false
      paging.Entry32.Insts.Arch_x86_corePagingEntry.raw e0) = ok raw := by
    cases pae
    · simpa using entry32_new_raw_map page
    · simpa using entry64_new_raw_map page
  obtain ⟨raw, hraw⟩ := hraw
  have hkfirst : paging.KERNEL_LEAF_FIRST = ok 788992#usize := by
    unfold paging.KERNEL_LEAF_FIRST arch_abi.LOW_MEM_BASE arch_abi.PAGE_SIZE
    have hs : (3231711232#usize / 4096#usize) ⦃ r => r = 788992#usize ⦄ := by step*
    obtain ⟨r, hr, rfl⟩ := ok_of_spec_map hs; exact hr
  have hvpageGe : 788992 ≤ vpage.val := by
    unfold arch_abi.LOW_MEM_BASE at hlo; scalar_tac
  have hvlt : vpage < paging.NUM_ENTRIES := by unfold paging.NUM_ENTRIES; scalar_tac
  have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
  obtain ⟨ent, hent⟩ := hw.entryFromRaw (raw &&& 18446744073709551611#u64)
  have hkl : live_paging.kernel_leaf M.eInst vpage raw = ok { index := vpage, entry := ent } := by
    unfold live_paging.kernel_leaf paging.kernel_leaf paging.is_kernel_leaf
    simp [hkfirst, hvpageGe, hvlt, hu, lift, Std.core.option.Option.expect, ofOption]
    change (do let x ← M.eInst.from_raw (raw &&& 18446744073709551611#u64)
               ok ({ index := vpage, entry := x } : paging.KernelWrite M.E)) = _
    rw [hent]; simp
  obtain ⟨oldT, h1, e1, hwr, m1⟩ := write_entry_arr_ok hw vpage ent pre (by omega)
  obtain ⟨oldPage, holdPage, _⟩ := hw.entryPage oldT
  have hmul : vpage * arch_abi.PAGE_SIZE ⦃ va => True ⦄ := by
    unfold arch_abi.PAGE_SIZE; have := usize_max_ge_4g_map; step*
  obtain ⟨va, hva, _⟩ := ok_of_spec_map hmul
  obtain ⟨h2, hinv, m2⟩ := hw.invlpg va m1.post
  refine ⟨oldPage, h2, e1, ?_, m1.thenDo m2⟩
  simp only [htva, hvpage, hpae, hraw, hkl, live_paging.write_kernel,
    paging.KernelWrite.impl.index, paging.KernelWrite.impl.entry,
    hwr, holdPage, hva, hinv, Std.bind_ok, Std.uncurry_apply_pair]

private theorem read_slot_in_ok (hw : HwSpec M kf vb kcs uis pae)
    (page : U64) (index : Usize) (pre : Snapshot s h st e) :
    ∃ ent h' e',
      live_paging.read_slot_in M.hwInst.PageHardwareInst M.eInst h (Array.to_slice e) page index =
        ok (ent, h', Array.to_slice e') ∧
      Logs s h st e h' st e' := by
  unfold live_paging.read_slot_in
  obtain ⟨saved, h1, e1, hsw1, m1⟩ := live_temp_swap_in_ok hw page pre
  obtain ⟨ent, hent⟩ := hw.readSlot index m1.post
  obtain ⟨_, h2, e2, hsw2, m2⟩ := live_temp_swap_in_ok hw saved m1.post
  refine ⟨ent, h2, e2, ?_, m1.thenDo m2⟩
  simp only [hsw1, hent, hsw2, Std.bind_ok, Std.uncurry_apply_pair]

private theorem high_paging_read_run_loop_ok (hw : HwSpec M kf vb kcs uis pae)
    (zero : arch_abi.page_entry.PhysicalFrame)
    (maximum : Usize) (address : U64) :
    ∀ (lvl : Nat) {h : M.H} {e : Tables M} (entry : paging.Entry64) (icow : Bool) (level : U32),
      level.val = lvl → lvl ≤ 3 → Snapshot s h st e →
      ∃ r h' e',
        high_paging.read_run_loop M.hwInst.PageHardwareInst M.eInst h (Array.to_slice e)
          zero maximum address entry icow level = ok (r, h', Array.to_slice e') ∧
        Logs s h st e h' st e' := by
  intro lvl
  induction lvl with
  | zero =>
    intro h e entry icow level hlvl _ pre
    rw [high_paging.read_run_loop, loop_eq]
    unfold high_paging.read_run_loop.body
      core.result.Result.Insts.CoreOpsTry.branch
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
    have hpres : ∃ b, paging.Entry.present.default paging.Entry64.Insts.Arch_x86_corePagingEntry entry = ok b := by
      suffices paging.Entry.present.default paging.Entry64.Insts.Arch_x86_corePagingEntry entry ⦃ _ => True ⦄ by
        obtain ⟨b, hb, _⟩ := ok_of_spec_map this; exact ⟨b, hb⟩
      unfold paging.Entry.present.default
      dsimp only [paging.Entry64.Insts.Arch_x86_corePagingEntry]
      unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.raw paging.flags.PRESENT
      step*
    obtain ⟨b, hb⟩ := hpres
    have hlv0 : level = 0#u32 := by scalar_tac
    simp only [hb, lift, Std.bind_ok, bind_tc_ok]
    cases b with
    | true =>
      simp only [hlv0, ↓reduceIte]
      obtain ⟨r, hr⟩ := mapping_decode_entry64_ok zero entry icow
      rw [hr, Std.bind_ok]
      cases r with
      | Ok val => simp only [Std.bind_ok]; exact ⟨_, h, e, rfl, pre.stay⟩
      | Err err => simp only [core.convert.FromSame.from, Std.bind_ok]; exact ⟨_, h, e, rfl, pre.stay⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      subst hlv0
      have hmul : (9#u32 * 0#u32 : Result U32) = ok 0#u32 := by
        obtain ⟨x, hx, hv⟩ := ok_of_spec_map (UScalar.mul_spec (x := 9#u32) (y := 0#u32) (by scalar_tac))
        have : x = 0#u32 := by apply UScalar.eq_of_val_eq; scalar_tac
        rwa [this] at hx
      have hadd : (12#u32 + 0#u32 : Result U32) = ok 12#u32 := by
        obtain ⟨x, hx, hv⟩ := ok_of_spec_map (UScalar.add_spec (x := 12#u32) (y := 0#u32) (by scalar_tac))
        have : x = 12#u32 := by apply UScalar.eq_of_val_eq; scalar_tac
        rwa [this] at hx
      have hsh : ∃ span, (1#u64 <<< 12#u32) = ok span ∧ span.val = 4096 := by
        have hs : (1#u64 <<< 12#u32) ⦃ s => s.val = 4096 ⦄ := by step*
        exact ok_of_spec_map hs
      obtain ⟨span, hspan, hspanVal⟩ := hsh
      obtain ⟨i2, hi2, hi2Val⟩ := ok_of_spec_map (UScalar.sub_spec (x := span) (y := 1#u64) (by scalar_tac))
      have hle : (address &&& i2).val ≤ i2.val := by
        show (address &&& i2).bv.toNat ≤ i2.bv.toNat
        rw [UScalar.bv_and, BitVec.toNat_and]; exact Nat.and_le_right
      obtain ⟨i4, hi4, _⟩ := ok_of_spec_map (UScalar.sub_spec (x := span) (y := address &&& i2) (by scalar_tac))
      obtain ⟨i5, hi5, _⟩ := UScalar.div_spec (x := i4) (y := 4096#u64) (by scalar_tac)
      obtain ⟨r, hr⟩ := high_paging_decode_uniform_ok zero entry
      simp only [hmul, hadd, hspan, hi2, hi4, hi5, hr, Std.bind_ok]
      cases r with
      | Err err => simp only [core.convert.FromSame.from, Std.bind_ok]; exact ⟨_, h, e, rfl, pre.stay⟩
      | Ok val =>
        cases icow with
        | false => simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]; exact ⟨_, h, e, rfl, pre.stay⟩
        | true =>
          simp only [↓reduceIte, Std.bind_ok]
          cases val with
          | Writable m =>
            cases hbck : m.backing <;> (simp only [hbck, ↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair]; exact ⟨_, h, e, rfl, pre.stay⟩)
          | _ => simp only [Std.bind_ok]; exact ⟨_, h, e, rfl, pre.stay⟩
  | succ k ih =>
    intro h e entry icow level hlvl hle3 pre
    have hpres : ∃ b, paging.Entry.present.default paging.Entry64.Insts.Arch_x86_corePagingEntry entry = ok b := by
      suffices paging.Entry.present.default paging.Entry64.Insts.Arch_x86_corePagingEntry entry ⦃ _ => True ⦄ by
        obtain ⟨b, hb, _⟩ := ok_of_spec_map this; exact ⟨b, hb⟩
      unfold paging.Entry.present.default
      dsimp only [paging.Entry64.Insts.Arch_x86_corePagingEntry]
      unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.raw paging.flags.PRESENT
      step*
    obtain ⟨b, hb⟩ := hpres
    have hne0 : ¬ level = 0#u32 := by scalar_tac
    cases b with
    | true =>
      have hhw : ∃ b1, paging.Entry.hw_writable.default
          paging.Entry64.Insts.Arch_x86_corePagingEntry entry = ok b1 := by
        suffices paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry entry ⦃ _ => True ⦄ by
          obtain ⟨b1, hb1, _⟩ := ok_of_spec_map this; exact ⟨b1, hb1⟩
        unfold paging.Entry.hw_writable.default
        dsimp only [paging.Entry64.Insts.Arch_x86_corePagingEntry]
        unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.raw paging.flags.READ_WRITE
        step*
      obtain ⟨b1, hb1⟩ := hhw
      obtain ⟨i, hi, hiVal⟩ := ok_of_spec_map (UScalar.sub_spec (x := level) (y := 1#u32) (by scalar_tac))
      obtain ⟨i1, hi1, hi1Val⟩ := ok_of_spec_map (UScalar.mul_spec (x := 9#u32) (y := i) (by scalar_tac))
      obtain ⟨i2, hi2, hi2Val⟩ := ok_of_spec_map (UScalar.add_spec (x := 12#u32) (y := i1) (by scalar_tac))
      have hsh : ∃ i3, (address >>> i2) = ok i3 := by
        have hs : (address >>> i2) ⦃ _ => True ⦄ := by step*
        obtain ⟨i3, hi3, _⟩ := ok_of_spec_map hs; exact ⟨i3, hi3⟩
      obtain ⟨i3, hi3⟩ := hsh
      let index : Usize := UScalar.cast .Usize (i3 &&& 511#u64)
      have hpg : ∃ i5, paging.Entry.page.default
          paging.Entry64.Insts.Arch_x86_corePagingEntry entry = ok i5 := by
        suffices paging.Entry.page.default paging.Entry64.Insts.Arch_x86_corePagingEntry entry ⦃ _ => True ⦄ by
          obtain ⟨i5, hi5, _⟩ := ok_of_spec_map this; exact ⟨i5, hi5⟩
        unfold paging.Entry.page.default
        dsimp only [paging.Entry64.Insts.Arch_x86_corePagingEntry]
        unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
          paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae
          paging.ADDR_MASK_64 paging.ADDR_MASK_32
        simp only [↓reduceIte, Std.bind_ok]; step*
      obtain ⟨i5, hi5⟩ := hpg
      obtain ⟨entry1, h1, e1, hread, m1⟩ := read_slot_in_ok hw i5 index pre
      have hbody : high_paging.read_run_loop.body M.hwInst.PageHardwareInst M.eInst zero maximum address
          h (Array.to_slice e) entry icow level =
          ok (ControlFlow.cont (h1, Array.to_slice e1, entry1, icow || !b1, i)) := by
        unfold high_paging.read_run_loop.body
        simp only [hb, ↓reduceIte, hne0, hb1, hi, hi1, hi2, hi3, lift, hi5, hread,
          Std.bind_ok, Std.uncurry_apply_pair, index]
        cases b1 <;> rfl
      obtain ⟨r, h2, e2, hrec, m2⟩ := ih entry1 (icow || !b1) i (by scalar_tac) (by scalar_tac) m1.post
      refine ⟨r, h2, e2, ?_, m1.thenLogs m2⟩
      rw [high_paging.read_run_loop, loop_eq]
      dsimp only
      rw [hbody, Std.bind_ok]
      unfold high_paging.read_run_loop at hrec
      exact hrec
    | false =>
      rw [high_paging.read_run_loop, loop_eq]
      unfold high_paging.read_run_loop.body
        core.result.Result.Insts.CoreOpsTry.branch
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
      simp only [hb, Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok, bind_tc_ok]
      obtain ⟨i, hi, hiVal⟩ := ok_of_spec_map (UScalar.mul_spec (x := 9#u32) (y := level) (by scalar_tac))
      obtain ⟨i1, hi1, hi1Val⟩ := ok_of_spec_map (UScalar.add_spec (x := 12#u32) (y := i) (by scalar_tac))
      have hspanE : ∃ span, (1#u64 <<< i1) = ok span ∧ 1 ≤ span.val := by
        have hcases : i1 = 21#u32 ∨ i1 = 30#u32 ∨ i1 = 39#u32 := by
          have : level.val = 1 ∨ level.val = 2 ∨ level.val = 3 := by omega
          rcases this with h1 | h2 | h3
          · left; apply UScalar.eq_of_val_eq; scalar_tac
          · right; left; apply UScalar.eq_of_val_eq; scalar_tac
          · right; right; apply UScalar.eq_of_val_eq; scalar_tac
        rcases hcases with rfl | rfl | rfl
        · have hs : (1#u64 <<< 21#u32) ⦃ s => 1 ≤ s.val ⦄ := by step*
          exact ok_of_spec_map hs
        · have hs : (1#u64 <<< 30#u32) ⦃ s => 1 ≤ s.val ⦄ := by step*
          exact ok_of_spec_map hs
        · have hs : (1#u64 <<< 39#u32) ⦃ s => 1 ≤ s.val ⦄ := by step*
          exact ok_of_spec_map hs
      obtain ⟨span, hspan, hspanGe1⟩ := hspanE
      obtain ⟨i2, hi2, hi2Val⟩ := ok_of_spec_map (UScalar.sub_spec (x := span) (y := 1#u64) (by scalar_tac))
      have hle : (address &&& i2).val ≤ i2.val := by
        show (address &&& i2).bv.toNat ≤ i2.bv.toNat
        rw [UScalar.bv_and, BitVec.toNat_and]; exact Nat.and_le_right
      obtain ⟨i4, hi4, _⟩ := ok_of_spec_map (UScalar.sub_spec (x := span) (y := address &&& i2) (by scalar_tac))
      obtain ⟨i5, hi5, _⟩ := UScalar.div_spec (x := i4) (y := 4096#u64) (by scalar_tac)
      obtain ⟨r, hr⟩ := high_paging_decode_uniform_ok zero entry
      simp only [hi, hi1, hspan, hi2, hi4, hi5, hr, Std.bind_ok]
      cases r with
      | Err err => simp only [core.convert.FromSame.from, Std.bind_ok]; exact ⟨_, h, e, rfl, pre.stay⟩
      | Ok val =>
        cases icow with
        | false => simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]; exact ⟨_, h, e, rfl, pre.stay⟩
        | true =>
          simp only [↓reduceIte, Std.bind_ok]
          cases val with
          | Writable m =>
            cases hbck : m.backing <;> (simp only [hbck, ↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair]; exact ⟨_, h, e, rfl, pre.stay⟩)
          | _ => simp only [Std.bind_ok]; exact ⟨_, h, e, rfl, pre.stay⟩

theorem high_paging_read_run_ok (hw : HwSpec M kf vb kcs uis pae)
    (zero : arch_abi.page_entry.PhysicalFrame)
    (page : arch_abi.mapping.UserPage) (maximum : Usize) (pre : Snapshot s h st e) :
    ∃ r h' e',
      high_paging.read_run M.hwInst.PageHardwareInst M.eInst h st.paging (Array.to_slice e)
        zero page maximum = ok (r, h', Array.to_slice e') ∧
      Logs s h st e h' st e' := by
  unfold high_paging.read_run high_paging.supported arch_abi.mapping.UserPage.address
    paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq paging.CoreCpuMode.read_discriminant
  obtain ⟨g, hg⟩ := hw.lock pre
  simp only [hg, Std.bind_ok]
  cases st.paging.mode with
  | Legacy | Pae =>
    simp only [isize_0_ne_2, isize_1_ne_2, decide_false, Bool.false_eq_true, ↓reduceIte]
    exact ⟨_, h, e, rfl, pre.stay⟩
  | Compat =>
    simp only [decide_true, ↓reduceIte]
    have hsh : ∃ i, (page >>> 39#i32) = ok i := by
      have hs : (page >>> 39#i32) ⦃ _ => True ⦄ := by step*
      obtain ⟨i, hi, _⟩ := ok_of_spec_map hs; exact ⟨i, hi⟩
    obtain ⟨i, hi⟩ := hsh
    obtain ⟨ent, hent⟩ := hw.root (UScalar.cast .Usize i) pre
    obtain ⟨r, h', e', hloop, hm⟩ :=
      high_paging_read_run_loop_ok hw zero maximum page 3 ent false 3#u32 rfl (by omega) pre
    refine ⟨r, h', e', ?_, hm⟩
    simp only [hi, lift, hent, Std.bind_ok]
    exact hloop

private theorem read_low_page_core_loop_ok (hw : HwSpec M kf vb kcs uis pae)
    (is_pae : Bool) (zero : arch_abi.page_entry.PhysicalFrame)
    (idx : Usize) (chain : Array Usize 4#usize)
    (hidx : idx.val < 1048576) :
    ∀ (n : Nat) (cow : Bool) (i : Usize),
      i.val = n → n ≤ 4 →
      (∀ j < n, (chain.val[j]!).val < 1048576) →
      ∃ r, mapping_core.read_low_page_core_loop (mapping_core.Entry.Blanket M.eInst)
        (Array.to_slice e) is_pae zero idx chain cow i = ok r := by
  intro n
  induction n with
  | zero =>
    intro cow i hi _ _
    rw [mapping_core.read_low_page_core_loop, loop_eq]
    unfold mapping_core.read_low_page_core_loop.body
    have hnot : ¬ i > 0#usize := by scalar_tac
    obtain ⟨t, ht, _⟩ := ok_of_spec_map (Slice.index_usize_spec (Array.to_slice e) idx (by simp [Array.to_slice]; omega))
    obtain ⟨leaf, hleaf⟩ := hw.entryLoad t
    have hload : mapping_core.Entry.Blanket.load M.eInst t = ok leaf := hleaf
    obtain ⟨r, hr⟩ := mapping_core_decode_pte_raw_ok leaf is_pae cow zero
    simp only [hnot, ↓reduceIte, ht, hload, hr, Std.bind_ok]
    exact ⟨r, rfl⟩
  | succ k ih =>
    intro cow i hi hle hch
    have hgt : i > 0#usize := by scalar_tac
    obtain ⟨i1, hi1, hi1Val⟩ := ok_of_spec_map (UScalar.sub_spec (x := i) (y := 1#usize) (by scalar_tac))
    obtain ⟨i2, hi2, hi2Eq⟩ := ok_of_spec_map (Array.index_usize_spec chain i1 (by scalar_tac))
    have hi2Lt : i2.val < 1048576 := by
      have hk : i1.val < k + 1 := by scalar_tac
      have hget := hch i1.val hk
      have hlen : i1.val < chain.val.length := by have := chain.property; scalar_tac
      have hEq : chain.val[i1.val]! = i2 := by
        simp [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hlen, hi2Eq]
      rw [← hEq]; exact hget
    obtain ⟨t, ht, _⟩ := ok_of_spec_map (Slice.index_usize_spec (Array.to_slice e) i2 (by simp [Array.to_slice]; omega))
    obtain ⟨p, hp⟩ := hw.entryLoad t
    have hload : mapping_core.Entry.Blanket.load M.eInst t = ok p := hp
    have hpres : mapping_core.PRESENT = ok 1#u64 := by unfold mapping_core.PRESENT; rfl
    have hrw : mapping_core.READ_WRITE = ok 2#u64 := by unfold mapping_core.READ_WRITE; rfl
    by_cases hnp : (p &&& 1#u64) = 0#u64
    · rw [mapping_core.read_low_page_core_loop, loop_eq]
      unfold mapping_core.read_low_page_core_loop.body
      simp only [hgt, ↓reduceIte, hi1, hi2, ht, hload, hpres, lift, hnp,
        mapping_core.zero_mapping_with, Std.bind_ok]
      exact ⟨_, rfl⟩
    · by_cases hro : (p &&& 2#u64) = 0#u64
      · have hbody : mapping_core.read_low_page_core_loop.body (mapping_core.Entry.Blanket M.eInst)
            (Array.to_slice e) is_pae zero idx chain cow i = ok (ControlFlow.cont (true, i1)) := by
          unfold mapping_core.read_low_page_core_loop.body
          simp only [hgt, ↓reduceIte, hi1, hi2, ht, hload, hpres, lift, hnp, hrw, hro, Std.bind_ok]
        obtain ⟨r, hr⟩ := ih true i1 (by scalar_tac) (by omega) (fun j hj => hch j (by omega))
        refine ⟨r, ?_⟩
        rw [mapping_core.read_low_page_core_loop, loop_eq]; dsimp only
        rw [hbody, Std.bind_ok]
        unfold mapping_core.read_low_page_core_loop at hr; exact hr
      · have hbody : mapping_core.read_low_page_core_loop.body (mapping_core.Entry.Blanket M.eInst)
            (Array.to_slice e) is_pae zero idx chain cow i = ok (ControlFlow.cont (cow, i1)) := by
          unfold mapping_core.read_low_page_core_loop.body
          simp only [hgt, ↓reduceIte, hi1, hi2, ht, hload, hpres, lift, hnp, hrw, hro, Std.bind_ok]
        obtain ⟨r, hr⟩ := ih cow i1 (by scalar_tac) (by omega) (fun j hj => hch j (by omega))
        refine ⟨r, ?_⟩
        rw [mapping_core.read_low_page_core_loop, loop_eq]; dsimp only
        rw [hbody, Std.bind_ok]
        unfold mapping_core.read_low_page_core_loop at hr; exact hr

theorem read_low_page_core_ok (hw : HwSpec M kf vb kcs uis pae)
    (zero : arch_abi.page_entry.PhysicalFrame)
    (page : arch_abi.mapping.UserPage) (hlow : page.val < 3221225472) :
    ∃ r, mapping_core.read_low_page_core (mapping_core.Entry.Blanket M.eInst)
      arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
      (mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket M.eInst M.hwInst.PageHardwareInst)
      (Array.to_slice e) h { cpu := st.paging, zero } page = ok r := by
  unfold mapping_core.read_low_page_core arch_abi.mapping.UserPage.address
  obtain ⟨pae, hpae, _⟩ := hw.entryPae
  have hpaeB : mapping_core.Entry.Blanket.is_pae M.eInst = ok pae := hpae
  have hzf : mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.zero_frame
      M.eInst M.hwInst.PageHardwareInst h { cpu := st.paging, zero } = ok zero := rfl
  obtain ⟨i1, hi1, hi1Val⟩ := UScalar.div_spec (x := page) (y := 4096#u64) (by scalar_tac)
  have hidxLt : (UScalar.cast .Usize i1).val < 1048576 := by
    rw [UScalar.cast_val_eq]
    have hi1Lt : i1.val < 786432 := by scalar_tac
    rcases System.Platform.numBits_eq with hb | hb <;>
      simp only [UScalarTy.numBits, hb] <;> omega
  obtain ⟨chain, count, hcol, hcle, hch, _⟩ :=
    mapping_core_collect_parents_low_rec (UScalar.cast .Usize i1) pae (by
      rw [UScalar.cast_val_eq]
      have hi1Lt : i1.val < 786432 := by scalar_tac
      rcases System.Platform.numBits_eq with hb | hb <;>
        simp only [UScalarTy.numBits, hb] <;> omega)
  obtain ⟨r, hr⟩ := read_low_page_core_loop_ok (e := e) hw pae zero (UScalar.cast .Usize i1) chain hidxLt
    count.val false count rfl hcle (fun j hj => (hch j hj).1)
  refine ⟨r, ?_⟩
  simp only [hpaeB, hzf, hi1, lift, hcol, Std.bind_ok]
  exact hr

theorem mapping_read_run_one_ok (hw : HwSpec M kf vb kcs uis pae)
    (page : arch_abi.mapping.UserPage) (hlow : page.val < 3221225472)
    (pre : Snapshot s h st e) :
    ∃ r h' e',
      mapping.read_run M.hwInst.PageHardwareInst M.eInst h st e page 1#usize =
        ok (r, h', st, e') ∧
      Moves s h st e h' st e' := by
  unfold mapping.read_run
  obtain ⟨zero, hzero⟩ := mapping_zero_frame_ok hw pre
  unfold mapping_core.read_run_core arch_abi.mapping.UserPage.address
  have hhs : mapping_core.HIGH_START = ok 549755813888#u64 := by unfold mapping_core.HIGH_START; rfl
  have hnotHi : ¬ page ≥ 549755813888#u64 := by scalar_tac
  obtain ⟨r0, hr0⟩ := read_low_page_core_ok (h := h) (st := st) (e := e) hw zero page hlow
  simp only [hzero, lift, Array.to_slice_mut, hhs, hnotHi, ↓reduceIte,  Std.bind_ok,
    core.result.Result.Insts.CoreOpsTry.branch,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
  simp only [Std.uncurry_apply_pair]
  rw [hr0, Std.bind_ok]
  cases r0 with
  | Err err =>
    exact ⟨.Err err, h, e, by simp [core.convert.FromSame.from, bind_tc_ok, from_slice_to_slice_map], pre.stay⟩
  | Ok val =>
    obtain ⟨pae, hpae, _⟩ := hw.entryPae
    have hpaeB : mapping_core.Entry.Blanket.is_pae M.eInst = ok pae := hpae
    obtain ⟨i2, hi2, _⟩ := UScalar.div_spec (x := page) (y := 4096#u64) (by scalar_tac)
    have hlim : ∃ lim, (do
        let per_table ← if pae then ok 512#usize else ok 1024#usize
        let i2' ← page / 4096#u64
        let i3 ← lift (UScalar.cast .Usize i2')
        let i4 ← i3 % per_table
        let i5 ← per_table - i4
        if 1#usize < i5 then ok 1#usize else ok i5) = ok lim ∧ lim.val ≤ 1 := by
      suffices ((do
        let per_table ← if pae then ok 512#usize else ok 1024#usize
        let i2' ← page / 4096#u64
        let i3 ← lift (UScalar.cast .Usize i2')
        let i4 ← i3 % per_table
        let i5 ← per_table - i4
        if 1#usize < i5 then ok 1#usize else ok i5) : Result Usize) ⦃ lim => lim.val ≤ 1 ⦄ by
        obtain ⟨lim, hlim, hle⟩ := ok_of_spec_map this; exact ⟨lim, hlim, hle⟩
      cases pae <;> (simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok]; step*)
    obtain ⟨lim, hlim, hlimLe⟩ := hlim
    have hloop : mapping_core.read_run_core_loop (mapping_core.Entry.Blanket M.eInst)
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket M.eInst M.hwInst.PageHardwareInst)
        (Array.to_slice e) h { cpu := st.paging, zero } page val lim 1#usize =
        ok (.Ok (val, 1#usize)) := by
      rw [mapping_core.read_run_core_loop, loop_eq]
      unfold mapping_core.read_run_core_loop.body
      have hnot : ¬ (1#usize < lim) := by scalar_tac
      simp [hnot]
    refine ⟨.Ok (val, 1#usize), h, e, ?_, pre.stay⟩
    simp only [hpaeB, Std.bind_ok]
    cases pae
    · simp only [Bool.false_eq_true, ↓reduceIte, hi2, lift, Std.bind_ok] at hlim ⊢
      obtain ⟨i4, hi4, _⟩ := ok_of_spec_map (UScalar.rem_spec (x := UScalar.cast .Usize i2) (y := 1024#usize) (by scalar_tac))
      obtain ⟨i5, hi5, _⟩ := ok_of_spec_map (UScalar.sub_spec (x := 1024#usize) (y := i4) (by scalar_tac))
      simp only [hi4, hi5, Std.bind_ok] at hlim ⊢
      split at hlim <;> rename_i hcmp <;> simp only [hcmp, ↓reduceIte] <;> have hlimEq := map_ok_inj hlim <;> subst hlimEq
      all_goals simp only [hloop, Std.bind_ok, Std.uncurry_apply_pair, from_slice_to_slice_map]
    · simp only [↓reduceIte, hi2, lift, Std.bind_ok] at hlim ⊢
      obtain ⟨i4, hi4, _⟩ := ok_of_spec_map (UScalar.rem_spec (x := UScalar.cast .Usize i2) (y := 512#usize) (by scalar_tac))
      obtain ⟨i5, hi5, _⟩ := ok_of_spec_map (UScalar.sub_spec (x := 512#usize) (y := i4) (by scalar_tac))
      simp only [hi4, hi5, Std.bind_ok] at hlim ⊢
      split at hlim <;> rename_i hcmp <;> simp only [hcmp, ↓reduceIte] <;> have hlimEq := map_ok_inj hlim <;> subst hlimEq
      all_goals simp only [hloop, Std.bind_ok, Std.uncurry_apply_pair, from_slice_to_slice_map]

/-! ### 3. Table mutation helpers -/

theorem sync_high_user_alias_in_ok (hw : HwSpec M kf vb kcs uis pae)
    (phys_frame : U64) (hframe : phys_frame.val < 2 ^ 52) (pre : Snapshot s h st e) :
    ∃ alias_va h' e',
      live_paging.sync_high_user_alias_in M.hwInst.PageHardwareInst M.eInst h
        (Array.to_slice e) phys_frame = ok (alias_va, h', Array.to_slice e') ∧
      Logs s h st e h' st e' ∧
      alias_va.val % 4096 = 0 ∧ alias_va.val + 4095 ≤ Usize.max := by
  unfold live_paging.sync_high_user_alias_in
  obtain ⟨alias_va, halias, hlo, hlt, hmod, hmax⟩ := hw.ipcAliasVa pre
  have hdiv : alias_va / arch_abi.PAGE_SIZE ⦃ vpage => vpage.val = alias_va.val / 4096 ⦄ := by
    unfold arch_abi.PAGE_SIZE; step*
  obtain ⟨vpage, hvpage, hvpageVal⟩ := ok_of_spec_map hdiv
  have hmul : phys_frame * UScalar.cast .U64 arch_abi.PAGE_SIZE ⦃ _ => True ⦄ := by
    unfold arch_abi.PAGE_SIZE
    have hps : (UScalar.cast .U64 4096#usize).val = 4096 := by
      rw [UScalar.cast_val_eq]; decide
    step*
  obtain ⟨i1, hi1, _⟩ := ok_of_spec_map hmul
  have hkfirst : paging.KERNEL_LEAF_FIRST = ok 788992#usize := by
    unfold paging.KERNEL_LEAF_FIRST arch_abi.LOW_MEM_BASE arch_abi.PAGE_SIZE
    have hs : (3231711232#usize / 4096#usize) ⦃ r => r = 788992#usize ⦄ := by step*
    obtain ⟨r, hr, rfl⟩ := ok_of_spec_map hs; exact hr
  have hvpageGe : 788992 ≤ vpage.val := by
    unfold arch_abi.LOW_MEM_BASE at hlo; scalar_tac
  have hvlt : vpage < paging.NUM_ENTRIES := by unfold paging.NUM_ENTRIES; scalar_tac
  have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
  have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
  have hrw : paging.flags.READ_WRITE = ok 2#u64 := by unfold paging.flags.READ_WRITE; rfl
  obtain ⟨ent, hent⟩ := hw.entryFromRaw (((i1 ||| 1#u64) ||| 2#u64) &&& 18446744073709551611#u64)
  have hkl : live_paging.kernel_leaf M.eInst vpage ((i1 ||| 1#u64) ||| 2#u64) =
      ok { index := vpage, entry := ent } := by
    unfold live_paging.kernel_leaf paging.kernel_leaf paging.is_kernel_leaf
    simp [hkfirst, hvpageGe, hvlt, hu, lift, Std.core.option.Option.expect, ofOption]
    change (do let x ← M.eInst.from_raw (((i1 ||| 1#u64) ||| 2#u64) &&& 18446744073709551611#u64)
               ok ({ index := vpage, entry := x } : paging.KernelWrite M.E)) = _
    rw [hent]; simp
  obtain ⟨oldT, h1, e1, hwr, m1⟩ := write_entry_arr_ok hw vpage ent pre (by omega)
  obtain ⟨h2, hinv, m2⟩ := hw.invlpg alias_va m1.post
  refine ⟨alias_va, h2, e1, ?_, m1.thenDo m2, hmod, hmax⟩
  simp only [halias, hvpage, lift, hi1, hp, hrw, hkl, live_paging.write_kernel,
    paging.KernelWrite.impl.index, paging.KernelWrite.impl.entry,
    hwr, hinv, Std.bind_ok, Std.uncurry_apply_pair]

private theorem write_link_page_map_ok (hw : HwSpec M kf vb kcs uis pae)
    (page next : U64) (pre : Snapshot s h st e) :
    ∃ h' e',
      mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.write_link_page
        M.eInst M.hwInst.PageHardwareInst h (Array.to_slice e) page next =
        ok (h', Array.to_slice e') ∧
      Logs s h st e h' st e' := by
  unfold mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.write_link_page
  obtain ⟨saved, h1, e1, hsw1, m1⟩ := live_temp_swap_in_ok hw page pre
  obtain ⟨buf, back, hbuf, mbuf⟩ := hw.tempBuffer m1.post
  suffices mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.write_link_page
      M.eInst M.hwInst.PageHardwareInst h (Array.to_slice e) page next ⦃ res =>
        ∃ es : Tables M, res.2 = Array.to_slice es ∧ Logs s h st e res.1 st es ⦄ by
    obtain ⟨⟨hw', _⟩, run, es, rfl, m⟩ := ok_of_spec_map this
    exact ⟨_, _, run, m⟩
  simp only [mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.write_link_page,
    hsw1, hbuf, lift, Std.bind_ok, Std.uncurry_apply_pair]
  step*
  rename_i buf8 _
  have m2 := m1.thenDo (mbuf buf8)
  obtain ⟨_, h3, e2, hsw2, m3⟩ := live_temp_swap_in_ok hw saved m2.post
  simp only [hsw2, Std.bind_ok, Std.uncurry_apply_pair, WP.spec_ok]
  exact ⟨e2, rfl, m2.thenDo m3⟩

theorem replace_mapping_core_ok (hw : HwSpec M kf vb kcs uis pae)
    (idx : Usize) (incoming : U64) (hidx : idx.val < 1048576) (pre : Snapshot s h st e) :
    ∃ e' sup' h',
      mapping_core.replace_mapping_core (mapping_core.Entry.Blanket M.eInst)
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket M.eInst M.hwInst.PageHardwareInst)
        (Array.to_slice e) st.supply h idx incoming = ok (Array.to_slice e', sup', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current = st.supply.core.fault_pages_current ∧
      Logs s h st e h' { st with supply := sup' } e' := by
  unfold mapping_core.replace_mapping_core
  obtain ⟨⟨t, back⟩, hidxMut, hback⟩ := ok_of_spec_map
    (Slice.index_mut_usize_spec (Array.to_slice e) idx (by simp [Array.to_slice]; omega))
  obtain ⟨outgoing, t1, hsw⟩ := hw.entrySwap t incoming
  have hswB : mapping_core.Entry.Blanket.swap M.eInst t incoming = ok (outgoing, t1) := hsw
  let e1 : Tables M := Array.from_slice e (Slice.set (Array.to_slice e) idx t1)
  have he1 : back t1 = Array.to_slice e1 := by
    rw [hback.2]; simp [e1, Array.to_slice, Array.from_slice, Slice.set]
  have m1 : Logs s h st e h st e1 := hw.setEntry idx t1 pre hidx
  have howns : ∃ b, mapping_core.owns_frame_raw outgoing = ok b := by
    have hs : mapping_core.owns_frame_raw outgoing ⦃ _ => True ⦄ := by
      unfold mapping_core.owns_frame_raw mapping_core.PRESENT mapping_core.FOREIGN mapping_core.NO_ACCESS
      step*
    obtain ⟨b, hb, _⟩ := ok_of_spec_map hs; exact ⟨b, hb⟩
  obtain ⟨b, hb⟩ := howns
  simp only [hidxMut, hswB, hb, he1, Std.bind_ok, Std.uncurry_apply_pair]
  cases b with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    exact ⟨e1, st.supply, h, rfl, rfl, le_rfl, rfl, m1⟩
  | true =>
    obtain ⟨pae, hpae, _⟩ := hw.entryPae
    have hpaeB : mapping_core.Entry.Blanket.is_pae M.eInst = ok pae := hpae
    obtain ⟨pg, hpg⟩ := mapping_core_pte_page_num_ok outgoing pae
    unfold mapping_core.release_page_map
    obtain ⟨rb, h1, hrel, m2⟩ := hw.supplyRelease pg m1.post
    simp only [↓reduceIte, hpaeB, hpg, hrel, Std.bind_ok, Std.uncurry_apply_pair]
    cases rb with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact ⟨e1, st.supply, h1, rfl, rfl, le_rfl, rfl, m1.thenMoves m2⟩
    | true =>
      simp only [↓reduceIte]
      obtain ⟨n, hret⟩ := supply_retire_eq st.supply pg
      let sc := { st.supply.core with returned_head := pg, returned_count := n }
      have m2b := hw.setSupplyCore sc m2.post (.retire pg hret)
      obtain ⟨h2, e2, hwl, m3⟩ := write_link_page_map_ok hw pg st.supply.core.returned_head m2b.post
      simp only [hret, hwl, Std.bind_ok, Std.uncurry_apply_pair]
      exact ⟨e2, { st.supply with core := sc }, h2, rfl, rfl, le_rfl, rfl,
        m1.thenLogs ((m2.thenDo m2b).thenLogs m3)⟩

private theorem rec_mode_map {p q : paging.CpuPaging} (eq : p.mode = q.mode) :
    paging.CpuPaging.recursive_idx p = paging.CpuPaging.recursive_idx q := by
  unfold paging.CpuPaging.recursive_idx paging.CpuPaging.geometry
  rw [eq]

private theorem prepare_tables_core_loop_ok (hw : HwSpec M kf vb kcs uis pae)
    (isPae : Bool) (hpae : M.eInst.is_pae = ok isPae)
    (is_pae_mode : Bool) (rec_idx rbase : Usize) (zero_num : U64)
    (zero : arch_abi.page_entry.PhysicalFrame) (chain : Array Usize 4#usize) :
    ∀ (n : Nat) {h : M.H} {st : State} {e : Tables M} (i : Usize),
      i.val = n → n ≤ 4 → Snapshot s h st e →
      paging.CpuPaging.recursive_idx st.paging = ok rec_idx →
      (∀ j < n,
        (chain.val[j]!).val < 1048576 ∧
        (paging.PAGE_TABLE_BASE_IDX.val ≤ (chain.val[j]!).val →
          ((chain.val[j]!).val - paging.PAGE_TABLE_BASE_IDX.val) * (if isPae then 512 else 1024) +
          (if isPae then 512 else 1024) ≤ 1048576)) →
      (∀ j < n, 2 ≤ j → rec_idx.val ≤ (chain.val[j]!).val) →
      ∃ r e' sup' inp' h' cp',
        mapping_core.prepare_tables_core_loop (mapping_core.Entry.Blanket M.eInst)
          arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
          (mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket M.eInst M.hwInst.PageHardwareInst)
          (Array.to_slice e) st.supply st.input h { cpu := st.paging, zero }
          is_pae_mode rec_idx rbase zero_num chain i =
          ok (r, Array.to_slice e', sup', inp', h', { cpu := cp', zero }) ∧
        cp'.mode = st.paging.mode ∧
        sup'.core.fault_depth = st.supply.core.fault_depth ∧
        sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + min n 2 ∧
        Logs s h st e h' { st with paging := cp', supply := sup', input := inp' } e' := by
  intro n
  induction n with
  | zero =>
    intro h st e i hi _ pre _ _ _
    rw [mapping_core.prepare_tables_core_loop, loop_eq]
    unfold mapping_core.prepare_tables_core_loop.body
    have hnot : ¬ i > 0#usize := by scalar_tac
    simp only [hnot, ↓reduceIte, Std.bind_ok]
    exact ⟨.Ok (), e, st.supply, st.input, h, st.paging, rfl, rfl, rfl, by omega, pre.stay⟩
  | succ k ih =>
    intro h st e i hi hle pre hri hch hrec2
    rw [mapping_core.prepare_tables_core_loop, loop_eq]
    unfold mapping_core.prepare_tables_core_loop.body
    have hgt : i > 0#usize := by scalar_tac
    obtain ⟨i1, hi1, hi1Val⟩ := ok_of_spec_map (UScalar.sub_spec (x := i) (y := 1#usize) (by scalar_tac))
    obtain ⟨parent, hparent, hparEq⟩ := ok_of_spec_map (Array.index_usize_spec chain i1 (by scalar_tac))
    have hparEqC : chain.val[i1.val]! = parent := by
      have hlen : i1.val < chain.val.length := by have := chain.property; scalar_tac
      simp [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hlen, hparEq]
    have hparProp : parent.val < 1048576 ∧
        (paging.PAGE_TABLE_BASE_IDX.val ≤ parent.val →
          (parent.val - paging.PAGE_TABLE_BASE_IDX.val) * (if isPae then 512 else 1024) +
          (if isPae then 512 else 1024) ≤ 1048576) := by
      rw [← hparEqC]; exact hch i1.val (by scalar_tac)
    simp only [hgt, ↓reduceIte, hi1, hparent, Std.bind_ok]
    by_cases hgeRec : parent ≥ rec_idx
    · simp only [hgeRec, ↓reduceIte, Std.bind_ok]
      obtain ⟨r, e', sup', inp', h', cp', hrec, hcp'm, hd', hcur', hm⟩ :=
        ih i1 (by scalar_tac) (by omega) pre hri (fun j hj => hch j (by omega)) (fun j hj h2 => hrec2 j (by omega) h2)
      exact ⟨r, e', sup', inp', h', cp', hrec, hcp'm, hd', by omega, hm⟩
    · have hkLt2 : k < 2 := by
        by_contra hge2
        have h1 := hrec2 i1.val (by scalar_tac) (by scalar_tac)
        rw [hparEqC] at h1
        apply hgeRec; scalar_tac
      simp only [hgeRec, ↓reduceIte]
      obtain ⟨t, ht, _⟩ := ok_of_spec_map
        (Slice.index_usize_spec (Array.to_slice e) parent (by simp [Array.to_slice]; exact hparProp.1))
      obtain ⟨cur, hcur⟩ := hw.entryLoad t
      have hload : mapping_core.Entry.Blanket.load M.eInst t = ok cur := hcur
      have hpres : mapping_core.PRESENT = ok 1#u64 := by unfold mapping_core.PRESENT; rfl
      have hstep1 : ∃ e1 sup1 h1 cp1,
          (if (cur &&& 1#u64) = 0#u64 then do
            let b ← if is_pae_mode then ok (decide (parent ≥ rbase)) else ok false
            let i4 ← zero_num <<< 12#i32
            let raw ← lift (i4 ||| 1#u64)
            let raw1 ← if ¬ b then do let i5 ← mapping_core.USER; ok (raw ||| i5) else ok raw
            let (entries2, supply2, hw2) ←
              mapping_core.replace_mapping_core (mapping_core.Entry.Blanket M.eInst)
                arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
                (mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket M.eInst M.hwInst.PageHardwareInst)
                (Array.to_slice e) st.supply h parent raw1
            let (hw3, ctx2, entries3) ←
              (mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket M.eInst M.hwInst.PageHardwareInst).flush_tlb
                hw2 { cpu := st.paging, zero } entries2
            ok (entries3, supply2, hw3, ctx2)
          else ok (Array.to_slice e, st.supply, h, { cpu := st.paging, zero })) =
            ok (Array.to_slice e1, sup1, h1, { cpu := cp1, zero }) ∧
          cp1.mode = st.paging.mode ∧
          sup1.core.fault_depth = st.supply.core.fault_depth ∧
          sup1.core.fault_pages_current = st.supply.core.fault_pages_current ∧
          Logs s h st e h1 { st with paging := cp1, supply := sup1 } e1 := by
        by_cases hz : (cur &&& 1#u64) = 0#u64
        · simp only [hz, ↓reduceIte]
          have hsh : ∃ i4, (zero_num <<< 12#i32) = ok i4 := by
            have hs : (zero_num <<< 12#i32) ⦃ _ => True ⦄ := by step*
            obtain ⟨i4, hi4, _⟩ := ok_of_spec_map hs; exact ⟨i4, hi4⟩
          obtain ⟨i4, hi4⟩ := hsh
          have hu : mapping_core.USER = ok 4#u64 := by unfold mapping_core.USER; rfl
          let b : Bool := if is_pae_mode then decide (parent ≥ rbase) else false
          let raw1 : U64 := if ¬ (b = true) then (i4 ||| 1#u64) ||| 4#u64 else (i4 ||| 1#u64)
          obtain ⟨e2, sup2, h2, hrep, hd2, _, hcur2, m2⟩ := replace_mapping_core_ok hw parent raw1 hparProp.1 pre
          obtain ⟨h3, cp3, e3, hfl, m3, hcp3m⟩ := low_flush_tlb_ok hw m2.post
          have hflOp : mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.flush_tlb
              M.eInst M.hwInst.PageHardwareInst h2 { cpu := st.paging, zero } (Array.to_slice e2) =
              ok (h3, { cpu := cp3, zero }, Array.to_slice e3) := by
            unfold mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.flush_tlb
            unfold paging.PagingOps.Blanket.flush_tlb at hfl
            dsimp only at hfl ⊢
            simp only [hfl, Std.bind_ok, Std.uncurry_apply_pair]
          refine ⟨e3, sup2, h3, cp3, ?_, hcp3m, hd2, hcur2, m2.thenDo m3⟩
          have hbEq : (if is_pae_mode then ok (decide (parent ≥ rbase)) else ok false) = ok b := by
            cases is_pae_mode <;> rfl
          have hraw1Eq : (if ¬ (b = true) then do let i5 ← mapping_core.USER; ok ((i4 ||| 1#u64) ||| i5) else ok (i4 ||| 1#u64)) = ok raw1 := by
            unfold raw1; cases b <;> simp [hu, Std.bind_ok]
          simp only [hbEq, hi4, lift, hraw1Eq, hrep, hflOp, Std.bind_ok, Std.uncurry_apply_pair]
        · simp only [hz, ↓reduceIte]
          exact ⟨e, st.supply, h, st.paging, rfl, rfl, rfl, rfl, pre.stay⟩
      obtain ⟨e1, sup1, h1, cp1, hs1, hcp1m, hd1, hcur1, m1⟩ := hstep1
      obtain ⟨t1, ht1, _⟩ := ok_of_spec_map
        (Slice.index_usize_spec (Array.to_slice e1) parent (by simp [Array.to_slice]; exact hparProp.1))
      obtain ⟨after, hafter⟩ := hw.entryLoad t1
      have hload1 : mapping_core.Entry.Blanket.load M.eInst t1 = ok after := hafter
      have hrw : mapping_core.READ_WRITE = ok 2#u64 := by unfold mapping_core.READ_WRITE; rfl
      simp only [ht, hload, hpres, lift,   Std.bind_ok]
      simp only [lift, Std.bind_ok] at hs1
      rw [hs1, Std.bind_ok]
      simp only [Std.uncurry_apply_pair, ht1, hload1, hrw, Std.bind_ok]
      by_cases hro : (after &&& 2#u64) = 0#u64
      · simp only [hro, ↓reduceIte]
        obtain ⟨bav, hbav, htakeAv⟩ := hw.supplyPageAvailable m1.post
        simp only [hbav, Std.bind_ok]
        cases bav with
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          exact ⟨.Err .NeedPages, e1, sup1, st.input, h1, cp1, by simp, hcp1m, hd1, by rw [hcur1]; omega, m1⟩
        | true =>
          simp only [↓reduceIte]
          obtain ⟨p2, e2, sup2, inp2, h2, hcowCore, hp2m, hd2, _, hcur2, m2⟩ :=
            cow_entry_core_gen_ok hw isPae hpae parent m1.post hparProp.1 hparProp.2
              (fun _ _ _ _ _ _ _ _ _ => by
                obtain ⟨p, sup', inp', ht, hd, hr, hc, _, hm⟩ := htakeAv rfl
                exact ⟨p, sup', inp', ht, hd, hr, hc, hm⟩)
          have hcowSlot : mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.cow_slot
              M.eInst M.hwInst.PageHardwareInst h1 { cpu := cp1, zero } (Array.to_slice e1) sup1 st.input parent =
              ok (h2, { cpu := p2, zero }, Array.to_slice e2, sup2, inp2) := by
            unfold mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.cow_slot live_paging.cow_entry
            obtain ⟨_, locked⟩ := hw.lock m1.post
            have hlt : parent < rec_idx := by scalar_tac
            simp only [locked, rec_mode_map hcp1m, hri, massert, hlt, ↓reduceIte, hcowCore, Std.bind_ok, Std.uncurry_apply_pair]
          obtain ⟨r, e3, sup3, inp3, h3, cp3, hrec, hcp3m, hd3, hcur3, m3⟩ :=
            ih i1 (by scalar_tac) (by omega) m2.post (by rw [rec_mode_map hp2m, rec_mode_map hcp1m]; exact hri) (fun j hj => hch j (by omega))
              (fun j hj h2 => hrec2 j (by omega) h2)
          refine ⟨r, e3, sup3, inp3, h3, cp3, ?_, hcp3m.trans (hp2m.trans hcp1m),
            hd3.trans (hd2.trans hd1), by dsimp only at hcur2 hcur3; rw [hcur1] at hcur2; omega,
            m1.thenDo (m2.thenDo m3)⟩
          simp only [hcowSlot, Std.bind_ok, Std.uncurry_apply_pair]
          simpa only [mapping_core.prepare_tables_core_loop, mapping_core.prepare_tables_core_loop.body, lift, hpres, hrw, Std.bind_ok, Std.uncurry_apply_pair] using hrec
      · simp only [hro, ↓reduceIte, Std.bind_ok]
        obtain ⟨r, e2, sup2, inp2, h2, cp2, hrec, hcp2m, hd2, hcur2, m2⟩ :=
          ih i1 (by scalar_tac) (by omega) m1.post (by rw [rec_mode_map hcp1m]; exact hri) (fun j hj => hch j (by omega))
            (fun j hj h2 => hrec2 j (by omega) h2)
        refine ⟨r, e2, sup2, inp2, h2, cp2, ?_, hcp2m.trans hcp1m, hd2.trans hd1,
          by dsimp only at hcur2; rw [hcur1] at hcur2; omega, m1.thenDo m2⟩
        simpa only [mapping_core.prepare_tables_core_loop, mapping_core.prepare_tables_core_loop.body, lift, hpres, hrw, Std.bind_ok, Std.uncurry_apply_pair] using hrec

theorem prepare_tables_core_ok (hw : HwSpec M kf vb kcs uis pae)
    (zero : arch_abi.page_entry.PhysicalFrame) (idx : Usize) (hidx : idx.val < 786432)
    (pre : Snapshot s h st e) :
    ∃ r e' sup' inp' h' cp',
      mapping_core.prepare_tables_core (mapping_core.Entry.Blanket M.eInst)
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket M.eInst M.hwInst.PageHardwareInst)
        (Array.to_slice e) st.supply st.input h { cpu := st.paging, zero } idx =
        ok (r, Array.to_slice e', sup', inp', h', { cpu := cp', zero }) ∧
      cp'.mode = st.paging.mode ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 2 ∧
      Logs s h st e h' { st with paging := cp', supply := sup', input := inp' } e' := by
  unfold mapping_core.prepare_tables_core
  obtain ⟨pae, hpae, _⟩ := hw.entryPae
  have hpaeB : mapping_core.Entry.Blanket.is_pae M.eInst = ok pae := hpae
  have hisPae : ∃ ipm, mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.is_pae_mode
      M.eInst M.hwInst.PageHardwareInst h { cpu := st.paging, zero } = ok ipm := by
    unfold mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.is_pae_mode
      paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
    cases st.paging.mode <;> exact ⟨_, rfl⟩
  obtain ⟨ipm, hipm⟩ := hisPae
  have hrecIdx : ∃ ri, mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.recursive_idx
      M.eInst M.hwInst.PageHardwareInst h { cpu := st.paging, zero } = ok ri ∧ ri.val ≤ 787971 := by
    suffices mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.recursive_idx
        M.eInst M.hwInst.PageHardwareInst h { cpu := st.paging, zero } ⦃ ri => ri.val ≤ 787971 ⦄ by
      exact ok_of_spec_map this
    unfold mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.recursive_idx
      paging.CpuPaging.recursive_idx paging.CpuPaging.geometry paging.mode_geometry_core
      paging.recursive_idx_for_mode paging.recursive_idx_for_mode_loop paging.PAGE_TABLE_BASE_IDX
    have := usize_max_ge_4g_map
    cases st.paging.mode with
    | Legacy =>
      simp only [Std.bind_ok]
      rw [loop_eq]; unfold paging.recursive_idx_for_mode_loop.body paging.PAGE_TABLE_BASE_IDX
      have h1 : (1#usize : Usize) < 2#usize := by decide
      have h2 : ¬ (2#usize : Usize) < 2#usize := by decide
      obtain ⟨q1, hq1, hq1v⟩ := UScalar.div_spec (x := 786432#usize) (y := 1024#usize) (by scalar_tac)
      obtain ⟨s1, hs1, hs1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q1) (by scalar_tac))
      obtain ⟨i1, hi1, hi1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
      have hi1Eq : i1 = 2#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi1Eq
      simp only [h1, ↓reduceIte, hq1, hs1, hi1, Std.bind_ok]
      rw [loop_eq]; simp only [h2, ↓reduceIte, Std.bind_ok, WP.spec_ok]; scalar_tac
    | Pae =>
      simp only [Std.bind_ok]
      rw [loop_eq]; unfold paging.recursive_idx_for_mode_loop.body paging.PAGE_TABLE_BASE_IDX
      have h1 : (1#usize : Usize) < 3#usize := by decide
      have h2 : (2#usize : Usize) < 3#usize := by decide
      have h3 : ¬ (3#usize : Usize) < 3#usize := by decide
      obtain ⟨q1, hq1, hq1v⟩ := UScalar.div_spec (x := 786432#usize) (y := 512#usize) (by scalar_tac)
      obtain ⟨s1, hs1, hs1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q1) (by scalar_tac))
      obtain ⟨i1, hi1, hi1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
      have hi1Eq : i1 = 2#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi1Eq
      simp only [h1, ↓reduceIte, hq1, hs1, hi1, Std.bind_ok]
      rw [loop_eq]; dsimp only
      obtain ⟨q2, hq2, hq2v⟩ := UScalar.div_spec (x := s1) (y := 512#usize) (by scalar_tac)
      obtain ⟨s2, hs2, hs2v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q2) (by scalar_tac))
      obtain ⟨i2, hi2, hi2v⟩ := ok_of_spec_map (UScalar.add_spec (x := 2#usize) (y := 1#usize) (by scalar_tac))
      have hi2Eq : i2 = 3#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi2Eq
      simp only [h2, ↓reduceIte, hq2, hs2, hi2, Std.bind_ok]
      rw [loop_eq]; simp only [h3, ↓reduceIte, Std.bind_ok, WP.spec_ok]; scalar_tac
    | Compat =>
      simp only [Std.bind_ok]
      rw [loop_eq]; unfold paging.recursive_idx_for_mode_loop.body paging.PAGE_TABLE_BASE_IDX
      have h1 : (1#usize : Usize) < 4#usize := by decide
      have h2 : (2#usize : Usize) < 4#usize := by decide
      have h3 : (3#usize : Usize) < 4#usize := by decide
      have h4 : ¬ (4#usize : Usize) < 4#usize := by decide
      obtain ⟨q1, hq1, hq1v⟩ := UScalar.div_spec (x := 786432#usize) (y := 512#usize) (by scalar_tac)
      obtain ⟨s1, hs1, hs1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q1) (by scalar_tac))
      obtain ⟨i1, hi1, hi1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
      have hi1Eq : i1 = 2#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi1Eq
      simp only [h1, ↓reduceIte, hq1, hs1, hi1, Std.bind_ok]
      rw [loop_eq]; dsimp only
      obtain ⟨q2, hq2, hq2v⟩ := UScalar.div_spec (x := s1) (y := 512#usize) (by scalar_tac)
      obtain ⟨s2, hs2, hs2v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q2) (by scalar_tac))
      obtain ⟨i2, hi2, hi2v⟩ := ok_of_spec_map (UScalar.add_spec (x := 2#usize) (y := 1#usize) (by scalar_tac))
      have hi2Eq : i2 = 3#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi2Eq
      simp only [h2, ↓reduceIte, hq2, hs2, hi2, Std.bind_ok]
      rw [loop_eq]; dsimp only
      obtain ⟨q3, hq3, hq3v⟩ := UScalar.div_spec (x := s2) (y := 512#usize) (by scalar_tac)
      obtain ⟨s3, hs3, hs3v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q3) (by scalar_tac))
      obtain ⟨i3, hi3, hi3v⟩ := ok_of_spec_map (UScalar.add_spec (x := 3#usize) (y := 1#usize) (by scalar_tac))
      have hi3Eq : i3 = 4#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi3Eq
      simp only [h3, ↓reduceIte, hq3, hs3, hi3, Std.bind_ok]
      rw [loop_eq]; simp only [h4, ↓reduceIte, Std.bind_ok, WP.spec_ok]; scalar_tac
  obtain ⟨ri, hri, hriLe⟩ := hrecIdx
  have hrbase : ∃ rb, mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.root_base
      M.eInst M.hwInst.PageHardwareInst h { cpu := st.paging, zero } = ok rb := by
    suffices mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.root_base
        M.eInst M.hwInst.PageHardwareInst h { cpu := st.paging, zero } ⦃ _ => True ⦄ by
      obtain ⟨rb, hrb, _⟩ := ok_of_spec_map this; exact ⟨rb, hrb⟩
    unfold mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.root_base
      paging.CpuPaging.root_base paging.CpuPaging.geometry paging.mode_geometry_core
      paging.root_base_for_mode paging.recursive_idx_for_mode paging.recursive_idx_for_mode_loop
      paging.PAGE_TABLE_BASE_IDX
    have := usize_max_ge_4g_map
    cases st.paging.mode with
    | Legacy =>
      simp only [Std.bind_ok]
      rw [loop_eq]; unfold paging.recursive_idx_for_mode_loop.body paging.PAGE_TABLE_BASE_IDX
      have h1 : (1#usize : Usize) < 2#usize := by decide
      have h2 : ¬ (2#usize : Usize) < 2#usize := by decide
      obtain ⟨q1, hq1, hq1v⟩ := UScalar.div_spec (x := 786432#usize) (y := 1024#usize) (by scalar_tac)
      obtain ⟨s1, hs1, hs1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q1) (by scalar_tac))
      obtain ⟨i1, hi1, hi1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
      have hi1Eq : i1 = 2#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi1Eq
      simp only [h1, ↓reduceIte, hq1, hs1, hi1, Std.bind_ok]
      rw [loop_eq]; simp only [h2, ↓reduceIte, Std.bind_ok]
      step*
    | Pae =>
      simp only [Std.bind_ok]
      rw [loop_eq]; unfold paging.recursive_idx_for_mode_loop.body paging.PAGE_TABLE_BASE_IDX
      have h1 : (1#usize : Usize) < 3#usize := by decide
      have h2 : (2#usize : Usize) < 3#usize := by decide
      have h3 : ¬ (3#usize : Usize) < 3#usize := by decide
      obtain ⟨q1, hq1, hq1v⟩ := UScalar.div_spec (x := 786432#usize) (y := 512#usize) (by scalar_tac)
      obtain ⟨s1, hs1, hs1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q1) (by scalar_tac))
      obtain ⟨i1, hi1, hi1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
      have hi1Eq : i1 = 2#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi1Eq
      simp only [h1, ↓reduceIte, hq1, hs1, hi1, Std.bind_ok]
      rw [loop_eq]; dsimp only
      obtain ⟨q2, hq2, hq2v⟩ := UScalar.div_spec (x := s1) (y := 512#usize) (by scalar_tac)
      obtain ⟨s2, hs2, hs2v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q2) (by scalar_tac))
      obtain ⟨i2, hi2, hi2v⟩ := ok_of_spec_map (UScalar.add_spec (x := 2#usize) (y := 1#usize) (by scalar_tac))
      have hi2Eq : i2 = 3#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi2Eq
      simp only [h2, ↓reduceIte, hq2, hs2, hi2, Std.bind_ok]
      rw [loop_eq]; simp only [h3, ↓reduceIte, Std.bind_ok]
      step*
    | Compat =>
      simp only [Std.bind_ok]
      rw [loop_eq]; unfold paging.recursive_idx_for_mode_loop.body paging.PAGE_TABLE_BASE_IDX
      have h1 : (1#usize : Usize) < 4#usize := by decide
      have h2 : (2#usize : Usize) < 4#usize := by decide
      have h3 : (3#usize : Usize) < 4#usize := by decide
      have h4 : ¬ (4#usize : Usize) < 4#usize := by decide
      obtain ⟨q1, hq1, hq1v⟩ := UScalar.div_spec (x := 786432#usize) (y := 512#usize) (by scalar_tac)
      obtain ⟨s1, hs1, hs1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q1) (by scalar_tac))
      obtain ⟨i1, hi1, hi1v⟩ := ok_of_spec_map (UScalar.add_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
      have hi1Eq : i1 = 2#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi1Eq
      simp only [h1, ↓reduceIte, hq1, hs1, hi1, Std.bind_ok]
      rw [loop_eq]; dsimp only
      obtain ⟨q2, hq2, hq2v⟩ := UScalar.div_spec (x := s1) (y := 512#usize) (by scalar_tac)
      obtain ⟨s2, hs2, hs2v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q2) (by scalar_tac))
      obtain ⟨i2, hi2, hi2v⟩ := ok_of_spec_map (UScalar.add_spec (x := 2#usize) (y := 1#usize) (by scalar_tac))
      have hi2Eq : i2 = 3#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi2Eq
      simp only [h2, ↓reduceIte, hq2, hs2, hi2, Std.bind_ok]
      rw [loop_eq]; dsimp only
      obtain ⟨q3, hq3, hq3v⟩ := UScalar.div_spec (x := s2) (y := 512#usize) (by scalar_tac)
      obtain ⟨s3, hs3, hs3v⟩ := ok_of_spec_map (UScalar.add_spec (x := 786432#usize) (y := q3) (by scalar_tac))
      obtain ⟨i3, hi3, hi3v⟩ := ok_of_spec_map (UScalar.add_spec (x := 3#usize) (y := 1#usize) (by scalar_tac))
      have hi3Eq : i3 = 4#usize := by apply UScalar.eq_of_val_eq; scalar_tac
      subst hi3Eq
      simp only [h3, ↓reduceIte, hq3, hs3, hi3, Std.bind_ok]
      rw [loop_eq]; simp only [h4, ↓reduceIte, Std.bind_ok]
      step*
  obtain ⟨rb, hrb⟩ := hrbase
  have hzf : mapping_core.LowMappingOpsHEPageSupplyLiveCtx.Blanket.zero_frame
      M.eInst M.hwInst.PageHardwareInst h { cpu := st.paging, zero } = ok zero := rfl
  obtain ⟨znum, hzn, _⟩ := physicalFrame_number_ok zero
  obtain ⟨chain, count, hcol, hcle, hch, hrec1048⟩ := mapping_core_collect_parents_low_rec idx pae hidx
  obtain ⟨r, e', sup', inp', h', cp', hloop, hcp'm, hd', hcur', hm⟩ :=
    prepare_tables_core_loop_ok hw pae hpae ipm ri rb znum zero chain count.val count rfl hcle pre hri hch
      (fun j hj h2 => by rw [hrec1048 j hj h2]; exact hriLe)
  refine ⟨r, e', sup', inp', h', cp', ?_, hcp'm, hd', by omega, hm⟩
  simp only [hpaeB, hipm, hri, hrb, hzf, hzn, hcol, Std.bind_ok]
  exact hloop

end X86.RealDispatch
