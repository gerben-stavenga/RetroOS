import X86.Interrupts
import X86.ResolvePage

/-!
  Discharging user-memory access helpers in `mapping.rs`:
  - `mapping.direct_page`
  - `mapping.load_user_vcpu_in`
  - `mapping.store_user_vcpu_in`
  - `mapping.write_user_bytes`

  All three user-access helpers reduce to `HwSpec.{load, store, copyFrom}` plus
  `resolve_user_page_in_ok` and `clear_high_alias_ok`.
-/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

private theorem usize_and_4095_eq_mod (x : Usize) :
    (x &&& 4095#usize).val = x.val % 4096 := by
  have h4095 : (4095#usize).val = 2 ^ 12 - 1 := by rfl
  rw [show (x &&& 4095#usize).val = x.val &&& (4095#usize).val from by
    simp only [UScalar.val, UScalar.bv_and, BitVec.toNat_and]]
  rw [h4095, Nat.and_two_pow_sub_one_eq_mod]

private theorem usize_and_4095_le (x : Usize) : (x &&& 4095#usize).val ≤ 4095 := by
  rw [usize_and_4095_eq_mod]; omega

private theorem userPage_new_ok (addr : U64) :
    ∃ r, arch_abi.mapping.UserPage.new addr = ok r ∧
      (∀ p, r = .Ok p → p = addr ∧ addr.val < 140737488355328) := by
  unfold arch_abi.mapping.UserPage.new
  simp only [lift, Std.bind_ok]
  split
  · exact ⟨_, rfl, by intro p hp; cases hp⟩
  · split
    · rename_i hlt
      exact ⟨_, rfl, by intro p hp; cases hp; exact ⟨rfl, by scalar_tac⟩⟩
    · split
      · split
        · rename_i hlt
          exact ⟨_, rfl, by intro p hp; cases hp; exact ⟨rfl, by scalar_tac⟩⟩
        · exact ⟨_, rfl, by intro p hp; cases hp⟩
      · exact ⟨_, rfl, by intro p hp; cases hp⟩

private theorem parent_index_for_epp_ok (idx epp : Usize)
    (hepp : epp = 512#usize ∨ epp = 1024#usize) (hidx : idx.val < 1048576) :
    ∃ p, paging.parent_index_for_epp idx epp = ok p ∧ p.val < 1048576 := by
  suffices paging.parent_index_for_epp idx epp ⦃ p => p.val < 1048576 ⦄ by
    obtain ⟨p, hp, hlt⟩ := successful this; exact ⟨p, hp, hlt⟩
  unfold paging.parent_index_for_epp paging.PAGE_TABLE_BASE_IDX
  rcases hepp with rfl | rfl <;> step*

private theorem leaf_entry_fast_ok (hw : HwSpec M kf vb kcs uis pae)
    (entries : Tables M) (page_idx : Usize) (write : Bool)
    (hidx : page_idx.val < 1048576) :
    ∃ o, live_paging.leaf_entry_fast M.eInst entries page_idx write = ok o := by
  suffices live_paging.leaf_entry_fast M.eInst entries page_idx write ⦃ _ => True ⦄ by
    obtain ⟨o, ho, _⟩ := successful this; exact ⟨o, ho⟩
  obtain ⟨pae, hpae, hepp⟩ := hw.entryPae
  have heppOr : (if pae then 512#usize else 1024#usize) = 512#usize ∨
      (if pae then 512#usize else 1024#usize) = 1024#usize := by
    cases pae <;> simp
  obtain ⟨p1, hp1, hp1lt⟩ := parent_index_for_epp_ok page_idx _ heppOr hidx
  have hP := fun x => hw.entryPresent x
  choose pv peq using hP
  have hW := fun x => hw.entryWritable x
  choose wv weq using hW
  unfold live_paging.leaf_entry_fast
  rw [hepp, Std.bind_ok, hp1, Std.bind_ok, hpae, Std.bind_ok]
  cases pae with
  | true =>
    simp only [↓reduceIte] at hepp hp1
    obtain ⟨p2, hp2, hp2lt⟩ := parent_index_for_epp_ok p1 512#usize (Or.inl rfl) hp1lt
    obtain ⟨e2, he2, _⟩ := successful (Array.index_usize_spec entries p2 (by scalar_tac))
    obtain ⟨e1, he1, _⟩ := successful (Array.index_usize_spec entries p1 (by scalar_tac))
    obtain ⟨e0, he0, _⟩ := successful (Array.index_usize_spec entries page_idx (by scalar_tac))
    simp only [↓reduceIte, hp2, he2, he1, he0, peq, weq, Std.bind_ok]
    cases pv e2 <;> cases write <;> cases wv e2 <;> cases pv e1 <;> cases wv e1 <;>
      simp [WP.spec_ok]
  | false =>
    obtain ⟨e1, he1, _⟩ := successful (Array.index_usize_spec entries p1 (by scalar_tac))
    obtain ⟨e0, he0, _⟩ := successful (Array.index_usize_spec entries page_idx (by scalar_tac))
    simp only [Bool.false_eq_true, ↓reduceIte, he1, he0, peq, weq, Std.bind_ok]
    cases pv e1 <;> cases write <;> cases wv e1 <;> simp [WP.spec_ok]

theorem direct_page_ok (hw : HwSpec M kf vb kcs uis pae)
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
          simp only [UScalarTy.numBits, hb] <;> decide
      scalar_tac
    have hcast : (UScalar.cast .Usize page).val = page.val := by
      rw [UScalar.cast_val_eq]
      rcases System.Platform.numBits_eq with hb | hb <;>
        simp only [UScalarTy.numBits, hb] <;> omega
    obtain ⟨idx, hidx, hidxVal⟩ := successful
      (show (UScalar.cast .Usize page / arch_abi.PAGE_SIZE) ⦃ idx =>
        idx.val = (UScalar.cast .Usize page).val / 4096 ⦄ by
        unfold arch_abi.PAGE_SIZE; step*)
    have hidxLt : idx.val < 1048576 := by omega
    obtain ⟨o, ho⟩ := leaf_entry_fast_ok hw entries idx write hidxLt
    rw [hidx, Std.bind_ok, ho, Std.bind_ok]
    cases o with
    | none => exact ⟨false, rfl⟩
    | some leaf =>
      dsimp only
      obtain ⟨pres, hpres⟩ := hw.entryPresent leaf
      rw [hpres, Std.bind_ok]
      cases pres with
      | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact ⟨false, rfl⟩
      | true =>
        obtain ⟨raw, hraw⟩ := hw.entryRaw leaf
        have huflag : paging.flags.USER = ok 4#u64 := by
          suffices paging.flags.USER ⦃ x => x = 4#u64 ⦄ by
            obtain ⟨_, h, rfl⟩ := successful this; exact h
          unfold paging.flags.USER; step*
        simp only [↓reduceIte, hraw, huflag, lift, Std.bind_ok]
        split
        · cases write with
          | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact ⟨true, rfl⟩
          | true =>
            obtain ⟨wr, hwr⟩ := hw.entryWritable leaf
            simp only [↓reduceIte, hwr]; exact ⟨wr, rfl⟩
        · exact ⟨false, rfl⟩

/-- `mapping.load_user_vcpu_in` succeeds with an
    accounted move and preserves `Ready`. -/
theorem load_user_vcpu_ok (hw : HwSpec M kf vb kcs uis pae)
    (va : U32) (pre : Snapshot s h st e) (hd : st.supply.core.fault_depth = 0#usize) :
    ∃ val h' st' e',
      mapping.load_user_vcpu_in M.hwInst.PageHardwareInst M.eInst h st e va =
        ok (val, h', st', e') ∧
      Logs s h st e h' st' e' ∧ (Ready st → Ready st') := by
  suffices mapping.load_user_vcpu_in M.hwInst.PageHardwareInst M.eInst h st e va ⦃ x =>
      Logs s h st e x.2.1 x.2.2.1 x.2.2.2 ∧ (Ready st → Ready x.2.2.1) ⦄ by
    obtain ⟨⟨val, h', st', e'⟩, hrun, hm, hr⟩ := successful this
    exact ⟨val, h', st', e', hrun, hm, hr⟩
  unfold mapping.load_user_vcpu_in
  simp only [lift, Std.bind_ok]
  by_cases halign : (va &&& 3#u32 != 0#u32) = true
  · rw [if_pos halign]; simp only [WP.spec_ok]; exact ⟨pre.stay, id⟩
  · rw [if_neg halign]
    obtain ⟨r, hr, hrBound⟩ := userPage_new_valid (Std.core.convert.num.FromU64U32.from (va &&& ~~~4095#u32))
    rw [hr, Std.bind_ok]
    cases r with
    | Err err => dsimp only; simp only [WP.spec_ok]; exact ⟨pre.stay, id⟩
    | Ok page =>
      dsimp only
      obtain ⟨dir, hdir⟩ := direct_page_ok hw e page false
      rw [hdir, Std.bind_ok]
      cases dir with
      | true =>
        obtain ⟨v, hv⟩ := hw.load (UScalar.cast .Usize va) pre
        simp only [↓reduceIte, Std.bind_ok, hv, WP.spec_ok]
        exact ⟨pre.stay, id⟩
      | false =>
        obtain ⟨g, hlock⟩ := hw.lock pre
        obtain ⟨r1, h1, st1, e1, hres, hm, _, hready, hbase, _⟩ := resolve_user_page_in_ok hw page false (hrBound page rfl).2 hd pre
        simp only [Bool.false_eq_true, ↓reduceIte, hlock, hres, Std.bind_ok, Std.uncurry_apply_pair]
        cases r1 with
        | Err err => simp only [WP.spec_ok]; exact ⟨hm, hready rfl⟩
        | Ok base =>
          have ⟨_, hble⟩ := hbase base rfl
          have hoff := usize_and_4095_le (UScalar.cast .Usize va)
          obtain ⟨addr, hadd, _⟩ := successful
            (UScalar.add_spec (x := base) (y := UScalar.cast .Usize va &&& 4095#usize) (by scalar_tac))
          obtain ⟨v, hv⟩ := hw.load addr hm.post
          simp only [Std.bind_ok, hadd, hv, WP.spec_ok]
          exact ⟨hm, hready rfl⟩

private theorem aligned_of_and3_zero (va : U32) (h : ¬ (va &&& 3#u32 != 0#u32) = true) :
    va.val % 4 = 0 := by
  have h0 : va.bv &&& 3#32 = 0#32 := by
    have h1 : va &&& 3#u32 = 0#u32 := by
      by_contra hne
      exact h (by simp [bne, hne])
    exact congrArg UScalar.bv h1
  have hmod : va.bv.toNat % 4 = (va.bv &&& 3#32).toNat := by
    rw [BitVec.toNat_and]
    have : va.bv.toNat &&& 3 = va.bv.toNat % 4 := by
      rw [show (3 : Nat) = 2 ^ 2 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
    simpa using this.symm
  rw [show va.val = va.bv.toNat from rfl, hmod, h0]; rfl

/-- `mapping.store_user_vcpu_in` succeeds with an
    accounted move. -/
theorem store_user_vcpu_ok (hw : HwSpec M kf vb kcs uis pae)
    (va val : U32) (pre : Snapshot s h st e) (hd : st.supply.core.fault_depth = 0#usize) :
    ∃ h' st' e',
      mapping.store_user_vcpu_in M.hwInst.PageHardwareInst M.eInst h st e va val =
        ok (h', st', e') ∧
      Logs s h st e h' st' e' := by
  suffices mapping.store_user_vcpu_in M.hwInst.PageHardwareInst M.eInst h st e va val ⦃ x =>
      Logs s h st e x.1 x.2.1 x.2.2 ⦄ by
    obtain ⟨⟨h', st', e'⟩, hrun, hm⟩ := successful this
    exact ⟨h', st', e', hrun, hm⟩
  unfold mapping.store_user_vcpu_in
  simp only [lift, Std.bind_ok]
  by_cases halign : (va &&& 3#u32 != 0#u32) = true
  · rw [if_pos halign]; simp only [WP.spec_ok]; exact (pre.stay).logs
  · rw [if_neg halign]
    have hmod4 : va.val % 4 = 0 := aligned_of_and3_zero va halign
    have hcastMod4 : (UScalar.cast .Usize va).val % 4 = 0 := by
      rw [UScalar.cast_val_eq]
      rcases System.Platform.numBits_eq with hb | hb <;>
        simp only [UScalarTy.numBits, hb] <;> omega
    obtain ⟨r, hr, hrBound⟩ := userPage_new_valid (Std.core.convert.num.FromU64U32.from (va &&& ~~~4095#u32))
    rw [hr, Std.bind_ok]
    cases r with
    | Err err => dsimp only; simp only [WP.spec_ok]; exact (pre.stay).logs
    | Ok page =>
      dsimp only
      obtain ⟨dir, hdir⟩ := direct_page_ok hw e page true
      rw [hdir, Std.bind_ok]
      cases dir with
      | true =>
        have hp := (hrBound page rfl).1
        have tgt : CheckedTarget s h st e (UScalar.cast .Usize va) 4 :=
          direct_page_target pre page ((hrBound page rfl).2.2.imp_right And.left) hdir _ 4 (by rw [cast_u32_usize, hp, u32_page_val])
            (by rw [cast_u32_usize]; omega)
        obtain ⟨h1, hst, hm⟩ := hw.store (UScalar.cast .Usize va) val pre hcastMod4 tgt
        simp only [↓reduceIte, Std.bind_ok, hst, WP.spec_ok]
        exact (hm).logs
      | false =>
        obtain ⟨g, hlock⟩ := hw.lock pre
        obtain ⟨r1, h1, st1, e1, hres, hm1, depth1, _, hbase, hlowR⟩ := resolve_user_page_in_ok hw page true (hrBound page rfl).2 hd pre
        simp only [Bool.false_eq_true, ↓reduceIte, hlock, hres, Std.bind_ok, Std.uncurry_apply_pair]
        cases r1 with
        | Err err => simp only [WP.spec_ok]; exact hm1
        | Ok base =>
          have ⟨hbMod, hbLe⟩ := hbase base rfl
          have hoffEq := usize_and_4095_eq_mod (UScalar.cast .Usize va)
          have hoff : (UScalar.cast .Usize va &&& 4095#usize).val ≤ 4095 := by omega
          have hoffMod4 : (UScalar.cast .Usize va &&& 4095#usize).val % 4 = 0 := by omega
          obtain ⟨addr, hadd, haddVal⟩ := successful
            (UScalar.add_spec (x := base) (y := UScalar.cast .Usize va &&& 4095#usize) (by scalar_tac))
          have haddrMod4 : addr.val % 4 = 0 := by omega
          have tgt : CheckedTarget s h1 st1 e1 addr 4 :=
            resolved_target hw pre page (hrBound page rfl).2 hres hm1.post
              (fun hl => hlowR rfl hl base rfl) addr 4 (by omega) (by omega)
          obtain ⟨h2, hst, hm2⟩ := hw.store addr val hm1.post haddrMod4 tgt
          simp only [Std.bind_ok, hadd, hst, WP.spec_ok]
          exact hm1.thenDo hm2

/-- `live_paging.clear_high_user_alias_in`
    succeeds with an accounted move using `HwSpec.{ipcAliasVa, entryPresent, entryFromRaw, invlpg}`
    and `write_entry_ok`. -/
theorem clear_high_alias_ok (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) :
    ∃ h' es,
      live_paging.clear_high_user_alias_in M.hwInst.PageHardwareInst M.eInst h (Array.to_slice e) =
        ok (h', es) ∧
      Logs s h st e h' st (Array.from_slice e es) := by
  suffices live_paging.clear_high_user_alias_in M.hwInst.PageHardwareInst M.eInst h (Array.to_slice e)
      ⦃ x => Logs s h st e x.1 st (Array.from_slice e x.2) ⦄ by
    obtain ⟨⟨h', es⟩, hrun, hm⟩ := successful this; exact ⟨h', es, hrun, hm⟩
  unfold live_paging.clear_high_user_alias_in
  obtain ⟨alias_va, halias, hlo, hhi, _, _⟩ := hw.ipcAliasVa pre
  obtain ⟨vpage, hvpage, hvpageVal⟩ := successful
    (show (alias_va / arch_abi.PAGE_SIZE) ⦃ vp => vp.val = alias_va.val / 4096 ⦄ by
      unfold arch_abi.PAGE_SIZE; step*)
  have hvpageLt : vpage.val < 1048576 := by omega
  obtain ⟨t, ht, _⟩ := successful
    (Slice.index_usize_spec (Array.to_slice e) vpage (by simp [Array.to_slice]; omega))
  obtain ⟨pres, hpres⟩ := hw.entryPresent t
  simp only [halias, hvpage, ht, hpres, Std.bind_ok]
  cases pres with
  | false =>
    have hfs : Array.from_slice e (Array.to_slice e) = e := by
      simp [Array.from_slice, Array.to_slice]
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok, hfs]
    exact (pre.stay).logs
  | true =>
    obtain ⟨kfirst, hkfirstEq, hkfirstVal⟩ := successful
      (show paging.KERNEL_LEAF_FIRST ⦃ k => k.val = arch_abi.LOW_MEM_BASE.val / 4096 ⦄ by
        unfold paging.KERNEL_LEAF_FIRST arch_abi.PAGE_SIZE; step*)
    have hge : kfirst.val ≤ vpage.val := by
      have : arch_abi.LOW_MEM_BASE.val / 4096 ≤ alias_va.val / 4096 := Nat.div_le_div_right hlo
      omega
    have hlt : vpage < paging.NUM_ENTRIES := by
      unfold paging.NUM_ENTRIES; scalar_tac
    have huflag : paging.flags.USER = ok 4#u64 := by
      suffices paging.flags.USER ⦃ x => x = 4#u64 ⦄ by
        obtain ⟨_, h, rfl⟩ := successful this; exact h
      unfold paging.flags.USER; step*
    obtain ⟨zeroE, hzeroE⟩ := hw.entryFromRaw 0#u64
    have hkl : live_paging.kernel_leaf M.eInst vpage 0#u64 = ok { index := vpage, entry := zeroE } := by
      unfold live_paging.kernel_leaf paging.kernel_leaf paging.is_kernel_leaf
      simp [hkfirstEq, hge, hlt, huflag, lift, hzeroE, Std.core.option.Option.expect, ofOption]
    obtain ⟨out, h1, es1, hwr, hm1⟩ := write_entry_ok hw vpage zeroE pre hvpageLt
    obtain ⟨h2, hinv, hm2⟩ := hw.invlpg alias_va hm1.post
    simp only [↓reduceIte, hkl, live_paging.write_kernel, paging.KernelWrite.impl.index,
      paging.KernelWrite.impl.entry, Std.bind_ok, Std.uncurry_apply_pair, hwr, hinv, WP.spec_ok]
    exact hm1.thenDo hm2

private theorem write_user_bytes_body_ok (hw : HwSpec M kf vb kcs uis pae)
    (va : U64) (bs : Slice U8) (pre : Snapshot s h st e) (hd : st.supply.core.fault_depth = 0#usize) :
    ∃ cf,
      mapping.write_user_bytes_loop0.body M.hwInst.PageHardwareInst M.eInst h st e va bs = ok cf ∧
      match cf with
      | .done (_, h', st', e') => Logs s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize
      | .cont (h', st', e', _, bs') => Logs s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize ∧ bs'.length < bs.length := by
  suffices mapping.write_user_bytes_loop0.body M.hwInst.PageHardwareInst M.eInst h st e va bs ⦃ cf =>
      match cf with
      | .done (_, h', st', e') => Logs s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize
      | .cont (h', st', e', _, bs') => Logs s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize ∧ bs'.length < bs.length ⦄ by
    obtain ⟨cf, hcf, hp⟩ := successful this; exact ⟨cf, hcf, hp⟩
  unfold mapping.write_user_bytes_loop0.body
  obtain ⟨emp, hemp, hempSpec⟩ := successful (Std.core.slice.Slice.is_empty_spec bs)
  rw [hemp, Std.bind_ok]
  cases emp with
  | true =>
    simp only [↓reduceIte, WP.spec_ok]
    exact ⟨pre.stay, hd⟩
  | false =>
    have hpos : 0 < bs.length := by
      have hne : bs.length ≠ 0 := by
        intro hz
        have : (false = true) := hempSpec.mpr hz
        cases this
      omega
    simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok]
    obtain ⟨r, hr, hrBound⟩ := userPage_new_valid (va &&& ~~~4095#u64)
    rw [hr, Std.bind_ok]
    cases r with
    | Err err => dsimp only; simp only [WP.spec_ok]; exact ⟨pre.stay, hd⟩
    | Ok page =>
      dsimp only
      have ⟨hp, valid⟩ := hrBound page rfl
      have hpageLt : (va &&& ~~~4095#u64).val < 140737488355328 := by
        rw [← hp]; rcases valid.2 with h | h <;> omega
      have hvaLt : va.val < 140737488355328 + 4096 := by
        have hle_bv : (va.bv &&& ~~~4095#64) ≤ va.bv := by bv_decide
        have hsub_bv : va.bv - (va.bv &&& ~~~4095#64) < 4096#64 := by bv_decide
        have hle : (va &&& ~~~4095#u64).val ≤ va.val := BitVec.le_def.mp hle_bv
        have hsub : (va.bv - (va.bv &&& ~~~4095#64)).toNat < 4096 := BitVec.lt_def.mp hsub_bv
        rw [BitVec.toNat_sub_of_le hle_bv] at hsub
        change (va.bv &&& ~~~4095#64).toNat < 140737488355328 at hpageLt
        change va.bv.toNat < 140737488355328 + 4096
        omega
      obtain ⟨r1, h1, st1, e1, hres, hm1, depth1, _, hbase, hlowR⟩ := resolve_user_page_in_ok hw page true (hrBound page rfl).2 hd pre
      simp only [hres, Std.bind_ok, Std.uncurry_apply_pair]
      cases r1 with
      | Err err => simp only [WP.spec_ok]; exact ⟨hm1, depth1⟩
      | Ok base =>
        have ⟨hbMod, hble⟩ := hbase base rfl
        have hoffLe := usize_and_4095_le (UScalar.cast .Usize va)
        have h4096 : (4096#usize).val = 4096 := by rfl
        obtain ⟨rem, hrem, hremVal⟩ := successful
          (UScalar.sub_spec (x := 4096#usize) (y := UScalar.cast .Usize va &&& 4095#usize) (by omega))
        have hremPos : 0 < rem.val := by omega
        let count := Std.core.cmp.impls.OrdUsize.min rem (Slice.len bs)
        have hbsLen : (Slice.len bs).val = bs.length := by simp [Slice.len]
        have hcountLeRem : count.val ≤ rem.val := by
          simp only [count, Std.core.cmp.impls.OrdUsize.min]; split <;> scalar_tac
        have hcountLeLen : count.val ≤ bs.length := by
          simp only [count, Std.core.cmp.impls.OrdUsize.min]; split <;> scalar_tac
        have hcountPos : 0 < count.val := by
          simp only [count, Std.core.cmp.impls.OrdUsize.min]; split <;> scalar_tac
        obtain ⟨addr, hadd, haddVal⟩ := successful
          (UScalar.add_spec (x := base) (y := UScalar.cast .Usize va &&& 4095#usize) (by scalar_tac))
        obtain ⟨s0, hs0, hs0Len⟩ := successful
          (show Std.core.slice.index.Slice.index
              (Std.core.slice.index.SliceIndexRangeToUsizeSlice U8) bs { «end» := count }
              ⦃ s0 => s0.length = count.val ⦄ by step*)
        have tgt : CheckedTarget s h1 st1 e1 addr s0.length :=
          resolved_target hw pre page (hrBound page rfl).2 hres hm1.post
            (fun hl => hlowR rfl hl base rfl) addr s0.length (by omega) (by omega)
        obtain ⟨h2, hcopy, hm2⟩ := hw.copyFrom addr s0 hm1.post tgt
        have hstart : high_paging.START = ok 549755813888#u64 := by
          unfold high_paging.START; rfl
        obtain ⟨bs1, hbs1, hbs1Len⟩ := successful
          (show Std.core.slice.index.Slice.index
              (Std.core.slice.index.SliceIndexRangeFromUsizeSlice U8) bs { start := count }
              ⦃ bs1 => bs1.length = bs.length - count.val ⦄ by step*)
        have hcount64 : (UScalar.cast .U64 count).val ≤ 4096 := by
          rw [UScalar.cast_val_eq]
          have : count.val ≤ 4096 := by omega
          exact le_trans (Nat.mod_le _ _) this
        obtain ⟨va1, hva1, _⟩ := successful
          (UScalar.add_spec (x := va) (y := UScalar.cast .U64 count) (by scalar_tac))
        simp only [Std.bind_ok, hrem, hadd]
        rw [hs0, Std.bind_ok, hcopy, Std.bind_ok, hstart, Std.bind_ok]
        by_cases hhi : va ≥ 549755813888#u64
        · obtain ⟨h3, es3, hclr, hm3⟩ := clear_high_alias_ok hw hm2.post
          simp only [hhi, ↓reduceIte, Array.to_slice_mut, lift, Std.bind_ok, Std.uncurry_apply_pair, hclr]
          rw [hbs1, Std.bind_ok, hva1, Std.bind_ok, WP.spec_ok]
          exact ⟨(hm1.thenMoves hm2).thenDo hm3, depth1, by omega⟩
        · simp only [hhi, ↓reduceIte, Std.bind_ok, Std.uncurry_apply_pair]
          rw [hbs1, Std.bind_ok, hva1, Std.bind_ok, WP.spec_ok]
          exact ⟨hm1.thenDo hm2, depth1, by omega⟩

private theorem write_user_bytes_loop0_ok (hw : HwSpec M kf vb kcs uis pae)
    (va : U64) (bs : Slice U8) (pre : Snapshot s h st e) (hd : st.supply.core.fault_depth = 0#usize) :
    ∃ b h' st' e',
      mapping.write_user_bytes_loop0 M.hwInst.PageHardwareInst M.eInst h st e va bs =
        ok (b, h', st', e') ∧ Logs s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
  have aux : ∀ (n : Nat) (h : M.H) (st : State) (e : Tables M) (va : U64) (bs : Slice U8),
      bs.length ≤ n → Snapshot s h st e → st.supply.core.fault_depth = 0#usize →
      ∃ b h' st' e',
        mapping.write_user_bytes_loop0 M.hwInst.PageHardwareInst M.eInst h st e va bs =
          ok (b, h', st', e') ∧ Logs s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
    intro n
    induction n with
    | zero =>
      intro h st e va bs hn pre hd
      rw [mapping.write_user_bytes_loop0, loop]
      dsimp only
      obtain ⟨cf, hcf, hpost⟩ := write_user_bytes_body_ok hw va bs pre hd
      rw [hcf, Std.bind_ok]
      cases cf with
      | done res => exact ⟨res.1, res.2.1, res.2.2.1, res.2.2.2, rfl, hpost⟩
      | cont nxt => exact False.elim (by have := hpost.2.2; omega)
    | succ n ih =>
      intro h st e va bs hn pre hd
      rw [mapping.write_user_bytes_loop0, loop]
      dsimp only
      obtain ⟨cf, hcf, hpost⟩ := write_user_bytes_body_ok hw va bs pre hd
      rw [hcf, Std.bind_ok]
      cases cf with
      | done res => exact ⟨res.1, res.2.1, res.2.2.1, res.2.2.2, rfl, hpost⟩
      | cont nxt =>
        rcases nxt with ⟨h1, st1, e1, va1, bs1⟩
        obtain ⟨hm1, d1, hlt⟩ := hpost
        obtain ⟨b, h2, st2, e2, hrun, hm2, d2⟩ := ih h1 st1 e1 va1 bs1 (by omega) hm1.post d1
        exact ⟨b, h2, st2, e2, hrun, hm1.thenDo hm2, d2⟩
  exact aux bs.length h st e va bs le_rfl pre hd

private theorem write_user_bytes_loop1_eq_loop0 (hw : M.H) (st : State) (e : Tables M)
    (va : U64) (bs : Slice U8) :
    mapping.write_user_bytes_loop1 M.hwInst.PageHardwareInst M.eInst hw st e va bs =
      mapping.write_user_bytes_loop0 M.hwInst.PageHardwareInst M.eInst hw st e va bs := rfl

/-- `mapping.write_user_bytes` succeeds
    with an accounted move. -/
theorem write_user_bytes_ok (hw : HwSpec M kf vb kcs uis pae)
    (va : U64) (bs : Slice U8) (pre : Snapshot s h st e) (hd : st.supply.core.fault_depth = 0#usize) :
    ∃ b h' st' e',
      mapping.write_user_bytes M.hwInst.PageHardwareInst M.eInst h st e va bs =
        ok (b, h', st', e') ∧ Logs s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
  suffices mapping.write_user_bytes M.hwInst.PageHardwareInst M.eInst h st e va bs ⦃ x =>
      Logs s h st e x.2.1 x.2.2.1 x.2.2.2 ∧ x.2.2.1.supply.core.fault_depth = 0#usize ⦄ by
    obtain ⟨⟨b, h', st', e'⟩, hrun, hm⟩ := successful this
    exact ⟨b, h', st', e', hrun, hm⟩
  unfold mapping.write_user_bytes
  obtain ⟨emp, hemp, _⟩ := successful (Std.core.slice.Slice.is_empty_spec bs)
  rw [hemp, Std.bind_ok]
  cases emp with
  | true => simp only [↓reduceIte, WP.spec_ok]; exact ⟨pre.stay, hd⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok]
    obtain ⟨r, hr, hrB⟩ := userPage_new_ok (va &&& ~~~4095#u64)
    rw [hr, Std.bind_ok]
    cases r with
    | Err err => dsimp only; simp only [WP.spec_ok]; exact ⟨pre.stay, hd⟩
    | Ok first =>
      dsimp only
      have hoffLe := usize_and_4095_le (UScalar.cast .Usize va)
      have h4096 : (4096#usize).val = 4096 := by rfl
      obtain ⟨rem, hrem, hremVal⟩ := successful
        (UScalar.sub_spec (x := 4096#usize) (y := UScalar.cast .Usize va &&& 4095#usize) (by omega))
      simp only [Std.bind_ok, hrem]
      by_cases hfit : Slice.len bs ≤ rem
      · simp only [hfit, ↓reduceIte]
        obtain ⟨dir, hdir⟩ := direct_page_ok hw e first true
        rw [hdir, Std.bind_ok]
        cases dir with
        | true =>
          have hp := (hrB first rfl).1
          have hlt := direct_page_lt_kernel hdir
          have hpv : first.val = va.val / 4096 * 4096 := by rw [hp]; exact u64_page_val va
          have hc := cast_u64_usize_small va (by omega)
          have hoff := usize_and_4095_eq_mod (UScalar.cast .Usize va)
          have hbs : (Slice.len bs).val = bs.length := by simp [Slice.len]
          have hfv : (Slice.len bs).val ≤ rem.val := hfit
          have hvF : ValidUserPage first := by
            obtain ⟨r', hr', hv⟩ := userPage_new_valid (va &&& ~~~4095#u64)
            rw [hr] at hr'
            exact (hv first (Result.ok_injective hr').symm).2
          have tgt := direct_page_target_u64 pre va first hp (hvF.2.imp_right And.left) hdir bs.length (by rw [hc] at hoff; omega)
          obtain ⟨h1, hcopy, hm⟩ := hw.copyFrom (UScalar.cast .Usize va) bs pre tgt
          simp only [↓reduceIte, Std.bind_ok, hcopy, WP.spec_ok]
          exact ⟨hm, hd⟩
        | false =>
          obtain ⟨g, hlock⟩ := hw.lock pre
          simp only [Bool.false_eq_true, ↓reduceIte, hlock, Std.bind_ok]
          obtain ⟨_, _, _, _, hrun, hm⟩ := write_user_bytes_loop0_ok hw va bs pre hd
          rw [hrun, WP.spec_ok]; exact hm
      · obtain ⟨g, hlock⟩ := hw.lock pre
        simp only [hfit, ↓reduceIte, hlock, Std.bind_ok]
        rw [write_user_bytes_loop1_eq_loop0]
        obtain ⟨_, _, _, _, hrun, hm⟩ := write_user_bytes_loop0_ok hw va bs pre hd
        rw [hrun, WP.spec_ok]; exact hm

/-! ## Allowed forms (via `CoreSteps`) -/

theorem load_user_vcpu_moves (hw : HwSpec M kf vb kcs uis pae)
    (va : U32) (pre : Snapshot s h st e) (hd : st.supply.core.fault_depth = 0#usize) :
    ∃ val h' st' e',
      mapping.load_user_vcpu_in M.hwInst.PageHardwareInst M.eInst h st e va =
        ok (val, h', st', e') ∧
      Moves s h st e h' st' e' ∧ (Ready st → Ready st') := by
  obtain ⟨v, h', st', e', run, m, r⟩ := load_user_vcpu_ok hw va pre hd
  exact ⟨v, h', st', e', run, hw.core.loadUserVcpu va pre run m, r⟩

theorem store_user_vcpu_moves (hw : HwSpec M kf vb kcs uis pae)
    (va val : U32) (pre : Snapshot s h st e) (hd : st.supply.core.fault_depth = 0#usize) :
    ∃ h' st' e',
      mapping.store_user_vcpu_in M.hwInst.PageHardwareInst M.eInst h st e va val =
        ok (h', st', e') ∧
      Moves s h st e h' st' e' := by
  obtain ⟨h', st', e', run, m⟩ := store_user_vcpu_ok hw va val pre hd
  exact ⟨h', st', e', run, hw.core.storeUserVcpu va val pre run m⟩

theorem write_user_bytes_moves (hw : HwSpec M kf vb kcs uis pae)
    (va : U64) (bs : Slice U8) (pre : Snapshot s h st e) (hd : st.supply.core.fault_depth = 0#usize) :
    ∃ b h' st' e',
      mapping.write_user_bytes M.hwInst.PageHardwareInst M.eInst h st e va bs =
        ok (b, h', st', e') ∧ Moves s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
  obtain ⟨b, h', st', e', run, m, d⟩ := write_user_bytes_ok hw va bs pre hd
  exact ⟨b, h', st', e', run, hw.core.writeUserBytes va bs pre run m, d⟩

end X86.RealDispatch
