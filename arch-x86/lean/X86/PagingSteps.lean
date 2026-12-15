import X86.DispatchState
import X86.ModeAlignment

/-!
  Discharging `CoreSteps.writeEntry` (`live_paging.write_entry`) and
  `CoreSteps.sync` (`paging.sync_pae_hw_pdpt_core`) from `ArchX86Core` + `HwSpec`.
-/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

private theorem ok_spec {α : Type} {m : Result α} {P : α → Prop} (hm : m ⦃ P ⦄) :
    ∃ x, m = ok x ∧ P x := by
  cases run : m with
  | ret x => rw [run, WP.spec_ok] at hm; exact ⟨x, rfl, hm⟩
  | vis ev k => rw [run] at hm; exact False.elim ((WP.spec_vis ev k).mp hm)
  | div => rw [run] at hm; exact False.elim (WP.spec_div.mp hm)

private theorem to_slice_from_slice (arr : Tables M) (sl : Slice M.E) (hlen : sl.length = 1048576) :
    Array.to_slice (Array.from_slice arr sl) = sl := by
  simp [Array.from_slice, Array.to_slice, hlen]

private theorem from_slice_to_slice (arr : Tables M) (arr' : Tables M) :
    Array.from_slice arr (Array.to_slice arr') = arr' := by
  simp [Array.from_slice, Array.to_slice]

private theorem root_base_for_mode_ok (b : Bool) :
    ∃ rb, paging.root_base_for_mode (if b then 3#usize else 2#usize)
      (if b then 512#usize else 1024#usize) = ok rb ∧
      rb.val < 1048576 := by
  cases b with
  | true =>
    have hg := X86.ModeAlignment.mode_geometry_core_spec .Pae
    have hspec : paging.root_base_for_mode 3#usize 512#usize ⦃ r => r.val < 1048576 ⦄ := by
      unfold paging.mode_geometry_core at hg
      simp only [WP.spec_ok] at hg
      exact WP.spec_mono hg.2.2.2.2.2 fun r ⟨_, hnr⟩ => by
        have := hnr (by intro h; cases h); omega
    obtain ⟨rb, hrb, hlt⟩ := ok_spec hspec
    exact ⟨rb, hrb, hlt⟩
  | false =>
    have hg := X86.ModeAlignment.mode_geometry_core_spec .Legacy
    have hspec : paging.root_base_for_mode 2#usize 1024#usize ⦃ r => r.val < 1048576 ⦄ := by
      unfold paging.mode_geometry_core at hg
      simp only [WP.spec_ok] at hg
      exact WP.spec_mono hg.2.2.2.2.2 fun r ⟨hl, _⟩ => by
        have := hl trivial; omega
    obtain ⟨rb, hrb, hlt⟩ := ok_spec hspec
    exact ⟨rb, hrb, hlt⟩

private theorem kernel_root_slot_ok (hw : HwSpec M kf vb kcs uis) (idx : Usize) :
    ∃ o, paging.kernel_root_slot M.eInst idx = ok o := by
  obtain ⟨b, hb, hepp⟩ := hw.entryPae
  obtain ⟨rb, hrb, hrbLt⟩ := root_base_for_mode_ok b
  unfold paging.kernel_root_slot
  rw [hb, Std.bind_ok]
  cases b with
  | true =>
    simp only [↓reduceIte, Std.bind_ok, Std.uncurry_apply_pair] at hepp hrb ⊢
    rw [hepp, Std.bind_ok, hrb, Std.bind_ok]
    obtain ⟨i, hi, hiVal⟩ := ok_spec (UScalar.add_spec (x := rb) (y := 5#usize) (by scalar_tac))
    rw [hi, Std.bind_ok]
    split
    · obtain ⟨i1, hi1, _⟩ := ok_spec (UScalar.add_spec (x := rb) (y := 512#usize) (by scalar_tac))
      rw [hi1, Std.bind_ok]
      split
      · obtain ⟨i2, hi2, _⟩ := ok_spec (UScalar.sub_spec (x := idx) (y := rb) (by scalar_tac))
        rw [hi2, Std.bind_ok]; exact ⟨_, rfl⟩
      · exact ⟨_, rfl⟩
    · exact ⟨_, rfl⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok, Std.uncurry_apply_pair] at hepp hrb ⊢
    rw [hepp, Std.bind_ok, hrb, Std.bind_ok]
    obtain ⟨i, hi, hiVal⟩ := ok_spec (UScalar.add_spec (x := rb) (y := 769#usize) (by scalar_tac))
    rw [hi, Std.bind_ok]
    split
    · obtain ⟨i1, hi1, _⟩ := ok_spec (UScalar.add_spec (x := rb) (y := 1024#usize) (by scalar_tac))
      rw [hi1, Std.bind_ok]
      split
      · obtain ⟨i2, hi2, _⟩ := ok_spec (UScalar.sub_spec (x := idx) (y := rb) (by scalar_tac))
        rw [hi2, Std.bind_ok]; exact ⟨_, rfl⟩
      · exact ⟨_, rfl⟩
    · exact ⟨_, rfl⟩

/-- Array-returning form of `live_paging.write_entry` for callers that thread `Array.to_slice`. -/
theorem write_entry_arr_ok (hw : HwSpec M kf vb kcs uis)
    (idx : Usize) (incoming : M.E) (pre : Snapshot s h st e) (hidx : idx.val < 1048576) :
    ∃ out h' e',
      live_paging.write_entry M.hwInst.PageHardwareInst M.eInst h (Array.to_slice e) idx incoming =
        ok (out, h', Array.to_slice e') ∧
      Moves s h st e h' st e' := by
  unfold live_paging.write_entry paging.write_live_entry
  obtain ⟨⟨t, back⟩, him, _, hback⟩ := ok_spec
    (Slice.index_mut_usize_spec (Array.to_slice e) idx (by simp [Array.to_slice]; omega))
  obtain ⟨rawIn, hrawIn⟩ := hw.entryRaw incoming
  obtain ⟨oldRaw, t1, hswap⟩ := hw.entrySwap t rawIn
  obtain ⟨out, hout⟩ := hw.entryFromRaw oldRaw
  obtain ⟨rootSlot, hslot⟩ := kernel_root_slot_ok hw idx
  let e1 := Array.from_slice e (back t1)
  have hts : Array.to_slice e1 = back t1 :=
    to_slice_from_slice e (back t1) (by rw [hback]; simp [Array.to_slice])
  have hmSet : Moves s h st e h st e1 := by
    dsimp only [e1]; rw [hback]
    exact hw.setEntry idx t1 pre hidx
  simp only [him, hrawIn, hswap, hout, hslot, Std.bind_ok, Std.uncurry_apply_pair]
  cases rootSlot with
  | none =>
    refine ⟨out, h, e1, ?_, hmSet⟩
    rw [hts]
  | some slot =>
    unfold live_paging.publish_kernel_root
    obtain ⟨g, hlock⟩ := hw.lock hmSet.post
    obtain ⟨h1, hstore, m1⟩ := hw.storeKernelRoot slot incoming hmSet.post
    obtain ⟨h2, hpub, m2⟩ := hw.publishGeneration m1.post
    simp only [hlock, hstore, hpub, Std.bind_ok]
    refine ⟨out, h2, e1, ?_, hmSet.thenDo (m1.thenDo m2)⟩
    rw [hts]

/-- Array-returning form of `paging.write_entry` with `PagingOps.Blanket`. -/
theorem paging_write_entry_arr_ok (hw : HwSpec M kf vb kcs uis)
    (idx : Usize) (incoming : M.E) (pre : Snapshot s h st e) (hidx : idx.val < 1048576) :
    ∃ out e' h',
      paging.write_entry M.eInst (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
        (Array.to_slice e) h idx incoming = ok (out, Array.to_slice e', h') ∧
      Moves s h st e h' st e' := by
  unfold paging.write_entry paging.write_live_entry paging.PagingOps.Blanket
    paging.PagingOps.Blanket.publish_kernel_root
  obtain ⟨⟨t, back⟩, him, _, hback⟩ := ok_spec
    (Slice.index_mut_usize_spec (Array.to_slice e) idx (by simp [Array.to_slice]; omega))
  obtain ⟨rawIn, hrawIn⟩ := hw.entryRaw incoming
  obtain ⟨oldRaw, t1, hswap⟩ := hw.entrySwap t rawIn
  obtain ⟨out, hout⟩ := hw.entryFromRaw oldRaw
  obtain ⟨rootSlot, hslot⟩ := kernel_root_slot_ok hw idx
  let e1 := Array.from_slice e (back t1)
  have hts : Array.to_slice e1 = back t1 :=
    to_slice_from_slice e (back t1) (by rw [hback]; simp [Array.to_slice])
  have hmSet : Moves s h st e h st e1 := by
    dsimp only [e1]; rw [hback]
    exact hw.setEntry idx t1 pre hidx
  simp only [him, hrawIn, hswap, hout, hslot, Std.bind_ok, Std.uncurry_apply_pair]
  cases rootSlot with
  | none =>
    refine ⟨out, e1, h, ?_, hmSet⟩
    rw [hts]
  | some slot =>
    unfold live_paging.publish_kernel_root
    obtain ⟨g, hlock⟩ := hw.lock hmSet.post
    obtain ⟨h1, hstore, m1⟩ := hw.storeKernelRoot slot incoming hmSet.post
    obtain ⟨h2, hpub, m2⟩ := hw.publishGeneration m1.post
    simp only [hlock, hstore, hpub, Std.bind_ok]
    refine ⟨out, e1, h2, ?_, hmSet.thenDo (m1.thenDo m2)⟩
    rw [hts]

/-- Discharges `CoreSteps.writeEntry` (`live_paging.write_entry`). -/
theorem write_entry_ok (hw : HwSpec M kf vb kcs uis)
    (idx : Usize) (incoming : M.E) (pre : Snapshot s h st e) (hidx : idx.val < 1048576) :
    ∃ out h' es,
      live_paging.write_entry M.hwInst.PageHardwareInst M.eInst h (Array.to_slice e) idx incoming =
        ok (out, h', es) ∧
      Moves s h st e h' st (Array.from_slice e es) := by
  obtain ⟨out, h', e', hwr, hm⟩ := write_entry_arr_ok hw idx incoming pre hidx
  exact ⟨out, h', Array.to_slice e', hwr, by rwa [from_slice_to_slice]⟩

private theorem encode_pae_pdpte_some (raw : U64) (bits : U32)
    (hge : 32 ≤ bits.val) (hle : bits.val ≤ 52)
    (haddr : (raw &&& paging.ADDR_MASK_64).val < 2 ^ bits.val) :
    ∃ v, paging.encode_pae_pdpte raw bits = ok (some v) := by
  unfold paging.encode_pae_pdpte
  have hnotlt : ¬(bits < 32#u32) := by scalar_tac
  have hnotgt : ¬(bits > 52#u32) := by scalar_tac
  have hpres : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
  have hwt : paging.flags.WRITE_THROUGH = ok 8#u64 := by unfold paging.flags.WRITE_THROUGH; rfl
  have hcd : paging.flags.CACHE_DISABLE = ok 16#u64 := by unfold paging.flags.CACHE_DISABLE; rfl
  simp only [hnotlt, hnotgt, ↓reduceIte, hpres, lift, Std.bind_ok]
  split
  · exact ⟨0#u64, rfl⟩
  · have hsh : ∃ lim, (1#u64 <<< bits) = ok lim ∧ lim.val = 2 ^ bits.val := by
      have hspec : (1#u64 <<< bits) ⦃ lim => lim.val = 2 ^ bits.val ⦄ := by
        step as ⟨lim, hlim⟩
        have hlt64 : 2 ^ bits.val < 2 ^ 64 := Nat.pow_lt_pow_right (by omega) (by omega)
        rw [hlim, Nat.shiftLeft_eq]
        have h64 : U64.size = 2 ^ 64 := by scalar_tac
        rw [h64, Nat.one_mul, Nat.mod_eq_of_lt hlt64]
      exact ok_spec hspec
    obtain ⟨lim, hlim, hlimVal⟩ := hsh
    rw [hlim, Std.bind_ok]
    have hnotge : ¬((raw &&& paging.ADDR_MASK_64) ≥ lim) := by scalar_tac
    simp only [hnotge, ↓reduceIte, hwt, hcd, Std.bind_ok]
    exact ⟨_, rfl⟩

private theorem root_base_val_lt (cpu : paging.CpuPaging) :
    ∃ r, paging.CpuPaging.root_base cpu = ok r ∧ r.val + 4 ≤ 1048576 := by
  suffices paging.CpuPaging.root_base cpu ⦃ r => r.val + 4 ≤ 1048576 ⦄ by
    obtain ⟨r, hr, hlt⟩ := ok_spec this; exact ⟨r, hr, hlt⟩
  unfold paging.CpuPaging.root_base paging.CpuPaging.geometry
  have hg := X86.ModeAlignment.mode_geometry_core_spec cpu.mode
  step with hg as ⟨g, _, _, _, _, _, hrb⟩
  step with hrb as ⟨r, hr_leg, hr_nonleg⟩
  cases hmode : cpu.mode with
  | Legacy => have := hr_leg hmode; omega
  | Pae => have := hr_nonleg (by rw [hmode]; intro h; cases h); omega
  | Compat => have := hr_nonleg (by rw [hmode]; intro h; cases h); omega

private theorem sync_loop0_ok (hw : HwSpec M kf vb kcs uis)
    (root : Usize) (hroot : root.val + 4 ≤ 1048576) (pre : Snapshot s h st e) :
    ∃ e',
      paging.sync_pae_hw_pdpt_core_loop0 M.eInst (Array.to_slice e) root 0#usize =
        ok (Array.to_slice e') ∧
      Moves s h st e h st e' := by
  have hspec : paging.sync_pae_hw_pdpt_core_loop0 M.eInst (Array.to_slice e) root 0#usize ⦃ sl =>
      ∃ e', sl = Array.to_slice e' ∧ Moves s h st e h st e' ⦄ := by
    unfold paging.sync_pae_hw_pdpt_core_loop0
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : Slice M.E × Usize) => 3 - i.val)
      (inv := fun ((sl, i) : Slice M.E × Usize) =>
        i.val ≤ 3 ∧ ∃ cur, sl = Array.to_slice cur ∧ Moves s h st e h st cur)
    · rintro ⟨sl, i⟩ ⟨hile, cur, rfl, mcur⟩
      unfold paging.sync_pae_hw_pdpt_core_loop0.body
      dsimp only
      by_cases hlt3 : i < 3#usize
      · obtain ⟨idx, hidx, hidxVal⟩ := ok_spec (UScalar.add_spec (x := root) (y := i) (by scalar_tac))
        have hidxLt : idx.val < (Array.to_slice cur).length := by simp [Array.to_slice]; scalar_tac
        have hidxLtSlice : idx < Slice.len (Array.to_slice cur) := by scalar_tac
        obtain ⟨t, ht, _⟩ := ok_spec (Slice.index_usize_spec (Array.to_slice cur) idx hidxLt)
        obtain ⟨b, hb⟩ := hw.entryPresent t
        obtain ⟨i', hi', hi'Val⟩ := ok_spec (UScalar.add_spec (x := i) (y := 1#usize) (by scalar_tac))
        simp only [hlt3, ↓reduceIte, hidx, hidxLtSlice, ht, hb, Std.bind_ok]
        cases b with
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, hi', Std.bind_ok, WP.spec_ok]
          exact ⟨⟨by scalar_tac, cur, rfl, mcur⟩, by scalar_tac⟩
        | true =>
          obtain ⟨raw, hraw⟩ := hw.entryRaw t
          have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
          obtain ⟨t2, ht2⟩ := hw.entryFromRaw (raw &&& ~~~4#u64)
          obtain ⟨sl', hsl', hlen', _⟩ := ok_spec
            (Slice.update_spec (Array.to_slice cur) idx t2 hidxLt)
          have hupd : (Array.to_slice cur).update idx t2 = ok ((Array.to_slice cur).set idx t2) := by
            simpa [Slice.update, hidxLt] using hsl'
          have hm := hw.setEntry idx t2 mcur.post (by scalar_tac)
          have hsetLen : ((Array.to_slice cur).set idx t2).length = 1048576 := by
            simp [Array.to_slice]
          have hts := to_slice_from_slice cur ((Array.to_slice cur).set idx t2) hsetLen
          simp only [↓reduceIte, hraw, hu, lift, ht2, hupd, hi', Std.bind_ok, WP.spec_ok]
          exact ⟨⟨by scalar_tac, Array.from_slice cur ((Array.to_slice cur).set idx t2),
            hts.symm, mcur.thenDo hm⟩, by scalar_tac⟩
      · simp only [hlt3, ↓reduceIte, WP.spec_ok]
        exact ⟨cur, rfl, mcur⟩
    · exact ⟨by scalar_tac, e, rfl, pre.stay⟩
  obtain ⟨sl, hsl, e', rfl, hm⟩ := ok_spec hspec
  exact ⟨e', hsl, hm⟩

private theorem sync_loop2_ok (hw : HwSpec M kf vb kcs uis)
    (root : Usize) (hroot : root.val + 4 ≤ 1048576) (pre : Snapshot s h st e) :
    ∃ e',
      paging.sync_pae_hw_pdpt_core_loop2 M.eInst (Array.to_slice e) root 0#usize =
        ok (Array.to_slice e') ∧
      Moves s h st e h st e' := by
  have hspec : paging.sync_pae_hw_pdpt_core_loop2 M.eInst (Array.to_slice e) root 0#usize ⦃ sl =>
      ∃ e', sl = Array.to_slice e' ∧ Moves s h st e h st e' ⦄ := by
    unfold paging.sync_pae_hw_pdpt_core_loop2
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : Slice M.E × Usize) => 3 - i.val)
      (inv := fun ((sl, i) : Slice M.E × Usize) =>
        i.val ≤ 3 ∧ ∃ cur, sl = Array.to_slice cur ∧ Moves s h st e h st cur)
    · rintro ⟨sl, i⟩ ⟨hile, cur, rfl, mcur⟩
      unfold paging.sync_pae_hw_pdpt_core_loop2.body
      dsimp only
      by_cases hlt3 : i < 3#usize
      · obtain ⟨idx, hidx, hidxVal⟩ := ok_spec (UScalar.add_spec (x := root) (y := i) (by scalar_tac))
        have hidxLt : idx.val < (Array.to_slice cur).length := by simp [Array.to_slice]; scalar_tac
        have hidxLtSlice : idx < Slice.len (Array.to_slice cur) := by scalar_tac
        obtain ⟨t, ht, _⟩ := ok_spec (Slice.index_usize_spec (Array.to_slice cur) idx hidxLt)
        obtain ⟨b, hb⟩ := hw.entryPresent t
        obtain ⟨i', hi', hi'Val⟩ := ok_spec (UScalar.add_spec (x := i) (y := 1#usize) (by scalar_tac))
        simp only [hlt3, ↓reduceIte, hidx, hidxLtSlice, ht, hb, Std.bind_ok]
        cases b with
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, hi', Std.bind_ok, WP.spec_ok]
          exact ⟨⟨by scalar_tac, cur, rfl, mcur⟩, by scalar_tac⟩
        | true =>
          obtain ⟨raw, hraw⟩ := hw.entryRaw t
          have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
          obtain ⟨t2, ht2⟩ := hw.entryFromRaw (raw ||| 4#u64)
          obtain ⟨sl', hsl', hlen', _⟩ := ok_spec
            (Slice.update_spec (Array.to_slice cur) idx t2 hidxLt)
          have hupd : (Array.to_slice cur).update idx t2 = ok ((Array.to_slice cur).set idx t2) := by
            simpa [Slice.update, hidxLt] using hsl'
          have hm := hw.setEntry idx t2 mcur.post (by scalar_tac)
          have hsetLen : ((Array.to_slice cur).set idx t2).length = 1048576 := by
            simp [Array.to_slice]
          have hts := to_slice_from_slice cur ((Array.to_slice cur).set idx t2) hsetLen
          simp only [↓reduceIte, hraw, hu, lift, ht2, hupd, hi', Std.bind_ok, WP.spec_ok]
          exact ⟨⟨by scalar_tac, Array.from_slice cur ((Array.to_slice cur).set idx t2),
            hts.symm, mcur.thenDo hm⟩, by scalar_tac⟩
      · simp only [hlt3, ↓reduceIte, WP.spec_ok]
        exact ⟨cur, rfl, mcur⟩
    · exact ⟨by scalar_tac, e, rfl, pre.stay⟩
  obtain ⟨sl, hsl, e', rfl, hm⟩ := ok_spec hspec
  exact ⟨e', hsl, hm⟩

private theorem sync_loop1_ok (hw : HwSpec M kf vb kcs uis)
    (bits : U32) (root : Usize) (hp : paging.HwPdpt) (hroot : root.val + 4 ≤ 1048576)
    (pre : Snapshot s h st e) (hbits : M.hwInst.PageHardwareInst.physical_bits h = ok bits) :
    ∃ hp',
      paging.sync_pae_hw_pdpt_core_loop1 M.eInst hp (Array.to_slice e) bits root true 0#usize =
        ok (hp', true) := by
  have hspec : paging.sync_pae_hw_pdpt_core_loop1 M.eInst hp (Array.to_slice e) bits root true 0#usize ⦃ res =>
      res.2 = true ⦄ := by
    unfold paging.sync_pae_hw_pdpt_core_loop1
    apply loop.spec_decr_nat
      (measure := fun ((_, _, j) : paging.HwPdpt × Bool × Usize) => 4 - j.val)
      (inv := fun ((_, ok1, j) : paging.HwPdpt × Bool × Usize) => ok1 = true ∧ j.val ≤ 4)
    · rintro ⟨curHp, ok1, j⟩ ⟨rfl, hjle⟩
      unfold paging.sync_pae_hw_pdpt_core_loop1.body
      dsimp only
      by_cases hlt4 : j < 4#usize
      · obtain ⟨idx, hidx, hidxVal⟩ := ok_spec (UScalar.add_spec (x := root) (y := j) (by scalar_tac))
        have hidxLt : idx.val < (Array.to_slice e).length := by simp [Array.to_slice]; scalar_tac
        have hidxLtSlice : idx < Slice.len (Array.to_slice e) := by scalar_tac
        obtain ⟨t, ht, htEq⟩ := ok_spec (Slice.index_usize_spec (Array.to_slice e) idx hidxLt)
        obtain ⟨raw, hraw⟩ := hw.entryRaw t
        obtain ⟨hge, hle, hvalid⟩ := hw.validPdpt pre hbits
        have htSome : e.val[idx.val]? = some t := by
          have hltE : idx.val < e.val.length := by have := e.property; scalar_tac
          rw [List.getElem?_eq_getElem hltE]
          congr 1
          simpa [Array.to_slice, List.getElem!_eq_getElem?_getD, hltE] using htEq.symm
        obtain ⟨v, hv⟩ := encode_pae_pdpte_some raw bits hge hle
          (hvalid idx t raw (by scalar_tac) htSome hraw)
        obtain ⟨hp', hupd, _⟩ := ok_spec (Array.update_spec curHp j v (by scalar_tac))
        obtain ⟨j', hj', hj'Val⟩ := ok_spec (UScalar.add_spec (x := j) (y := 1#usize) (by scalar_tac))
        simp only [↓reduceIte, hlt4, hidx, hidxLtSlice, ht, hraw, hv, hupd, hj', Std.bind_ok,
          Std.uncurry_apply_pair, WP.spec_ok]
        exact ⟨⟨trivial, by scalar_tac⟩, by scalar_tac⟩
      · simp only [↓reduceIte, hlt4, WP.spec_ok]
    · exact ⟨rfl, by scalar_tac⟩
  obtain ⟨⟨hp', ok'⟩, hres, hok⟩ := ok_spec hspec
  subst hok
  exact ⟨hp', hres⟩

private theorem sync_loop3_ok (hw : HwSpec M kf vb kcs uis)
    (bits : U32) (root : Usize) (hp : paging.HwPdpt) (hroot : root.val + 4 ≤ 1048576)
    (pre : Snapshot s h st e) (hbits : M.hwInst.PageHardwareInst.physical_bits h = ok bits) :
    ∃ hp',
      paging.sync_pae_hw_pdpt_core_loop3 M.eInst hp (Array.to_slice e) bits root true 0#usize =
        ok (hp', true) := by
  have hspec : paging.sync_pae_hw_pdpt_core_loop3 M.eInst hp (Array.to_slice e) bits root true 0#usize ⦃ res =>
      res.2 = true ⦄ := by
    unfold paging.sync_pae_hw_pdpt_core_loop3
    apply loop.spec_decr_nat
      (measure := fun ((_, _, j) : paging.HwPdpt × Bool × Usize) => 4 - j.val)
      (inv := fun ((_, ok1, j) : paging.HwPdpt × Bool × Usize) => ok1 = true ∧ j.val ≤ 4)
    · rintro ⟨curHp, ok1, j⟩ ⟨rfl, hjle⟩
      unfold paging.sync_pae_hw_pdpt_core_loop3.body
      dsimp only
      by_cases hlt4 : j < 4#usize
      · obtain ⟨idx, hidx, hidxVal⟩ := ok_spec (UScalar.add_spec (x := root) (y := j) (by scalar_tac))
        have hidxLt : idx.val < (Array.to_slice e).length := by simp [Array.to_slice]; scalar_tac
        have hidxLtSlice : idx < Slice.len (Array.to_slice e) := by scalar_tac
        obtain ⟨t, ht, htEq⟩ := ok_spec (Slice.index_usize_spec (Array.to_slice e) idx hidxLt)
        obtain ⟨raw, hraw⟩ := hw.entryRaw t
        obtain ⟨hge, hle, hvalid⟩ := hw.validPdpt pre hbits
        have htSome : e.val[idx.val]? = some t := by
          have hltE : idx.val < e.val.length := by have := e.property; scalar_tac
          rw [List.getElem?_eq_getElem hltE]
          congr 1
          simpa [Array.to_slice, List.getElem!_eq_getElem?_getD, hltE] using htEq.symm
        obtain ⟨v, hv⟩ := encode_pae_pdpte_some raw bits hge hle
          (hvalid idx t raw (by scalar_tac) htSome hraw)
        obtain ⟨hp', hupd, _⟩ := ok_spec (Array.update_spec curHp j v (by scalar_tac))
        obtain ⟨j', hj', hj'Val⟩ := ok_spec (UScalar.add_spec (x := j) (y := 1#usize) (by scalar_tac))
        simp only [↓reduceIte, hlt4, hidx, hidxLtSlice, ht, hraw, hv, hupd, hj', Std.bind_ok,
          Std.uncurry_apply_pair, WP.spec_ok]
        exact ⟨⟨trivial, by scalar_tac⟩, by scalar_tac⟩
      · simp only [↓reduceIte, hlt4, WP.spec_ok]
    · exact ⟨rfl, by scalar_tac⟩
  obtain ⟨⟨hp', ok'⟩, hres, hok⟩ := ok_spec hspec
  subst hok
  exact ⟨hp', hres⟩

/-- Array-returning form of `paging.sync_pae_hw_pdpt_core`. -/
theorem sync_pae_hw_pdpt_arr_ok (hw : HwSpec M kf vb kcs uis)
    (pre : Snapshot s h st e) (hbits : M.hwInst.PageHardwareInst.physical_bits h = ok bits)
    (p0 : paging.CpuPaging) (hmode : p0.mode = st.paging.mode) :
    ∃ p e',
      paging.sync_pae_hw_pdpt_core M.eInst p0 (Array.to_slice e) bits = ok (true, p, Array.to_slice e') ∧
      p.mode = p0.mode ∧
      Moves s h st e h { st with paging := p } e' := by
  unfold paging.sync_pae_hw_pdpt_core
  obtain ⟨isPae, hpae, _⟩ := hw.entryPae
  rw [hpae, Std.bind_ok]
  cases isPae with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    exact ⟨p0, e, rfl, rfl, hw.setCpuPaging p0 pre hmode⟩
  | true =>
    simp only [↓reduceIte]
    obtain ⟨root, hroot, hrootLt⟩ := root_base_val_lt p0
    rw [hroot, Std.bind_ok]
    cases hm0 : p0.mode with
    | Legacy =>
      exact ⟨p0, e, rfl, hm0, hw.setCpuPaging p0 pre hmode⟩
    | Pae =>
      obtain ⟨e1, hl0, m1⟩ := sync_loop0_ok hw root hrootLt pre
      obtain ⟨hp, hl1⟩ := sync_loop1_ok hw bits root p0.hw_pdpt hrootLt m1.post hbits
      refine ⟨{ p0 with hw_pdpt := hp }, e1, ?_, hm0,
        m1.thenDo (hw.setCpuPaging { p0 with hw_pdpt := hp } m1.post hmode)⟩
      simp only [hl0, hl1, Std.bind_ok, hm0]; rfl
    | Compat =>
      obtain ⟨e1, hl2, m1⟩ := sync_loop2_ok hw root hrootLt pre
      obtain ⟨hp, hl3⟩ := sync_loop3_ok hw bits root p0.hw_pdpt hrootLt m1.post hbits
      refine ⟨{ p0 with hw_pdpt := hp }, e1, ?_, hm0,
        m1.thenDo (hw.setCpuPaging { p0 with hw_pdpt := hp } m1.post hmode)⟩
      simp only [hl2, hl3, Std.bind_ok, hm0]; rfl

/-- Discharges `CoreSteps.sync` (`paging.sync_pae_hw_pdpt_core`). -/
theorem sync_pae_hw_pdpt_ok (hw : HwSpec M kf vb kcs uis)
    (pre : Snapshot s h st e) (hbits : M.hwInst.PageHardwareInst.physical_bits h = ok bits)
    (p0 : paging.CpuPaging) (hmode : p0.mode = st.paging.mode) :
    ∃ p es,
      paging.sync_pae_hw_pdpt_core M.eInst p0 (Array.to_slice e) bits = ok (true, p, es) ∧
      Moves s h st e h { st with paging := p } (Array.from_slice e es) := by
  obtain ⟨p, e', hsync, _, hm⟩ := sync_pae_hw_pdpt_arr_ok hw pre hbits p0 hmode
  exact ⟨p, Array.to_slice e', hsync, by rwa [from_slice_to_slice]⟩

end X86.RealDispatch
