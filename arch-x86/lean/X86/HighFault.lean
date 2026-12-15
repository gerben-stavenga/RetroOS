import X86.PagingSteps

/-!
  Discharging `high_paging.fault` from `ArchX86Core` + `HwSpec`.
  Also exports `high_read_table_ok`, `high_write_table_ok`, `high_table_core_ok`,
  and `resolve_high_pf_core_ok` for reuse by `high_paging.read_run` and `mapping`.
-/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}

private theorem ok_of_spec {α : Type} {m : Result α} {P : α → Prop} (hm : m ⦃ P ⦄) :
    ∃ x, m = ok x ∧ P x := by
  cases run : m with
  | ret x => rw [run, WP.spec_ok] at hm; exact ⟨x, rfl, hm⟩
  | vis ev k => rw [run] at hm; exact False.elim ((WP.spec_vis ev k).mp hm)
  | div => rw [run] at hm; exact False.elim (WP.spec_div.mp hm)

private theorem read_le_u64_ok (b : Slice U8) (off : Usize) (h : off.val + 7 < b.length) :
    ∃ v, paging.read_le_u64 b off = ok v := by
  have hspec : paging.read_le_u64 b off ⦃ _ => True ⦄ := by
    unfold paging.read_le_u64; step*
  obtain ⟨v, hv, _⟩ := ok_of_spec hspec
  exact ⟨v, hv⟩

private theorem write_le_u64_ok (b : Slice U8) (off : Usize) (v : U64) (h : off.val + 7 < b.length) :
    ∃ b', paging.write_le_u64 b off v = ok b' ∧ b'.length = b.length := by
  have hspec : paging.write_le_u64 b off v ⦃ b' => b'.length = b.length ⦄ := by
    unfold paging.write_le_u64; step*
    all_goals (simp_all; first | done | omega)
  exact ok_of_spec hspec

private theorem entry64_new_ok (p : U64) (rw u : Bool) :
    ∃ ent, paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry p rw u = ok ent := by
  have hspec : paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry p rw u ⦃ _ => True ⦄ := by
    unfold paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry
      paging.flags.PRESENT paging.flags.READ_WRITE paging.flags.USER
    dsimp only
    unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
    cases rw <;> cases u <;> simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, lift] <;> step*
  obtain ⟨ent, hent, _⟩ := ok_of_spec hspec
  exact ⟨ent, hent⟩

private theorem entry64_page_ok (ent : paging.Entry64) :
    ∃ p, paging.Entry.page.default paging.Entry64.Insts.Arch_x86_corePagingEntry ent = ok p := by
  have hspec : paging.Entry.page.default paging.Entry64.Insts.Arch_x86_corePagingEntry ent ⦃ _ => True ⦄ := by
    unfold paging.Entry.page.default paging.Entry64.Insts.Arch_x86_corePagingEntry
    dsimp only
    unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
      paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae
    simp only [↓reduceIte, Std.bind_ok, lift]
    step*
  obtain ⟨p, hp, _⟩ := ok_of_spec hspec
  exact ⟨p, hp⟩

theorem high_temp_swap_in_ok (hw : HwSpec M kf vb kcs uis)
    (frame : U64) (pre : Snapshot s h st e) :
    ∃ saved buf back,
      paging.HighTableOps.Blanket.temp_swap_in M.hwInst.PageHardwareInst h frame =
        ok ((saved, buf), back) ∧
      ∀ buf', Moves s h st e (back buf') st e := by
  unfold paging.HighTableOps.Blanket.temp_swap_in
  obtain ⟨ent, hent⟩ := entry64_new_ok frame true false
  obtain ⟨old, h1, hswap, m1⟩ := hw.swapTempEntry64 ent pre
  obtain ⟨saved, hsaved⟩ := entry64_page_ok old
  obtain ⟨temp, htemp, _, _, _⟩ := hw.tempAddress m1.post
  obtain ⟨h2, hinv, m2⟩ := hw.invlpg temp m1.post
  obtain ⟨buf, back, hbuf, mback⟩ := hw.tempBuffer m2.post
  refine ⟨saved, buf, back, ?_, fun buf' => m1.thenDo (m2.thenDo (mback buf'))⟩
  simp only [hent, hswap, hsaved, htemp, hinv, hbuf, Std.bind_ok, Std.uncurry_apply_pair]

theorem high_read_table_ok (hw : HwSpec M kf vb kcs uis)
    (frame : U64) (index : Usize) (hidx : index.val < 512) (pre : Snapshot s h st e) :
    ∃ v h',
      paging.high_read_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h frame index =
        ok (v, h') ∧
      Moves s h st e h' st e := by
  unfold paging.high_read_table
  obtain ⟨saved, buf, back, hsw1, m1⟩ := high_temp_swap_in_ok hw frame pre
  obtain ⟨off, hoff, hoffVal⟩ := ok_of_spec (UScalar.mul_spec (x := index) (y := 8#usize) (by scalar_tac))
  obtain ⟨v, hv⟩ := read_le_u64_ok (Array.to_slice buf) off (by simp [Array.to_slice]; scalar_tac)
  obtain ⟨_, a, back1, hsw2, m2⟩ := high_temp_swap_in_ok hw saved (m1 buf).post
  refine ⟨v, back1 a, ?_, (m1 buf).thenDo (m2 a)⟩
  simp only [paging.HighTableOps.Blanket, hsw1, hoff, lift, hv, hsw2, Std.bind_ok, Std.uncurry_apply_pair]

theorem high_write_table_ok (hw : HwSpec M kf vb kcs uis)
    (frame : U64) (index : Usize) (entry : paging.Entry64)
    (hidx : index.val < 512) (pre : Snapshot s h st e) :
    ∃ h',
      paging.high_write_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h frame index entry =
        ok h' ∧
      Moves s h st e h' st e := by
  unfold paging.high_write_table
  obtain ⟨saved, buf, back, hsw1, m1⟩ := high_temp_swap_in_ok hw frame pre
  obtain ⟨off, hoff, hoffVal⟩ := ok_of_spec (UScalar.mul_spec (x := index) (y := 8#usize) (by scalar_tac))
  obtain ⟨s1, hs1, _⟩ := write_le_u64_ok (Array.to_slice buf) off entry (by simp [Array.to_slice]; scalar_tac)
  let buf1 := Array.from_slice buf s1
  obtain ⟨_, a, back1, hsw2, m2⟩ := high_temp_swap_in_ok hw saved (m1 buf1).post
  refine ⟨back1 a, ?_, (m1 buf1).thenDo (m2 a)⟩
  simp only [paging.HighTableOps.Blanket, hsw1, hoff, lift, Array.to_slice_mut, hs1, hsw2,
    Std.bind_ok, Std.uncurry_apply_pair, buf1]

private theorem high_fill_table_loop_ok (fill : paging.Entry64) (buf : Array U8 4096#usize) :
    ∃ buf', paging.high_fill_table_loop fill buf 0#usize = ok buf' := by
  have hspec : paging.high_fill_table_loop fill buf 0#usize ⦃ _ => True ⦄ := by
    unfold paging.high_fill_table_loop
    apply loop.spec_decr_nat
      (measure := fun ((_, _, i) : paging.Entry64 × Array U8 4096#usize × Usize) => 512 - i.val)
      (inv := fun ((_, _, i) : paging.Entry64 × Array U8 4096#usize × Usize) => i.val ≤ 512)
    · rintro ⟨f, b, i⟩ hile
      unfold paging.high_fill_table_loop.body
      dsimp only
      by_cases hlt : i < 512#usize
      · obtain ⟨off, hoff, hoffVal⟩ := ok_of_spec (UScalar.mul_spec (x := i) (y := 8#usize) (by scalar_tac))
        obtain ⟨s1, hs1, _⟩ := write_le_u64_ok (Array.to_slice b) off f (by simp [Array.to_slice]; scalar_tac)
        obtain ⟨i1, hi1, _⟩ := ok_of_spec (UScalar.add_spec (x := i) (y := 1#usize) (by scalar_tac))
        simp only [hlt, ↓reduceIte, lift, Array.to_slice_mut, hoff, hs1, hi1, Std.bind_ok,
          Std.uncurry_apply_pair, WP.spec_ok]
        exact ⟨by scalar_tac, by scalar_tac⟩
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
    · scalar_tac
  obtain ⟨buf', hbuf', _⟩ := ok_of_spec hspec
  exact ⟨buf', hbuf'⟩

private theorem high_fill_table_ok (hw : HwSpec M kf vb kcs uis)
    (frame : U64) (fill : paging.Entry64) (pre : Snapshot s h st e) :
    ∃ h',
      paging.high_fill_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h frame fill =
        ok h' ∧
      Moves s h st e h' st e := by
  unfold paging.high_fill_table
  obtain ⟨saved, buf, back, hsw1, m1⟩ := high_temp_swap_in_ok hw frame pre
  obtain ⟨buf1, hloop⟩ := high_fill_table_loop_ok fill buf
  obtain ⟨_, a, back1, hsw2, m2⟩ := high_temp_swap_in_ok hw saved (m1 buf1).post
  refine ⟨back1 a, ?_, (m1 buf1).thenDo (m2 a)⟩
  simp only [paging.HighTableOps.Blanket, hsw1, hloop, hsw2, Std.bind_ok, Std.uncurry_apply_pair]

private theorem high_copy_phys_page_ok (hw : HwSpec M kf vb kcs uis)
    (src dst : U64) (pre : Snapshot s h st e) :
    ∃ h',
      paging.high_copy_phys_page (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h src dst =
        ok h' ∧
      Moves s h st e h' st e := by
  unfold paging.high_copy_phys_page
  obtain ⟨saved, buf, back, hsw1, m1⟩ := high_temp_swap_in_ok hw src pre
  let tmp := Array.repeat 4096#usize 0#u8
  have hs2_spec : core.slice.Slice.copy_from_slice core.marker.CopyU8 (Array.to_slice tmp) (Array.to_slice buf) ⦃ _ => True ⦄ := by
    step*
  obtain ⟨s2, hs2, _⟩ := ok_of_spec hs2_spec
  let tmp1 := Array.from_slice tmp s2
  obtain ⟨_, buf1, back1, hsw2, m2⟩ := high_temp_swap_in_ok hw dst (m1 buf).post
  have hs5_spec : core.slice.Slice.copy_from_slice core.marker.CopyU8 (Array.to_slice buf1) (Array.to_slice tmp1) ⦃ _ => True ⦄ := by
    step*
  obtain ⟨s5, hs5, _⟩ := ok_of_spec hs5_spec
  let buf2 := Array.from_slice buf1 s5
  obtain ⟨_, a, back2, hsw3, m3⟩ := high_temp_swap_in_ok hw saved (m2 buf2).post
  refine ⟨back2 a, ?_, (m1 buf).thenDo ((m2 buf2).thenDo (m3 a))⟩
  simp only [paging.HighTableOps.Blanket, hsw1, hsw2, hsw3, lift, Array.to_slice_mut, hs2, hs5,
    Std.bind_ok, Std.uncurry_apply_pair, tmp, tmp1, buf2]

private theorem release_page_high_ok (hw : HwSpec M kf vb kcs uis)
    (page : U64) (pre : Snapshot s h st e) :
    ∃ sup' h',
      paging.release_page_high
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) st.supply h page = ok (sup', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current = st.supply.core.fault_pages_current ∧
      Moves s h st e h' { st with supply := sup' } e := by
  unfold paging.release_page_high
  obtain ⟨o, sup1, hrel, hd, hres, hcur, m1⟩ := hw.supplyReleaseLink page pre
  have hrel' : arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.release_page_link
      st.supply page = ok (o, sup1) := hrel
  simp only [hrel', Std.bind_ok, Std.uncurry_apply_pair]
  cases o with
  | none => exact ⟨sup1, h, rfl, hd, hres, hcur, m1⟩
  | some next =>
    obtain ⟨saved, buf, back, hsw1, m2⟩ := high_temp_swap_in_ok hw page m1.post
    obtain ⟨s1, hs1, _⟩ := write_le_u64_ok (Array.to_slice buf) 0#usize next (by simp [Array.to_slice])
    let buf1 := Array.from_slice buf s1
    obtain ⟨_, a, back1, hsw2, m3⟩ := high_temp_swap_in_ok hw saved (m2 buf1).post
    refine ⟨sup1, back1 a, ?_, hd, hres, hcur, m1.thenDo ((m2 buf1).thenDo (m3 a))⟩
    simp only [paging.HighTableOps.Blanket, hsw1, lift, Array.to_slice_mut, hs1, hsw2,
      Std.bind_ok, Std.uncurry_apply_pair, buf1]

private theorem high_table_core_loop_ok (hw : HwSpec M kf vb kcs uis)
    (old_page page : U64) (pre : Snapshot s h st e) :
    ∃ sup' h',
      paging.high_table_core_loop
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) st.supply h old_page page 0#usize =
        ok (sup', h') ∧
      sup'.core = st.supply.core ∧
      Moves s h st e h' { st with supply := sup' } e := by
  have hspec : paging.high_table_core_loop
      arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
      (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) st.supply h old_page page 0#usize ⦃ res =>
        res.1.core = st.supply.core ∧ Moves s h st e res.2 { st with supply := res.1 } e ⦄ := by
    unfold paging.high_table_core_loop
    apply loop.spec_decr_nat
      (measure := fun ((_, _, i) : arch_abi.backend.page_supply.PageSupply × M.H × Usize) => 512 - i.val)
      (inv := fun ((sup, curH, i) : arch_abi.backend.page_supply.PageSupply × M.H × Usize) =>
        i.val ≤ 512 ∧ sup.core = st.supply.core ∧ Moves s h st e curH { st with supply := sup } e)
    · rintro ⟨sup, curH, i⟩ ⟨hile, hcore, mcur⟩
      unfold paging.high_table_core_loop.body
      dsimp only
      by_cases hlt : i < 512#usize
      · obtain ⟨child, h1, hrd, m1⟩ := high_read_table_ok hw old_page i (by scalar_tac) mcur.post
        have howns : ∃ b, paging.Entry64.owns_frame child = ok b := by
          have hs : paging.Entry64.owns_frame child ⦃ _ => True ⦄ := by
            unfold paging.Entry64.owns_frame paging.flags.PRESENT paging.flags.FOREIGN paging.flags.NO_ACCESS
            step*
          obtain ⟨b, hb, _⟩ := ok_of_spec hs; exact ⟨b, hb⟩
        obtain ⟨b, hb⟩ := howns
        have hclr : ∃ c1, paging.Entry64.clear_hw_writable child = ok c1 := by
          have hs : paging.Entry64.clear_hw_writable child ⦃ _ => True ⦄ := by
            unfold paging.Entry64.clear_hw_writable paging.flags.READ_WRITE; step*
          obtain ⟨c1, hc1, _⟩ := ok_of_spec hs; exact ⟨c1, hc1⟩
        obtain ⟨c1, hc1⟩ := hclr
        obtain ⟨i1, hi1, _⟩ := ok_of_spec (UScalar.add_spec (x := i) (y := 1#usize) (by scalar_tac))
        simp only [hlt, ↓reduceIte, hrd, hb, Std.bind_ok, Std.uncurry_apply_pair]
        cases b with
        | false =>
          obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw page i child (by scalar_tac) m1.post
          simp only [Bool.false_eq_true, ↓reduceIte, hwr, hi1, Std.bind_ok,
            Std.uncurry_apply_pair, WP.spec_ok]
          exact ⟨⟨by scalar_tac, hcore, mcur.thenDo (m1.thenDo m2)⟩, by scalar_tac⟩
        | true =>
          have hpn : ∃ pn, paging.Entry64.page_num c1 = ok pn := by
            have hs : paging.Entry64.page_num c1 ⦃ _ => True ⦄ := by
              unfold paging.Entry64.page_num; step*
            obtain ⟨pn, hpn, _⟩ := ok_of_spec hs; exact ⟨pn, hpn⟩
          obtain ⟨pn, hpn⟩ := hpn
          obtain ⟨_, hret⟩ := hw.supplyRetain sup pn
          obtain ⟨h2, hwrOld, m2⟩ := high_write_table_ok hw old_page i c1 (by scalar_tac) m1.post
          obtain ⟨h3, hwrNew, m3⟩ := high_write_table_ok hw page i c1 (by scalar_tac) m2.post
          have hretOps :
              arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.retain
                sup pn = ok (‹Bool›, sup) := by
            unfold arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.retain
            rw [hret, Std.bind_ok]
          simp only [↓reduceIte, hc1, hpn, hretOps, hwrOld, hwrNew, hi1, Std.bind_ok,
            Std.uncurry_apply_pair, WP.spec_ok]
          exact ⟨⟨by scalar_tac, hcore, mcur.thenDo (m1.thenDo (m2.thenDo m3))⟩, by scalar_tac⟩
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
        exact ⟨hcore, mcur⟩
    · exact ⟨by scalar_tac, rfl, pre.stay⟩
  obtain ⟨⟨sup', h'⟩, hrun, hcore, hm⟩ := ok_of_spec hspec
  exact ⟨sup', h', hrun, hcore, hm⟩

theorem high_table_core_ok (hw : HwSpec M kf vb kcs uis)
    (entry : paging.Entry64) (pre : Snapshot s h st e)
    (hdepth : st.supply.core.fault_depth ≠ 0#usize)
    (hres : 1 ≤ st.supply.core.reserve.count.val) :
    ∃ p sup' inp' entry' h',
      paging.high_table_core
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) st.supply st.input entry h =
        ok (some p, sup', inp', entry', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      Moves s h st e h' { st with supply := sup', input := inp' } e := by
  unfold paging.high_table_core
  have hpres : ∃ b, paging.Entry64.is_present entry = ok b := by
    have hs : paging.Entry64.is_present entry ⦃ _ => True ⦄ := by
      unfold paging.Entry64.is_present paging.flags.PRESENT; step*
    obtain ⟨b, hb, _⟩ := ok_of_spec hs; exact ⟨b, hb⟩
  obtain ⟨b, hb⟩ := hpres
  rw [hb, Std.bind_ok]
  cases b with
  | false =>
    obtain ⟨page, sup1, inp1, htake, hd1, hres1, hcur1, m1⟩ := hw.supplyTakePage pre hdepth hres
    obtain ⟨h1, hfill, m2⟩ := high_fill_table_ok hw page entry m1.post
    have hsh : ∃ s1, (page <<< 12#i32) = ok s1 := by
      have hs : (page <<< 12#i32) ⦃ _ => True ⦄ := by step*
      obtain ⟨s1, hs1, _⟩ := ok_of_spec hs; exact ⟨s1, hs1⟩
    obtain ⟨s1, hs1⟩ := hsh
    have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
    have hrw : paging.flags.READ_WRITE = ok 2#u64 := by unfold paging.flags.READ_WRITE; rfl
    have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
    simp only [Bool.false_eq_true, ↓reduceIte, htake, hfill, hs1, hp, hrw, hu, lift,
      Std.bind_ok, Std.uncurry_apply_pair]
    exact ⟨page, sup1, inp1, _, h1, rfl, hd1, by omega, by omega, m1.thenDo m2⟩
  | true =>
    have hpn : ∃ pn, paging.Entry64.page_num entry = ok pn := by
      have hs : paging.Entry64.page_num entry ⦃ _ => True ⦄ := by
        unfold paging.Entry64.page_num; step*
      obtain ⟨pn, hpn, _⟩ := ok_of_spec hs; exact ⟨pn, hpn⟩
    obtain ⟨old_page, hpn⟩ := hpn
    obtain ⟨refs, hrefs⟩ := hw.supplyRefs st.supply old_page
    have hrefsOps :
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.references
          st.supply old_page = ok refs := hrefs
    simp only [↓reduceIte, hpn, hrefsOps, Std.bind_ok]
    by_cases hgt : refs > 1#u32
    · obtain ⟨page, sup1, inp1, htake, hd1, hres1, hcur1, m1⟩ := hw.supplyTakePage pre hdepth hres
      obtain ⟨h1, hfill, m2⟩ := high_fill_table_ok hw page 0#u64 m1.post
      obtain ⟨sup2, h2, hloop, hcore2, m3⟩ := high_table_core_loop_ok hw old_page page m2.post
      obtain ⟨sup3, h3, hrel, hd3, hres3, hcur3, m4⟩ := release_page_high_ok hw old_page m3.post
      have hsh : ∃ s1, (page <<< 12#i32) = ok s1 := by
        have hs : (page <<< 12#i32) ⦃ _ => True ⦄ := by step*
        obtain ⟨s1, hs1, _⟩ := ok_of_spec hs; exact ⟨s1, hs1⟩
      obtain ⟨s1, hs1⟩ := hsh
      have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
      have hrw : paging.flags.READ_WRITE = ok 2#u64 := by unfold paging.flags.READ_WRITE; rfl
      have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
      simp only [hgt, ↓reduceIte, htake, hfill, hloop, hrel, hs1, hp, hrw, hu, lift,
        Std.bind_ok, Std.uncurry_apply_pair]
      refine ⟨page, sup3, inp1, _, h3, rfl, ?_, ?_, ?_,
        m1.thenDo (m2.thenDo (m3.thenDo m4))⟩
      · simp only [hd3, hcore2, hd1]
      · simp only [hcore2] at hres3; omega
      · simp only [hcur3, hcore2]; omega
    · have hwr : ∃ e1, paging.Entry64.with_hw_writable entry = ok e1 := by
        have hs : paging.Entry64.with_hw_writable entry ⦃ _ => True ⦄ := by
          unfold paging.Entry64.with_hw_writable paging.flags.READ_WRITE; step*
        obtain ⟨e1, he1, _⟩ := ok_of_spec hs; exact ⟨e1, he1⟩
      obtain ⟨e1, he1⟩ := hwr
      simp only [hgt, ↓reduceIte, he1, Std.bind_ok]
      exact ⟨old_page, st.supply, st.input, e1, h, rfl, rfl, by omega, by omega, pre.stay⟩

private theorem cow_high_leaf_pf_ok (hw : HwSpec M kf vb kcs uis)
    (e0 : paging.Entry64) (pre : Snapshot s h st e)
    (hdepth : st.supply.core.fault_depth ≠ 0#usize)
    (hres : 1 ≤ st.supply.core.reserve.count.val) :
    ∃ e' sup' inp' h',
      pf.cow_high_leaf_pf
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) e0 st.supply st.input h =
        ok (e', sup', inp', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      Moves s h st e h' { st with supply := sup', input := inp' } e := by
  unfold pf.cow_high_leaf_pf
  have hpn : ∃ pn, paging.Entry64.page_num e0 = ok pn := by
    have hs : paging.Entry64.page_num e0 ⦃ _ => True ⦄ := by unfold paging.Entry64.page_num; step*
    obtain ⟨pn, hpn, _⟩ := ok_of_spec hs; exact ⟨pn, hpn⟩
  obtain ⟨old_page, hpn⟩ := hpn
  have hfor : ∃ b, paging.Entry64.is_foreign e0 = ok b := by
    have hs : paging.Entry64.is_foreign e0 ⦃ _ => True ⦄ := by
      unfold paging.Entry64.is_foreign paging.flags.FOREIGN; step*
    obtain ⟨b, hb, _⟩ := ok_of_spec hs; exact ⟨b, hb⟩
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
    obtain ⟨r, hr, _⟩ := ok_of_spec hs; exact ⟨r, hr⟩
  have hwhw : ∀ x, ∃ y, paging.Entry64.with_hw_writable x = ok y := by
    intro x
    have hs : paging.Entry64.with_hw_writable x ⦃ _ => True ⦄ := by
      unfold paging.Entry64.with_hw_writable paging.flags.READ_WRITE; step*
    obtain ⟨y, hy, _⟩ := ok_of_spec hs; exact ⟨y, hy⟩
  rw [hpn, Std.bind_ok, hb, Std.bind_ok]
  cases b with
  | true =>
    obtain ⟨page, sup1, inp1, htake, hd1, hres1, hcur1, m1⟩ := hw.supplyTakePage pre hdepth hres
    obtain ⟨h1, hcp, m2⟩ := high_copy_phys_page_ok hw old_page page m1.post
    obtain ⟨e02, he02⟩ := hremap page
    obtain ⟨ef, hef⟩ := hwhw e02
    simp only [↓reduceIte, htake, Std.core.option.Option.expect, ofOption, hcp, he02, hef,
      Std.bind_ok, Std.uncurry_apply_pair]
    exact ⟨ef, sup1, inp1, h1, rfl, hd1, by omega, by omega, m1.thenDo m2⟩
  | false =>
    obtain ⟨refs, hrefs⟩ := hw.supplyRefs st.supply old_page
    have hrefsOps :
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.references
          st.supply old_page = ok refs := hrefs
    simp only [Bool.false_eq_true, ↓reduceIte, hrefsOps, Std.bind_ok]
    by_cases hgt : refs > 1#u32
    · obtain ⟨page, sup1, inp1, htake, hd1, hres1, hcur1, m1⟩ := hw.supplyTakePage pre hdepth hres
      obtain ⟨h1, hcp, m2⟩ := high_copy_phys_page_ok hw old_page page m1.post
      obtain ⟨sup2, h2, hrel, hd2, hres2, hcur2, m3⟩ := release_page_high_ok hw old_page m2.post
      obtain ⟨e02, he02⟩ := hremap page
      obtain ⟨ef, hef⟩ := hwhw e02
      simp only [hgt, ↓reduceIte, Bool.false_eq_true, htake, Std.core.option.Option.expect,
        ofOption, hcp, hrel, he02, hef, Std.bind_ok, Std.uncurry_apply_pair]
      exact ⟨ef, sup2, inp1, h2, rfl, hd2.trans hd1,
        by simp only at hres2; omega, by simp only [hcur2]; omega,
        m1.thenDo (m2.thenDo m3)⟩
    · obtain ⟨ef, hef⟩ := hwhw e0
      simp only [hgt, ↓reduceIte, hef, Std.bind_ok, Std.uncurry_apply_pair]
      exact ⟨ef, st.supply, st.input, h, rfl, rfl, by omega, by omega, pre.stay⟩

private theorem resolve_high_leaf_pf_ok (hw : HwSpec M kf vb kcs uis)
    (pt_frame : U64) (i0 : Usize) (write_access execute : Bool)
    (hi0 : i0.val < 512) (pre : Snapshot s h st e)
    (hdepth : st.supply.core.fault_depth ≠ 0#usize)
    (hres : 1 ≤ st.supply.core.reserve.count.val) :
    ∃ o sup' inp' h',
      pf.resolve_high_leaf_pf
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) pt_frame i0 write_access execute
        st.supply st.input h = ok (o, sup', inp', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      (∀ f, o = some f → f.val < 2 ^ 52) ∧
      Moves s h st e h' { st with supply := sup', input := inp' } e := by
  unfold pf.resolve_high_leaf_pf
  obtain ⟨e0, h1, hrd, m1⟩ := high_read_table_ok hw pt_frame i0 hi0 pre
  simp only [hrd, Std.bind_ok, Std.uncurry_apply_pair]
  by_cases hz : e0 = 0#u64
  · simp only [hz, ↓reduceIte]
    exact ⟨none, st.supply, st.input, h1, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1⟩
  · have hpres : ∃ b, paging.Entry64.is_present e0 = ok b := by
      have hs : paging.Entry64.is_present e0 ⦃ _ => True ⦄ := by
        unfold paging.Entry64.is_present paging.flags.PRESENT; step*
      obtain ⟨b, hb, _⟩ := ok_of_spec hs; exact ⟨b, hb⟩
    obtain ⟨b, hb⟩ := hpres
    simp only [hz, ↓reduceIte, hb, Std.bind_ok]
    cases b with
    | true =>
      have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
      have hsr : paging.flags.SOFT_RO = ok 512#u64 := by unfold paging.flags.SOFT_RO; rfl
      have hnx' : ∃ nx, paging.flags.NO_EXECUTE = ok nx := by
        have hs : paging.flags.NO_EXECUTE ⦃ _ => True ⦄ := by unfold paging.flags.NO_EXECUTE; step*
        obtain ⟨nx, hnx, _⟩ := ok_of_spec hs; exact ⟨nx, hnx⟩
      obtain ⟨nx, hnxEq⟩ := hnx'
      have hwr_entry : ∀ (x : paging.Entry64), ∃ b1,
          paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry x = ok b1 := by
        intro x
        have hs : paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry x ⦃ _ => True ⦄ := by
          unfold paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry
            paging.flags.READ_WRITE; step*
        obtain ⟨b1, hb1, _⟩ := ok_of_spec hs; exact ⟨b1, hb1⟩
      have hpn_ok : ∀ (x : paging.Entry64), ∃ pn, paging.Entry64.page_num x = ok pn ∧ pn.val < 2 ^ 52 := by
        intro x
        have hs : paging.Entry64.page_num x ⦃ pn => pn.val < 2 ^ 52 ⦄ := by
          unfold paging.Entry64.page_num; step*
        obtain ⟨pn, hpn, hlt⟩ := ok_of_spec hs; exact ⟨pn, hpn, hlt⟩
      simp only [↓reduceIte, hu, lift, Std.bind_ok]
      by_cases hu0 : (e0 &&& 4#u64) = 0#u64
      · obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e0 hi0 m1.post
        simp only [hu0, ↓reduceIte, hwr, Std.bind_ok]
        exact ⟨none, st.supply, st.input, h2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
      · simp only [hu0, ↓reduceIte]
        -- Helper for the write/read completion branch
        have hfinish : ∃ o sup' inp' h',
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
            Moves s h st e h' { st with supply := sup', input := inp' } e := by
          cases write_access with
          | false =>
            obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e0 hi0 m1.post
            obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e0
            simp only [Bool.false_eq_true, ↓reduceIte, hwr, hpn, Std.bind_ok, Std.uncurry_apply_pair]
            exact ⟨some pn, st.supply, st.input, h2, rfl, rfl, by omega, by omega,
              (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo m2⟩
          | true =>
            obtain ⟨bw, hbw⟩ := hwr_entry e0
            cases bw with
            | true =>
              obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e0 hi0 m1.post
              obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e0
              simp only [↓reduceIte, hbw, hwr, hpn, Std.bind_ok, Std.uncurry_apply_pair]
              exact ⟨some pn, st.supply, st.input, h2, rfl, rfl, by omega, by omega,
                (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo m2⟩
            | false =>
              obtain ⟨e02, sup2, inp2, h2, hcow, hd2, hres2, hcur2, m2⟩ :=
                cow_high_leaf_pf_ok hw e0 m1.post hdepth hres
              obtain ⟨h3, hwr, m3⟩ := high_write_table_ok hw pt_frame i0 e02 hi0 m2.post
              obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e02
              simp only [↓reduceIte, Bool.false_eq_true, hbw, hcow, hwr, hpn, Std.bind_ok,
                Std.uncurry_apply_pair]
              exact ⟨some pn, sup2, inp2, h3, rfl, hd2, hres2, hcur2,
                (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo (m2.thenDo m3)⟩
        cases write_access with
        | true =>
          simp only [↓reduceIte, hsr, lift, Std.bind_ok]
          by_cases hro : (e0 &&& 512#u64) != 0#u64
          · obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e0 hi0 m1.post
            simp only [hro, ↓reduceIte, hwr, Std.bind_ok]
            exact ⟨none, st.supply, st.input, h2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
          · simp only [hro, ↓reduceIte]
            cases execute with
            | true =>
              simp only [↓reduceIte, hnxEq, lift, Std.bind_ok]
              by_cases hnxSet : (e0 &&& nx) != 0#u64
              · obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e0 hi0 m1.post
                simp only [hnxSet, ↓reduceIte, hwr, Std.bind_ok]
                exact ⟨none, st.supply, st.input, h2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
              · simp only [hnxSet, ↓reduceIte]
                simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
            | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases execute with
          | true =>
            simp only [↓reduceIte, hnxEq, lift, Std.bind_ok]
            by_cases hnxSet : (e0 &&& nx) != 0#u64
            · obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e0 hi0 m1.post
              simp only [hnxSet, ↓reduceIte, hwr, Std.bind_ok]
              exact ⟨none, st.supply, st.input, h2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
            · simp only [hnxSet, ↓reduceIte]
              simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte]
            simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
    | false =>
      have hresFlag : ∃ rf, pf.RESERVED = ok rf := by
        have hs : pf.RESERVED ⦃ _ => True ⦄ := by unfold pf.RESERVED paging.flags.NO_ACCESS; step*
        obtain ⟨rf, hrf, _⟩ := ok_of_spec hs; exact ⟨rf, hrf⟩
      obtain ⟨rf, hrf⟩ := hresFlag
      simp only [Bool.false_eq_true, ↓reduceIte, hrf, lift, Std.bind_ok]
      by_cases hrfz : (e0 &&& rf) = 0#u64
      · simp only [hrfz, ↓reduceIte]
        exact ⟨none, st.supply, st.input, h1, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1⟩
      · have hblk : ∃ blk, pf.BLOCKED = ok blk := by
          have hs : pf.BLOCKED ⦃ _ => True ⦄ := by unfold pf.BLOCKED; step*
          obtain ⟨blk, hblk, _⟩ := ok_of_spec hs; exact ⟨blk, hblk⟩
        obtain ⟨blk, hblk⟩ := hblk
        simp only [hrfz, ↓reduceIte, hblk, lift, Std.bind_ok]
        by_cases hblkSet : (e0 &&& blk) != 0#u64
        · simp only [hblkSet, ↓reduceIte]
          exact ⟨none, st.supply, st.input, h1, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1⟩
        · have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
          have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
          have hsr : paging.flags.SOFT_RO = ok 512#u64 := by unfold paging.flags.SOFT_RO; rfl
          have hnx' : ∃ nx, paging.flags.NO_EXECUTE = ok nx := by
            have hs : paging.flags.NO_EXECUTE ⦃ _ => True ⦄ := by unfold paging.flags.NO_EXECUTE; step*
            obtain ⟨nx, hnx, _⟩ := ok_of_spec hs; exact ⟨nx, hnx⟩
          obtain ⟨nx, hnxEq⟩ := hnx'
          have hwr_entry : ∀ (x : paging.Entry64), ∃ b1,
              paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry x = ok b1 := by
            intro x
            have hs : paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry x ⦃ _ => True ⦄ := by
              unfold paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry
                paging.flags.READ_WRITE; step*
            obtain ⟨b1, hb1, _⟩ := ok_of_spec hs; exact ⟨b1, hb1⟩
          have hpn_ok : ∀ (x : paging.Entry64), ∃ pn, paging.Entry64.page_num x = ok pn ∧ pn.val < 2 ^ 52 := by
            intro x
            have hs : paging.Entry64.page_num x ⦃ pn => pn.val < 2 ^ 52 ⦄ := by
              unfold paging.Entry64.page_num; step*
            obtain ⟨pn, hpn, hlt⟩ := ok_of_spec hs; exact ⟨pn, hpn, hlt⟩
          let e7 := (e0 &&& ~~~rf) ||| 1#u64
          simp only [hblkSet, ↓reduceIte, hp, hu, lift, Std.bind_ok]
          by_cases hu0 : (e7 &&& 4#u64) = 0#u64
          · obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e7 hi0 m1.post
            simp only [e7] at hu0 hwr
            simp only [hu0, ↓reduceIte, hwr, Std.bind_ok]
            exact ⟨none, st.supply, st.input, h2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
          · have hfinish : ∃ o sup' inp' h',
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
                Moves s h st e h' { st with supply := sup', input := inp' } e := by
              cases write_access with
              | false =>
                obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e7 hi0 m1.post
                obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e7
                simp only [Bool.false_eq_true, ↓reduceIte, hwr, hpn, Std.bind_ok, Std.uncurry_apply_pair]
                exact ⟨some pn, st.supply, st.input, h2, rfl, rfl, by omega, by omega,
                  (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo m2⟩
              | true =>
                obtain ⟨bw, hbw⟩ := hwr_entry e7
                cases bw with
                | true =>
                  obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e7 hi0 m1.post
                  obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e7
                  simp only [↓reduceIte, hbw, hwr, hpn, Std.bind_ok, Std.uncurry_apply_pair]
                  exact ⟨some pn, st.supply, st.input, h2, rfl, rfl, by omega, by omega,
                    (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo m2⟩
                | false =>
                  obtain ⟨e02, sup2, inp2, h2, hcow, hd2, hres2, hcur2, m2⟩ :=
                    cow_high_leaf_pf_ok hw e7 m1.post hdepth hres
                  obtain ⟨h3, hwr, m3⟩ := high_write_table_ok hw pt_frame i0 e02 hi0 m2.post
                  obtain ⟨pn, hpn, hpnLt⟩ := hpn_ok e02
                  simp only [↓reduceIte, Bool.false_eq_true, hbw, hcow, hwr, hpn, Std.bind_ok,
                    Std.uncurry_apply_pair]
                  exact ⟨some pn, sup2, inp2, h3, rfl, hd2, hres2, hcur2,
                    (by intro f hf; injection hf with hf; subst hf; exact hpnLt), m1.thenDo (m2.thenDo m3)⟩
            simp only [e7] at hu0 hfinish
            simp only [hu0, ↓reduceIte]
            cases write_access with
            | true =>
              simp only [↓reduceIte, hsr, lift, Std.bind_ok]
              by_cases hro : (((e0 &&& ~~~rf) ||| 1#u64) &&& 512#u64) != 0#u64
              · obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e7 hi0 m1.post
                simp only [e7] at hwr
                simp only [hro, ↓reduceIte, hwr, Std.bind_ok]
                exact ⟨none, st.supply, st.input, h2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
              · simp only [hro, ↓reduceIte]
                cases execute with
                | true =>
                  simp only [↓reduceIte, hnxEq, lift, Std.bind_ok]
                  by_cases hnxSet : (((e0 &&& ~~~rf) ||| 1#u64) &&& nx) != 0#u64
                  · obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e7 hi0 m1.post
                    simp only [e7] at hwr
                    simp only [hnxSet, ↓reduceIte, hwr, Std.bind_ok]
                    exact ⟨none, st.supply, st.input, h2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
                  · simp only [hnxSet, ↓reduceIte]
                    simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
                | false =>
                  simp only [Bool.false_eq_true, ↓reduceIte]
                  simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
            | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              cases execute with
              | true =>
                simp only [↓reduceIte, hnxEq, lift, Std.bind_ok]
                by_cases hnxSet : (((e0 &&& ~~~rf) ||| 1#u64) &&& nx) != 0#u64
                · obtain ⟨h2, hwr, m2⟩ := high_write_table_ok hw pt_frame i0 e7 hi0 m1.post
                  simp only [e7] at hwr
                  simp only [hnxSet, ↓reduceIte, hwr, Std.bind_ok]
                  exact ⟨none, st.supply, st.input, h2, rfl, rfl, by omega, by omega, (by intro _ h; cases h), m1.thenDo m2⟩
                · simp only [hnxSet, ↓reduceIte]
                  simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish
              | false =>
                simp only [Bool.false_eq_true, ↓reduceIte]
                simpa only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, Std.uncurry_apply_pair] using hfinish

private theorem cast_and_511_lt_512 (x : U64) : (UScalar.cast .Usize (x &&& 511#u64)).val < 512 := by
  have h1 : (x &&& 511#u64).val ≤ 511 := by
    change (x.bv &&& (511 : BitVec 64)).toNat ≤ 511
    have hle : (x.bv &&& (511 : BitVec 64)).toNat ≤ (511 : BitVec 64).toNat := Nat.and_le_right
    simpa using hle
  rw [UScalar.cast_val_eq]
  have hlt : (x &&& 511#u64).val < 2 ^ UScalarTy.Usize.numBits := by
    rcases System.Platform.numBits_eq with hb | hb <;> simp only [UScalarTy.numBits, hb] <;> omega
  rw [Nat.mod_eq_of_lt hlt]; omega

theorem resolve_high_pf_core_ok (hw : HwSpec M kf vb kcs uis)
    (address : U64) (write_access execute : Bool) (pre : Snapshot s h st e)
    (hdepth : st.supply.core.fault_depth ≠ 0#usize)
    (hres : 4 ≤ st.supply.core.reserve.count.val) :
    ∃ o sup' inp' h',
      pf.resolve_high_pf_core
        arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
        (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst)
        address write_access execute st.supply st.input h = ok (o, sup', inp', h') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 4 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 4 ∧
      (∀ f, o = some f → f.val < 2 ^ 52) ∧
      Moves s h st e h' { st with supply := sup', input := inp' } e := by
  unfold pf.resolve_high_pf_core
  have hstart : ∃ st0, pf.HIGH_START = ok st0 := by
    have hs : pf.HIGH_START ⦃ _ => True ⦄ := by unfold pf.HIGH_START; step*
    obtain ⟨st0, hst0, _⟩ := ok_of_spec hs; exact ⟨st0, hst0⟩
  have hend : ∃ en0, pf.HIGH_END = ok en0 := by
    have hs : pf.HIGH_END ⦃ _ => True ⦄ := by unfold pf.HIGH_END; step*
    obtain ⟨en0, hen0, _⟩ := ok_of_spec hs; exact ⟨en0, hen0⟩
  obtain ⟨st0, hst0⟩ := hstart
  obtain ⟨en0, hen0⟩ := hend
  rw [hst0, Std.bind_ok]
  by_cases hlt : address < st0
  · simp only [hlt, ↓reduceIte]
    exact ⟨none, st.supply, st.input, h, rfl, rfl, by omega, by omega, (by intro _ h; cases h), pre.stay⟩
  · simp only [hlt, ↓reduceIte, hen0, Std.bind_ok]
    by_cases hge : address >= en0
    · simp only [hge, ↓reduceIte]
      exact ⟨none, st.supply, st.input, h, rfl, rfl, by omega, by omega, (by intro _ h; cases h), pre.stay⟩
    · simp only [hge, ↓reduceIte]
      have hsh39 : ∃ a39, (address >>> 39#i32) = ok a39 := by
        have hs : (address >>> 39#i32) ⦃ _ => True ⦄ := by step*
        obtain ⟨a, ha, _⟩ := ok_of_spec hs; exact ⟨a, ha⟩
      have hsh30 : ∃ a30, (address >>> 30#i32) = ok a30 := by
        have hs : (address >>> 30#i32) ⦃ _ => True ⦄ := by step*
        obtain ⟨a, ha, _⟩ := ok_of_spec hs; exact ⟨a, ha⟩
      have hsh21 : ∃ a21, (address >>> 21#i32) = ok a21 := by
        have hs : (address >>> 21#i32) ⦃ _ => True ⦄ := by step*
        obtain ⟨a, ha, _⟩ := ok_of_spec hs; exact ⟨a, ha⟩
      have hsh12 : ∃ a12, (address >>> 12#i32) = ok a12 := by
        have hs : (address >>> 12#i32) ⦃ _ => True ⦄ := by step*
        obtain ⟨a, ha, _⟩ := ok_of_spec hs; exact ⟨a, ha⟩
      obtain ⟨a39, ha39⟩ := hsh39
      obtain ⟨a30, ha30⟩ := hsh30
      obtain ⟨a21, ha21⟩ := hsh21
      obtain ⟨a12, ha12⟩ := hsh12
      obtain ⟨e3, he3⟩ := hw.root (UScalar.cast .Usize a39) pre
      simp only [ha39, lift, Std.bind_ok, paging.HighTableOps.Blanket.read_root, he3]
      by_cases he3z : e3 = 0#u64
      · simp only [he3z, ↓reduceIte]
        exact ⟨none, st.supply, st.input, h, rfl, rfl, by omega, by omega, (by intro _ h; cases h), pre.stay⟩
      · obtain ⟨p3, sup1, inp1, e31, h1, ht3, hd1, hres1, hcur1, m1⟩ :=
          high_table_core_ok hw e3 pre hdepth (by omega)
        obtain ⟨h2, hwr3, m2⟩ := hw.setRoot (UScalar.cast .Usize a39) e31 m1.post
        obtain ⟨e2, h3, hrd2, m3⟩ := high_read_table_ok hw p3 (UScalar.cast .Usize (a30 &&& 511#u64)) (cast_and_511_lt_512 a30) m2.post
        simp only [he3z, ↓reduceIte, ht3, Std.core.option.Option.expect, ofOption,
          paging.HighTableOps.Blanket.write_root, hwr3, ha30,
          hrd2, lift, Std.bind_ok, Std.uncurry_apply_pair]
        by_cases he2z : e2 = 0#u64
        · simp only [he2z, ↓reduceIte]
          exact ⟨none, sup1, inp1, h3, rfl, hd1, by omega, by omega, (by intro _ h; cases h), m1.thenDo (m2.thenDo m3)⟩
        · obtain ⟨p2, sup2, inp2, e21, h4, ht2, hd2, hres2, hcur2, m4⟩ :=
            high_table_core_ok hw e2 m3.post (by simp only [hd1]; exact hdepth) (by simp only; omega)
          obtain ⟨h5, hwr2, m5⟩ := high_write_table_ok hw p3 (UScalar.cast .Usize (a30 &&& 511#u64)) e21 (cast_and_511_lt_512 a30) m4.post
          obtain ⟨e1, h6, hrd1, m6⟩ := high_read_table_ok hw p2 (UScalar.cast .Usize (a21 &&& 511#u64)) (cast_and_511_lt_512 a21) m5.post
          simp only [he2z, ↓reduceIte, ht2, Std.core.option.Option.expect, ofOption, hwr2, ha21,
            hrd1, lift, Std.bind_ok, Std.uncurry_apply_pair]
          by_cases he1z : e1 = 0#u64
          · simp only [he1z, ↓reduceIte]
            exact ⟨none, sup2, inp2, h6, rfl, hd2.trans hd1, by dsimp only at hres1 hres2; omega,
              by dsimp only at hcur1 hcur2; omega, (by intro _ h; cases h),
              m1.thenDo (m2.thenDo (m3.thenDo (m4.thenDo (m5.thenDo m6))))⟩
          · obtain ⟨p1, sup3, inp3, e11, h7, ht1, hd3, hres3, hcur3, m7⟩ :=
              high_table_core_ok hw e1 m6.post (by simp only [hd2, hd1]; exact hdepth)
                (by dsimp only at *; omega)
            obtain ⟨h8, hwr1, m8⟩ := high_write_table_ok hw p2 (UScalar.cast .Usize (a21 &&& 511#u64)) e11 (cast_and_511_lt_512 a21) m7.post
            obtain ⟨o, sup4, inp4, h9, hleaf, hd4, hres4, hcur4, hoLt, m9⟩ :=
              resolve_high_leaf_pf_ok hw p1 (UScalar.cast .Usize (a12 &&& 511#u64)) write_access execute (cast_and_511_lt_512 a12) m8.post
                (by simp only [hd3, hd2, hd1]; exact hdepth)
                (by dsimp only at *; omega)
            simp only [he1z, ↓reduceIte, ht1, hwr1, ha12, hleaf, Std.bind_ok, Std.uncurry_apply_pair]
            exact ⟨o, sup4, inp4, h9, rfl, hd4.trans (hd3.trans (hd2.trans hd1)),
              by dsimp only at *; omega,
              by dsimp only at *; omega, hoLt,
              m1.thenDo (m2.thenDo (m3.thenDo (m4.thenDo (m5.thenDo (m6.thenDo (m7.thenDo (m8.thenDo m9)))))))⟩

/-- Discharges `high_paging.fault`. -/
theorem high_paging_fault_ok (hw : HwSpec M kf vb kcs uis)
    (addr err : U64) (pre : Snapshot s h st e) (ready : Ready st) :
    ∃ b h' st' e',
      high_paging.fault M.hwInst.PageHardwareInst M.eInst h st e addr err =
        ok (b, h', st', e') ∧
      Moves s h st e h' st' e' ∧ st'.supply.core.fault_depth = 0#usize := by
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
    · simp only [hresBit, ↓reduceIte]
      unfold pf.handle_high_pf_guarded
      obtain ⟨hdepth0, hres6, _⟩ := ready
      have hadd : (0#usize + 1#usize : Result Usize) = ok 1#usize := by
        obtain ⟨x, hx, hxval⟩ := ok_of_spec (UScalar.add_spec (x := 0#usize) (y := 1#usize) (by scalar_tac))
        have : x = 1#usize := by apply UScalar.eq_of_val_eq; scalar_tac
        rwa [this] at hx
      have henter : arch_abi.backend.page_supply_core.SupplyCore.fault_enter st.supply.core =
          ok { st.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize } := by
        unfold arch_abi.backend.page_supply_core.SupplyCore.fault_enter
        simp [hdepth0, hadd]
      let sc1 := { st.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize }
      have mEnter := hw.setSupplyCore sc1 pre
      obtain ⟨o, sup2, inp2, h1, hresPf, hd2, hres2, hcur2, _, mPf⟩ :=
        resolve_high_pf_core_ok hw addr ((err &&& 2#u64) != 0#u64) ((err &&& 16#u64) != 0#u64)
          mEnter.post (by simp [sc1]) (by simp [sc1]; omega)
      obtain ⟨h2, hfl, mFl⟩ := hw.flush mPf.post
      have hsub : (1#usize - 1#usize : Result Usize) = ok 0#usize := by
        obtain ⟨x, hx, hxval⟩ := ok_of_spec (UScalar.sub_spec (x := 1#usize) (y := 1#usize) (by scalar_tac))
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
      have mExit := hw.setSupplyCore sc3 mFl.post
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
        { st with supply := { sup2 with core := sc3 }, input := inp2 }, e, rfl,
        mEnter.thenDo (mPf.thenDo (mFl.thenDo mExit)), d3⟩

end X86.RealDispatch
