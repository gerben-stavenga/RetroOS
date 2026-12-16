import X86.DispatchState
import X86.ModeAlignment
import X86.LiveReach

/-!
  Discharging `live_paging.write_entry` and
  `paging.sync_pae_hw_pdpt_core` from `ArchX86Core` + `HwSpec`.
-/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.SystemIsolation X86.LiveEntries

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M}


private theorem ok_spec {α : Type} {m : Result α} {P : α → Prop} (hm : m ⦃ P ⦄) :
    ∃ x, m = ok x ∧ P x := by
  cases run : m with
  | ret x => rw [run, WP.spec_ok] at hm; exact ⟨x, rfl, hm⟩
  | vis ev k => rw [run] at hm; exact False.elim ((WP.spec_vis ev k).mp hm)
  | div => rw [run] at hm; exact False.elim (WP.spec_div.mp hm)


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

private theorem kernel_root_slot_ok (hw : HwSpec M kf vb kcs uis pae) (idx : Usize) :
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


/-- Discharges `live_paging.write_entry` on a slot that resolves for a store. -/
theorem write_entry_ok (hw : HwSpec M kf vb kcs uis pae)
    (idx : Usize) (incoming : M.E) (pre : Snapshot s h st e) {f : BitVec 64}
    (hr : resolveTlb (s.now h st e) (M.tlb h) idx.val true = some f)
    (safe : ∀ R, RootLive (s.now h st e) (M.tlb h) R →
      (f ≠ R ∨ idx.val % 512 ≠ 3) ∧
      ((s.now h st e).pagingMode = .long64 → f ≠ (s.now h st e).cr3 ∨ idx.val % 512 ≠ 0)) :
    ∃ out h' e',
      live_paging.write_entry M.hwInst.PageHardwareInst M.eInst h idx incoming = ok (out, h') ∧
      Logs s h st e h' st e' := by
  unfold live_paging.write_entry paging.write_live_entry
  obtain ⟨old, h1, _, _, hs, _, _, _, hview, ht, mk⟩ := live_swap_ok hw pre incoming hr
  obtain ⟨e1, m1⟩ := mk (rootOk_swap pre hview ht safe)
  obtain ⟨rootSlot, hslot⟩ := kernel_root_slot_ok hw idx
  simp only [hs, hslot, Std.bind_ok, Std.uncurry_apply_pair]
  cases rootSlot with
  | none => exact ⟨old, h1, e1, rfl, m1⟩
  | some slot =>
    unfold live_paging.publish_kernel_root
    obtain ⟨g, hlock⟩ := hw.lock m1.post
    obtain ⟨h2, hstore, m2⟩ := hw.storeKernelRoot slot incoming m1.post
    obtain ⟨h3, hpub, m3⟩ := hw.publishGeneration m2.post
    simp only [hlock, hstore, hpub, Std.bind_ok]
    exact ⟨old, h3, e1, rfl, m1.thenDo (m2.thenDo m3)⟩

/-- Discharges `paging.write_entry` with `PagingOps.Blanket`. -/
theorem paging_write_entry_ok (hw : HwSpec M kf vb kcs uis pae)
    (idx : Usize) (incoming : M.E) (pre : Snapshot s h st e) {f : BitVec 64}
    (hr : resolveTlb (s.now h st e) (M.tlb h) idx.val true = some f)
    (safe : ∀ R, RootLive (s.now h st e) (M.tlb h) R →
      (f ≠ R ∨ idx.val % 512 ≠ 3) ∧
      ((s.now h st e).pagingMode = .long64 → f ≠ (s.now h st e).cr3 ∨ idx.val % 512 ≠ 0)) :
    ∃ out h' e',
      paging.write_entry M.eInst (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst)
        h idx incoming = ok (out, h') ∧
      Logs s h st e h' st e' := by
  obtain ⟨out, h', e', hwr, m⟩ := write_entry_ok hw idx incoming pre hr safe
  refine ⟨out, h', e', ?_, m⟩
  rw [← hwr]
  unfold paging.write_entry live_paging.write_entry paging.PagingOps.Blanket
    paging.PagingOps.Blanket.publish_kernel_root
  rfl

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


theorem root_base_val (cpu : paging.CpuPaging) :
    ∃ r, paging.CpuPaging.root_base cpu = ok r ∧ r.val + 4 ≤ 1048576 ∧
      (cpu.mode ≠ .Legacy → r.val = rootBase) := by
  suffices paging.CpuPaging.root_base cpu ⦃ r => r.val + 4 ≤ 1048576 ∧
      (cpu.mode ≠ .Legacy → r.val = rootBase) ⦄ by
    obtain ⟨r, hr, hlt⟩ := ok_spec this; exact ⟨r, hr, hlt⟩
  unfold paging.CpuPaging.root_base paging.CpuPaging.geometry
  have hg := X86.ModeAlignment.mode_geometry_core_spec cpu.mode
  step with hg as ⟨g, _, _, _, _, _, hrb⟩
  step with hrb as ⟨r, hr_leg, hr_nonleg⟩
  unfold rootBase
  cases hmode : cpu.mode with
  | Legacy => have := hr_leg hmode; exact ⟨by omega, fun h => absurd rfl h⟩
  | Pae =>
    have := hr_nonleg (by rw [hmode]; intro h; cases h); exact ⟨by omega, fun _ => this⟩
  | Compat =>
    have := hr_nonleg (by rw [hmode]; intro h; cases h); exact ⟨by omega, fun _ => this⟩

/-- One user root slot pass (`loop0` clears `USER`, `loop2` sets it).
    Both rewrite only slots `0..2` of the root and keep it reachable. -/
private theorem sync_loop0_ok (hw : HwSpec M kf vb kcs uis pae)
    (root : Usize) (R : BitVec 64) (hroot : root.val = rootBase)
    (pre : Snapshot s h st e) (win : RootLive (s.now h st e) (M.tlb h) R) :
    ∃ h' e',
      paging.sync_pae_hw_pdpt_core_loop0 M.eInst M.hwInst.PageHardwareInst.LiveEntriesInst h root 0#usize =
        ok h' ∧
      Logs s h st e h' st e' ∧ RootLive (s.now h' st e') (M.tlb h') R ∧
      M.hwInst.PageHardwareInst.physical_bits h' = M.hwInst.PageHardwareInst.physical_bits h := by
  have hspec : paging.sync_pae_hw_pdpt_core_loop0 M.eInst M.hwInst.PageHardwareInst.LiveEntriesInst
      h root 0#usize ⦃ h' => ∃ e', Logs s h st e h' st e' ∧ RootLive (s.now h' st e') (M.tlb h') R ∧
        M.hwInst.PageHardwareInst.physical_bits h' = M.hwInst.PageHardwareInst.physical_bits h ⦄ := by
    unfold paging.sync_pae_hw_pdpt_core_loop0
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : M.H × Usize) => 3 - i.val)
      (inv := fun ((hc, i) : M.H × Usize) =>
        i.val ≤ 3 ∧ ∃ cur, Logs s h st e hc st cur ∧ RootLive (s.now hc st cur) (M.tlb hc) R ∧
          M.hwInst.PageHardwareInst.physical_bits hc = M.hwInst.PageHardwareInst.physical_bits h)
    · rintro ⟨hc, i⟩ ⟨hile, cur, mcur, wcur, bcur⟩
      unfold paging.sync_pae_hw_pdpt_core_loop0.body
      dsimp only
      by_cases hlt3 : i < 3#usize
      · obtain ⟨idx, hidx, hidxVal⟩ := ok_spec (UScalar.add_spec (x := root) (y := i)
          (by unfold rootBase at hroot; scalar_tac))
        have hk : idx.val = rootBase + i.val := by rw [hidxVal, hroot]
        have hidxN : idx < paging.NUM_ENTRIES := by
          unfold paging.NUM_ENTRIES; unfold rootBase at hk; scalar_tac
        have hres : ∀ b, resolveTlb (s.now hc st cur) (M.tlb hc) idx.val b = some R := fun b => by
          rw [hk]; exact wcur.resolveTlb i.val (by scalar_tac) b
        obtain ⟨t, _, hl, _, _, _⟩ := live_load_ok hw mcur.post (hres false)
        obtain ⟨b, hb⟩ := hw.entryPresent t
        obtain ⟨i', hi', hi'Val⟩ := ok_spec (UScalar.add_spec (x := i) (y := 1#usize) (by scalar_tac))
        simp only [hlt3, ↓reduceIte, hidx, hidxN, hl, hb, Std.bind_ok]
        cases b with
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, hi', Std.bind_ok, WP.spec_ok]
          exact ⟨⟨by scalar_tac, cur, mcur, wcur, bcur⟩, by scalar_tac⟩
        | true =>
          obtain ⟨raw, hraw⟩ := hw.entryRaw t
          have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
          obtain ⟨t2, ht2⟩ := hw.entryFromRaw (raw &&& ~~~4#u64)
          obtain ⟨_, h2, _, after, hs, _, _, _, hview, htlb, mk⟩ :=
            live_swap_ok hw mcur.post t2 (hres true)
          have wnew : RootLive (s.now h2 st cur) (M.tlb h2) R := by
            rw [hview, htlb, hk]; exact wcur.replace i.val (by scalar_tac) after.bv
          obtain ⟨e2, m2⟩ := mk (fun hw2 => ⟨(mcur.post.root (by unfold Start.now at hview; rw [hview] at hw2; exact hw2)).1, R, wnew⟩)
          simp only [↓reduceIte, hraw, hu, lift, ht2, hs, hi', Std.bind_ok]
          simp only [Std.uncurry_apply_pair, Std.bind_ok, WP.spec_ok]
          exact ⟨⟨by scalar_tac, e2, mcur.thenDo m2, wnew, (hw.bitsSwap hs).trans bcur⟩, by scalar_tac⟩
      · simp only [hlt3, ↓reduceIte, WP.spec_ok]
        exact ⟨cur, mcur, wcur, bcur⟩
    · exact ⟨by scalar_tac, e, pre.stay.logs, win, rfl⟩
  obtain ⟨h', hl, e', hm, hw', hb'⟩ := ok_spec hspec
  exact ⟨h', e', hl, hm, hw', hb'⟩

private theorem sync_loop2_ok (hw : HwSpec M kf vb kcs uis pae)
    (root : Usize) (R : BitVec 64) (hroot : root.val = rootBase)
    (pre : Snapshot s h st e) (win : RootLive (s.now h st e) (M.tlb h) R) :
    ∃ h' e',
      paging.sync_pae_hw_pdpt_core_loop2 M.eInst M.hwInst.PageHardwareInst.LiveEntriesInst h root 0#usize =
        ok h' ∧
      Logs s h st e h' st e' ∧ RootLive (s.now h' st e') (M.tlb h') R ∧
      M.hwInst.PageHardwareInst.physical_bits h' = M.hwInst.PageHardwareInst.physical_bits h := by
  have hspec : paging.sync_pae_hw_pdpt_core_loop2 M.eInst M.hwInst.PageHardwareInst.LiveEntriesInst
      h root 0#usize ⦃ h' => ∃ e', Logs s h st e h' st e' ∧ RootLive (s.now h' st e') (M.tlb h') R ∧
        M.hwInst.PageHardwareInst.physical_bits h' = M.hwInst.PageHardwareInst.physical_bits h ⦄ := by
    unfold paging.sync_pae_hw_pdpt_core_loop2
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : M.H × Usize) => 3 - i.val)
      (inv := fun ((hc, i) : M.H × Usize) =>
        i.val ≤ 3 ∧ ∃ cur, Logs s h st e hc st cur ∧ RootLive (s.now hc st cur) (M.tlb hc) R ∧
          M.hwInst.PageHardwareInst.physical_bits hc = M.hwInst.PageHardwareInst.physical_bits h)
    · rintro ⟨hc, i⟩ ⟨hile, cur, mcur, wcur, bcur⟩
      unfold paging.sync_pae_hw_pdpt_core_loop2.body
      dsimp only
      by_cases hlt3 : i < 3#usize
      · obtain ⟨idx, hidx, hidxVal⟩ := ok_spec (UScalar.add_spec (x := root) (y := i)
          (by unfold rootBase at hroot; scalar_tac))
        have hk : idx.val = rootBase + i.val := by rw [hidxVal, hroot]
        have hidxN : idx < paging.NUM_ENTRIES := by
          unfold paging.NUM_ENTRIES; unfold rootBase at hk; scalar_tac
        have hres : ∀ b, resolveTlb (s.now hc st cur) (M.tlb hc) idx.val b = some R := fun b => by
          rw [hk]; exact wcur.resolveTlb i.val (by scalar_tac) b
        obtain ⟨t, _, hl, _, _, _⟩ := live_load_ok hw mcur.post (hres false)
        obtain ⟨b, hb⟩ := hw.entryPresent t
        obtain ⟨i', hi', hi'Val⟩ := ok_spec (UScalar.add_spec (x := i) (y := 1#usize) (by scalar_tac))
        simp only [hlt3, ↓reduceIte, hidx, hidxN, hl, hb, Std.bind_ok]
        cases b with
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, hi', Std.bind_ok, WP.spec_ok]
          exact ⟨⟨by scalar_tac, cur, mcur, wcur, bcur⟩, by scalar_tac⟩
        | true =>
          obtain ⟨raw, hraw⟩ := hw.entryRaw t
          have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
          obtain ⟨t2, ht2⟩ := hw.entryFromRaw (raw ||| 4#u64)
          obtain ⟨_, h2, _, after, hs, _, _, _, hview, htlb, mk⟩ :=
            live_swap_ok hw mcur.post t2 (hres true)
          have wnew : RootLive (s.now h2 st cur) (M.tlb h2) R := by
            rw [hview, htlb, hk]; exact wcur.replace i.val (by scalar_tac) after.bv
          obtain ⟨e2, m2⟩ := mk (fun hw2 => ⟨(mcur.post.root (by unfold Start.now at hview; rw [hview] at hw2; exact hw2)).1, R, wnew⟩)
          simp only [↓reduceIte, hraw, hu, lift, ht2, hs, hi', Std.bind_ok]
          simp only [Std.uncurry_apply_pair, Std.bind_ok, WP.spec_ok]
          exact ⟨⟨by scalar_tac, e2, mcur.thenDo m2, wnew, (hw.bitsSwap hs).trans bcur⟩, by scalar_tac⟩
      · simp only [hlt3, ↓reduceIte, WP.spec_ok]
        exact ⟨cur, mcur, wcur, bcur⟩
    · exact ⟨by scalar_tac, e, pre.stay.logs, win, rfl⟩
  obtain ⟨h', hl, e', hm, hw', hb'⟩ := ok_spec hspec
  exact ⟨h', e', hl, hm, hw', hb'⟩


/-- The PDPT encoding pass (`loop1` / `loop3`) only reads root slots `0..3`. -/
private theorem sync_loop1_ok (hw : HwSpec M kf vb kcs uis pae)
    (bits : U32) (root : Usize) (hp : paging.HwPdpt) (R : BitVec 64)
    (hroot : root.val = rootBase)
    (pre : Snapshot s h st e) (win : RootLive (s.now h st e) (M.tlb h) R)
    (hbits : M.hwInst.PageHardwareInst.physical_bits h = ok bits) :
    ∃ hp',
      paging.sync_pae_hw_pdpt_core_loop1 M.eInst M.hwInst.PageHardwareInst.LiveEntriesInst hp h bits
        root true 0#usize = ok (hp', true) := by
  have hspec : paging.sync_pae_hw_pdpt_core_loop1 M.eInst M.hwInst.PageHardwareInst.LiveEntriesInst
      hp h bits root true 0#usize ⦃ res => res.2 = true ⦄ := by
    unfold paging.sync_pae_hw_pdpt_core_loop1
    apply loop.spec_decr_nat
      (measure := fun ((_, _, j) : paging.HwPdpt × Bool × Usize) => 4 - j.val)
      (inv := fun ((_, ok1, j) : paging.HwPdpt × Bool × Usize) => ok1 = true ∧ j.val ≤ 4)
    · rintro ⟨curHp, ok1, j⟩ ⟨rfl, hjle⟩
      unfold paging.sync_pae_hw_pdpt_core_loop1.body
      dsimp only
      by_cases hlt4 : j < 4#usize
      · obtain ⟨idx, hidx, hidxVal⟩ := ok_spec (UScalar.add_spec (x := root) (y := j)
          (by unfold rootBase at hroot; scalar_tac))
        have hk : idx.val = rootBase + j.val := by rw [hidxVal, hroot]
        have hidxN : idx < paging.NUM_ENTRIES := by
          unfold paging.NUM_ENTRIES; unfold rootBase at hk; scalar_tac
        have hres : resolveTlb (s.now h st e) (M.tlb h) idx.val false = some R := by
          rw [hk]; exact win.resolveTlb j.val (by scalar_tac) false
        obtain ⟨t, _, hl, _, _, _⟩ := live_load_ok hw pre hres
        obtain ⟨raw, hraw⟩ := hw.entryRaw t
        obtain ⟨hge, hle, hvalid⟩ := hw.validPdpt pre hbits
        obtain ⟨v, hv⟩ := encode_pae_pdpte_some raw bits hge hle
          (hvalid idx t raw (by rw [hk]; omega) (by rw [hk]; scalar_tac) hl hraw)
        obtain ⟨hp', hupd, _⟩ := ok_spec (Array.update_spec curHp j v (by scalar_tac))
        obtain ⟨j', hj', hj'Val⟩ := ok_spec (UScalar.add_spec (x := j) (y := 1#usize) (by scalar_tac))
        simp only [↓reduceIte, hlt4, hidx, hidxN, hl, hraw, hv, hupd, hj', Std.bind_ok,
          Std.uncurry_apply_pair, WP.spec_ok]
        exact ⟨⟨trivial, by scalar_tac⟩, by scalar_tac⟩
      · simp only [↓reduceIte, hlt4, WP.spec_ok]
    · exact ⟨rfl, by scalar_tac⟩
  obtain ⟨⟨hp', ok'⟩, hres, hok⟩ := ok_spec hspec
  subst hok
  exact ⟨hp', hres⟩

private theorem sync_loop3_ok (hw : HwSpec M kf vb kcs uis pae)
    (bits : U32) (root : Usize) (hp : paging.HwPdpt) (R : BitVec 64)
    (hroot : root.val = rootBase)
    (pre : Snapshot s h st e) (win : RootLive (s.now h st e) (M.tlb h) R)
    (hbits : M.hwInst.PageHardwareInst.physical_bits h = ok bits) :
    ∃ hp',
      paging.sync_pae_hw_pdpt_core_loop3 M.eInst M.hwInst.PageHardwareInst.LiveEntriesInst hp h bits
        root true 0#usize = ok (hp', true) := by
  have hspec : paging.sync_pae_hw_pdpt_core_loop3 M.eInst M.hwInst.PageHardwareInst.LiveEntriesInst
      hp h bits root true 0#usize ⦃ res => res.2 = true ⦄ := by
    unfold paging.sync_pae_hw_pdpt_core_loop3
    apply loop.spec_decr_nat
      (measure := fun ((_, _, j) : paging.HwPdpt × Bool × Usize) => 4 - j.val)
      (inv := fun ((_, ok1, j) : paging.HwPdpt × Bool × Usize) => ok1 = true ∧ j.val ≤ 4)
    · rintro ⟨curHp, ok1, j⟩ ⟨rfl, hjle⟩
      unfold paging.sync_pae_hw_pdpt_core_loop3.body
      dsimp only
      by_cases hlt4 : j < 4#usize
      · obtain ⟨idx, hidx, hidxVal⟩ := ok_spec (UScalar.add_spec (x := root) (y := j)
          (by unfold rootBase at hroot; scalar_tac))
        have hk : idx.val = rootBase + j.val := by rw [hidxVal, hroot]
        have hidxN : idx < paging.NUM_ENTRIES := by
          unfold paging.NUM_ENTRIES; unfold rootBase at hk; scalar_tac
        have hres : resolveTlb (s.now h st e) (M.tlb h) idx.val false = some R := by
          rw [hk]; exact win.resolveTlb j.val (by scalar_tac) false
        obtain ⟨t, _, hl, _, _, _⟩ := live_load_ok hw pre hres
        obtain ⟨raw, hraw⟩ := hw.entryRaw t
        obtain ⟨hge, hle, hvalid⟩ := hw.validPdpt pre hbits
        obtain ⟨v, hv⟩ := encode_pae_pdpte_some raw bits hge hle
          (hvalid idx t raw (by rw [hk]; omega) (by rw [hk]; scalar_tac) hl hraw)
        obtain ⟨hp', hupd, _⟩ := ok_spec (Array.update_spec curHp j v (by scalar_tac))
        obtain ⟨j', hj', hj'Val⟩ := ok_spec (UScalar.add_spec (x := j) (y := 1#usize) (by scalar_tac))
        simp only [↓reduceIte, hlt4, hidx, hidxN, hl, hraw, hv, hupd, hj', Std.bind_ok,
          Std.uncurry_apply_pair, WP.spec_ok]
        exact ⟨⟨trivial, by scalar_tac⟩, by scalar_tac⟩
      · simp only [↓reduceIte, hlt4, WP.spec_ok]
    · exact ⟨rfl, by scalar_tac⟩
  obtain ⟨⟨hp', ok'⟩, hres, hok⟩ := ok_spec hspec
  subst hok
  exact ⟨hp', hres⟩

/-- Discharges `paging.sync_pae_hw_pdpt_core`. The root slots it touches are
    live by `Snapshot.root`. -/
theorem sync_pae_hw_pdpt_ok (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) (hbits : M.hwInst.PageHardwareInst.physical_bits h = ok bits)
    (p0 : paging.CpuPaging) (hmode : p0.mode = st.paging.mode) :
    ∃ p h' e',
      paging.sync_pae_hw_pdpt_core M.eInst M.hwInst.PageHardwareInst.LiveEntriesInst p0 h bits =
        ok (true, p, h') ∧
      p.mode = p0.mode ∧
      Logs s h st e h' { st with paging := p } e' := by
  unfold paging.sync_pae_hw_pdpt_core
  obtain ⟨isPae, hpae, _⟩ := hw.entryPae
  rw [hpae, Std.bind_ok]
  cases isPae with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    exact ⟨p0, h, e, rfl, rfl, hw.setCpuPaging p0 pre hmode⟩
  | true =>
    simp only [↓reduceIte]
    have hwide : wide (s.now h st e) = true := by
      have hwd := (hw.live s.cpu st).width h pre.valid
      rw [hpae] at hwd
      exact (Result.ok_injective hwd).symm
    have win : ∃ R, RootLive (s.now h st e) (M.tlb h) R := (pre.root hwide).2
    obtain ⟨root, hroot, _, hrootV⟩ := root_base_val p0
    rw [hroot, Std.bind_ok]
    cases hm0 : p0.mode with
    | Legacy =>
      exact ⟨p0, h, e, rfl, hm0, hw.setCpuPaging p0 pre hmode⟩
    | Pae =>
      obtain ⟨R, w⟩ := win
      obtain ⟨h1, e1, hl0, m1, w1, b1⟩ := sync_loop0_ok hw root R (hrootV (by rw [hm0]; intro h; cases h)) pre w
      obtain ⟨hp, hl1⟩ := sync_loop1_ok hw bits root p0.hw_pdpt R
        (hrootV (by rw [hm0]; intro h; cases h)) m1.post w1 (b1.trans hbits)
      refine ⟨{ p0 with hw_pdpt := hp }, h1, e1, ?_, hm0,
        m1.thenDo (hw.setCpuPaging { p0 with hw_pdpt := hp } m1.post hmode)⟩
      simp only [hl0, hl1, Std.bind_ok, Std.uncurry_apply_pair, hm0]
    | Compat =>
      obtain ⟨R, w⟩ := win
      obtain ⟨h1, e1, hl2, m1, w1, b1⟩ := sync_loop2_ok hw root R (hrootV (by rw [hm0]; intro h; cases h)) pre w
      obtain ⟨hp, hl3⟩ := sync_loop3_ok hw bits root p0.hw_pdpt R
        (hrootV (by rw [hm0]; intro h; cases h)) m1.post w1 (b1.trans hbits)
      refine ⟨{ p0 with hw_pdpt := hp }, h1, e1, ?_, hm0,
        m1.thenDo (hw.setCpuPaging { p0 with hw_pdpt := hp } m1.post hmode)⟩
      simp only [hl2, hl3, Std.bind_ok, Std.uncurry_apply_pair, hm0]

/-- With 64-bit entries the snapshot's root is live and the core is not in legacy mode. -/
theorem root_live (hw : HwSpec M kf vb kcs uis pae) (pre : Snapshot s h st e)
    (hpae : M.eInst.is_pae = ok true) :
    st.paging.mode ≠ .Legacy ∧ ∃ R, RootLive (s.now h st e) (M.tlb h) R := by
  have hwd := (hw.live s.cpu st).width h pre.valid
  rw [hpae] at hwd
  exact pre.root (Result.ok_injective hwd).symm

/-- A root slot resolves to the root frame. -/
theorem root_slot_resolves {c : UnifiedCpuState} {copy : Nat → Dirty} {R : BitVec 64}
    (w : RootLive c copy R) {idx : Usize} {k : Nat} (hk : k < 4) (hidx : idx.val = rootBase + k)
    (b : Bool) : resolveTlb c copy idx.val b = some R := by
  rw [hidx]; exact w.resolveTlb k hk b

/-- Writing a user root slot (`0..2`) through `live_paging.write_entry`. -/
theorem write_root_slot_ok (hw : HwSpec M kf vb kcs uis pae) (pre : Snapshot s h st e)
    {R : BitVec 64} (w : RootLive (s.now h st e) (M.tlb h) R)
    (idx : Usize) (k : Nat) (hk : k < 3) (hidx : idx.val = rootBase + k) (v : M.E) :
    ∃ out h' e',
      live_paging.write_entry M.hwInst.PageHardwareInst M.eInst h idx v = ok (out, h') ∧
      Logs s h st e h' st e' := by
  refine write_entry_ok hw idx v pre (root_slot_resolves w (by omega) hidx true) fun R' _ => ⟨?_, ?_⟩
  · exact Or.inr (by rw [hidx]; unfold rootBase; omega)
  · intro m; left
    rcases w.1.2.2 with ⟨m', _⟩ | ⟨_, _, _, ne⟩
    · rw [m] at m'; cases m'
    · exact Ne.symm ne

/-- The temporary page's leaf must be reachable for a store. Its backing
    table must be separate from the recursive root and PML4 links. -/
def TempReach (s : Start M) (h : M.H) (st : State) : Prop :=
  ∀ va, M.hwInst.PageHardwareInst.temp_address h = ok va →
    ∃ f, resolveTlb (M.view s.cpu h st) (M.tlb h) (va.val / 4096) true = some f ∧
      ∀ R, RootLive (M.view s.cpu h st) (M.tlb h) R →
        (f ≠ R ∨ va.val / 4096 % 512 ≠ 3) ∧
        ((M.view s.cpu h st).pagingMode = .long64 →
          f ≠ (M.view s.cpu h st).cr3 ∨ va.val / 4096 % 512 ≠ 0)

/-- A temporary exchange produces a new observation of the window.
    The caller must preserve the root when writing back the buffer. -/
theorem high_temp_swap_in_reachable (hw : HwSpec M kf vb kcs uis pae)
    (frame : U64) (pre : Snapshot s h st e) (reachable : TempReach s h st) :
    ∃ saved buf back e',
      paging.HighTableOps.Blanket.temp_swap_in M.hwInst.PageHardwareInst h frame =
        ok ((saved, buf), back) ∧
      (∃ va mapped, M.hwInst.PageHardwareInst.temp_address h = ok va ∧
        M.hwInst.PageHardwareInst.temp_buffer mapped = ok (buf, back) ∧
        M.tlb mapped (va.val / 4096) = clean ∧
        Snapshot s mapped st e' ∧
        ∃ f ent raw,
          (∀ j, j ≠ va.val / 4096 →
            M.tlb mapped j = mark (M.tlb h j) f (written (M.view s.cpu h st) (va.val / 4096))) ∧
          resolveTlb (s.now h st e) (M.tlb h) (va.val / 4096) true = some f ∧
          M.eInst.new frame true false = ok ent ∧ M.eInst.raw ent = ok raw ∧
          M.view s.cpu mapped st = { M.view s.cpu h st with
            mem := replace (M.view s.cpu h st) f (va.val / 4096) raw.bv }) ∧
      ∀ buf', RootOk s (back buf') st → Logs s h st e (back buf') st e' := by
  obtain ⟨va, hva, _⟩ := hw.tempAddress pre
  obtain ⟨f, hr, safe⟩ := reachable va hva
  obtain ⟨idx, hidx, hi⟩ := ok_spec
    (show (va / arch_abi.PAGE_SIZE) ⦃ i => i.val = va.val / 4096 ⦄ by
      unfold arch_abi.PAGE_SIZE; step*)
  rw [← hi] at hr safe
  obtain ⟨ent, hent⟩ := hw.entryNew frame true false
  obtain ⟨old, h1, _, raw, hs, _, _, hraw, hv, ht, mk⟩ := live_swap_ok hw pre ent (i := idx) hr
  obtain ⟨e1, m1⟩ := mk (rootOk_swap pre hv ht safe)
  obtain ⟨saved, hsaved, _⟩ := hw.entryPage old
  obtain ⟨h2, hinv, m2⟩ := hw.invlpg va m1.post
  obtain ⟨mapped, run, _, same, sync⟩ := (hw.live s.cpu st).invalidate h1 va m1.post.valid
  have eq : mapped = h2 := Result.ok_injective (run.symm.trans hinv)
  subst mapped
  have fresh : M.tlb h2 (va.val / 4096) = clean := by
    rw [sync, if_pos rfl]
  obtain ⟨buf, back, hbuf, mback⟩ := hw.tempBuffer m2.post
  rw [hi] at hr hv ht
  have other : ∀ j, j ≠ va.val / 4096 →
      M.tlb h2 j = mark (M.tlb h j) f (written (M.view s.cpu h st) (va.val / 4096)) := by
    intro j ne
    rw [sync, ite_eq_right ne, ht]; rfl
  refine ⟨saved, buf, back, e1, ?_, ⟨va, h2, hva, hbuf, fresh, m2.post,
    f, ent, raw, other, hr, hent, hraw, same.trans hv⟩, fun bytes root =>
    m1.thenLogs (m2.thenLogs (mback bytes root))⟩
  unfold paging.HighTableOps.Blanket.temp_swap_in
  simp only [(hw.live s.cpu st).format, hva, hidx, hent, hs, hsaved, hinv, hbuf,
    Std.bind_ok, Std.uncurry_apply_pair]

/-- When an accessible slot changes, reusing the old snapshot as the
    postcondition would make the two successful loads equal. -/
theorem changed_load_requires_new_snapshot
    {h' : M.H} {e' : Tables M} {i : Usize} {a b : M.E}
    (before : Snapshot s h st e) (after : Snapshot s h' st e')
    (first : M.hwInst.PageHardwareInst.LiveEntriesInst.load_entry h i = ok a)
    (second : M.hwInst.PageHardwareInst.LiveEntriesInst.load_entry h' i = ok b)
    (different : a ≠ b) : e ≠ e' := by
  intro eq
  subst e'
  exact different (Result.ok_injective ((before.observed i a first).symm.trans
    (after.observed i b second)))

end X86.RealDispatch
