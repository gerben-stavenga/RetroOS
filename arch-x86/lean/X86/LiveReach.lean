import X86.DispatchState
import X86.IntelMmu

/-! Reachability of recursive-window slots. A live load or swap succeeds
    exactly when its slot resolves through the current walk
    (`LiveEntries.SlotSpec`). These lemmas turn a resolved slot into a
    successful primitive and say what it did. -/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.PageWalk X86.UnifiedCpuIsolation X86.LiveEntries

private theorem walk_drop_write {t : Option (BitVec 64 × BitVec 12 × Perms)} {f : BitVec 64}
    (h : (t.bind fun (x : BitVec 64 × BitVec 12 × Perms) =>
        if x.2.2.allows {user := false, write := true, exec := false, nx := false}
        then some (x.1, x.2.1) else none).map Prod.fst = some f) :
    (t.bind fun (x : BitVec 64 × BitVec 12 × Perms) =>
        if x.2.2.allows {user := false, write := false, exec := false, nx := false}
        then some (x.1, x.2.1) else none).map Prod.fst = some f := by
  cases t with
  | none => simp at h
  | some x =>
    obtain ⟨f', off, p⟩ := x
    simp only [Option.bind_some, Perms.allows, Bool.not_false, Bool.true_or, Bool.and_self,
      Bool.and_true, Bool.true_and, Bool.not_true, Bool.false_or, ↓reduceIte] at h ⊢
    split at h
    · exact h
    · simp at h

/-- A slot the kernel may store to is also one it may load from. -/
theorem resolve_load_of_store {c : UnifiedCpuState} {i : Nat} {f : BitVec 64}
    (h : resolve c i true = some f) : resolve c i false = some f := by
  unfold resolve walk at *
  split at h
  · rename_i hi
    simp only [hi, ↓reduceIte]
    unfold hwWalk at *
    cases hm : c.pagingMode <;> simp only [hm, walkLegacy, walkPae, walkLong4] at h ⊢ <;>
      exact walk_drop_write h
  · simp at h

theorem resolveTlb_load_of_store {c : UnifiedCpuState} {t : Nat → Dirty} {i : Nat} {f : BitVec 64}
    (h : resolveTlb c t i true = some f) : resolveTlb c t i false = some f := by
  unfold resolveTlb at *
  split at h
  · rename_i hf; simp only [hf, ↓reduceIte]; exact resolve_load_of_store h
  · simp at h

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}

/-- A resolved slot loads, and the load agrees with the proof snapshot. -/
theorem live_load_ok (hw : HwSpec M kf vb kcs uis pae) {s : Start M} {h : M.H} {st : State} {e : Tables M}
    (pre : Snapshot s h st e) {i : Usize} {f : BitVec 64} {store : Bool}
    (hr : resolveTlb (s.now h st e) (M.tlb h) i.val store = some f) :
    ∃ v raw, M.hwInst.PageHardwareInst.LiveEntriesInst.load_entry h i = ok v ∧
      Array.index_usize e i = ok v ∧ M.eInst.raw v = ok raw ∧
      raw.bv = read (s.now h st e) f i.val := by
  have hr' : resolveTlb (s.now h st e) (M.tlb h) i.val false = some f := by
    cases store with
    | false => exact hr
    | true => exact resolveTlb_load_of_store hr
  have L := (hw.live s.cpu st).load h i pre.valid
  unfold Start.now at hr'
  rw [hr'] at L
  obtain ⟨v, raw, hl, hraw, hbv⟩ := L
  exact ⟨v, raw, hl, pre.observed i v hl, hraw, hbv⟩

/-- A slot resolved for a store swaps. The physical change is a single
    replaced slot of frame `f`, and the result is again a snapshot. -/
theorem live_swap_ok (hw : HwSpec M kf vb kcs uis pae) {s : Start M} {h : M.H} {st : State} {e : Tables M}
    (pre : Snapshot s h st e) {i : Usize} (v : M.E) {f : BitVec 64}
    (hr : resolveTlb (s.now h st e) (M.tlb h) i.val true = some f) :
    ∃ old h' before after,
      M.hwInst.PageHardwareInst.LiveEntriesInst.swap_entry h i v = ok (old, h') ∧
      M.eInst.raw old = ok before ∧ before.bv = read (s.now h st e) f i.val ∧
      M.eInst.raw v = ok after ∧
      s.now h' st e = { s.now h st e with mem := replace (s.now h st e) f i.val after.bv } ∧
      M.tlb h' = (fun p => mark (M.tlb h p) f (written (s.now h st e) i.val)) ∧
      (RootOk s h' st → ∃ e', Logs s h st e h' st e') := by
  have S := (hw.live s.cpu st).swap h i v pre.valid
  dsimp only at S
  unfold Start.now at hr
  rw [hr] at S
  obtain ⟨old, h', before, after, hs, hb, hbv, ha, _, hview, ht⟩ := S
  exact ⟨old, h', before, after, hs, hb, hbv, ha, hview, ht, hw.swapLogs pre hs⟩

/-! ### The recursive root

The four root slots `paeRootBase + k` (both 64-bit modes) sit in the root
table itself: its self entry `root[3]` maps the root as directory and as
table. Whether they resolve depends only on that entry and on how the
paging registers reach the root. -/

private theorem perm_store {x : BitVec 64} (h : checkPerm64 x kernelWrite = true) (store : Bool) :
    checkPerm64 x {user := false, write := store, exec := false, nx := false} = true := by
  unfold checkPerm64 kernelWrite at *
  cases store <;> simp_all

theorem rootBase_eq : rootBase = X86.IntelMmu.paeRootBase := rfl

theorem _root_.X86.LiveEntries.RootWin.wide {c : UnifiedCpuState} {root : BitVec 64} (w : RootWin c root) : LiveEntries.wide c = true := by
  unfold LiveEntries.wide
  rcases w.2.2 with ⟨m, _⟩ | ⟨m, _⟩ <;> rw [m] <;> rfl

/-- Root slot `k` resolves to the root frame. -/
theorem _root_.X86.LiveEntries.RootWin.resolve {c : UnifiedCpuState} {root : BitVec 64} (w : RootWin c root)
    (k : Nat) (hk : k < 4) (store : Bool) :
    LiveEntries.resolve c (rootBase + k) store = some root := by
  obtain ⟨p3, f3, hm⟩ := w
  have hw := RootWin.wide ⟨p3, f3, hm⟩
  have q3 := perm_store p3 store
  unfold LiveEntries.resolve walk slotVA
  rw [hw]
  have hi : rootBase + k < 1048576 := by unfold rootBase; omega
  simp only [hi, ↓reduceIte]
  unfold rootBase
  rcases hm with ⟨m, pp, fp⟩ | ⟨m, p0, f0, _⟩
  · unfold hwWalk; rw [m]; simp only
    rw [walkPae_eq]
    obtain rfl | rfl | rfl | rfl : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 := by omega
    all_goals simp (config := {decide := true}) [fp, toPhysMem, f3, q3, pp]
  · unfold hwWalk; rw [m]; simp only
    rw [walkLong4_eq]
    have q0 := perm_store p0 store
    obtain rfl | rfl | rfl | rfl : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 := by omega
    all_goals simp (config := {decide := true}) [f0, toPhysMem, f3, q3, q0]

/-- Rewriting one of the user root slots `0..2` keeps the root reachable. -/
theorem _root_.X86.LiveEntries.RootWin.replace {c : UnifiedCpuState} {root : BitVec 64} (w : RootWin c root)
    (k : Nat) (hk : k < 3) (v : BitVec 64) :
    RootWin { c with mem := LiveEntries.replace c root (rootBase + k) v } root := by
  have hw := w.wide
  obtain ⟨p3, f3, hm⟩ := w
  have hidx : (rootBase + k) % 512 = k := by unfold rootBase; omega
  have r3 : LiveEntries.replace c root (rootBase + k) v root 3 = c.mem root 3 := by
    unfold LiveEntries.replace; rw [hw]; simp only [↓reduceIte, writeUnifiedMem, hidx]
    rw [ite_eq_right]; intro h; omega
  refine ⟨by simp only [r3]; exact p3, by simp only [r3]; exact f3, ?_⟩
  rcases hm with ⟨m, pp, fp⟩ | ⟨m, p0, f0, ne⟩
  · exact Or.inl ⟨m, pp, fp⟩
  · have r0 : LiveEntries.replace c root (rootBase + k) v c.cr3 0 = c.mem c.cr3 0 := by
      unfold LiveEntries.replace; rw [hw]; simp only [↓reduceIte, writeUnifiedMem, hidx]
      rw [ite_eq_right]; exact fun h => absurd h.1 ne
    exact Or.inr ⟨m, by simp only [r0]; exact p0, by simp only [r0]; exact f0, ne⟩

private theorem replace_wide {c : UnifiedCpuState} (hw : LiveEntries.wide c = true) (R : BitVec 64) (i : Nat)
    (v : BitVec 64) : LiveEntries.replace c R i v = writeUnifiedMem c.mem R (i % 512) v := by
  unfold LiveEntries.replace; rw [hw]; rfl

theorem _root_.X86.LiveEntries.RootLive.resolveTlb {c : UnifiedCpuState} {copy : Nat → Dirty} {root : BitVec 64}
    (w : RootLive c copy root) (k : Nat) (hk : k < 4) (store : Bool) :
    LiveEntries.resolveTlb c copy (rootBase + k) store = some root := by
  unfold LiveEntries.resolveTlb
  rw [w.2 k hk]
  exact w.1.resolve k hk store

private theorem present_of_perm {x : BitVec 64} (h : checkPerm64 x kernelWrite = true) :
    present64 x = true := by
  unfold checkPerm64 present64 at *
  simp only [Bool.and_eq_true] at h
  exact h.1.1.1

/-- A root slot's walk reads only `root[3]`, or in compat mode also `PML4[0]`. -/
theorem root_reads_at {c : UnifiedCpuState} {j : Nat} {root : BitVec 64}
    (hj : j < 4) (w : RootWin c root) :
    ∀ r ∈ reads c c.mem (slotVA c (rootBase + j)),
      (r.1 = root ∧ r.2.1 = 3) ∨ (c.pagingMode = .long64 ∧ r.1 = c.cr3 ∧ r.2.1 = 0) := by
  have hw := w.wide
  obtain ⟨p3, f3, hm⟩ := w
  have e3 := present_of_perm p3
  unfold reads slotVA rootBase
  rw [hw]
  rcases hm with ⟨m, pp, fp⟩ | ⟨m, p0, f0, ne⟩
  · rw [m]
    obtain rfl | rfl | rfl | rfl : j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 := by omega
    all_goals intro r hr
    all_goals simp at hr
    all_goals simp only [pp, fp, f3, e3, true_and] at hr
    all_goals rcases hr with rfl | rfl | rfl | rfl <;> simp
  · rw [m]
    have e0 := present_of_perm p0
    obtain rfl | rfl | rfl | rfl : j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 := by omega
    all_goals intro r hr
    all_goals simp at hr
    all_goals simp only [f0, e0, f3, e3, true_and] at hr
    all_goals rcases hr with rfl | rfl | rfl | rfl <;> simp

/-- Locations off a root slot's walk. -/
def RootOff (c : UnifiedCpuState) (root g : BitVec 64) (j : Nat) : Prop :=
  (g ≠ root ∨ j ≠ 3) ∧ (c.pagingMode = .long64 → g ≠ c.cr3 ∨ j ≠ 0)

/-- Memory and written words that leave `root[3]` (and, in compat mode,
    `PML4[0]`) alone keep the root reachable. -/
theorem _root_.X86.LiveEntries.RootLive.keep {c : UnifiedCpuState} {copy : Nat → Dirty} {root : BitVec 64}
    (w : RootLive c copy root) (mem : UnifiedMem) (copy' : Nat → Dirty)
    (keep : ∀ g j, (g = root ∧ j = 3) ∨ (c.pagingMode = .long64 ∧ g = c.cr3 ∧ j = 0) →
      mem g j = c.mem g j ∧ ∀ p, copy' p g j = copy p g j) :
    RootLive { c with mem := mem } copy' root := by
  obtain ⟨rw0, fr⟩ := w
  have hw := rw0.wide
  have win : RootWin { c with mem := mem } root := by
    obtain ⟨p3, f3, hm⟩ := rw0
    have r3 := (keep root 3 (Or.inl ⟨rfl, rfl⟩)).1
    refine ⟨by simp only [r3]; exact p3, by simp only [r3]; exact f3, ?_⟩
    rcases hm with ⟨m, pp, fp⟩ | ⟨m, p0, f0, ne⟩
    · exact Or.inl ⟨m, pp, fp⟩
    · have r0 := (keep c.cr3 0 (Or.inr ⟨m, rfl, rfl⟩)).1
      exact Or.inr ⟨m, by simp only [r0]; exact p0, by simp only [r0]; exact f0, ne⟩
  refine ⟨win, fun j hj => ?_⟩
  have loc := root_reads_at hj rw0
  have on : ∀ r ∈ reads c c.mem (slotVA c (rootBase + j)),
      (r.1 = root ∧ word c r.2.1 = 3) ∨ (c.pagingMode = .long64 ∧ r.1 = c.cr3 ∧ word c r.2.1 = 0) := by
    intro r hr
    have hwd : word c r.2.1 = r.2.1 := by unfold word; rw [hw]; rfl
    rw [hwd]; exact loc r hr
  have hsl : ∀ n, slotVA { c with mem := mem } n = slotVA c n := fun _ => rfl
  rw [hsl, fresh_congr (fun r hr => (keep _ _ (on r hr)).1),
    fresh_dirty (fun r hr => (keep _ _ (on r hr)).2 _)]
  exact fr j hj

/-- A slot write that misses `root[3]` (and, in compat mode, `PML4[0]`)
    keeps the root reachable and fresh. -/
theorem _root_.X86.LiveEntries.RootLive.write {c : UnifiedCpuState} {copy : Nat → Dirty} {root : BitVec 64}
    (w : RootLive c copy root) (f : BitVec 64) (i : Nat) (v : BitVec 64)
    (h3 : f ≠ root ∨ i % 512 ≠ 3) (h0 : c.pagingMode = .long64 → f ≠ c.cr3 ∨ i % 512 ≠ 0) :
    RootLive { c with mem := LiveEntries.replace c f i v }
      (fun p => mark (copy p) f (written c i)) root := by
  have hw := w.1.wide
  apply w.keep
  intro g j hgj
  have miss : ¬(g = f ∧ j = i % 512) := by
    rintro ⟨rfl, rfl⟩
    rcases hgj with ⟨rfl, hj⟩ | ⟨m, rfl, hj⟩
    · rcases h3 with h | h
      · exact h rfl
      · exact h (by omega)
    · rcases h0 m with h | h
      · exact h rfl
      · exact h (by omega)
  refine ⟨?_, fun p => ?_⟩
  · rw [replace_wide hw]; unfold writeUnifiedMem; rw [if_neg miss]
  · unfold mark written; rw [hw]
    simp only [↓reduceIte]
    have : (g == f && j == i % 512) = false := by
      by_cases a : g = f <;> by_cases b : j = i % 512 <;> simp_all
    rw [this, Bool.or_false]

/-- Rewriting a user root slot `0..2` keeps the root live. -/
theorem _root_.X86.LiveEntries.RootLive.replace {c : UnifiedCpuState} {copy : Nat → Dirty}
    {root : BitVec 64} (w : RootLive c copy root) (k : Nat) (hk : k < 3) (v : BitVec 64) :
    RootLive { c with mem := LiveEntries.replace c root (rootBase + k) v }
      (fun p => mark (copy p) root (written c (rootBase + k))) root := by
  refine w.write root (rootBase + k) v (Or.inr (by unfold rootBase; omega)) fun m => Or.inl ?_
  rcases w.1.2.2 with ⟨m', _⟩ | ⟨_, _, _, ne⟩
  · rw [m] at m'; cases m'
  · exact Ne.symm ne

/-- A slot write that misses the self entry keeps `RootOk`. -/
theorem rootOk_swap {s : Start M} {h : M.H} {st : State} {e : Tables M} (pre : Snapshot s h st e)
    {h' : M.H} {f : BitVec 64} {i : Nat} {v : BitVec 64}
    (hview : s.now h' st e = { s.now h st e with mem := LiveEntries.replace (s.now h st e) f i v })
    (ht : M.tlb h' = fun p => mark (M.tlb h p) f (written (s.now h st e) i))
    (safe : ∀ R, RootLive (s.now h st e) (M.tlb h) R →
      (f ≠ R ∨ i % 512 ≠ 3) ∧
      ((s.now h st e).pagingMode = .long64 → f ≠ (s.now h st e).cr3 ∨ i % 512 ≠ 0)) :
    RootOk s h' st := by
  intro hw'
  unfold Start.now at hview safe ht
  rw [hview] at hw' ⊢
  rw [ht]
  obtain ⟨hm, R, w⟩ := pre.root hw'
  obtain ⟨a, b⟩ := safe R w
  exact ⟨hm, R, w.write f i v a b⟩

end X86.RealDispatch
