import X86.WindowKit
import X86.TempWindow

/-! The low (user-half) fault's view of the window, for every paging mode.

    A write is *safe* when it misses the root, or hits one of the root's
    user slots. Safe writes keep the root, its self entry and the
    temporary page's path, so the root invariant `RootOk` survives. -/
namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.PageWalk X86.UnifiedCpuIsolation X86.LiveEntries

/-- Root slots below this index map the user half. -/
def userTop (c : UnifiedCpuState) : Nat := if wide c then 3 else 768

def SafeLoc (c : UnifiedCpuState) (R g : BitVec 64) (j : Nat) : Prop :=
  Apart c R g ∨ (g = R ∧ j % epp c < userTop c)

/-- The temporary page's slot hangs off the root, through a table apart
    from it, with a current copy. -/
structure TempFrame (c : UnifiedCpuState) (copy : Dirty) (R : BitVec 64) (t : Nat) : Prop where
  path : Path c copy R t true
  lo : 788992 ≤ t
  apart : Apart c R (holder c R t)

variable {c : UnifiedCpuState} {copy : Dirty} {R : BitVec 64} {t : Nat}

theorem _root_.X86.LiveEntries.Root.unique {R' : BitVec 64} (root : Root c R) (w : RootWin c R') : R' = R := by
  have hw := w.wide
  unfold Root at root
  rw [hw, if_pos rfl] at root
  exact Option.some.inj ((w.resolve 0 (by decide) false).symm.trans (root.resolve 0 (by decide) false))

theorem _root_.X86.LiveEntries.Root.ne_cr3 (root : Root c R) (mo : c.pagingMode = .long64) : R ≠ c.cr3 := by
  have hw : wide c = true := by rw [wide_iff, mo]; simp
  unfold Root at root
  rw [hw, if_pos rfl] at root
  rcases root.2.2 with ⟨m, _⟩ | ⟨_, _, _, ne⟩
  · rw [m] at mo; cases mo
  · exact Ne.symm ne

theorem epp_wide (hw : wide c = true) : epp c = 512 := by unfold epp; rw [hw]; rfl

/-- The root invariant's write condition, for any root the window has. -/
theorem SafeLoc.rootSafe {g : BitVec 64} {j : Nat} {tlb : Nat → Dirty}
    (root : Root c R) (safe : SafeLoc c R g j) :
    ∀ R', RootLive c tlb R' → (g ≠ R' ∨ j % 512 ≠ 3) ∧
      (c.pagingMode = .long64 → g ≠ c.cr3 ∨ j % 512 ≠ 0) := by
  intro R' w
  have hw := w.1.wide
  obtain rfl := root.unique w.1
  rcases safe with ⟨ne, ne3⟩ | ⟨rfl, lt⟩
  · exact ⟨Or.inl ne, fun m => Or.inl (ne3 m)⟩
  · unfold userTop at lt
    rw [epp_wide hw, hw, if_pos rfl] at lt
    exact ⟨Or.inr (by omega), fun m => Or.inl (root.ne_cr3 m)⟩

theorem TempFrame.root (p : TempFrame c copy R t) : Root c R := p.path.root

theorem TempFrame.upper_eq (p : TempFrame c copy R t) : LiveEntries.upper c R t = R :=
  upper_high p.path.root (by unfold base; have := p.lo; omega) p.path.lt

/-- Root words below this one hold only user slots. -/
def userWord (c : UnifiedCpuState) : Nat := if wide c then 3 else 384

theorem word_user {c : UnifiedCpuState} {l : Nat} (nl : ¬(l % epp c < userTop c)) (lt : l < epp c) :
    ¬(word c l < userWord c) := by
  unfold word userWord; unfold userTop epp at *; split <;> split at nl <;> split at lt <;> simp_all <;> omega

theorem written_user {c : UnifiedCpuState} {j : Nat} (lt : j % epp c < userTop c) :
    written c j < userWord c := by
  unfold written userWord; unfold userTop epp at lt; split <;> split at lt <;> simp_all <;> omega

/-- The temporary path survives any change that keeps the root's
    non-user slots and, in compat mode, `PML4[0]`, in memory and unwritten. -/
theorem TempFrame.keepMem {m : UnifiedMem} {copy' : Dirty} (p : TempFrame c copy R t)
    (keepR : ∀ l, ¬(l % epp c < userTop c) → LiveEntries.read { c with mem := m } R l = LiveEntries.read c R l)
    (keep0 : c.pagingMode = .long64 → m c.cr3 0 = c.mem c.cr3 0)
    (dirtR : ∀ w, ¬(w < userWord c) → copy' R w = copy R w)
    (dirt0 : c.pagingMode = .long64 → copy' c.cr3 0 = copy c.cr3 0) :
    TempFrame { c with mem := m } copy' R t := by
  have up := p.upper_eq
  have lt := p.path.lt
  have lo := p.lo
  have hi1 : ¬(parent c t % epp c < userTop c) := by
    unfold parent base epp userTop; split <;> omega
  have hi2 : ¬(parent c (parent c t) % epp c < userTop c) := by
    unfold parent base epp userTop; split <;> omega
  have hs : ¬((if wide c then 3 else 768) % epp c < userTop c) := by
    unfold epp userTop; split <;> omega
  have keep : ∀ f l, OnChain c R t f (l % epp c) → LiveEntries.read { c with mem := m } f l = LiveEntries.read c f l := by
    intro f l on
    rcases on with ⟨rfl, e⟩ | ⟨rfl, e⟩ | ⟨rfl, e⟩ | ⟨mo, rfl, e⟩
    · exact keepR l (by rw [e]; exact hi2)
    · rw [up]; exact keepR l (by rw [up] at *; rw [e]; exact hi1)
    · exact keepR l (by rw [e]; unfold userTop; split <;> omega)
    · have hw : wide c = true := by rw [wide_iff, mo]; simp
      rw [epp_wide hw] at e
      unfold LiveEntries.read; simp only [wide_mem, hw, ↓reduceIte, e]
      exact keep0 mo
  have pe := epp_pos c
  have dirt : ∀ f l, OnChain c R t f l → copy' f (word c l) = copy f (word c l) := by
    intro f l on
    rcases on with ⟨rfl, e⟩ | ⟨rfl, e⟩ | ⟨rfl, e⟩ | ⟨mo, rfl, e⟩
    · exact dirtR _ (word_user (by rw [e, Nat.mod_mod]; exact hi2) (by rw [e]; exact Nat.mod_lt _ pe))
    · rw [up]
      exact dirtR _ (word_user (by rw [e, Nat.mod_mod]; exact hi1) (by rw [e]; exact Nat.mod_lt _ pe))
    · exact dirtR _ (word_user (by rw [e]; exact hs) (by rw [e]; unfold epp; split <;> omega))
    · have hw : wide c = true := by rw [wide_iff, mo]; simp
      rw [e]; unfold word; rw [hw]; exact dirt0 mo
  have path := p.path.keep keep dirt
  refine ⟨path, lo, ?_⟩
  have hk : holder { c with mem := m } R t = holder c R t := by
    unfold holder
    rw [frameOf_mem, parent_mem, show upper { c with mem := m } R t = upper c R t from by
      unfold LiveEntries.upper; rw [frameOf_mem, parent_mem,
        keep R _ (Or.inl ⟨rfl, rfl⟩)]]
    rw [keep _ _ (Or.inr (Or.inl ⟨rfl, rfl⟩))]
  rw [hk]
  exact p.apart

theorem TempFrame.write {g : BitVec 64} {j : Nat} {v : BitVec 64} (p : TempFrame c copy R t)
    (safe : SafeLoc c R g j) :
    TempFrame { c with mem := replace c g j v } (mark copy g (written c j)) R t := by
  apply p.keepMem
  · intro l nl
    apply read_keep
    rintro ⟨rfl, e⟩
    rcases safe with ⟨ne, _⟩ | ⟨_, lt⟩
    · exact ne rfl
    · exact nl (e ▸ lt)
  · intro mo
    have hw : wide c = true := by rw [wide_iff, mo]; simp
    have := read_keep (c := c) (g := g) (j := j) (v := v) (f := c.cr3) (l := 0) (by
      rintro ⟨rfl, e⟩
      rcases safe with ⟨_, ne⟩ | ⟨eq, _⟩
      · exact ne mo rfl
      · exact p.root.ne_cr3 mo eq.symm)
    rwa [read_wide (by simpa using hw) _ _ (by omega), read_wide hw _ _ (by omega)] at this
  · intro w nw
    apply mark_off
    rintro ⟨rfl, rfl⟩
    rcases safe with ⟨ne, _⟩ | ⟨_, lt⟩
    · exact ne rfl
    · exact nw (written_user lt)
  · intro mo
    apply mark_off
    rintro ⟨rfl, _⟩
    rcases safe with ⟨_, ne⟩ | ⟨eq, _⟩
    · exact ne mo rfl
    · exact p.root.ne_cr3 mo eq.symm

/-- Writes confined to a frame apart from the root. -/
theorem TempFrame.frame {m : UnifiedMem} {g : BitVec 64} (p : TempFrame c copy R t)
    (confined : ∀ f, f ≠ g → m f = c.mem f) (apart : Apart c R g) :
    TempFrame { c with mem := m } (markFrame copy g) R t := by
  apply p.keepMem
  · intro l _
    unfold LiveEntries.read; simp only [wide_mem, readUnified32]
    rw [confined R (Ne.symm apart.1 ∘ Eq.symm ∘ Eq.symm)]
  · intro mo; exact congrFun (confined _ (Ne.symm (apart.2 mo))) 0
  · intro w _; exact markFrame_off (Ne.symm apart.1)
  · intro mo; exact markFrame_off (Ne.symm (apart.2 mo))

/-- After an invalidation the temporary page is fresh. -/
theorem TempFrame.recopy (p : TempFrame c copy R t) : TempFrame c clean R t :=
  ⟨Path.sync p.path.root p.path.lt p.path.top p.path.mid, p.lo, p.apart⟩

/-- Any TLB change that leaves a page alone or invalidates it. -/
theorem _root_.X86.LiveEntries.Path.recopy {copy' : Dirty} {i : Nat} {store : Bool} (p : Path c copy R i store)
    (h : copy' = copy ∨ copy' = clean) : Path c copy' R i store := by
  rcases h with rfl | rfl
  · exact p
  · exact Path.sync p.root p.lt p.top p.mid

theorem TempFrame.recopyAny {copy' : Dirty} (p : TempFrame c copy R t)
    (h : copy' = copy ∨ copy' = clean) : TempFrame c copy' R t :=
  ⟨p.path.recopy h, p.lo, p.apart⟩

private theorem okw {α : Type} {m : Result α} {P : α → Prop} (hm : m ⦃ P ⦄) :
    ∃ x, m = ok x ∧ P x := by
  cases run : m with
  | ret x => rw [run, WP.spec_ok] at hm; exact ⟨x, rfl, hm⟩
  | vis ev k => rw [run] at hm; exact False.elim ((WP.spec_vis ev k).mp hm)
  | div => rw [run] at hm; exact False.elim (WP.spec_div.mp hm)

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M} {va : Usize}

/-- Slot `x` reachable through the TLB copy of its own window page. -/
def Reach (s : Start M) (h : M.H) (st : State) (R : BitVec 64) (x : Nat) (store : Bool) : Prop :=
  Path (M.view s.cpu h st) (M.tlb h (tlbPage (slotVA (M.view s.cpu h st) x))) R x store

def LowFrame (s : Start M) (h : M.H) (st : State) (R : BitVec 64) (va : Usize) : Prop :=
  TempFrame (M.view s.cpu h st) (M.tlb h (tlbPage (slotVA (M.view s.cpu h st) (va.val / 4096))))
    R (va.val / 4096)

@[simp] theorem slotVA_mem (c : UnifiedCpuState) (m : UnifiedMem) :
    slotVA { c with mem := m } = slotVA c := rfl

theorem low_load_ok (hw : HwSpec M kf vb kcs uis pae) (pre : Snapshot s h st e) {x : Usize}
    {store : Bool} (p : Reach s h st R x.val store) :
    ∃ v raw, M.hwInst.PageHardwareInst.LiveEntriesInst.load_entry h x = ok v ∧
      Array.index_usize e x = ok v ∧ M.eInst.raw v = ok raw ∧
      raw.bv = LiveEntries.read (M.view s.cpu h st) (holder (M.view s.cpu h st) R x.val) x.val :=
  live_load_ok hw pre (Path.resolveTlb p)

/-- A safe swap: the slot changes, the TLB does not, the frame survives. -/
theorem low_swap_ok (hw : HwSpec M kf vb kcs uis pae) (pre : Snapshot s h st e)
    (lf : LowFrame s h st R va) {x : Usize} (p : Reach s h st R x.val true)
    (safe : SafeLoc (M.view s.cpu h st) R (holder (M.view s.cpu h st) R x.val) x.val) (v : M.E) :
    ∃ old h' e' before after,
      M.hwInst.PageHardwareInst.LiveEntriesInst.swap_entry h x v = ok (old, h') ∧
      M.eInst.raw old = ok before ∧
      before.bv = LiveEntries.read (M.view s.cpu h st) (holder (M.view s.cpu h st) R x.val) x.val ∧
      M.eInst.raw v = ok after ∧
      M.view s.cpu h' st = { M.view s.cpu h st with
        mem := replace (M.view s.cpu h st) (holder (M.view s.cpu h st) R x.val) x.val after.bv } ∧
      M.tlb h' = (fun q => mark (M.tlb h q) (holder (M.view s.cpu h st) R x.val)
        (written (M.view s.cpu h st) x.val)) ∧
      Logs s h st e h' st e' ∧ LowFrame s h' st R va := by
  obtain ⟨old, h', before, after, hs, hb, hbv, ha, hview, ht, mk⟩ :=
    live_swap_ok hw pre v (Path.resolveTlb p)
  obtain ⟨e', m⟩ := mk (rootOk_swap pre hview ht (safe.rootSafe lf.root))
  unfold Start.now at hview hbv ht
  refine ⟨old, h', e', before, after, hs, hb, hbv, ha, hview, ht, m, ?_⟩
  unfold LowFrame
  rw [hview, ht, slotVA_mem]
  exact lf.write safe

/-- No user-side slot is a kernel root slot, so `write_entry` never
    publishes to the shared kernel root. -/
theorem kernel_root_slot_low (hw : HwSpec M kf vb kcs uis pae) {b : Bool}
    (hb : M.eInst.is_pae = ok b) (x : Usize)
    (lt : x.val < (if b then rootBase + 5 else base + 769) ∨
      (if b then rootBase + 512 else base + 1024) ≤ x.val) :
    paging.kernel_root_slot M.eInst x = ok none := by
  obtain ⟨b', hb', hepp⟩ := hw.entryPae
  have eq : b' = b := Result.ok_injective (hb'.symm.trans hb)
  subst eq
  unfold paging.kernel_root_slot
  rw [hb', Std.bind_ok]
  cases b' with
  | true =>
    have hg := X86.ModeAlignment.mode_geometry_core_spec .Pae
    unfold paging.mode_geometry_core at hg
    simp only [WP.spec_ok] at hg
    obtain ⟨rb, hrb, _, hv⟩ := okw hg.2.2.2.2.2
    have rbv : rb.val = 787968 := hv (by intro h; cases h)
    simp only [↓reduceIte, Std.bind_ok, Std.uncurry_apply_pair] at hepp ⊢
    rw [hepp, Std.bind_ok, hrb, Std.bind_ok]
    obtain ⟨i, hi, hiv⟩ := okw (UScalar.add_spec (x := rb) (y := 5#usize) (by scalar_tac))
    rw [hi, Std.bind_ok]
    unfold rootBase at lt; simp only [↓reduceIte] at lt
    rcases lt with lt | lt
    · have : ¬(x ≥ i) := by scalar_tac
      simp only [this, ↓reduceIte]
    · have : x ≥ i := by scalar_tac
      obtain ⟨j, hj, hjv⟩ := okw (UScalar.add_spec (x := rb) (y := 512#usize) (by scalar_tac))
      have : ¬(x < j) := by scalar_tac
      simp_all
  | false =>
    have hg := X86.ModeAlignment.mode_geometry_core_spec .Legacy
    unfold paging.mode_geometry_core at hg
    simp only [WP.spec_ok] at hg
    obtain ⟨rb, hrb, hv, _⟩ := okw hg.2.2.2.2.2
    have rbv : rb.val = 786432 := hv trivial
    simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok, Std.uncurry_apply_pair] at hepp ⊢
    rw [hepp, Std.bind_ok, hrb, Std.bind_ok]
    obtain ⟨i, hi, hiv⟩ := okw (UScalar.add_spec (x := rb) (y := 769#usize) (by scalar_tac))
    rw [hi, Std.bind_ok]
    unfold base at lt; simp only [Bool.false_eq_true, ↓reduceIte] at lt
    rcases lt with lt | lt
    · have : ¬(x ≥ i) := by scalar_tac
      simp only [this, ↓reduceIte]
    · have : x ≥ i := by scalar_tac
      obtain ⟨j, hj, hjv⟩ := okw (UScalar.add_spec (x := rb) (y := 1024#usize) (by scalar_tac))
      have : ¬(x < j) := by scalar_tac
      simp_all

theorem low_width (hw : HwSpec M kf vb kcs uis pae) (pre : Snapshot s h st e) :
    M.eInst.is_pae = ok (wide (M.view s.cpu h st)) :=
  (hw.live s.cpu st).width h pre.valid

/-- `paging::write_entry` on a user-side slot. -/
theorem low_write_ok (hw : HwSpec M kf vb kcs uis pae) (pre : Snapshot s h st e)
    (lf : LowFrame s h st R va) {x : Usize} (p : Reach s h st R x.val true)
    (safe : SafeLoc (M.view s.cpu h st) R (holder (M.view s.cpu h st) R x.val) x.val)
    (bound : x.val < (if wide (M.view s.cpu h st) then rootBase + 5 else base + 769)) (v : M.E) :
    ∃ out h' e' before after,
      paging.write_entry M.eInst (paging.PagingOps.Blanket M.hwInst.PageHardwareInst M.eInst) h x v =
        ok (out, h') ∧
      M.eInst.raw out = ok before ∧
      before.bv = LiveEntries.read (M.view s.cpu h st) (holder (M.view s.cpu h st) R x.val) x.val ∧
      M.eInst.raw v = ok after ∧
      M.view s.cpu h' st = { M.view s.cpu h st with
        mem := replace (M.view s.cpu h st) (holder (M.view s.cpu h st) R x.val) x.val after.bv } ∧
      M.tlb h' = (fun q => mark (M.tlb h q) (holder (M.view s.cpu h st) R x.val)
        (written (M.view s.cpu h st) x.val)) ∧
      Logs s h st e h' st e' ∧ LowFrame s h' st R va := by
  obtain ⟨old, h', e', before, after, hs, hb, hbv, ha, hview, ht, m, lf'⟩ :=
    low_swap_ok hw pre lf p safe v
  have slot := kernel_root_slot_low hw (low_width hw pre) x (Or.inl bound)
  refine ⟨old, h', e', before, after, ?_, hb, hbv, ha, hview, ht, m, lf'⟩
  simp only [paging.write_entry, paging.write_live_entry, paging.PagingOps.Blanket, hs, slot,
    Std.bind_ok, Std.uncurry_apply_pair]

/-- A full flush invalidates every page. -/
theorem low_flush_ok (hw : HwSpec M kf vb kcs uis pae) (pre : Snapshot s h st e)
    (lf : LowFrame s h st R va) :
    ∃ h', M.hwInst.PageHardwareInst.flush_tlb h = ok h' ∧ Moves s h st e h' st e ∧
      M.view s.cpu h' st = M.view s.cpu h st ∧ M.tlb h' = (fun _ => clean) ∧
      LowFrame s h' st R va := by
  obtain ⟨h', run, m⟩ := hw.flush pre
  obtain ⟨h'', run', _, view, tlb⟩ := (hw.live s.cpu st).flush h pre.valid
  have eq : h'' = h' := Result.ok_injective (run'.symm.trans run)
  rw [eq] at view tlb
  refine ⟨h', run, m, view, tlb, ?_⟩
  unfold LowFrame
  rw [view, tlb]
  exact lf.recopy

/-- `invlpg` invalidates one page; every other page is unchanged. -/
theorem low_invlpg_ok (hw : HwSpec M kf vb kcs uis pae) (pre : Snapshot s h st e)
    (lf : LowFrame s h st R va) (va' : Usize) :
    ∃ h', M.hwInst.PageHardwareInst.invlpg h va' = ok h' ∧ Moves s h st e h' st e ∧
      M.view s.cpu h' st = M.view s.cpu h st ∧
      (∀ q, M.tlb h' q = if q = va'.val / 4096 then clean else M.tlb h q) ∧
      LowFrame s h' st R va := by
  obtain ⟨h', run, m⟩ := hw.invlpg va' pre
  obtain ⟨h'', run', _, view, tlb⟩ := (hw.live s.cpu st).invalidate h va' pre.valid
  have eq : h'' = h' := Result.ok_injective (run'.symm.trans run)
  rw [eq] at view tlb
  refine ⟨h', run, m, view, tlb, ?_⟩
  unfold LowFrame
  rw [view, tlb]
  apply lf.recopyAny
  split
  · exact Or.inr rfl
  · exact Or.inl rfl

/-- Invalidating pages only ever helps a reachable slot. -/
theorem Reach.invlpg {h' : M.H} {x : Nat} {store : Bool} (p : Reach s h st R x store)
    (view : M.view s.cpu h' st = M.view s.cpu h st) {q : Nat}
    (tlb : ∀ r, M.tlb h' r = if r = q then clean else M.tlb h r) :
    Reach s h' st R x store := by
  unfold Reach at *
  rw [view, tlb]
  apply p.recopy
  split
  · exact Or.inr rfl
  · exact Or.inl rfl

/-- The glue's entry type. `Entry32` exactly in legacy mode. -/
def EntryFormat {E : Type} (inst : paging.Entry E) : Prop :=
  (∃ hE : E = paging.Entry32, HEq inst SelfMap.E32) ∨ (∃ hE : E = paging.Entry64, HEq inst SelfMap.E64)

def normB (w : Bool) (v : BitVec 64) : BitVec 64 := if w then v else (v.setWidth 32).setWidth 64

theorem norm_eq (c : UnifiedCpuState) : norm c = normB (wide c) := rfl

/-- `raw ∘ from_raw` drops the high half exactly for 32-bit entries. -/
theorem fmt_norm {E : Type} {inst : paging.Entry E} (fmt : EntryFormat inst) {w : Bool}
    (width : inst.is_pae = ok w) {x : U64} {ent : E} (hf : inst.from_raw x = ok ent)
    {r : U64} (hr : inst.raw ent = ok r) : r.bv = normB w x.bv := by
  rcases fmt with ⟨hE, hq⟩ | ⟨hE, hq⟩
  · subst hE; cases eq_of_heq hq
    have : w = false := Result.ok_injective (width.symm.trans SelfMap.e32_is_pae)
    subst this
    simp only [SelfMap.E32, paging.Entry32.Insts.Arch_x86_corePagingEntry,
      paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw, lift, Std.bind_ok] at hf
    simp only [SelfMap.E32, paging.Entry32.Insts.Arch_x86_corePagingEntry,
      paging.Entry32.Insts.Arch_x86_corePagingEntry.raw] at hr
    obtain rfl := Result.ok_injective hf
    obtain rfl := Result.ok_injective hr
    simp [normB, UScalar.cast_bv_eq]
  · subst hE; cases eq_of_heq hq
    have : w = true := Result.ok_injective (width.symm.trans SelfMap.e64_is_pae)
    subst this
    simp only [SelfMap.E64, paging.Entry64.Insts.Arch_x86_corePagingEntry,
      paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw] at hf
    simp only [SelfMap.E64, paging.Entry64.Insts.Arch_x86_corePagingEntry,
      paging.Entry64.Insts.Arch_x86_corePagingEntry.raw] at hr
    obtain rfl := Result.ok_injective hf
    obtain rfl := Result.ok_injective hr
    rfl

/-- The temporary leaf's raw value, built by the concrete entry type. -/
theorem temp_raw_ok (b : Bool) (p : U64) :
    ∃ raw, (if b then do
        let e ← paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry p true false
        paging.Entry64.Insts.Arch_x86_corePagingEntry.raw e
      else do
        let e ← paging.Entry.new.default paging.Entry32.Insts.Arch_x86_corePagingEntry p true false
        paging.Entry32.Insts.Arch_x86_corePagingEntry.raw e) = ok raw ∧
      raw.bv = normB b ((p.bv <<< 12) ||| 3#64) := by
  obtain ⟨s1, hs1, _, hs1Bv⟩ := okw (show (p <<< 12#i32) ⦃ x => x.val = p.val <<< 12 % U64.size ∧
    x.bv = p.bv <<< 12 ⦄ by step*)
  have hp : paging.flags.PRESENT = ok 1#u64 := by unfold paging.flags.PRESENT; rfl
  have hrw : paging.flags.READ_WRITE = ok 2#u64 := by unfold paging.flags.READ_WRITE; rfl
  cases b with
  | true =>
    simp only [↓reduceIte]
    unfold paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry
    dsimp only
    unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
      paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
    simp only [hs1, hp, hrw, ↓reduceIte, Bool.false_eq_true, Std.bind_ok, lift]
    refine ⟨_, rfl, ?_⟩
    simp only [UScalar.bv_or, hs1Bv, normB, ↓reduceIte]
    change (p.bv <<< 12 ||| 1#64) ||| 2#64 = _
    bv_decide
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    unfold paging.Entry.new.default paging.Entry32.Insts.Arch_x86_corePagingEntry
    dsimp only
    unfold paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw
      paging.Entry32.Insts.Arch_x86_corePagingEntry.raw
    simp only [hs1, hp, hrw, ↓reduceIte, Bool.false_eq_true, Std.bind_ok, lift]
    refine ⟨_, rfl, ?_⟩
    simp only [UScalar.cast_bv_eq, UScalar.bv_or, hs1Bv, normB, Bool.false_eq_true, ↓reduceIte]
    change BitVec.setWidth 64 (BitVec.setWidth 32 ((p.bv <<< 12 ||| 1#64) ||| 2#64)) = _
    bv_decide

/-- The temporary leaf is kernel-writable and names the requested frame. -/
theorem temp_leaf_perm (b : Bool) (p : BitVec 64) (c : UnifiedCpuState) (hw : wide c = b) :
    permOk c (normB b (normB b ((p <<< 12) ||| 3#64) &&& ~~~4#64)) kernelWrite = true := by
  unfold permOk normB
  subst hw
  cases hb : wide c <;> simp only [Bool.false_eq_true, ↓reduceIte]
  · unfold checkPerm32 kernelWrite; bv_decide
  · unfold checkPerm64 kernelWrite; bv_decide

theorem temp_leaf_frame (b : Bool) (p : BitVec 64) (c : UnifiedCpuState) (hw : wide c = b)
    (fits : p.toNat < (if b then 2 ^ 40 else 2 ^ 20)) :
    frameOf c (normB b (normB b ((p <<< 12) ||| 3#64) &&& ~~~4#64)) = p := by
  unfold frameOf normB
  subst hw
  cases hb : wide c <;> simp only [hb, ↓reduceIte, Bool.false_eq_true] at fits ⊢
  · have lt : p < 1048576#64 := by rw [BitVec.lt_def]; simpa using fits
    unfold frame32; bv_decide
  · have lt : p < 1099511627776#64 := by rw [BitVec.lt_def]; simpa using fits
    unfold frame64; bv_decide

theorem normB_idem (w : Bool) (v : BitVec 64) : normB w (normB w v) = normB w v := by
  unfold normB; cases w <;> simp only [Bool.false_eq_true, ↓reduceIte]
  apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth]; omega

/-- The value the temporary leaf receives. -/
def tempLeaf (w : Bool) (page : BitVec 64) : BitVec 64 :=
  normB w (normB w ((page <<< 12) ||| 3#64) &&& ~~~4#64)

/-- `PagingOps::temp_swap_in` in every mode: point the temporary leaf at
    `page` and borrow its bytes. Returning them unchanged, or writing a
    frame apart from the root, keeps the frame and the root invariant. -/
theorem low_temp_swap_in_ok (hw : HwSpec M kf vb kcs uis pae)
    (buffer : BufferSpec M.window va) (fmt : EntryFormat M.eInst)
    (pre : Snapshot s h st e) (lf : LowFrame s h st R va) (page : U64) :
    ∃ saved buf back e' mapped,
      paging.PagingOps.Blanket.temp_swap_in M.hwInst.PageHardwareInst M.eInst h page =
        ok ((saved, buf), back) ∧
      M.view s.cpu mapped st = { M.view s.cpu h st with
        mem := replace (M.view s.cpu h st) (holder (M.view s.cpu h st) R (va.val / 4096))
          (va.val / 4096) (tempLeaf (wide (M.view s.cpu h st)) page.bv) } ∧
      (∀ q, M.tlb mapped q = if q = va.val / 4096 then clean else
        mark (M.tlb h q) (holder (M.view s.cpu h st) R (va.val / 4096))
          (written (M.view s.cpu h st) (va.val / 4096))) ∧
      ∀ bytes, (bytes = buf ∨ (page.bv.toNat < (if wide (M.view s.cpu h st) then 2 ^ 40 else 2 ^ 20) ∧
          Apart (M.view s.cpu h st) R page.bv)) →
        Logs s h st e (back bytes) st e' ∧ LowFrame s (back bytes) st R va ∧
        M.tlb (back bytes) = (fun q => if bytes = buf then M.tlb mapped q
          else markFrame (M.tlb mapped q) page.bv) ∧
        M.view s.cpu (back bytes) st = { M.view s.cpu mapped st with mem := M.memory (back bytes) st } ∧
        (bytes = buf → M.memory (back bytes) st = M.memory mapped st) ∧
        (∀ f, f ≠ page.bv → M.memory (back bytes) st f = M.memory mapped st f) := by
  unfold paging.PagingOps.Blanket.temp_swap_in live_paging.temp_swap_in
  obtain ⟨a, ha, low, hi, _⟩ := hw.tempAddress pre
  have eqa := buffer.address h a ha
  rw [eqa] at ha low hi
  obtain ⟨vp, hvp, hvpv⟩ := okw (show (va / arch_abi.PAGE_SIZE) ⦃ v => v.val = va.val / 4096 ⦄ by
    unfold arch_abi.PAGE_SIZE; step*)
  have width := low_width hw pre
  obtain ⟨raw, hraw, hrawv⟩ := temp_raw_ok (wide (M.view s.cpu h st)) page
  have hu : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
  obtain ⟨ent, hent⟩ := hw.entryFromRaw (raw &&& ~~~4#u64)
  have lo := lf.lo
  have hkfirst : paging.KERNEL_LEAF_FIRST = ok 788992#usize := by
    unfold paging.KERNEL_LEAF_FIRST arch_abi.LOW_MEM_BASE arch_abi.PAGE_SIZE
    obtain ⟨r, hr, hrv⟩ := okw (show (3231711232#usize / 4096#usize) ⦃ r => r = 788992#usize ⦄ by step*)
    rw [hr, hrv]
  have hge : 788992 ≤ vp.val := by rw [hvpv]; exact lo
  have hvlt : vp < paging.NUM_ENTRIES := by unfold paging.NUM_ENTRIES; scalar_tac
  have hkl : live_paging.kernel_leaf M.eInst vp raw = ok { index := vp, entry := ent } := by
    unfold live_paging.kernel_leaf paging.kernel_leaf paging.is_kernel_leaf
    simp [hkfirst, hge, hvlt, hu, lift, Std.core.option.Option.expect, ofOption]
    change (do let x ← M.eInst.from_raw (raw &&& ~~~4#u64); ok ({ index := vp, entry := x } : paging.KernelWrite M.E)) = _
    rw [hent]; simp
  -- install the leaf
  have reach : Reach s h st R vp.val true := by rw [hvpv]; exact lf.path
  obtain ⟨out, h1, e1, before, after, hs, _, _, ha', hview1, ht1, m1, lf1⟩ :=
    low_swap_ok hw pre lf reach (by rw [hvpv]; exact Or.inl lf.apart) ent
  have slot : paging.kernel_root_slot M.eInst vp = ok none :=
    kernel_root_slot_low hw width vp (Or.inr (by
      rw [hvpv]; unfold rootBase base; split <;> omega))
  have afterv : after.bv = tempLeaf (wide (M.view s.cpu h st)) page.bv := by
    rw [fmt_norm fmt width hent ha']
    unfold tempLeaf
    congr 1
    show UScalar.bv (raw &&& ~~~4#u64) = _
    simp only [UScalar.bv_and]
    exact congrArg (· &&& _) hrawv
  obtain ⟨oldPage, holdPage, _⟩ := hw.entryPage out
  obtain ⟨va2, hva2, hva2v⟩ := okw (UScalar.mul_spec (x := vp) (y := arch_abi.PAGE_SIZE) (by
    unfold arch_abi.PAGE_SIZE
    have hps : (4096#usize).val = 4096 := by scalar_tac
    rw [hps]; change vp.val * 4096 ≤ UScalar.max .Usize
    have := hvpv; scalar_tac))
  have hva2t : va2.val / 4096 = va.val / 4096 := by
    have hps : arch_abi.PAGE_SIZE.val = 4096 := by unfold arch_abi.PAGE_SIZE; scalar_tac
    rw [hva2v, hps, hvpv]; omega
  obtain ⟨mapped, hinv, m2, hview2, htlb2, lf2⟩ := low_invlpg_ok hw m1.post lf1 va2
  obtain ⟨buf, back, hbuf, mback⟩ := hw.tempBuffer m2.post
  refine ⟨oldPage, buf, back, e1, mapped, ?_, ?_, ?_, ?_⟩
  · simp only [ha, hvp, width, hraw, hkl, live_paging.write_kernel, paging.KernelWrite.impl.index,
      paging.KernelWrite.impl.entry, live_paging.write_entry, paging.write_live_entry, hs, slot,
      holdPage, hva2, hinv, hbuf, Std.bind_ok, Std.uncurry_apply_pair]
  · rw [hview2, hview1, hvpv, afterv]
  · intro q; rw [htlb2, hva2t, ht1, hvpv]
  · intro bytes cond
    have t_lt := lf.path.lt
    let K := holder (M.view s.cpu h st) R (va.val / 4096)
    have hK : K ≠ R := lf.apart.1
    have vm : M.view s.cpu mapped st = { M.view s.cpu h st with
        mem := replace (M.view s.cpu h st) K (va.val / 4096) (tempLeaf (wide (M.view s.cpu h st)) page.bv) } := by
      rw [hview2, hview1, hvpv, afterv]
    have wm : wide (M.view s.cpu mapped st) = wide (M.view s.cpu h st) := by rw [vm]; rfl
    have holdK : holder (M.view s.cpu mapped st) R (va.val / 4096) = K := by
      unfold holder
      rw [TempFrame.upper_eq lf2, vm, frameOf_mem, parent_mem]
      rw [read_keep (by rintro ⟨e1, _⟩; exact hK e1.symm)]
      unfold K holder; rw [lf.upper_eq]
    have leafv : LiveEntries.read (M.view s.cpu mapped st) K (va.val / 4096) =
        tempLeaf (wide (M.view s.cpu h st)) page.bv := by
      rw [vm, read_replace, if_pos ⟨rfl, rfl⟩, norm_eq]
      unfold tempLeaf; rw [normB_idem]
    have perm : permOk (M.view s.cpu mapped st)
        (LiveEntries.read (M.view s.cpu mapped st) (holder (M.view s.cpu mapped st) R (va.val / 4096))
          (va.val / 4096)) kernelWrite = true := by
      rw [holdK, leafv]; exact temp_leaf_perm _ _ _ wm
    have access := lf2.path.page (by unfold base; omega) rfl (by omega) perm
    have fresh : M.tlb mapped (va.val / 4096) = clean := by
      rw [htlb2, hva2t, if_pos rfl]
    obtain ⟨ht, hview, unchanged, loc⟩ := buffer.locality s.cpu mapped st buf back m2.post.valid hbuf
      (by change LiveEntries.fresh _ (M.tlb mapped (va.val / 4096)) _ = true
          rw [fresh]; exact fresh_clean _ _) _ access bytes
    dsimp only [X86HwModel.window] at ht hview unchanged loc
    have same : ∀ g, (bytes = buf ∨ g ≠ page.bv) → M.memory (back bytes) st g = M.memory mapped st g := by
      intro g hg
      rcases cond with eq | ⟨fits, _⟩
      · exact congrFun (unchanged eq) g
      · rcases hg with eq | ne
        · exact congrFun (unchanged eq) g
        · apply loc g
          rw [holdK, leafv]
          unfold tempLeaf
          rw [temp_leaf_frame _ _ _ wm fits]
          exact ne
    have keepR : M.memory (back bytes) st R = M.memory mapped st R := by
      apply same
      rcases cond with eq | ⟨_, ap⟩
      · exact Or.inl eq
      · exact Or.inr (Ne.symm ap.1)
    have keep0 : (M.view s.cpu h st).pagingMode = .long64 →
        M.memory (back bytes) st (M.view s.cpu h st).cr3 = M.memory mapped st (M.view s.cpu h st).cr3 := by
      intro mo
      apply same
      rcases cond with eq | ⟨_, ap⟩
      · exact Or.inl eq
      · exact Or.inr (Ne.symm (ap.2 mo))
    have regs : ∀ x : UnifiedCpuState → Prop, x { M.view s.cpu mapped st with mem := M.memory (back bytes) st } →
        x (M.view s.cpu (back bytes) st) := fun _ hx => hview ▸ hx
    have vmode : (M.view s.cpu mapped st).pagingMode = (M.view s.cpu h st).pagingMode := by rw [vm]
    have vcr3 : (M.view s.cpu mapped st).cr3 = (M.view s.cpu h st).cr3 := by rw [vm]
    have ht' : M.tlb (back bytes) = (fun q => if bytes = buf then M.tlb mapped q
        else markFrame (M.tlb mapped q) page.bv) := by
      rw [ht]; funext q
      split
      · rfl
      · rename_i ne
        rcases cond with eq | ⟨fits, _⟩
        · exact absurd eq ne
        · rw [holdK, leafv]; unfold tempLeaf; rw [temp_leaf_frame _ _ _ wm fits]
    clear ht
    have dirtOff : ∀ q g w, (g = R ∨ ((M.view s.cpu h st).pagingMode = .long64 ∧
        g = (M.view s.cpu h st).cr3)) →
        M.tlb (back bytes) q g w = M.tlb mapped q g w := by
      intro q g w hg
      rw [ht']
      dsimp only
      split
      · rfl
      · rename_i ne
        rcases cond with eq | ⟨_, ap⟩
        · exact absurd eq ne
        · apply markFrame_off
          rcases hg with rfl | ⟨mo, rfl⟩
          · exact Ne.symm ap.1
          · exact Ne.symm (ap.2 mo)
    have lfb : LowFrame s (back bytes) st R va := by
      unfold LowFrame
      have hsl : slotVA (M.view s.cpu (back bytes) st) (va.val / 4096) =
          slotVA (M.view s.cpu mapped st) (va.val / 4096) := by rw [hview]; rfl
      rw [hsl, hview]
      apply lf2.keepMem
      · intro l _
        have k2 : (M.view s.cpu (back bytes) st).mem R = (M.view s.cpu mapped st).mem R := keepR
        unfold LiveEntries.read
        simp only [wide_mem]
        simp only [readUnified32, k2]
      · intro mo
        rw [vcr3]
        exact congrFun (keep0 (vmode ▸ mo)) 0
      · intro w _; exact dirtOff _ _ _ (Or.inl rfl)
      · intro mo; rw [vcr3]; exact dirtOff _ _ _ (Or.inr ⟨vmode ▸ mo, rfl⟩)
    refine ⟨?_, lfb, ht', hview, unchanged, fun g ne => same g (Or.inr ne)⟩
    refine m1.thenLogs (m2.thenLogs (mback bytes ?_))
    intro wb
    have wb' : wide (M.view s.cpu mapped st) = true := by rw [hview] at wb; exact wb
    obtain ⟨mo, R', live⟩ := m2.post.root wb'
    obtain rfl := lf2.root.unique live.1
    refine ⟨mo, R', ?_⟩
    rw [hview]
    apply live.keep
    rintro g j (⟨rfl, rfl⟩ | ⟨mo', rfl, rfl⟩)
    · exact ⟨congrFun keepR 3, fun q => dirtOff _ _ _ (Or.inl rfl)⟩
    · rw [vcr3] at *
      exact ⟨congrFun (keep0 (vmode ▸ mo')) 0, fun q => dirtOff _ _ _ (Or.inr ⟨vmode ▸ mo', rfl⟩)⟩

end X86.RealDispatch
