import X86.UnifiedCpuIsolation
import X86.Ring0Trap

/-!
  The Self-Map Window (`SelfMap.lean`)
  ====================================

  The Rust core accesses one slot at a time. The array below is a
  read-only mathematical snapshot of the reachable slots at one instant,
  defined by the CPU page walk at the recursive window.

  Given the self-map slot is intact and the array equals the window, the
  CPU's translation of any address equals the translation read off the array
  (`translate_legacy_agrees`, `translate_pae_agrees`,
  `translate_compat_agrees`): same frame, same effective `U/S`, `R/W`, `NX`.
  This covers kernel and user pages alike.

  The user-write fact `direct_page` relies on (`userWrite_*`) is a corollary.
  It additionally needs `USER` on the parent slots of user pages
  (`UserParents32/64`, plus `UserRoots64` and `PML4[0]` in compat), because
  `leaf_entry_fast` checks `USER` only on the leaf.
-/

namespace X86.SelfMap

open X86.PageWalk X86.IntelCpu X86.UnifiedCpuIsolation
open Aeneas Aeneas.Std Result arch_x86_core

/-- Read-only snapshot used for reasoning about a single fast-path walk. -/
def snapshotOps {E : Type} (inst : paging.Entry E) :
    hardware.LiveEntries (Std.Array E 1048576#usize) E where
  pagingEntryInst := inst
  load_entry := Std.Array.index_usize
  swap_entry _ _ _ := fail .panic

theorem snapshotLoad {E : Type} (inst : paging.Entry E) :
    (snapshotOps inst).load_entry = Std.Array.index_usize := rfl

private def Sim {α : Type} (x y : Result α) : Prop := ∀ v, x = ok v → y = ok v

private theorem sim_bind {α β : Type} {a b : Result α} {f g : α → Result β}
    (m : Sim a b) (k : ∀ x, Sim (f x) (g x)) :
    Sim (Std.bind a f) (Std.bind b g) := by
  intro v hv
  cases a with
  | ret x =>
    rw [m x rfl, Std.bind_ok]
    rw [Std.bind_ok] at hv
    exact k x v hv
  | vis e k => have h := congrArg Result.match hv; simp at h
  | div => have h := congrArg Result.match hv; simp at h

private theorem sim_if {α : Type} {p : Prop} [Decidable p] {x y x' y' : Result α}
    (t : Sim x x') (f : Sim y y') : Sim (if p then x else y) (if p then x' else y') := by
  split <;> assumption

/-- A successful fast walk can be replayed from just its successful reads.
    No value at a hole in the recursive window is used by the argument. -/
theorem leaf_snapshot {H E : Type} (entry : paging.Entry E) (ops : hardware.LiveEntries H E)
    (h : H) (e : Std.Array E 1048576#usize)
    (observed : ∀ i v, ops.load_entry h i = ok v → e.index_usize i = ok v)
    (i : Usize) (write : Bool) (t : Option E)
    (found : live_paging.leaf_entry_fast entry ops h i write = ok t) :
    live_paging.leaf_entry_fast entry (snapshotOps entry) e i write = ok t := by
  suffices Sim (live_paging.leaf_entry_fast entry ops h i write)
      (live_paging.leaf_entry_fast entry (snapshotOps entry) e i write) from this t found
  unfold live_paging.leaf_entry_fast
  rw [snapshotLoad]
  repeat' first
    | exact fun _ hv => hv
    | exact observed _
    | apply sim_bind
    | apply sim_if
    | intro

/-- A supervisor (ring 0/1) data read. -/
def kernelRead : Access := { user := false, write := false, exec := false, nx := false }

-- ============================================================================
-- Legacy (2-level, 32-bit entries)
-- ============================================================================

/-- Directory entry `j` of the legacy root at `cr3`. -/
def pdeLegacy (mem : UnifiedMem) (cr3 : BitVec 64) (j : Nat) : BitVec 32 :=
  readUnified32 mem cr3 j

/-- What the CPU shows the kernel at self-map slot `i` (`va = 0xC000_0000 + 4·i`):
    the 32-bit word its own walk reaches, or `none` if that walk faults. -/
def windowLegacy (mem : UnifiedMem) (cr3 : BitVec 64) (i : Nat) : Option (BitVec 32) :=
  let va : BitVec 32 := 0xC0000000#32 + BitVec.ofNat 32 (4 * i)
  (walkLegacy (toPhysMem mem) cr3 va kernelRead).map
    fun (f, off) => readUnified32 mem f (off.toNat / 4)

/-- The legacy self-map: root slot 768 is present and points at the root. -/
def SelfMapLegacy (mem : UnifiedMem) (cr3 : BitVec 64) : Prop :=
  checkPerm32 (pdeLegacy mem cr3 768) kernelRead = true ∧
  frame32 (pdeLegacy mem cr3 768) = cr3

private theorem va_legacy (i : Nat) (hi : i < 1048576) :
    let va : BitVec 32 := 0xC0000000#32 + BitVec.ofNat 32 (4 * i)
    (va >>> 22).toNat = 768 ∧ ((va >>> 12) &&& 0x3FF#32).toNat = i / 1024 ∧
      (BitVec.setWidth 12 va).toNat / 4 = i % 1024 := by
  intro va
  have hva : va.toNat = 0xC0000000 + 4 * i := by
    simp only [va, BitVec.toNat_add, BitVec.toNat_ofNat]; omega
  refine ⟨?_, ?_, ?_⟩
  · rw [BitVec.toNat_ushiftRight, hva]; omega
  · rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hva]
    have : (0x3FF#32).toNat = 1023 := rfl
    rw [this, Nat.and_two_pow_sub_one_eq_mod _ 10]; omega
  · rw [BitVec.toNat_setWidth, hva]; omega

/-- **Window lemma (legacy)**: with the self-map intact, slot `i` of the window
    is entry `i % 1024` of the table that root slot `i / 1024` points to,
    whenever that root slot is present. -/
theorem windowLegacy_eq (mem : UnifiedMem) (cr3 : BitVec 64) (sm : SelfMapLegacy mem cr3)
    (i : Nat) (hi : i < 1048576) :
    windowLegacy mem cr3 i =
      if checkPerm32 (pdeLegacy mem cr3 (i / 1024)) kernelRead then
        some (readUnified32 mem (frame32 (pdeLegacy mem cr3 (i / 1024))) (i % 1024))
      else none := by
  obtain ⟨h768, h22, hoff⟩ := va_legacy i hi
  unfold windowLegacy; dsimp only; rw [walkLegacy_eq]
  simp only [h768, h22]
  have p768 : (toPhysMem mem).read32 cr3 768 = pdeLegacy mem cr3 768 := rfl
  rw [p768, sm.1, sm.2]
  have pj : (toPhysMem mem).read32 cr3 (i / 1024) = pdeLegacy mem cr3 (i / 1024) := rfl
  rw [pj]
  by_cases hp : checkPerm32 (pdeLegacy mem cr3 (i / 1024)) kernelRead = true
  · simp only [hp, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Option.map_some, if_true]
    rw [hoff]
  · simp [hp]

-- ----------------------------------------------------------------------------
-- What `leaf_entry_fast` reads on the legacy path
-- ----------------------------------------------------------------------------

abbrev E32 := paging.Entry32.Insts.Arch_x86_corePagingEntry

theorem e32_epp : E32.epp = ok 1024#usize := by
  simp [E32, paging.Entry.epp.default, paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae]

private theorem ok_of_spec {α : Type} {m : Result α} {p : α → Prop}
    (spec : m ⦃ p ⦄) : ∃ a, m = ok a ∧ p a := by
  cases run : m with
  | ret a => rw [run, WP.spec_ok] at spec; exact ⟨a, rfl, spec⟩
  | vis ev k => rw [run] at spec; exact False.elim ((WP.spec_vis ev k).mp spec)
  | div => rw [run] at spec; exact False.elim (WP.spec_div.mp spec)

private theorem u64_zero_iff (x : Std.U64) : x = 0#u64 ↔ x.bv = 0#64 :=
  ⟨fun h => by subst h; rfl, fun h => by cases x; simp_all [UScalar.ofNatCore]⟩

theorem e32_present (t : paging.Entry32) : E32.present t = ok ((t.bv &&& 1#32) != 0#32) := by
  obtain ⟨b, hb, hp⟩ := ok_of_spec (X86.Proofs.entry32_inst_present_spec t)
  rw [hb, hp]

theorem e32_hw_writable_spec (e : paging.Entry32) :
    E32.hw_writable e ⦃ b => b = ((e.bv &&& 0x2#32) != 0#32) ⦄ := by
  dsimp only [E32, paging.Entry32.Insts.Arch_x86_corePagingEntry]
  step*
  by_cases heq : i2 = 0#u64
  · have hbv : U32.bv e &&& 0x2#32 = 0#32 := by
      have h64 : BitVec.setWidth 64 (U32.bv e) &&& 2#64 = 0#64 := by
        simpa [i2_post1, i_post, i1_post] using (u64_zero_iff i2).mp heq
      generalize U32.bv e = x at h64 ⊢; clear * - h64; bv_decide
    simp [heq, hbv]
  · have hbv : U32.bv e &&& 0x2#32 ≠ 0#32 := by
      intro hc; apply heq
      have h64 : i2.bv = 0#64 := by
        simp only [i2_post1, i_post, i1_post]
        generalize U32.bv e = x at hc ⊢; clear * - hc; bv_decide
      exact (u64_zero_iff i2).mpr h64
    rw [bne_iff_ne.mpr heq, bne_iff_ne.mpr hbv]

theorem e32_hw_writable (t : paging.Entry32) :
    E32.hw_writable t = ok ((t.bv &&& 2#32) != 0#32) := by
  obtain ⟨b, hb, hp⟩ := ok_of_spec (e32_hw_writable_spec t)
  rw [hb, hp]

theorem e32_parent (idx : Usize) (hidx : idx.val < 1048576) :
    ∃ p, paging.parent_index_for_epp idx 1024#usize = ok p ∧ p.val = 786432 + idx.val / 1024 := by
  suffices paging.parent_index_for_epp idx 1024#usize ⦃ p => p.val = 786432 + idx.val / 1024 ⦄ by
    obtain ⟨p, hp, hv⟩ := ok_of_spec this; exact ⟨p, hp, hv⟩
  unfold paging.parent_index_for_epp paging.PAGE_TABLE_BASE_IDX
  step*

/-- On the legacy path, a successful write lookup has a present, writable
    parent at `0xC0000 + idx / 1024` and returns slot `idx` itself. -/
theorem leaf_entry_fast_e32 (e : Std.Array paging.Entry32 1048576#usize) (idx : Usize)
    (hidx : idx.val < 1048576) (t : paging.Entry32)
    (h : live_paging.leaf_entry_fast E32 (snapshotOps E32) e idx true = ok (some t)) :
    ∃ e1, e.val[786432 + idx.val / 1024]? = some e1 ∧
      (e1.bv &&& 1#32) ≠ 0#32 ∧ (e1.bv &&& 2#32) ≠ 0#32 ∧ e.val[idx.val]? = some t := by
  obtain ⟨p1, hp1, hp1v⟩ := e32_parent idx hidx
  have hlt1 : p1.val < 1048576 := by omega
  obtain ⟨e1, he1, he1v⟩ := ok_of_spec (Std.Array.index_usize_spec e p1 (by scalar_tac))
  obtain ⟨e0, he0, he0v⟩ := ok_of_spec (Std.Array.index_usize_spec e idx (by scalar_tac))
  have hpae : E32.is_pae = ok false := rfl
  unfold live_paging.leaf_entry_fast at h
  rw [snapshotLoad] at h
  rw [e32_epp, Std.bind_ok, hp1, Std.bind_ok, hpae, Std.bind_ok] at h
  rw [if_neg Bool.false_ne_true, he1, Std.bind_ok, e32_present e1, Std.bind_ok] at h
  have hW : (do
      let i ← paging.Entry32.Insts.Arch_x86_corePagingEntry.raw e1
      let i1 ← paging.flags.READ_WRITE
      let i2 ← lift (i &&& i1)
      ok (i2 != 0#u64)) = ok ((e1.bv &&& 2#32) != 0#32) := e32_hw_writable e1
  by_cases p : (e1.bv &&& 1#32) = 0#32
  · simp [p] at h
  · rw [if_pos (bne_iff_ne.mpr p), if_pos rfl, e32_hw_writable, Std.bind_ok] at h
    by_cases w : (e1.bv &&& 2#32) = 0#32
    · simp [w] at h
    · rw [if_pos (bne_iff_ne.mpr w), he0, Std.bind_ok] at h
      have ht : e0 = t := Option.some.inj (Result.ok_injective h)
      subst ht
      refine ⟨e1, ?_, p, w, ?_⟩
      · rw [← hp1v]; simp [he1v]
      · simp [he0v]

-- ----------------------------------------------------------------------------
-- The array the core holds equals the window
-- ----------------------------------------------------------------------------

/-- The array the core holds is exactly what the CPU shows at the window. -/
def WindowMatchesLegacy (mem : UnifiedMem) (cr3 : BitVec 64)
    (e : Std.Array paging.Entry32 1048576#usize) : Prop :=
  ∀ i, i < 1048576 → ∀ w t, windowLegacy mem cr3 i = some w → e.val[i]? = some t → t.bv = w

-- ============================================================================
-- PAE and compat (64-bit entries, 512 per table)
-- ============================================================================

/-- Entry `j` of the 64-bit table in frame `f`. -/
abbrev ent (mem : UnifiedMem) (f : BitVec 64) (j : Nat) : BitVec 64 := mem f j

/-- Both 64-bit modes reach the window through one root table `root` (the
    virtual PDPT): slot `i` is entry `i % 512` of the table that entry
    `(i / 512) % 512` of directory `root[i / 2^18]` points to. -/
def viaRoot (mem : UnifiedMem) (root : BitVec 64) (i : Nat) : Option (BitVec 64) :=
  let r := ent mem root (i / 262144)
  if checkPerm64 r kernelRead then
    let d := ent mem (frame64 r) (i / 512 % 512)
    if checkPerm64 d kernelRead then some (ent mem (frame64 d) (i % 512)) else none
  else none

/-- What the CPU shows the kernel at self-map slot `i` (`va = 0xC000_0000 + 8·i`)
    in PAE mode, through its own walk. -/
def windowPae (mem : UnifiedMem) (pdpt : Fin 4 → BitVec 64) (i : Nat) : Option (BitVec 64) :=
  let va : BitVec 32 := 0xC0000000#32 + BitVec.ofNat 32 (8 * i)
  (walkPae (toPhysMem mem) pdpt va kernelRead).map fun (f, off) => mem f (off.toNat / 8)

/-- The same in compat (long) mode. -/
def windowCompat (mem : UnifiedMem) (cr3 : BitVec 64) (i : Nat) : Option (BitVec 64) :=
  let va : BitVec 64 := 0xC0000000#64 + BitVec.ofNat 64 (8 * i)
  (walkLong4 (toPhysMem mem) cr3 va kernelRead).map fun (f, off) => mem f (off.toNat / 8)

/-- PAE self-map: hardware PDPT slot 3 is present and points at `root`. -/
def SelfMapPae (pdpt : Fin 4 → BitVec 64) (root : BitVec 64) : Prop :=
  checkPaePdpte (pdpt 3) = true ∧ frame64 (pdpt 3) = root

/-- Compat self-map: `PML4[0]` points at `root`, and `root[3]` points back at it. -/
def SelfMapCompat (mem : UnifiedMem) (cr3 root : BitVec 64) : Prop :=
  checkPerm64 (ent mem cr3 0) kernelRead = true ∧ frame64 (ent mem cr3 0) = root ∧
  checkPerm64 (ent mem root 3) kernelRead = true ∧ frame64 (ent mem root 3) = root

theorem va_pae (i : Nat) (hi : i < 1048576) :
    let va : BitVec 32 := 0xC0000000#32 + BitVec.ofNat 32 (8 * i)
    (va >>> 30).toNat = 3 ∧ ((va >>> 21) &&& 0x1FF#32).toNat = i / 262144 ∧
      ((va >>> 12) &&& 0x1FF#32).toNat = i / 512 % 512 ∧
      (BitVec.setWidth 12 va).toNat / 8 = i % 512 := by
  intro va
  have hva : va.toNat = 0xC0000000 + 8 * i := by
    simp only [va, BitVec.toNat_add, BitVec.toNat_ofNat]; omega
  have m : (0x1FF#32).toNat = 2 ^ 9 - 1 := rfl
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [BitVec.toNat_ushiftRight, hva]; omega
  · rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hva, m, Nat.and_two_pow_sub_one_eq_mod]; omega
  · rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hva, m, Nat.and_two_pow_sub_one_eq_mod]; omega
  · rw [BitVec.toNat_setWidth, hva]; omega

theorem va_compat (i : Nat) (hi : i < 1048576) :
    let va : BitVec 64 := 0xC0000000#64 + BitVec.ofNat 64 (8 * i)
    ((va >>> 39) &&& 0x1FF#64).toNat = 0 ∧ ((va >>> 30) &&& 0x1FF#64).toNat = 3 ∧
      ((va >>> 21) &&& 0x1FF#64).toNat = i / 262144 ∧
      ((va >>> 12) &&& 0x1FF#64).toNat = i / 512 % 512 ∧
      (BitVec.setWidth 12 va).toNat / 8 = i % 512 := by
  intro va
  have hva : va.toNat = 0xC0000000 + 8 * i := by
    simp only [va, BitVec.toNat_add, BitVec.toNat_ofNat]; omega
  have m : (0x1FF#64).toNat = 2 ^ 9 - 1 := rfl
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  all_goals first
    | (rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hva, m, Nat.and_two_pow_sub_one_eq_mod]; omega)
    | (rw [BitVec.toNat_setWidth, hva]; omega)

/-- **Window lemma (PAE).** -/
theorem windowPae_eq (mem : UnifiedMem) (pdpt : Fin 4 → BitVec 64) (root : BitVec 64)
    (sm : SelfMapPae pdpt root) (i : Nat) (hi : i < 1048576) :
    windowPae mem pdpt i = viaRoot mem root i := by
  obtain ⟨h3, hpd, hpt, hoff⟩ := va_pae i hi
  unfold windowPae viaRoot; dsimp only; rw [walkPae_eq]
  have hfin : (⟨((0xC0000000#32 + BitVec.ofNat 32 (8 * i)) >>> 30).toNat, by
      have : (0xC0000000#32 + BitVec.ofNat 32 (8 * i)) >>> 30 < 4#32 := by bv_decide
      simpa [BitVec.lt_def] using this⟩ : Fin 4) = 3 := by ext; exact h3
  simp only [hfin, hpd, hpt, sm.1, sm.2, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  by_cases c1 : checkPerm64 (mem root (i / 262144)) kernelRead = true
  · by_cases c2 : checkPerm64 (mem (frame64 (mem root (i / 262144))) (i / 512 % 512)) kernelRead = true
    · have r1 : (toPhysMem mem).read64 = mem := rfl
      simp only [r1, ent, c1, c2, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Option.map_some]
      rw [hoff]
    · simp [c1, c2, toPhysMem, ent]
  · have r1 : (toPhysMem mem).read64 = mem := rfl
    simp only [r1, ent, c1, Bool.not_false, ↓reduceIte, Option.map_none]
    rfl

/-- **Window lemma (compat).** -/
theorem windowCompat_eq (mem : UnifiedMem) (cr3 root : BitVec 64)
    (sm : SelfMapCompat mem cr3 root) (i : Nat) (hi : i < 1048576) :
    windowCompat mem cr3 i = viaRoot mem root i := by
  obtain ⟨h0, h3, hpd, hpt, hoff⟩ := va_compat i hi
  obtain ⟨p0, f0, p3, f3⟩ := sm
  unfold windowCompat viaRoot; dsimp only; rw [walkLong4_eq]
  simp only [h0, h3, hpd, hpt]
  have r0 : (toPhysMem mem).read64 cr3 0 = ent mem cr3 0 := rfl
  have r3 : (toPhysMem mem).read64 (frame64 (ent mem cr3 0)) 3 = ent mem root 3 := by
    rw [f0]; rfl
  rw [r0, r3, p0, p3]
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, f3, f0]
  by_cases c1 : checkPerm64 (mem root (i / 262144)) kernelRead = true
  · by_cases c2 : checkPerm64 (mem (frame64 (mem root (i / 262144))) (i / 512 % 512)) kernelRead = true
    · have r1 : (toPhysMem mem).read64 = mem := rfl
      simp only [r1, ent, c1, c2, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Option.map_some]
      rw [hoff]
    · simp [c1, c2, toPhysMem, ent]
  · simp [c1, toPhysMem, ent]

-- ----------------------------------------------------------------------------
-- What `leaf_entry_fast` reads on the 64-bit path
-- ----------------------------------------------------------------------------

abbrev E64 := paging.Entry64.Insts.Arch_x86_corePagingEntry

theorem e64_epp : E64.epp = ok 512#usize := by
  simp [E64, paging.Entry.epp.default, paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae]

theorem e64_present (t : paging.Entry64) : E64.present t = ok ((t.bv &&& 1#64) != 0#64) := by
  obtain ⟨b, hb, hp⟩ := ok_of_spec (X86.Proofs.entry64_inst_present_spec t)
  rw [hb, hp]

theorem e64_hw_writable_spec (e : paging.Entry64) :
    E64.hw_writable e ⦃ b => b = ((e.bv &&& 0x2#64) != 0#64) ⦄ := by
  dsimp only [E64, paging.Entry64.Insts.Arch_x86_corePagingEntry]
  step*
  by_cases heq : i2 = 0#u64
  · have hbv : e.bv &&& 2#64 = 0#64 := by
      simpa [i2_post1, i_post, i1_post] using (u64_zero_iff i2).mp heq
    simp [heq, hbv]
  · have hbv : e.bv &&& 2#64 ≠ 0#64 := by
      intro hc; apply heq; rw [u64_zero_iff]; simpa [i2_post1, i_post, i1_post] using hc
    rw [bne_iff_ne.mpr heq, bne_iff_ne.mpr hbv]

theorem e64_hw_writable (t : paging.Entry64) :
    E64.hw_writable t = ok ((t.bv &&& 2#64) != 0#64) := by
  obtain ⟨b, hb, hp⟩ := ok_of_spec (e64_hw_writable_spec t)
  rw [hb, hp]

theorem e64_parent (idx : Usize) (hidx : idx.val < 1048576) :
    ∃ p, paging.parent_index_for_epp idx 512#usize = ok p ∧ p.val = 786432 + idx.val / 512 := by
  suffices paging.parent_index_for_epp idx 512#usize ⦃ p => p.val = 786432 + idx.val / 512 ⦄ by
    obtain ⟨p, hp, hv⟩ := ok_of_spec this; exact ⟨p, hp, hv⟩
  unfold paging.parent_index_for_epp paging.PAGE_TABLE_BASE_IDX
  step*

/-- On the 64-bit path, a successful write lookup has present, writable
    parents at `p1 = 0xC0000 + idx / 512` and `p2 = 0xC0000 + p1 / 512`,
    and returns slot `idx` itself. -/
theorem leaf_entry_fast_e64 (e : Std.Array paging.Entry64 1048576#usize) (idx : Usize)
    (hidx : idx.val < 1048576) (t : paging.Entry64)
    (h : live_paging.leaf_entry_fast E64 (snapshotOps E64) e idx true = ok (some t)) :
    ∃ e1 e2, e.val[786432 + idx.val / 512]? = some e1 ∧
      e.val[786432 + (786432 + idx.val / 512) / 512]? = some e2 ∧
      (e1.bv &&& 1#64) ≠ 0#64 ∧ (e1.bv &&& 2#64) ≠ 0#64 ∧
      (e2.bv &&& 1#64) ≠ 0#64 ∧ (e2.bv &&& 2#64) ≠ 0#64 ∧ e.val[idx.val]? = some t := by
  obtain ⟨p1, hp1, hp1v⟩ := e64_parent idx hidx
  obtain ⟨p2, hp2, hp2v⟩ := e64_parent p1 (by omega)
  obtain ⟨e1, he1, he1v⟩ := ok_of_spec (Std.Array.index_usize_spec e p1 (by scalar_tac))
  obtain ⟨e2, he2, he2v⟩ := ok_of_spec (Std.Array.index_usize_spec e p2 (by scalar_tac))
  obtain ⟨e0, he0, he0v⟩ := ok_of_spec (Std.Array.index_usize_spec e idx (by scalar_tac))
  have hpae : E64.is_pae = ok true := rfl
  unfold live_paging.leaf_entry_fast at h
  rw [snapshotLoad] at h
  rw [e64_epp, Std.bind_ok, hp1, Std.bind_ok, hpae, Std.bind_ok, if_pos rfl, hp2, Std.bind_ok,
    he2, Std.bind_ok, e64_present e2, Std.bind_ok] at h
  by_cases q2 : (e2.bv &&& 1#64) = 0#64
  · simp [q2] at h
  · rw [if_pos (bne_iff_ne.mpr q2), if_pos rfl, e64_hw_writable, Std.bind_ok] at h
    by_cases w2 : (e2.bv &&& 2#64) = 0#64
    · simp [w2] at h
    · rw [if_pos (bne_iff_ne.mpr w2), he1, Std.bind_ok, e64_present e1, Std.bind_ok] at h
      by_cases q1 : (e1.bv &&& 1#64) = 0#64
      · simp [q1] at h
      · rw [if_pos (bne_iff_ne.mpr q1), if_pos rfl, e64_hw_writable, Std.bind_ok] at h
        by_cases w1 : (e1.bv &&& 2#64) = 0#64
        · simp [w1] at h
        · rw [if_pos (bne_iff_ne.mpr w1), he0, Std.bind_ok] at h
          have ht : e0 = t := Option.some.inj (Result.ok_injective h)
          subst ht
          refine ⟨e1, e2, ?_, ?_, q1, w1, q2, w2, ?_⟩
          · rw [← hp1v]; simp [he1v]
          · rw [← hp1v, ← hp2v]; simp [he2v]
          · simp [he0v]

-- ----------------------------------------------------------------------------
-- The 64-bit array equals the window
-- ----------------------------------------------------------------------------

/-- The array the core holds is exactly what the CPU shows at the window,
    expressed through the common root-table shape. -/
def WindowMatches64 (mem : UnifiedMem) (root : BitVec 64)
    (e : Std.Array paging.Entry64 1048576#usize) : Prop :=
  ∀ i, i < 1048576 → ∀ w t, viaRoot mem root i = some w → e.val[i]? = some t → t.bv = w

/-- `root[3]` is present and points back at `root`. -/
def RootSelf (mem : UnifiedMem) (root : BitVec 64) : Prop :=
  checkPerm64 (ent mem root 3) kernelRead = true ∧ frame64 (ent mem root 3) = root

private theorem perm_kr {x : BitVec 64} (h : (x &&& 1#64) ≠ 0#64) :
    checkPerm64 x kernelRead = true := by
  unfold checkPerm64 kernelRead; simp [bne_iff_ne.mpr h]

private theorem kr_present {x : BitVec 64} (h : checkPerm64 x kernelRead = true) :
    (x &&& 1#64) ≠ 0#64 := by
  unfold checkPerm64 at h
  simp only [Bool.and_eq_true, bne_iff_ne] at h
  exact h.1.1.1

-- ============================================================================
-- Agreement as one translation (every page, every access)
-- ============================================================================

/-- The legacy translation the core's array describes for page `i`: its
    parent slot `0xC0000 + i / 1024`, then its own slot, ANDing their bits. -/
def arrayLegacy (e : Std.Array paging.Entry32 1048576#usize) (i : Nat) : Option (BitVec 64 × Perms) :=
  match e.val[786432 + i / 1024]?, e.val[i]? with
  | some d, some x =>
    if !present32 d.bv then none
    else if !present32 x.bv then none
    else some (frame32 x.bv, (perms32 d.bv).and (perms32 x.bv))
  | _, _ => none

private theorem va32_idx (va : BitVec 32) :
    (va >>> 22).toNat = va.toNat / 4096 / 1024 ∧
      ((va >>> 12) &&& 0x3FF#32).toNat = va.toNat / 4096 % 1024 := by
  have hl := va.isLt
  refine ⟨?_, ?_⟩
  · rw [BitVec.toNat_ushiftRight]; omega
  · rw [BitVec.toNat_and, BitVec.toNat_ushiftRight]
    have : (0x3FF#32).toNat = 2 ^ 10 - 1 := rfl
    rw [this, Nat.and_two_pow_sub_one_eq_mod]; omega

/-- **Legacy agreement.** With the self-map intact and the array equal to the
    window, the CPU's translation of any address equals the array's. -/
theorem translate_legacy_agrees (mem : UnifiedMem) (cr3 : BitVec 64)
    (e : Std.Array paging.Entry32 1048576#usize)
    (sm : SelfMapLegacy mem cr3) (wm : WindowMatchesLegacy mem cr3 e) (va : BitVec 32) :
    (translateLegacy (toPhysMem mem) cr3 va).map (fun (f, _, p) => (f, p)) =
      arrayLegacy e (va.toNat / 4096) := by
  set i := va.toNat / 4096 with hi
  have hil : i < 1048576 := by have := va.isLt; omega
  obtain ⟨hpd, hpt⟩ := va32_idx va
  rw [← hi] at hpd hpt
  set q := i / 1024
  have hlen : e.val.length = 1048576 := e.property
  obtain ⟨d, hd⟩ : ∃ d, e.val[786432 + q]? = some d :=
    ⟨_, List.getElem?_eq_getElem (by omega)⟩
  obtain ⟨x, hx⟩ : ∃ x, e.val[i]? = some x := ⟨_, List.getElem?_eq_getElem (by omega)⟩
  have hdv : d.bv = pdeLegacy mem cr3 q := by
    have hw := windowLegacy_eq mem cr3 sm (786432 + q) (by omega)
    have h1 : (786432 + q) / 1024 = 768 := by omega
    have h2 : (786432 + q) % 1024 = q := by omega
    rw [h1, sm.1, if_pos rfl, sm.2, h2] at hw
    exact wm _ (by omega) _ _ hw hd
  have hd' : e.val[786432 + i / 1024]? = some d := hd
  have hdv' : readUnified32 mem cr3 q = d.bv := hdv.symm
  unfold translateLegacy arrayLegacy
  have r : (toPhysMem mem).read32 = readUnified32 mem := rfl
  simp only [hpd, hpt, hd', hx, r, hdv']
  by_cases pd : present32 d.bv = true
  · have hxv : readUnified32 mem (frame32 d.bv) (i % 1024) = x.bv := by
      have hw := windowLegacy_eq mem cr3 sm i hil
      have hk : checkPerm32 (pdeLegacy mem cr3 q) kernelRead = true := by
        rw [← hdv]; unfold checkPerm32 kernelRead; unfold present32 at pd; simp [pd]
      rw [hk, if_pos rfl, ← hdv] at hw
      exact (wm _ hil _ _ hw hx).symm
    simp only [hxv, pd, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases px : present32 x.bv = true
    · simp [px]
    · simp [px]
  · simp [pd]

/-- For any page `i`, the array's grandparent slot shows `root[k]`, its parent
    slot shows directory entry `j` when `root[k]` is present, and its own
    slot shows table entry `l` when that directory entry is present. -/
theorem slots_e64 (mem : UnifiedMem) (root : BitVec 64) (e : Std.Array paging.Entry64 1048576#usize)
    (rs : RootSelf mem root) (wm : WindowMatches64 mem root e) (i : Nat) (hi : i < 1048576) :
    let r := ent mem root (i / 262144)
    let d := ent mem (frame64 r) (i / 512 % 512)
    (∀ t, e.val[786432 + (786432 + i / 512) / 512]? = some t → t.bv = r) ∧
    ((r &&& 1#64) ≠ 0#64 → ∀ t, e.val[786432 + i / 512]? = some t → t.bv = d) ∧
    ((r &&& 1#64) ≠ 0#64 → (d &&& 1#64) ≠ 0#64 → ∀ t, e.val[i]? = some t →
      t.bv = ent mem (frame64 d) (i % 512)) := by
  intro r d
  obtain ⟨r3, f3⟩ := rs
  refine ⟨?_, ?_, ?_⟩
  · intro t ht
    have a : (786432 + (786432 + i / 512) / 512) / 262144 = 3 := by omega
    have b : (786432 + (786432 + i / 512) / 512) / 512 % 512 = 3 := by omega
    have c : (786432 + (786432 + i / 512) / 512) % 512 = i / 262144 := by omega
    have v : viaRoot mem root (786432 + (786432 + i / 512) / 512) = some r := by
      unfold viaRoot; simp only [a, b, c, r3, f3, ↓reduceIte]; rfl
    exact wm _ (by omega) _ _ v ht
  · intro pr t ht
    have pr' : (ent mem root (i / 262144) &&& 1#64) ≠ 0#64 := pr
    have a : (786432 + i / 512) / 262144 = 3 := by omega
    have b : (786432 + i / 512) / 512 % 512 = i / 262144 := by omega
    have c : (786432 + i / 512) % 512 = i / 512 % 512 := by omega
    have v : viaRoot mem root (786432 + i / 512) = some d := by
      unfold viaRoot; simp only [a, b, c, r3, f3, perm_kr pr', ↓reduceIte]; rfl
    exact wm _ (by omega) _ _ v ht
  · intro pr pd t ht
    have pr' : (ent mem root (i / 262144) &&& 1#64) ≠ 0#64 := pr
    have pd' : (ent mem (frame64 (ent mem root (i / 262144))) (i / 512 % 512) &&& 1#64) ≠ 0#64 := pd
    have v : viaRoot mem root i = some (ent mem (frame64 d) (i % 512)) := by
      unfold viaRoot; simp only [perm_kr pr', perm_kr pd', ↓reduceIte]; rfl
    exact wm _ hi _ _ v ht

/-- The PAE translation the core's array describes for page `i`. As in the
    hardware, the root entry contributes only presence. -/
def arrayPae (e : Std.Array paging.Entry64 1048576#usize) (i : Nat) : Option (BitVec 64 × Perms) :=
  match e.val[786432 + (786432 + i / 512) / 512]?, e.val[786432 + i / 512]?, e.val[i]? with
  | some r, some d, some x =>
    if !present64 r.bv then none
    else if !present64 d.bv then none
    else if !present64 x.bv then none
    else some (frame64 x.bv, permsNone.and ((perms64 d.bv).and (perms64 x.bv)))
  | _, _, _ => none

/-- The compat translation the core's array describes for a page below 4 GiB,
    given `PML4[0]` (which lives outside the array). -/
def arrayCompat (pml4e : BitVec 64) (e : Std.Array paging.Entry64 1048576#usize) (i : Nat) :
    Option (BitVec 64 × Perms) :=
  match e.val[786432 + (786432 + i / 512) / 512]?, e.val[786432 + i / 512]?, e.val[i]? with
  | some r, some d, some x =>
    if !present64 pml4e then none
    else if !present64 r.bv then none
    else if !present64 d.bv then none
    else if !present64 x.bv then none
    else some (frame64 x.bv, (perms64 pml4e).and ((perms64 r.bv).and ((perms64 d.bv).and (perms64 x.bv))))
  | _, _, _ => none

/-- The hardware PDPT registers mirror the root entries exactly. -/
def PaeMirrorAll (mem : UnifiedMem) (pdpt : Fin 4 → BitVec 64) (root : BitVec 64) : Prop :=
  ∀ k : Fin 4, checkPaePdpte (pdpt k) = present64 (ent mem root k.val) ∧
    (present64 (ent mem root k.val) = true → frame64 (pdpt k) = frame64 (ent mem root k.val))

private theorem present64_ne {x : BitVec 64} (h : present64 x = true) : (x &&& 1#64) ≠ 0#64 := by
  unfold present64 at h; exact bne_iff_ne.mp h

/-- **PAE agreement.** -/
theorem translate_pae_agrees (mem : UnifiedMem) (pdpt : Fin 4 → BitVec 64) (root : BitVec 64)
    (e : Std.Array paging.Entry64 1048576#usize)
    (sm : SelfMapPae pdpt root) (rs : RootSelf mem root)
    (wm : ∀ i, i < 1048576 → ∀ w t, windowPae mem pdpt i = some w → e.val[i]? = some t → t.bv = w)
    (mir : PaeMirrorAll mem pdpt root) (va : BitVec 32) :
    (translatePae (toPhysMem mem) pdpt va).map (fun (f, _, p) => (f, p)) =
      arrayPae e (va.toNat / 4096) := by
  have wm64 : WindowMatches64 mem root e := by
    intro i hi w t' hv ht; rw [← windowPae_eq mem pdpt root sm i hi] at hv
    exact wm i hi w t' hv ht
  set i := va.toNat / 4096 with hi
  have hil : i < 1048576 := by have := va.isLt; omega
  obtain ⟨sr, sd, sx⟩ := slots_e64 mem root e rs wm64 i hil
  have hlen : e.val.length = 1048576 := e.property
  obtain ⟨tr, htr⟩ : ∃ t, e.val[786432 + (786432 + i / 512) / 512]? = some t :=
    ⟨_, List.getElem?_eq_getElem (by omega)⟩
  obtain ⟨td, htd⟩ : ∃ t, e.val[786432 + i / 512]? = some t := ⟨_, List.getElem?_eq_getElem (by omega)⟩
  obtain ⟨tx, htx⟩ : ∃ t, e.val[i]? = some t := ⟨_, List.getElem?_eq_getElem (by omega)⟩
  have hk : (va >>> 30).toNat = i / 262144 := by rw [BitVec.toNat_ushiftRight]; omega
  have hj : ((va >>> 21) &&& 0x1FF#32).toNat = i / 512 % 512 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight]
    have : (0x1FF#32).toNat = 2 ^ 9 - 1 := rfl
    rw [this, Nat.and_two_pow_sub_one_eq_mod]; omega
  have hl : ((va >>> 12) &&& 0x1FF#32).toNat = i % 512 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight]
    have : (0x1FF#32).toNat = 2 ^ 9 - 1 := rfl
    rw [this, Nat.and_two_pow_sub_one_eq_mod]; omega
  have hfin : (⟨(va >>> 30).toNat, by
      have : va >>> 30 < 4#32 := by bv_decide
      simpa [BitVec.lt_def] using this⟩ : Fin 4) = ⟨i / 262144, by omega⟩ := by ext; exact hk
  obtain ⟨mP, mF⟩ := mir ⟨i / 262144, by omega⟩
  have rv := sr tr htr
  unfold translatePae arrayPae
  have r1 : (toPhysMem mem).read64 = mem := rfl
  simp only [hfin, hj, hl, htr, htd, htx, r1, mP, rv]
  by_cases pr : present64 (ent mem root (i / 262144)) = true
  · have dv := sd (present64_ne pr) td htd
    simp only [pr, Bool.not_true, Bool.false_eq_true, ↓reduceIte, mF pr, dv]
    by_cases pd : present64 (ent mem (frame64 (ent mem root (i / 262144))) (i / 512 % 512)) = true
    · have xv := sx (present64_ne pr) (present64_ne pd) tx htx
      simp only [pd, Bool.not_true, Bool.false_eq_true, ↓reduceIte, xv]
      by_cases px : present64 (ent mem (frame64 (ent mem (frame64 (ent mem root (i / 262144)))
          (i / 512 % 512))) (i % 512)) = true
      · simp [px]
      · simp [px]
    · simp [pd]
  · simp [pr]

/-- **Compat agreement** for every address below 4 GiB (the range the array
    describes; higher user trees are mapped by `high_paging`). -/
theorem translate_compat_agrees (mem : UnifiedMem) (cr3 root : BitVec 64)
    (e : Std.Array paging.Entry64 1048576#usize)
    (sm : SelfMapCompat mem cr3 root)
    (wm : ∀ i, i < 1048576 → ∀ w t, windowCompat mem cr3 i = some w → e.val[i]? = some t → t.bv = w)
    (va : BitVec 64) (hva : va.toNat < 4294967296) :
    (translateLong4 (toPhysMem mem) cr3 va).map (fun (f, _, p) => (f, p)) =
      arrayCompat (ent mem cr3 0) e (va.toNat / 4096) := by
  have rs : RootSelf mem root := ⟨sm.2.2.1, sm.2.2.2⟩
  have wm64 : WindowMatches64 mem root e := by
    intro i hi w t' hv ht; rw [← windowCompat_eq mem cr3 root sm i hi] at hv
    exact wm i hi w t' hv ht
  set i := va.toNat / 4096 with hi
  have hil : i < 1048576 := by omega
  obtain ⟨sr, sd, sx⟩ := slots_e64 mem root e rs wm64 i hil
  have hlen : e.val.length = 1048576 := e.property
  obtain ⟨tr, htr⟩ : ∃ t, e.val[786432 + (786432 + i / 512) / 512]? = some t :=
    ⟨_, List.getElem?_eq_getElem (by omega)⟩
  obtain ⟨td, htd⟩ : ∃ t, e.val[786432 + i / 512]? = some t := ⟨_, List.getElem?_eq_getElem (by omega)⟩
  obtain ⟨tx, htx⟩ : ∃ t, e.val[i]? = some t := ⟨_, List.getElem?_eq_getElem (by omega)⟩
  have m : (0x1FF#64).toNat = 2 ^ 9 - 1 := rfl
  have h0 : ((va >>> 39) &&& 0x1FF#64).toNat = 0 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, m, Nat.and_two_pow_sub_one_eq_mod]; omega
  have hk : ((va >>> 30) &&& 0x1FF#64).toNat = i / 262144 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, m, Nat.and_two_pow_sub_one_eq_mod]; omega
  have hj : ((va >>> 21) &&& 0x1FF#64).toNat = i / 512 % 512 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, m, Nat.and_two_pow_sub_one_eq_mod]; omega
  have hl : ((va >>> 12) &&& 0x1FF#64).toNat = i % 512 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, m, Nat.and_two_pow_sub_one_eq_mod]; omega
  have p0 : present64 (ent mem cr3 0) = true := by
    have := kr_present sm.1; unfold present64; exact bne_iff_ne.mpr this
  have rv := sr tr htr
  unfold translateLong4 arrayCompat
  have r1 : (toPhysMem mem).read64 = mem := rfl
  simp only [h0, hk, hj, hl, htr, htd, htx, r1, rv, p0, Bool.not_true, Bool.false_eq_true,
    ↓reduceIte]
  have f0 : frame64 (mem cr3 0) = root := sm.2.1
  simp only [f0]
  by_cases pr : present64 (ent mem root (i / 262144)) = true
  · have dv := sd (present64_ne pr) td htd
    simp only [pr, Bool.not_true, Bool.false_eq_true, ↓reduceIte, dv]
    by_cases pd : present64 (ent mem (frame64 (ent mem root (i / 262144))) (i / 512 % 512)) = true
    · have xv := sx (present64_ne pr) (present64_ne pd) tx htx
      simp only [pd, Bool.not_true, Bool.false_eq_true, ↓reduceIte, xv]
      by_cases px : present64 (ent mem (frame64 (ent mem (frame64 (ent mem root (i / 262144)))
          (i / 512 % 512))) (i % 512)) = true
      · simp [px]
      · simp [px]
    · simp [pd]
  · simp [pr]

-- ============================================================================
-- The user-write fact `direct_page` needs, as a corollary
-- ============================================================================

/-- Present parent slots of user pages carry `USER` (the core's own state).
    `leaf_entry_fast` checks `USER` only on the leaf. -/
def UserParents32 (e : Std.Array paging.Entry32 1048576#usize) : Prop :=
  ∀ idx d, idx < 786432 → e.val[786432 + idx / 1024]? = some d → present32 d.bv = true →
    (d.bv &&& 4#32) ≠ 0#32

private theorem uw_allows32 (cpu : UnifiedCpuState) {a b : BitVec 32}
    (ua : (a &&& 4#32) ≠ 0#32) (wa : (a &&& 2#32) ≠ 0#32)
    (ub : (b &&& 4#32) ≠ 0#32) (wb : (b &&& 2#32) ≠ 0#32) :
    ((perms32 a).and (perms32 b)).allows (X86.Ring0Trap.userWrite cpu) = true := by
  simp [Perms.and, Perms.allows, perms32, X86.Ring0Trap.userWrite, bne_iff_ne.mpr ua,
    bne_iff_ne.mpr wa, bne_iff_ne.mpr ub, bne_iff_ne.mpr wb]

private theorem leaf_bits32 (t : paging.Entry32) (raw uflag : Std.U64)
    (hpres : E32.present t = ok true) (hraw : E32.raw t = ok raw)
    (huflag : paging.flags.USER = ok uflag) (hu : ((raw &&& uflag) != 0#u64) = true)
    (hwr : E32.hw_writable t = ok true) :
    (t.bv &&& 1#32) ≠ 0#32 ∧ (t.bv &&& 4#32) ≠ 0#32 ∧ (t.bv &&& 2#32) ≠ 0#32 ∧
      raw.bv = BitVec.setWidth 64 t.bv := by
  have tP : (t.bv &&& 1#32) ≠ 0#32 := by
    rw [e32_present] at hpres; exact bne_iff_ne.mp (Result.ok_injective hpres)
  have tRW : (t.bv &&& 2#32) ≠ 0#32 := by
    rw [e32_hw_writable] at hwr; exact bne_iff_ne.mp (Result.ok_injective hwr)
  have hrawv : raw.bv = BitVec.setWidth 64 t.bv := by
    obtain ⟨r, hr, hrv⟩ := ok_of_spec (X86.Proofs.entry32_inst_raw_spec t)
    have : r = raw := Result.ok_injective (hr.symm.trans hraw)
    rw [← this, hrv]
  have hu4 : uflag = 4#u64 := by
    have : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
    exact Result.ok_injective (huflag.symm.trans this)
  refine ⟨tP, ?_, tRW, hrawv⟩
  subst hu4
  have h64 : (raw &&& 4#u64) ≠ 0#u64 := bne_iff_ne.mp hu
  intro hz; apply h64
  apply (u64_zero_iff _).mpr
  have h4 : (4#u64 : Std.U64).bv = 4#64 := rfl
  simp only [UScalar.bv_and, hrawv, h4]
  generalize t.bv = x at hz ⊢; clear * - hz; bv_decide

/-- **`direct_page` fact (legacy).** A present, user, writable leaf found by
    `leaf_entry_fast` for a user page is where the CPU's user-write walk goes. -/
theorem userWrite_legacy (cpu : UnifiedCpuState) (hmode : cpu.pagingMode = .legacy32)
    (e : Std.Array paging.Entry32 1048576#usize)
    (sm : SelfMapLegacy cpu.mem cpu.cr3) (wm : WindowMatchesLegacy cpu.mem cpu.cr3 e)
    (up : UserParents32 e) :
    ∀ (page : arch_abi.mapping.UserPage) (idx : Std.Usize) (t : paging.Entry32) (raw uflag : Std.U64),
      page.val < 3221225472 →
      (UScalar.cast .Usize page) / arch_abi.PAGE_SIZE = ok idx →
      live_paging.leaf_entry_fast E32 (snapshotOps E32) e idx true = ok (some t) →
      E32.present t = ok true →
      E32.raw t = ok raw →
      paging.flags.USER = ok uflag →
      ((raw &&& uflag) != 0#u64) = true →
      E32.hw_writable t = ok true →
      hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt page.bv (X86.Ring0Trap.userWrite cpu) =
        some (frame64 raw.bv) := by
  intro page idx t raw uflag hlt hidx hleaf hpres hraw huflag hu hwr
  have hidxv : idx.val = page.val / 4096 := by
    have hc : (UScalar.cast .Usize page).val = page.val := by
      rw [UScalar.cast_val_eq]
      rcases System.Platform.numBits_eq with hb | hb <;> simp only [UScalarTy.numBits, hb] <;> omega
    have hps : arch_abi.PAGE_SIZE.val = 4096 := by unfold arch_abi.PAGE_SIZE; rfl
    obtain ⟨q, hq, hqv⟩ := UScalar.div_spec (UScalar.cast .Usize page) (y := arch_abi.PAGE_SIZE)
      (by rw [hps]; decide)
    rw [hidx] at hq
    rw [Result.ok_injective hq, hqv, hc, hps]
  obtain ⟨e1, he1, p1, w1, he0⟩ := leaf_entry_fast_e32 e idx (by omega) t hleaf
  obtain ⟨tP, tU, tRW, hrawv⟩ := leaf_bits32 t raw uflag hpres hraw huflag hu hwr
  have u1 := up idx.val e1 (by omega) he1 (bne_iff_ne.mpr p1)
  let va : BitVec 32 := BitVec.ofNat 32 page.val
  have hvi : va.toNat / 4096 = idx.val := by
    show (BitVec.ofNat 32 page.val).toNat / 4096 = idx.val
    rw [BitVec.toNat_ofNat]; omega
  have agree := translate_legacy_agrees cpu.mem cpu.cr3 e sm wm va
  have arr : arrayLegacy e idx.val =
      some (frame32 t.bv, (perms32 e1.bv).and (perms32 t.bv)) := by
    unfold arrayLegacy; simp [he1, he0, present32, p1, tP]
  rw [hvi, arr] at agree
  rw [hmode]
  unfold hwWalk walkLegacy
  have hpv : BitVec.ofNat 32 page.bv.toNat = va := rfl
  rw [hpv]
  cases htr : translateLegacy (toPhysMem cpu.mem) cpu.cr3 va with
  | none => rw [htr] at agree; simp at agree
  | some r =>
    obtain ⟨f, o, pm⟩ := r
    rw [htr] at agree
    simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at agree
    obtain ⟨rfl, rfl⟩ := agree
    simp only [Option.bind_some, uw_allows32 cpu u1 w1 tU tRW, ↓reduceIte, Option.map_some,
      Option.some.injEq]
    rw [hrawv]; unfold frame32 frame64
    generalize U32.bv t = x; bv_decide

/-- Present parent slots of user pages carry `USER` (64-bit array). -/
def UserParents64 (e : Std.Array paging.Entry64 1048576#usize) : Prop :=
  ∀ idx d, idx < 786432 → e.val[786432 + idx / 512]? = some d → present64 d.bv = true →
    (d.bv &&& 4#64) ≠ 0#64

/-- Present root slots of user pages carry `USER` (needed in compat mode,
    where the CPU checks `U/S` at the PDPT level). -/
def UserRoots64 (e : Std.Array paging.Entry64 1048576#usize) : Prop :=
  ∀ idx r, idx < 786432 → e.val[786432 + (786432 + idx / 512) / 512]? = some r →
    present64 r.bv = true → (r.bv &&& 4#64) ≠ 0#64

private theorem leaf_bits64 (t : paging.Entry64) (raw uflag : Std.U64)
    (hpres : E64.present t = ok true) (hraw : E64.raw t = ok raw)
    (huflag : paging.flags.USER = ok uflag) (hu : ((raw &&& uflag) != 0#u64) = true)
    (hwr : E64.hw_writable t = ok true) :
    (t.bv &&& 1#64) ≠ 0#64 ∧ (t.bv &&& 4#64) ≠ 0#64 ∧ (t.bv &&& 2#64) ≠ 0#64 ∧ raw = t := by
  have tP : (t.bv &&& 1#64) ≠ 0#64 := by
    rw [e64_present] at hpres; exact bne_iff_ne.mp (Result.ok_injective hpres)
  have tRW : (t.bv &&& 2#64) ≠ 0#64 := by
    rw [e64_hw_writable] at hwr; exact bne_iff_ne.mp (Result.ok_injective hwr)
  have hrt : raw = t := Result.ok_injective hraw.symm
  have hu4 : uflag = 4#u64 := by
    have : paging.flags.USER = ok 4#u64 := by unfold paging.flags.USER; rfl
    exact Result.ok_injective (huflag.symm.trans this)
  refine ⟨tP, ?_, tRW, hrt⟩
  subst hu4; subst hrt
  have h64 : (raw &&& 4#u64) ≠ 0#u64 := bne_iff_ne.mp hu
  intro hz; apply h64
  apply (u64_zero_iff _).mpr
  have h4 : (4#u64 : Std.U64).bv = 4#64 := rfl
  simp only [UScalar.bv_and, h4]; exact hz

private theorem uw_allows64 (cpu : UnifiedCpuState) {a : BitVec 64}
    (ua : (a &&& 4#64) ≠ 0#64) (wa : (a &&& 2#64) ≠ 0#64) :
    (perms64 a).allows (X86.Ring0Trap.userWrite cpu) = true := by
  simp [Perms.allows, perms64, X86.Ring0Trap.userWrite, bne_iff_ne.mpr ua, bne_iff_ne.mpr wa]

private theorem idx_of_page (page : arch_abi.mapping.UserPage) (idx : Std.Usize)
    (hidx : (UScalar.cast .Usize page) / arch_abi.PAGE_SIZE = ok idx) (hlt : page.val < 3221225472) :
    idx.val = page.val / 4096 := by
  have hc : (UScalar.cast .Usize page).val = page.val := by
    rw [UScalar.cast_val_eq]
    rcases System.Platform.numBits_eq with hb | hb <;> simp only [UScalarTy.numBits, hb] <;> omega
  have hps : arch_abi.PAGE_SIZE.val = 4096 := by unfold arch_abi.PAGE_SIZE; rfl
  obtain ⟨q, hq, hqv⟩ := UScalar.div_spec (UScalar.cast .Usize page) (y := arch_abi.PAGE_SIZE)
    (by rw [hps]; decide)
  rw [hidx] at hq
  rw [Result.ok_injective hq, hqv, hc, hps]

/-- **`direct_page` fact (PAE).** -/
theorem userWrite_pae (cpu : UnifiedCpuState) (hmode : cpu.pagingMode = .pae32)
    (root : BitVec 64) (e : Std.Array paging.Entry64 1048576#usize)
    (sm : SelfMapPae cpu.paePdpt root) (rs : RootSelf cpu.mem root)
    (wm : ∀ i, i < 1048576 → ∀ w t, windowPae cpu.mem cpu.paePdpt i = some w →
      e.val[i]? = some t → t.bv = w)
    (mir : PaeMirrorAll cpu.mem cpu.paePdpt root) (up : UserParents64 e) :
    ∀ (page : arch_abi.mapping.UserPage) (idx : Std.Usize) (t : paging.Entry64) (raw uflag : Std.U64),
      page.val < 3221225472 →
      (UScalar.cast .Usize page) / arch_abi.PAGE_SIZE = ok idx →
      live_paging.leaf_entry_fast E64 (snapshotOps E64) e idx true = ok (some t) →
      E64.present t = ok true →
      E64.raw t = ok raw →
      paging.flags.USER = ok uflag →
      ((raw &&& uflag) != 0#u64) = true →
      E64.hw_writable t = ok true →
      hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt page.bv (X86.Ring0Trap.userWrite cpu) =
        some (frame64 raw.bv) := by
  intro page idx t raw uflag hlt hidx hleaf hpres hraw huflag hu hwr
  have hidxv := idx_of_page page idx hidx hlt
  obtain ⟨e1, e2, he1, he2, p1, w1, p2, _, he0⟩ := leaf_entry_fast_e64 e idx (by omega) t hleaf
  obtain ⟨tP, tU, tRW, hrt⟩ := leaf_bits64 t raw uflag hpres hraw huflag hu hwr
  have u1 := up idx.val e1 (by omega) he1 (bne_iff_ne.mpr p1)
  let va : BitVec 32 := BitVec.ofNat 32 page.val
  have hvi : va.toNat / 4096 = idx.val := by
    show (BitVec.ofNat 32 page.val).toNat / 4096 = idx.val
    rw [BitVec.toNat_ofNat]; omega
  have agree := translate_pae_agrees cpu.mem cpu.paePdpt root e sm rs wm mir va
  have arr : arrayPae e idx.val =
      some (frame64 t.bv, permsNone.and ((perms64 e1.bv).and (perms64 t.bv))) := by
    unfold arrayPae; simp [he1, he2, he0, present64, p1, p2, tP]
  rw [hvi, arr] at agree
  rw [hmode]
  unfold hwWalk walkPae
  have hpv : BitVec.ofNat 32 page.bv.toNat = va := rfl
  rw [hpv]
  cases htr : translatePae (toPhysMem cpu.mem) cpu.paePdpt va with
  | none => rw [htr] at agree; simp at agree
  | some r =>
    obtain ⟨f, o, pm⟩ := r
    rw [htr] at agree
    simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at agree
    obtain ⟨rfl, rfl⟩ := agree
    simp only [Option.bind_some, Perms.allows_and, permsNone_allows, uw_allows64 cpu u1 w1,
      uw_allows64 cpu tU tRW, Bool.and_self, ↓reduceIte, Option.map_some, hrt]

/-- **`direct_page` fact (compat).** -/
theorem userWrite_compat (cpu : UnifiedCpuState) (hmode : cpu.pagingMode = .long64)
    (root : BitVec 64) (e : Std.Array paging.Entry64 1048576#usize)
    (sm : SelfMapCompat cpu.mem cpu.cr3 root)
    (wm : ∀ i, i < 1048576 → ∀ w t, windowCompat cpu.mem cpu.cr3 i = some w →
      e.val[i]? = some t → t.bv = w)
    (u0 : (ent cpu.mem cpu.cr3 0 &&& 4#64) ≠ 0#64) (w0 : (ent cpu.mem cpu.cr3 0 &&& 2#64) ≠ 0#64)
    (ur : UserRoots64 e) (up : UserParents64 e) :
    ∀ (page : arch_abi.mapping.UserPage) (idx : Std.Usize) (t : paging.Entry64) (raw uflag : Std.U64),
      page.val < 3221225472 →
      (UScalar.cast .Usize page) / arch_abi.PAGE_SIZE = ok idx →
      live_paging.leaf_entry_fast E64 (snapshotOps E64) e idx true = ok (some t) →
      E64.present t = ok true →
      E64.raw t = ok raw →
      paging.flags.USER = ok uflag →
      ((raw &&& uflag) != 0#u64) = true →
      E64.hw_writable t = ok true →
      hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt page.bv (X86.Ring0Trap.userWrite cpu) =
        some (frame64 raw.bv) := by
  intro page idx t raw uflag hlt hidx hleaf hpres hraw huflag hu hwr
  have hidxv := idx_of_page page idx hidx hlt
  obtain ⟨e1, e2, he1, he2, p1, w1, p2, w2, he0⟩ := leaf_entry_fast_e64 e idx (by omega) t hleaf
  obtain ⟨tP, tU, tRW, hrt⟩ := leaf_bits64 t raw uflag hpres hraw huflag hu hwr
  have u1 := up idx.val e1 (by omega) he1 (bne_iff_ne.mpr p1)
  have u2 := ur idx.val e2 (by omega) he2 (bne_iff_ne.mpr p2)
  have hpb : page.bv.toNat = page.val := rfl
  have agree := translate_compat_agrees cpu.mem cpu.cr3 root e sm wm page.bv (by omega)
  have p0 : present64 (ent cpu.mem cpu.cr3 0) = true := by
    have := kr_present sm.1; unfold present64; exact bne_iff_ne.mpr this
  have arr : arrayCompat (ent cpu.mem cpu.cr3 0) e idx.val =
      some (frame64 t.bv, (perms64 (ent cpu.mem cpu.cr3 0)).and
        ((perms64 e2.bv).and ((perms64 e1.bv).and (perms64 t.bv)))) := by
    have p0' := kr_present sm.1
    unfold arrayCompat; simp [he1, he2, he0, p0', present64, p1, p2, tP]
  rw [hpb, ← hidxv, arr] at agree
  rw [hmode]
  unfold hwWalk walkLong4
  cases htr : translateLong4 (toPhysMem cpu.mem) cpu.cr3 page.bv with
  | none => rw [htr] at agree; simp at agree
  | some r =>
    obtain ⟨f, o, pm⟩ := r
    rw [htr] at agree
    simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at agree
    obtain ⟨rfl, rfl⟩ := agree
    simp only [Option.bind_some, Perms.allows_and, uw_allows64 cpu u0 w0, uw_allows64 cpu u2 w2,
      uw_allows64 cpu u1 w1, uw_allows64 cpu tU tRW, Bool.and_self, ↓reduceIte, Option.map_some, hrt]

-- ============================================================================
-- The self-map as a CPU invariant (memory only, no array)
-- ============================================================================

/-- Legacy: the self-map slot is intact and present user directory entries
    (`PD[0..768]`) carry `USER`. -/
def SelfMappedLegacy (cpu : UnifiedCpuState) : Prop :=
  cpu.pagingMode = .legacy32 ∧ SelfMapLegacy cpu.mem cpu.cr3 ∧
  ∀ q, q < 768 → present32 (pdeLegacy cpu.mem cpu.cr3 q) = true →
    (pdeLegacy cpu.mem cpu.cr3 q &&& 4#32) ≠ 0#32

/-- Present directory entries under the user root slots `root[0..3]` carry `USER`. -/
def UserDirs64 (mem : UnifiedMem) (root : BitVec 64) : Prop :=
  ∀ k j, k < 3 → j < 512 → present64 (ent mem root k) = true →
    present64 (ent mem (frame64 (ent mem root k)) j) = true →
    (ent mem (frame64 (ent mem root k)) j &&& 4#64) ≠ 0#64

/-- PAE / compat: the root table points back at itself, user directories
    carry `USER`, and per mode: PAE's PDPT registers mirror the root and slot
    3 is the self-map; compat's `PML4[0]` is the user-writable self-map root
    and the user root slots carry `USER`. -/
def SelfMapped64 (cpu : UnifiedCpuState) : Prop :=
  ∃ root, RootSelf cpu.mem root ∧ UserDirs64 cpu.mem root ∧
    ((cpu.pagingMode = .pae32 ∧ SelfMapPae cpu.paePdpt root ∧ PaeMirrorAll cpu.mem cpu.paePdpt root) ∨
     (cpu.pagingMode = .long64 ∧ SelfMapCompat cpu.mem cpu.cr3 root ∧
       (ent cpu.mem cpu.cr3 0 &&& 4#64) ≠ 0#64 ∧ (ent cpu.mem cpu.cr3 0 &&& 2#64) ≠ 0#64 ∧
       ∀ k, k < 3 → present64 (ent cpu.mem root k) = true → (ent cpu.mem root k &&& 4#64) ≠ 0#64))

/-- The self-map invariant for a kernel built with 64-bit (`pae`) or 32-bit entries. -/
def SelfMapped (pae : Bool) (cpu : UnifiedCpuState) : Prop :=
  if pae then SelfMapped64 cpu else SelfMappedLegacy cpu

private theorem r32_congr {m m' : UnifiedMem} {f : BitVec 64} (h : ∀ i, m' f i = m f i) (q : Nat) :
    readUnified32 m' f q = readUnified32 m f q := by
  unfold readUnified32; rw [h]

/-- **The self-map only reads page-table frames.** A state with the same
    paging registers and the same page-table frames keeps it. -/
theorem selfMapped_congr {pae : Bool} {c c' : UnifiedCpuState}
    (hm : c'.pagingMode = c.pagingMode) (hc : c'.cr3 = c.cr3) (hp : c'.paePdpt = c.paePdpt)
    (heq : ∀ f idx, isPtFrame c.mem c.pagingMode c.cr3 c.paePdpt f → c'.mem f idx = c.mem f idx)
    (s : SelfMapped pae c) : SelfMapped pae c' := by
  unfold SelfMapped at s ⊢
  cases pae with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte] at s ⊢
    obtain ⟨mode, sm, up⟩ := s
    have hcr : ∀ i, c'.mem c.cr3 i = c.mem c.cr3 i := fun i => heq _ i (by rw [mode]; exact Or.inl rfl)
    have r : ∀ q, pdeLegacy c'.mem c'.cr3 q = pdeLegacy c.mem c.cr3 q := by
      intro q; unfold pdeLegacy; rw [hc]; exact r32_congr hcr q
    refine ⟨hm.trans mode, ?_, ?_⟩
    · unfold SelfMapLegacy at sm ⊢; rw [r, hc]; exact sm
    · intro q hq pq; rw [r] at pq ⊢; exact up q hq pq
  | true =>
    simp only [↓reduceIte] at s ⊢
    obtain ⟨root, ⟨r3, f3⟩, ud, br⟩ := s
    -- the root frame and each present user directory frame are table frames
    have rootPt : isPtFrame c.mem c.pagingMode c.cr3 c.paePdpt root := by
      rcases br with ⟨mode, ⟨p3, q3⟩, _⟩ | ⟨mode, ⟨c0, f0, _, _⟩, _⟩
      · rw [mode]; exact Or.inl ⟨3, p3, q3.symm⟩
      · rw [mode]; exact Or.inr (Or.inl ⟨0, kr_present c0, f0.symm⟩)
    have hr : ∀ i, c'.mem root i = c.mem root i := fun i => heq _ i rootPt
    have dirPt : ∀ k, k < 3 → present64 (ent c.mem root k) = true →
        isPtFrame c.mem c.pagingMode c.cr3 c.paePdpt (frame64 (ent c.mem root k)) := by
      intro k hk pk
      rcases br with ⟨mode, _, mir⟩ | ⟨mode, ⟨c0, f0, _, _⟩, _⟩
      · rw [mode]
        obtain ⟨mp, mf⟩ := mir ⟨k, by omega⟩
        exact Or.inl ⟨⟨k, by omega⟩, mp.trans pk, (mf pk).symm⟩
      · rw [mode]
        refine Or.inr (Or.inr (Or.inl ⟨0, k, kr_present c0, ?_, ?_⟩))
        · show (c.mem (frame64 (c.mem c.cr3 0)) k &&& 1#64) ≠ 0#64
          rw [f0]; unfold present64 at pk; exact bne_iff_ne.mp pk
        · show frame64 (ent c.mem root k) = frame64 (c.mem (frame64 (c.mem c.cr3 0)) k)
          rw [f0]
    have ent_r : ∀ k, ent c'.mem root k = ent c.mem root k := fun k => hr k
    refine ⟨root, ⟨by rw [ent_r]; exact r3, by rw [ent_r]; exact f3⟩, ?_, ?_⟩
    · intro k j hk hj pk pj
      rw [ent_r] at pk pj ⊢
      have hd : ∀ i, c'.mem (frame64 (ent c.mem root k)) i = c.mem (frame64 (ent c.mem root k)) i :=
        fun i => heq _ i (dirPt k hk pk)
      have e1 : ent c'.mem (frame64 (ent c.mem root k)) j = ent c.mem (frame64 (ent c.mem root k)) j := hd j
      rw [e1] at pj ⊢; exact ud k j hk hj pk pj
    · rcases br with ⟨mode, sm, mir⟩ | ⟨mode, ⟨c0, f0, c3, f3'⟩, u0, w0, ur⟩
      · refine Or.inl ⟨hm.trans mode, by rw [hp]; exact sm, ?_⟩
        intro k; rw [hp, ent_r]; exact mir k
      · have hcr : ∀ i, c'.mem c.cr3 i = c.mem c.cr3 i := fun i => heq _ i (by rw [mode]; exact Or.inl rfl)
        have e0 : ent c'.mem c'.cr3 0 = ent c.mem c.cr3 0 := by rw [hc]; exact hcr 0
        refine Or.inr ⟨hm.trans mode, ⟨?_, ?_, ?_, ?_⟩, by rw [e0]; exact u0, by rw [e0]; exact w0, ?_⟩
        · rw [e0]; exact c0
        · rw [e0]; exact f0
        · rw [ent_r]; exact c3
        · rw [ent_r]; exact f3'
        · intro k hk pk; rw [ent_r] at pk ⊢; exact ur k hk pk

open X86.Ring0Trap

private theorem deliver_not_ring3 (cpu cpu' : UnifiedCpuState) (v : Nat) :
    unifiedDeliverException cpu v ≠ .ring3 cpu' := by
  unfold unifiedDeliverException; split
  · simp
  · split <;> simp

/-- Ring-3 instructions never change the paging registers. -/
theorem unifiedStep_regs {cpu cpu' : UnifiedCpuState} {instr : UnifiedCpuInstr}
    (h : unifiedStep cpu instr = .ring3 cpu') :
    cpu'.pagingMode = cpu.pagingMode ∧ cpu'.cr3 = cpu.cr3 ∧ cpu'.paePdpt = cpu.paePdpt := by
  cases instr <;> simp only [unifiedStep] at h <;> (repeat' split at h) <;>
    first
    | (cases h; exact ⟨rfl, rfl, rfl⟩)
    | exact absurd h (deliver_not_ring3 _ _ _)
    | simp at h

/-- **Ring 3 keeps the self-map**: it cannot write page-table frames or
    change the paging registers. -/
theorem selfMapped_ring3 {pae : Bool} (cpu : UnifiedCpuState) (kf : BitVec 64 → Prop)
    (vb : BitVec 32) (kcs uis : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kf vb kcs uis)
    (hgp : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ uis)
    (hpf : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ uis)
    (instr : UnifiedCpuInstr) {cpu' : UnifiedCpuState} (hs : unifiedStep cpu instr = .ring3 cpu')
    (sm : SelfMapped pae cpu) : SelfMapped pae cpu' := by
  have h1 := unified_ring3_step_safe cpu kf vb kcs uis hinv hgp hpf instr
  rw [hs] at h1
  obtain ⟨hm, hc, hp⟩ := unifiedStep_regs hs
  exact selfMapped_congr hm hc hp (fun f idx hf => h1.2.2.1 f idx hf) sm

/-- **Allowed ring-0 effects keep the self-map**: each writes a frame that
    is not a page table. -/
theorem selfMapped_effects {pae : Bool} (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16) :
    ∀ (effs : List Ring0Effect) (cpu : UnifiedCpuState),
      UnifiedRing3Inv cpu kf vb kcs uis → EffectsAllowed cpu effs →
      SelfMapped pae cpu → SelfMapped pae (applyEffects cpu effs)
  | [], _, _, _, sm => sm
  | e :: rest, cpu, hinv, ⟨he, hrest⟩, sm => by
    have sm1 : SelfMapped pae (applyEffect cpu e) := by
      cases e with
      | userStore va pf w v =>
        have notPt := hinv.pt_frames_protected va pf he.1
        refine selfMapped_congr (c := cpu) rfl rfl rfl ?_ sm
        intro f idx hf
        have hne : f ≠ pf := fun h => notPt (h ▸ hf)
        simp [applyEffect, writeUnifiedMem, hne]
      | kernelData pf w v =>
        have notPt := he.1
        refine selfMapped_congr (c := cpu) rfl rfl rfl ?_ sm
        intro f idx hf
        have hne : f ≠ pf := fun h => notPt (h ▸ hf)
        simp [applyEffect, writeUnifiedMem, hne]
    exact selfMapped_effects kf vb kcs uis rest _ (effect_preserves cpu kf vb kcs uis hinv e he).1 hrest sm1

/-- Returning to ring 3 changes only `CPL`, `CS` and `RFLAGS`. -/
theorem selfMapped_guestExit {pae : Bool} {cpu : UnifiedCpuState} (cs : BitVec 16) (rf : BitVec 64)
    (sm : SelfMapped pae cpu) : SelfMapped pae (guestExit cpu cs rf) :=
  selfMapped_congr rfl rfl rfl (fun _ _ _ => rfl) sm

theorem e32_is_pae : E32.is_pae = ok false := by
  unfold E32 paging.Entry32.Insts.Arch_x86_corePagingEntry; rfl

theorem e64_is_pae : E64.is_pae = ok true := by
  unfold E64 paging.Entry64.Insts.Arch_x86_corePagingEntry; rfl

/-- Legacy array coupling gives the memory invariant. -/
theorem selfMapped_of_legacy (cpu : UnifiedCpuState) (e : Std.Array paging.Entry32 1048576#usize)
    (mode : cpu.pagingMode = .legacy32) (sm : SelfMapLegacy cpu.mem cpu.cr3)
    (wm : WindowMatchesLegacy cpu.mem cpu.cr3 e) (up : UserParents32 e) :
    SelfMapped false cpu := by
  unfold SelfMapped; simp only [Bool.false_eq_true, ↓reduceIte]
  refine ⟨mode, sm, ?_⟩
  intro q hq pq
  have hlen : e.val.length = 1048576 := e.property
  obtain ⟨d, hd⟩ : ∃ d, e.val[786432 + q]? = some d := ⟨_, List.getElem?_eq_getElem (by omega)⟩
  have hdv : d.bv = pdeLegacy cpu.mem cpu.cr3 q := by
    have hw := windowLegacy_eq cpu.mem cpu.cr3 sm (786432 + q) (by omega)
    have h1 : (786432 + q) / 1024 = 768 := by omega
    have h2 : (786432 + q) % 1024 = q := by omega
    rw [h1, sm.1, if_pos rfl, sm.2, h2] at hw
    exact wm _ (by omega) _ _ hw hd
  have hd' : e.val[786432 + (q * 1024) / 1024]? = some d := by
    rw [show q * 1024 / 1024 = q by omega]; exact hd
  have := up (q * 1024) d (by omega) hd' (by rw [hdv]; exact pq)
  rwa [hdv] at this

/-- 64-bit array coupling gives the shared part of the memory invariant. -/
theorem userDirs_of_array (mem : UnifiedMem) (root : BitVec 64)
    (e : Std.Array paging.Entry64 1048576#usize) (rs : RootSelf mem root)
    (wm : WindowMatches64 mem root e) (up : UserParents64 e) : UserDirs64 mem root := by
  intro k j hk hj pk pj
  have hlen : e.val.length = 1048576 := e.property
  let i := k * 262144 + j * 512
  have hi : i < 1048576 := by omega
  obtain ⟨_, sd, _⟩ := slots_e64 mem root e rs wm i hi
  have a : i / 262144 = k := by omega
  have b : i / 512 % 512 = j := by omega
  obtain ⟨t, ht⟩ : ∃ t, e.val[786432 + i / 512]? = some t := ⟨_, List.getElem?_eq_getElem (by omega)⟩
  have tv := sd (by rw [a]; exact present64_ne pk) t ht
  simp only [a, b] at tv
  have := up i t (by omega) ht (by rw [tv]; exact pj)
  rwa [tv] at this

theorem userRoots_of_array (mem : UnifiedMem) (root : BitVec 64)
    (e : Std.Array paging.Entry64 1048576#usize) (rs : RootSelf mem root)
    (wm : WindowMatches64 mem root e) (ur : UserRoots64 e) :
    ∀ k, k < 3 → present64 (ent mem root k) = true → (ent mem root k &&& 4#64) ≠ 0#64 := by
  intro k hk pk
  have hlen : e.val.length = 1048576 := e.property
  let i := k * 262144
  obtain ⟨sr, _, _⟩ := slots_e64 mem root e rs wm i (by omega)
  have a : i / 262144 = k := by omega
  obtain ⟨t, ht⟩ : ∃ t, e.val[786432 + (786432 + i / 512) / 512]? = some t :=
    ⟨_, List.getElem?_eq_getElem (by omega)⟩
  have tv := sr t ht
  simp only [a] at tv
  have := ur i t (by omega) ht (by rw [tv]; exact pk)
  rwa [tv] at this

/-- The ring-3 non-vacuity witness (`unifiedRing3Inv_inhabited`) carries the
    compat self-map, with root `0x11`. -/
theorem ring3Witness_selfMapped (cpu : UnifiedCpuState) (hm : cpu.mem = ring3WitnessMem)
    (hc : cpu.cr3 = 0x10#64) (hmode : cpu.pagingMode = .long64) : SelfMapped true cpu := by
  have ne : ∀ a b : BitVec 64, a ≠ b → (a = b) = False := fun _ _ h => propext ⟨h, False.elim⟩
  have m11 : ∀ k, k ≠ 0 → k ≠ 3 → ring3WitnessMem 0x11#64 k = 0#64 := by
    intro k h0 h3
    simp [ring3WitnessMem, h0, h3, ne (0x11#64) (0x10#64) (by decide), ne (0x11#64) (0x12#64) (by decide),
      ne (0x11#64) (0x13#64) (by decide), ne (0x11#64) (0x20#64) (by decide), ne (0x11#64) (0x21#64) (by decide)]
  have m12 : ∀ j, j ≠ 0 → ring3WitnessMem 0x12#64 j = 0#64 := by
    intro j h0
    simp [ring3WitnessMem, h0, ne (0x12#64) (0x10#64) (by decide), ne (0x12#64) (0x11#64) (by decide),
      ne (0x12#64) (0x13#64) (by decide), ne (0x12#64) (0x20#64) (by decide), ne (0x12#64) (0x21#64) (by decide)]
  unfold SelfMapped SelfMapped64; simp only [↓reduceIte]
  rw [show cpu.mem = ring3WitnessMem from hm, hc, hmode]
  refine ⟨0x11#64, ⟨by decide, by decide⟩, ?_, Or.inr ⟨rfl, ⟨by decide, by decide, by decide, by decide⟩,
    by decide, by decide, ?_⟩⟩
  · intro k j hk _ pk pj
    by_cases k0 : k = 0
    · subst k0
      have f : frame64 (ent ring3WitnessMem 0x11#64 0) = 0x12#64 := by decide
      simp only [ent] at pj ⊢; rw [f] at pj ⊢
      by_cases j0 : j = 0
      · subst j0; decide
      · rw [m12 j j0] at pj; simp [present64] at pj
    · have : ent ring3WitnessMem 0x11#64 k = 0#64 := m11 k k0 (by omega)
      rw [this] at pk; simp [present64] at pk
  · intro k hk pk
    by_cases k0 : k = 0
    · subst k0; decide
    · have : ent ring3WitnessMem 0x11#64 k = 0#64 := m11 k k0 (by omega)
      rw [this] at pk; simp [present64] at pk

end X86.SelfMap
