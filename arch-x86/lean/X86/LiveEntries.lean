import X86.ArchX86Core
import X86.UnifiedCpuIsolation

/-! Functional contract for the recursive window. As in PageWalk, the
    memory snapshot abstracts from asynchronous hardware A/D updates. -/
namespace X86.LiveEntries

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.PageWalk X86.UnifiedCpuIsolation

def wide (c : UnifiedCpuState) : Bool := c.pagingMode != .legacy32

def walk (c : UnifiedCpuState) (va : BitVec 64) (access : Access) :=
  hwWalk c.pagingMode (toPhysMem c.mem) c.cr3 c.paePdpt va access

def slotVA (c : UnifiedCpuState) (i : Nat) : BitVec 64 :=
  BitVec.ofNat 64 (0xc0000000 + i * (if wide c then 8 else 4))

def resolve (c : UnifiedCpuState) (i : Nat) (store : Bool) : Option (BitVec 64) :=
  if i < 1048576 then
    walk c (slotVA c i) {user := false, write := store, exec := false, nx := false}
  else none

def read (c : UnifiedCpuState) (f : BitVec 64) (i : Nat) : BitVec 64 :=
  if wide c then c.mem f (i % 512)
  else (readUnified32 c.mem f (i % 1024)).setWidth 64

/-- Legacy PTEs occupy half a word. Preserve the adjacent slot. -/
def replace (c : UnifiedCpuState) (f : BitVec 64) (i : Nat) (value : BitVec 64) : UnifiedMem :=
  if wide c then writeUnifiedMem c.mem f (i % 512) value
  else
    let j := i % 1024 / 2
    let raw := value &&& 0xffffffff#64
    let old := c.mem f j
    let word := if i % 2 = 0 then (old &&& 0xffffffff00000000#64) ||| raw
                else (old &&& 0xffffffff#64) ||| (raw <<< 32)
    writeUnifiedMem c.mem f j word

/-! ### Page invalidation

The strongest rule that is independent of what x86 caches, or when:

> A page's translation is defined only if no page-table word its walk
> reads has been written since the page was last invalidated.

`invlpg` invalidates one page, a CR3 write (`flush_tlb`) every page. A
walk through a word written since then is an error, whatever the word
holds now: the CPU may have cached any value the word had in between
(including a value later written back), in its TLB or in its caches of
partial walks. If no word on the walk changed, every value the CPU could
have cached is the current one. The rule never relies on `invlpg`
emptying the partial-walk caches, so it is stronger than x86 requires.

PAE's four PDPTEs are registers loaded by a CR3 write, not words the walk
reads; they are part of the view, not of `reads`. -/

/-- Per page: the page-table words (frame, 64-bit word) written since the
    page was last invalidated. -/
abbrev Dirty := BitVec 64 → Nat → Bool

/-- Nothing written since the last invalidation. -/
def clean : Dirty := fun _ _ => false

/-- One more written word. -/
def mark (d : Dirty) (f : BitVec 64) (w : Nat) : Dirty := fun g x => d g x || (g == f && x == w)

/-- Every word of a frame written (a buffer write through the window). -/
def markFrame (d : Dirty) (f : BitVec 64) : Dirty := fun g x => d g x || g == f

/-- One entry a walk read: frame, entry index, value. -/
abbrev Read := BitVec 64 × Nat × BitVec 64

/-- The 64-bit word holding entry `j` of a table. -/
def word (c : UnifiedCpuState) (j : Nat) : Nat := if wide c then j else j / 2

/-- The word `replace c f i` writes. -/
def written (c : UnifiedCpuState) (i : Nat) : Nat := if wide c then i % 512 else i % 1024 / 2

def entryAt (c : UnifiedCpuState) (mem : UnifiedMem) (f : BitVec 64) (j : Nat) : BitVec 64 :=
  if wide c then mem f j else (readUnified32 mem f j).setWidth 64

/-- Every entry the walk for `va` reads from `mem`, including the
    non-present one it stops at. PAE's top level comes from the PDPTE
    registers, not memory. -/
def reads (c : UnifiedCpuState) (mem : UnifiedMem) (va : BitVec 64) : List Read :=
  match c.pagingMode with
  | .legacy32 =>
    let v : BitVec 32 := BitVec.ofNat 32 va.toNat
    let pd := (v >>> 22).toNat
    let pde := readUnified32 mem c.cr3 pd
    (c.cr3, pd, pde.setWidth 64) ::
      if present32 pde then
        let pt := ((v >>> 12) &&& 0x3FF#32).toNat
        [(frame32 pde, pt, (readUnified32 mem (frame32 pde) pt).setWidth 64)]
      else []
  | .pae32 =>
    let v : BitVec 32 := BitVec.ofNat 32 va.toNat
    let pdpte := c.paePdpt ⟨(v >>> 30).toNat % 4, Nat.mod_lt _ (by decide)⟩
    if checkPaePdpte pdpte then
      let pd := ((v >>> 21) &&& 0x1FF#32).toNat
      let pde := mem (frame64 pdpte) pd
      (frame64 pdpte, pd, pde) ::
        if present64 pde then
          let pt := ((v >>> 12) &&& 0x1FF#32).toNat
          [(frame64 pde, pt, mem (frame64 pde) pt)]
        else []
    else []
  | .long64 =>
    let i4 := ((va >>> 39) &&& 0x1FF#64).toNat
    let i3 := ((va >>> 30) &&& 0x1FF#64).toNat
    let i2 := ((va >>> 21) &&& 0x1FF#64).toNat
    let i1 := ((va >>> 12) &&& 0x1FF#64).toNat
    let e4 := mem c.cr3 i4
    (c.cr3, i4, e4) :: if present64 e4 then
      let e3 := mem (frame64 e4) i3
      (frame64 e4, i3, e3) :: if present64 e3 then
        let e2 := mem (frame64 e3) i2
        (frame64 e3, i2, e2) :: if present64 e2 then
          [(frame64 e2, i1, mem (frame64 e2) i1)]
        else []
      else []
    else []

/-- No word the current walk for `va` reads was written since the page
    was last invalidated. -/
def fresh (c : UnifiedCpuState) (d : Dirty) (va : BitVec 64) : Bool :=
  (reads c c.mem va).all fun r => !d r.1 (word c r.2.1)

def tlbPage (va : BitVec 64) : Nat := va.toNat / 4096

/-- A slot resolves: its page's walk is fresh and succeeds. -/
def resolveTlb (c : UnifiedCpuState) (tlb : Nat → Dirty) (i : Nat) (store : Bool) :
    Option (BitVec 64) :=
  if fresh c (tlb (tlbPage (slotVA c i))) (slotVA c i) then resolve c i store else none


/-! ### What a walk depends on -/

private theorem ru32_congr {m m' : UnifiedMem} {f : BitVec 64} {j : Nat}
    (h : m' f (j / 2) = m f (j / 2)) : readUnified32 m' f j = readUnified32 m f j := by
  unfold readUnified32; rw [h]

/-- A walk reads the same entries from any memory that agrees on the
    words it reads. -/
theorem reads_congr {c : UnifiedCpuState} {mem : UnifiedMem} {va : BitVec 64}
    (agree : ∀ r ∈ reads c c.mem va, mem r.1 (word c r.2.1) = c.mem r.1 (word c r.2.1)) :
    reads { c with mem := mem } mem va = reads c c.mem va := by
  unfold reads at agree ⊢
  unfold word wide at agree
  cases hm : c.pagingMode with
  | legacy32 =>
    simp only [hm] at agree ⊢
    have a1 := agree _ (List.mem_cons_self ..)
    simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at a1
    rw [ru32_congr a1]
    split
    · rename_i hp
      have a2 := agree _ (List.mem_cons_of_mem _ (by simp only [hp, ↓reduceIte]; exact List.mem_singleton_self _))
      simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at a2
      rw [ru32_congr a2]
    · rfl
  | pae32 =>
    simp only [hm] at agree ⊢
    split
    · rename_i hq
      simp only [hq, ↓reduceIte] at agree
      have a1 := agree _ (List.mem_cons_self ..)
      simp only [bne_iff_ne, ne_eq, reduceCtorEq, not_false_eq_true, ↓reduceIte] at a1
      rw [a1]
      split
      · rename_i hp
        have a2 := agree _ (List.mem_cons_of_mem _ (by simp only [hp, ↓reduceIte]; exact List.mem_singleton_self _))
        simp only [bne_iff_ne, ne_eq, reduceCtorEq, not_false_eq_true, ↓reduceIte] at a2
        rw [a2]
      · rfl
    · rfl
  | long64 =>
    simp only [hm] at agree ⊢
    have w : ∀ x : Nat, (if (PagingMode.long64 != PagingMode.legacy32) = true then x else x / 2) = x := by
      intro x; rfl
    simp only [w] at agree
    have a4 := agree _ (List.mem_cons_self ..)
    rw [a4]
    split
    · rename_i p4
      have a3 := agree _ (List.mem_cons_of_mem _ (by simp only [p4, ↓reduceIte]; exact List.mem_cons_self ..))
      rw [a3]
      split
      · rename_i p3
        have a2 := agree _ (List.mem_cons_of_mem _ (by
          simp only [p4, ↓reduceIte, p3]
          exact List.mem_cons_of_mem _ (List.mem_cons_self ..)))
        rw [a2]
        split
        · rename_i p2
          have a1 := agree _ (List.mem_cons_of_mem _ (by
            simp only [p4, ↓reduceIte, p3, p2]
            exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (List.mem_singleton_self _))))
          rw [a1]
        · rfl
      · rfl
    · rfl

theorem fresh_congr {c : UnifiedCpuState} {mem : UnifiedMem} {d : Dirty} {va : BitVec 64}
    (agree : ∀ r ∈ reads c c.mem va, mem r.1 (word c r.2.1) = c.mem r.1 (word c r.2.1)) :
    fresh { c with mem := mem } d va = fresh c d va := by
  unfold fresh
  rw [reads_congr agree]
  rfl

theorem fresh_dirty {c : UnifiedCpuState} {d d' : Dirty} {va : BitVec 64}
    (agree : ∀ r ∈ reads c c.mem va, d' r.1 (word c r.2.1) = d r.1 (word c r.2.1)) :
    fresh c d' va = fresh c d va := by
  unfold fresh
  apply Bool.eq_iff_iff.mpr
  simp only [List.all_eq_true]
  exact ⟨fun h r hr => by rw [← agree r hr]; exact h r hr, fun h r hr => by rw [agree r hr]; exact h r hr⟩

@[simp] theorem fresh_clean (c : UnifiedCpuState) (va : BitVec 64) : fresh c clean va = true := by
  unfold fresh clean; simp

/-! ### The recursive root -/

/-- Root slot base of both 64-bit modes (`IntelMmu.paeRootBase`). -/
def rootBase : Nat := 787968

def kernelWrite : Access := { user := false, write := true, exec := false, nx := false }

/-- The root is reachable for kernel stores through its self entry. In
    compat mode the PML4 is a separate frame that points at the root. -/
def RootWin (c : UnifiedCpuState) (root : BitVec 64) : Prop :=
  checkPerm64 (c.mem root 3) kernelWrite = true ∧ frame64 (c.mem root 3) = root ∧
  ((c.pagingMode = .pae32 ∧ checkPaePdpte (c.paePdpt 3) = true ∧ frame64 (c.paePdpt 3) = root) ∨
   (c.pagingMode = .long64 ∧ checkPerm64 (c.mem c.cr3 0) kernelWrite = true ∧
     frame64 (c.mem c.cr3 0) = root ∧ c.cr3 ≠ root))

/-- Every root slot's walk is fresh. -/
def RootLive (c : UnifiedCpuState) (copy : Nat → Dirty) (root : BitVec 64) : Prop :=
  RootWin c root ∧ ∀ k, k < 4 →
    fresh c (copy (tlbPage (slotVA c (rootBase + k))))
      (slotVA c (rootBase + k)) = true

variable {H E G : Type}

/-- A successful access must be reachable. Conversely a reachable slot
    must make progress. The post-state is physical, so the next walk
    observes changes through every alias of the edited table. -/
structure SlotSpec (ops : hardware.LiveEntries H E) (entry : paging.Entry E)
    (view : H → UnifiedCpuState) (valid : H → Prop) (tlb : H → Nat → Dirty) : Prop where
  format : ops.pagingEntryInst = entry
  width : ∀ h, valid h → entry.is_pae = ok (wide (view h))
  load : ∀ h (i : Usize), valid h →
    match resolveTlb (view h) (tlb h) i.val false with
    | none => ∀ v, ops.load_entry h i ≠ ok v
    | some f => ∃ v raw, ops.load_entry h i = ok v ∧
        entry.raw v = ok raw ∧ raw.bv = read (view h) f i.val
  swap : ∀ h (i : Usize) v, valid h →
    match resolveTlb (view h) (tlb h) i.val true with
    | none => ∀ pair, ops.swap_entry h i v ≠ ok pair
    | some f => ∃ old h' before after,
        ops.swap_entry h i v = ok (old, h') ∧
        entry.raw old = ok before ∧ before.bv = read (view h) f i.val ∧
        entry.raw v = ok after ∧ valid h' ∧
        view h' = {view h with mem := replace (view h) f i.val after.bv} ∧
        tlb h' = fun p => mark (tlb h p) f (written (view h) i.val)

structure Spec (ops : hardware.PageHardware H G E) (entry : paging.Entry E)
    (view : H → UnifiedCpuState) (valid : H → Prop)
    (tlb : H → Nat → Dirty) : Prop
    extends SlotSpec ops.LiveEntriesInst entry view valid tlb where
  /-- `invlpg` invalidates one page. -/
  invalidate : ∀ h va, valid h → ∃ h', ops.invlpg h va = ok h' ∧ valid h' ∧
    view h' = view h ∧ ∀ p, tlb h' p = if p = va.val / 4096 then clean else tlb h p
  /-- A CR3 write invalidates every page. -/
  flush : ∀ h, valid h → ∃ h', ops.flush_tlb h = ok h' ∧ valid h' ∧
    view h' = view h ∧ tlb h' = fun _ => clean

variable {ops : hardware.PageHardware H G E} {entry : paging.Entry E}
  {view : H → UnifiedCpuState} {valid : H → Prop} {tlb : H → Nat → Dirty}

theorem write_live_entry_spec (spec : Spec ops entry view valid tlb)
    (h : H) (hv : valid h) (i : Usize) (v : E) (f : BitVec 64)
    (reachable : resolveTlb (view h) (tlb h) i.val true = some f)
    (slot : Option Usize) (root : paging.kernel_root_slot entry i = ok slot) :
    ∃ old h' before after,
      paging.write_live_entry entry ops.LiveEntriesInst h i v = ok ((old, slot), h') ∧
      entry.raw old = ok before ∧ before.bv = read (view h) f i.val ∧
      entry.raw v = ok after ∧ valid h' ∧
      view h' = {view h with mem := replace (view h) f i.val after.bv} := by
  have sw := spec.swap h i v hv
  rw [reachable] at sw
  obtain ⟨old, h', before, after, hs, rb, rbv, ra, rv, rview, _⟩ := sw
  refine ⟨old, h', before, after, ?_, rb, rbv, ra, rv, rview⟩
  simp [paging.write_live_entry, hs, root, Std.bind_ok]


/-- Physical state with its TLB: memory and registers, plus each page's
    words written since its last invalidation. -/
abbrev TlbCpu := UnifiedCpuState × (Nat → Dirty)

/-- A physical implementation for PAE and compatibility mode. A stale
    access is an error. -/
def physical64 : hardware.LiveEntries TlbCpu paging.Entry64 where
  pagingEntryInst := paging.Entry64.Insts.Arch_x86_corePagingEntry
  load_entry s i :=
    match resolveTlb s.1 s.2 i.val false with
    | none => fail .panic
    | some f => ok ⟨read s.1 f i.val⟩
  swap_entry s i value :=
    match resolveTlb s.1 s.2 i.val true with
    | none => fail .panic
    | some f => ok (⟨read s.1 f i.val⟩, ({s.1 with mem := replace s.1 f i.val value.bv},
        fun p => mark (s.2 p) f (written s.1 i.val)))

theorem physical64_spec :
    SlotSpec physical64 paging.Entry64.Insts.Arch_x86_corePagingEntry Prod.fst
      (fun s => wide s.1 = true) Prod.snd where
  format := rfl
  width s hv := by rw [hv]; rfl
  load s i _ := by
    cases h : resolveTlb s.1 s.2 i.val false with
    | none => intro v; simp [physical64, h]
    | some f => exact ⟨⟨read s.1 f i.val⟩, ⟨read s.1 f i.val⟩, by simp [physical64, h], rfl, rfl⟩
  swap s i v hv := by
    cases h : resolveTlb s.1 s.2 i.val true with
    | none => intro v; simp [physical64, h]
    | some f =>
      exact ⟨⟨read s.1 f i.val⟩, ({s.1 with mem := replace s.1 f i.val v.bv},
        fun p => mark (s.2 p) f (written s.1 i.val)),
        ⟨read s.1 f i.val⟩, v, by simp [physical64, h], rfl, rfl, rfl, hv, rfl, rfl⟩

/-- A physical implementation for legacy mode. -/
def physical32 : hardware.LiveEntries TlbCpu paging.Entry32 where
  pagingEntryInst := paging.Entry32.Insts.Arch_x86_corePagingEntry
  load_entry s i :=
    match resolveTlb s.1 s.2 i.val false with
    | none => fail .panic
    | some f => ok ⟨(read s.1 f i.val).setWidth 32⟩
  swap_entry s i value :=
    match resolveTlb s.1 s.2 i.val true with
    | none => fail .panic
    | some f => ok (⟨(read s.1 f i.val).setWidth 32⟩,
        ({s.1 with mem := replace s.1 f i.val (value.bv.setWidth 64)},
          fun p => mark (s.2 p) f (written s.1 i.val)))

theorem physical32_spec :
    SlotSpec physical32 paging.Entry32.Insts.Arch_x86_corePagingEntry Prod.fst
      (fun s => wide s.1 = false) Prod.snd where
  format := rfl
  width s hv := by rw [hv]; rfl
  load s i hv := by
    cases h : resolveTlb s.1 s.2 i.val false with
    | none => intro v; simp [physical32, h]
    | some f => exact ⟨⟨(read s.1 f i.val).setWidth 32⟩, ⟨read s.1 f i.val⟩, by simp [physical32, h],
        by simp [read, hv]; rfl, rfl⟩
  swap s i v hv := by
    cases h : resolveTlb s.1 s.2 i.val true with
    | none => intro v; simp [physical32, h]
    | some f =>
      exact ⟨⟨(read s.1 f i.val).setWidth 32⟩, ({s.1 with mem := replace s.1 f i.val (v.bv.setWidth 64)},
          fun p => mark (s.2 p) f (written s.1 i.val)),
        ⟨read s.1 f i.val⟩, ⟨v.bv.setWidth 64⟩, by simp [physical32, h], by simp [read, hv]; rfl, rfl, rfl, hv, rfl, rfl⟩

end X86.LiveEntries
