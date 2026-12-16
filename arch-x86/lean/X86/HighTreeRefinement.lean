import X86.ArchX86Core
import X86.Proofs
import X86.TreeRefinement

/-!
# 64-Bit Sparse Address-Space Refinement (`high_paging.rs`)

This file formally models and verifies RetroOS's 64-bit sparse user address space
in `arch-metal/src/high_paging.rs` over the **full 48-bit canonical virtual address
space** (`va : BitVec 48`):

* **`PML4[0]` (`0 .. 512 GiB`)**: 32-bit user space + the 1 GiB kernel at `0xC000_0000`.
  Completely untouched by `high_paging`.
* **`PML4[1..255]` (`START = 512 GiB .. END = 128 TiB`)**: 64-bit sparse user space,
  with 4-level `Entry64` tables (`PML4 → PDPT → PD → PT`) **plus** sparse non-present
  `RESERVED` uniform-subtree markers at levels 3 (512 GiB), 2 (1 GiB), 1 (2 MiB), and
  0 (4 KiB).
* **`PML4[256..511]` (`128 TiB .. 256 TiB`)**: permanently empty / unmapped (RetroOS
  has no upper-half kernel).

## Six Theorems Proved Directly Against Real Rust `Entry64` Operations

1. **`high_isolation_low_and_upper`**: Addresses `< 512 GiB` (`PML4[0]`) and
   `≥ 128 TiB` (`PML4[256..511]`) always walk to `none` in `high_paging`.
2. **`high_expand_reserved_root_preserves_interp`** & **`high_expand_reserved_inner_preserves_interp`**:
   Expanding a sparse non-present `RESERVED` uniform-subtree marker (at `PML4[i]` or
   inside any inner table) into a fresh 512-entry table filled with 512 copies of that
   marker (`high_paging.rs::table()`, lines 106–107) is a **silent refinement step**
   (`interpHigh st' = interpHigh st`) across all 256 TiB.
3. **`high_fork_refines`**: Sharing `PML4[1..255]` via Rust `share_and_copy Entry64.Insts.Arch_x86_corePagingEntry`
   refines `absFork48` across all 256 TiB while leaving `PML4[0]` and `PML4[256..511]`
   untouched.
4. **`high_split_root_child_preserves_interp`**: Splitting a shared `PML4[i]` child
   table (`1 ≤ i < 256`) via Rust `share_and_copy Entry64.Insts.Arch_x86_corePagingEntry` into a fresh frame is a
   **silent refinement step** (`interpHigh st' = interpHigh st`) across all 256 TiB.
5. **`high_write_refines`**: Materializing a lazy `RESERVED` leaf if needed, running
   Rust `cow_leaf Entry64.Insts.Arch_x86_corePagingEntry` on an exclusive leaf PT slot, and storing `val` into `ram`
   refines `absWrite48` across all 256 TiB (both sole-owner promotion and shared COW).
6. **`high_clean_refines`**: Full recursive teardown `highClean` (`high_paging.rs::clean`
   + `release`, skipping non-leaf `RESERVED` markers, stopping at shared tables, and
   calling real Rust `free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry` on sole-owned leaf PTs) refines `absExit48`
   across all 256 TiB, preserves `refCount ≥ 1` on every table and data frame of every
   surviving process `q ≠ p`, and leaves `PML4[0]` and `PML4[256..511]` untouched.
-/

namespace X86.HighTreeRefinement

open Aeneas Aeneas.Std Aeneas.Std.Result
open arch_x86_core arch_x86_core.paging
open X86.Proofs
open X86.TreeRefinement

set_option allowUnsafeReducibility true in
attribute [local semireducible] Entry64.Insts.Arch_x86_corePagingEntry Entry32.Insts.Arch_x86_corePagingEntry

-- ============================================================================
-- 1. Pure 48-Bit Abstract Address-Space Specification (`va : BitVec 48`)
-- ============================================================================

/-- Start of 64-bit sparse user space (`1 << 39` = 512 GiB, `PML4[1]`). -/
def HIGH_START : BitVec 48 := 0x0080_0000_0000#48

/-- End of 64-bit sparse user space (`1 << 47` = 128 TiB, `PML4[256]`). -/
def HIGH_END : BitVec 48 := 0x8000_0000_0000#48

/-- 4 KiB virtual page number of a 48-bit address (`va >> 12`). -/
def vpage48 (va : BitVec 48) : BitVec 36 :=
  BitVec.extractLsb 47 12 va

/-- Pure mathematical specification of per-process 48-bit virtual memory. -/
abbrev AbstractSpace48 (V : Type) := Nat → BitVec 48 → Option V

/-- Abstract 48-bit `fork`. -/
def absFork48 {V : Type} (abs : AbstractSpace48 V) (parent child : Nat) : AbstractSpace48 V :=
  fun q va => if q = child then abs parent va else abs q va

/-- Abstract 48-bit `write` to the 4 KiB virtual page containing `va`. -/
def absWrite48 {V : Type} (abs : AbstractSpace48 V) (p : Nat) (va : BitVec 48) (val : V) :
    AbstractSpace48 V :=
  fun q va' => if q = p ∧ vpage48 va' = vpage48 va then some val else abs q va'

/-- Abstract 48-bit `exit` (`clean`). -/
def absExit48 {V : Type} (abs : AbstractSpace48 V) (p : Nat) : AbstractSpace48 V :=
  fun q va => if q = p then none else abs q va

-- ============================================================================
-- 2. 48-Bit Level Indices & `high_paging.rs` Entry Flags
-- ============================================================================

def pml4Idx (va : BitVec 48) : Nat := (va >>> 39).toNat
def pdptIdx (va : BitVec 48) : Nat := ((va >>> 30) &&& 0x1FF#48).toNat
def pdIdx   (va : BitVec 48) : Nat := ((va >>> 21) &&& 0x1FF#48).toNat
def ptIdx   (va : BitVec 48) : Nat := ((va >>> 12) &&& 0x1FF#48).toNat

/-- Index extracted at `high_paging.rs` level `level ∈ {0, 1, 2, 3}` (0 = PT, 3 = PML4). -/
def highLevelIdx (level : Nat) (va : BitVec 48) : Nat :=
  match level with
  | 0 => ptIdx va
  | 1 => pdIdx va
  | 2 => pdptIdx va
  | _ => pml4Idx va

private theorem highLevelIdx_lt (level : Nat) (va : BitVec 48) :
    highLevelIdx level va < 512 := by
  unfold highLevelIdx pml4Idx pdptIdx pdIdx ptIdx
  match level with
  | 0 =>
    have : ((va >>> 12) &&& 0x1FF#48) < 512#48 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this
  | 1 =>
    have : ((va >>> 21) &&& 0x1FF#48) < 512#48 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this
  | 2 =>
    have : ((va >>> 30) &&& 0x1FF#48) < 512#48 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this
  | _ + 3 =>
    have : va >>> 39 < 512#48 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this

private theorem high_range_iff_pml4 (va : BitVec 48) :
    (HIGH_START ≤ va ∧ va < HIGH_END) ↔ (1 ≤ pml4Idx va ∧ pml4Idx va < 256) := by
  unfold HIGH_START HIGH_END pml4Idx
  constructor
  · intro ⟨hlo, hhi⟩
    have h1 : 1#48 ≤ va >>> 39 := by clear * - hlo; bv_decide
    have h2 : va >>> 39 < 256#48 := by clear * - hhi; bv_decide
    exact ⟨by simpa [BitVec.le_def] using h1, by simpa [BitVec.lt_def] using h2⟩
  · intro ⟨h1, h2⟩
    have hb1 : 1#48 ≤ va >>> 39 := by simpa [BitVec.le_def] using h1
    have hb2 : va >>> 39 < 256#48 := by simpa [BitVec.lt_def] using h2
    exact ⟨by clear * - hb1; bv_decide, by clear * - hb2; bv_decide⟩

private theorem vpage48_eq_iff_indices (va va' : BitVec 48) :
    vpage48 va' = vpage48 va ↔
      pml4Idx va' = pml4Idx va ∧ pdptIdx va' = pdptIdx va ∧
      pdIdx va' = pdIdx va ∧ ptIdx va' = ptIdx va := by
  unfold vpage48 pml4Idx pdptIdx pdIdx ptIdx
  constructor
  · intro hvp
    refine ⟨?_, ?_, ?_, ?_⟩
    · have : va' >>> 39 = va >>> 39 := by bv_decide
      exact congrArg BitVec.toNat this
    · have : ((va' >>> 30) &&& 0x1FF#48) = ((va >>> 30) &&& 0x1FF#48) := by bv_decide
      exact congrArg BitVec.toNat this
    · have : ((va' >>> 21) &&& 0x1FF#48) = ((va >>> 21) &&& 0x1FF#48) := by bv_decide
      exact congrArg BitVec.toNat this
    · have : ((va' >>> 12) &&& 0x1FF#48) = ((va >>> 12) &&& 0x1FF#48) := by bv_decide
      exact congrArg BitVec.toNat this
  · intro ⟨h3, h2, h1, h0⟩
    have hb3 : va' >>> 39 = va >>> 39 := BitVec.eq_of_toNat_eq h3
    have hb2 : ((va' >>> 30) &&& 0x1FF#48) = ((va >>> 30) &&& 0x1FF#48) := BitVec.eq_of_toNat_eq h2
    have hb1 : ((va' >>> 21) &&& 0x1FF#48) = ((va >>> 21) &&& 0x1FF#48) := BitVec.eq_of_toNat_eq h1
    have hb0 : ((va' >>> 12) &&& 0x1FF#48) = ((va >>> 12) &&& 0x1FF#48) := BitVec.eq_of_toNat_eq h0
    clear * - hb3 hb2 hb1 hb0; bv_decide

/-- `Entry64` flag predicates matching `high_paging.rs`. -/
def isPresent  (e : Entry64) : Bool := (e.bv &&& 0x1#64) != 0#64
def isBlocked  (e : Entry64) : Bool := (e.bv &&& 0x100#64) != 0#64
def isReserved (e : Entry64) : Bool := (e.bv &&& 0x400#64) != 0#64
def isForeign  (e : Entry64) : Bool := (e.bv &&& 0x800#64) != 0#64

/-- Whether a leaf entry is readable/mapped (present, or non-blocked lazy `RESERVED`). -/
def isMappedLeaf (e : Entry64) : Bool :=
  isPresent e || (isReserved e && !isBlocked e)

/-- Materialize a lazy `RESERVED` leaf (`(e & !RESERVED) | PRESENT`), matching line 134 of `high_paging.rs`. -/
def materializeLeaf (e : Entry64) : Entry64 :=
  ⟨(e.bv &&& (~~~0x400#64)) ||| 0x1#64⟩

/-- Create a present, writable, user intermediate table entry (`Entry64::new(frame, true, true)`). -/
def mkTableEntry (frame : BitVec 64) : Entry64 :=
  ⟨(frame <<< 12) ||| 0x7#64⟩

private theorem isPresent_mkTableEntry (f : BitVec 64) : isPresent (mkTableEntry f) = true := by
  unfold isPresent mkTableEntry; bv_decide

private theorem pteFrame64_mkTableEntry (f : BitVec 64) (hf : f < 0x100_0000_0000#64) :
    pteFrame64 (mkTableEntry f) = f := by
  unfold pteFrame64 mkTableEntry; bv_decide

private theorem isPresent_zero : isPresent 0#u64 = false := by decide
private theorem isReserved_zero : isReserved 0#u64 = false := by decide
private theorem isMappedLeaf_zero : isMappedLeaf 0#u64 = false := by decide

/-- Exact bit-level spec of Rust `Entry64` `clear_hw_writable_entry` (clears ONLY bit 1, preserves all 63 other bits!). -/
private theorem entry64_clear_hw_writable_exact (e : Entry64) :
    Entry64.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry e ⦃ e' => e'.bv = e.bv &&& (~~~0x2#64) ⦄ := by
  dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
  step*
  subst_vars; simp only [UScalar.bv_not, *]

-- ============================================================================
-- 3. 64-Bit Sparse Multi-Level State & Hardware/Sparse Walk
-- ============================================================================

/-- Complete 64-bit sparse page-table machine state (`PML4[0..511]`, inner tables,
    RAM, refcounts, bump allocator). -/
structure HighState (V : Type) where
  roots    : Nat → Slice Entry64
  tables   : BitVec 64 → Slice Entry64
  ram      : BitVec 64 → V
  refCount : BitVec 64 → Nat
  nextFree : BitVec 64

/-- Exact sparse 4-level walk matching `high_paging.rs`:
    - `level = 0` (leaf PT): returns `some (pteFrame64 e)` if `isMappedLeaf e`.
    - `level + 1` (PML4/PDPT/PD): if `isPresent e`, descends into `tables (pteFrame64 e)`
      at `level`; else if `isReserved e && !isBlocked e`, returns `some (pteFrame64 e)`
      directly (uniform subtree without child tables!); else `none`. -/
def highWalkEntry (tables : BitVec 64 → Slice Entry64) (va : BitVec 48) :
    Nat → Entry64 → Option (BitVec 64)
  | 0, e =>
    if isMappedLeaf e then some (pteFrame64 e) else none
  | level + 1, e =>
    if isPresent e then
      highWalkEntry tables va level (tables (pteFrame64 e)).val[highLevelIdx level va]!
    else if isReserved e && !isBlocked e then
      some (pteFrame64 e)
    else
      none

/-- Full 48-bit sparse walk for process `p` and ANY `va : BitVec 48`. -/
def highWalk {V : Type} (st : HighState V) (p : Nat) (va : BitVec 48) : Option (BitVec 64) :=
  if 1 ≤ pml4Idx va ∧ pml4Idx va < 256 then
    highWalkEntry st.tables va 3 (st.roots p).val[pml4Idx va]!
  else
    none

/-- Abstraction function mapping concrete 64-bit sparse state to `AbstractSpace48 V`. -/
def interpHigh {V : Type} (st : HighState V) : AbstractSpace48 V :=
  fun p va => (highWalk st p va).map st.ram

/-- Frame of the present table reached at `targetLevel ∈ {0, 1, 2}` (`0` = leaf PT,
    `1` = PD, `2` = PDPT) starting from entry `e` at `curLevel > targetLevel`. -/
def reachHighFrom (tables : BitVec 64 → Slice Entry64) (va : BitVec 48) (targetLevel : Nat) :
    Nat → Entry64 → Option (BitVec 64)
  | 0, _ => none
  | level + 1, e =>
    if isPresent e then
      if level = targetLevel then
        some (pteFrame64 e)
      else
        reachHighFrom tables va targetLevel level
          (tables (pteFrame64 e)).val[highLevelIdx level va]!
    else
      none

/-- Frame of the present table at `targetLevel ∈ {0, 1, 2}` reached by `(p, va)`. -/
def reachHigh {V : Type} (st : HighState V) (p : Nat) (va : BitVec 48) (targetLevel : Nat) :
    Option (BitVec 64) :=
  if 1 ≤ pml4Idx va ∧ pml4Idx va < 256 then
    reachHighFrom st.tables va targetLevel 3 (st.roots p).val[pml4Idx va]!
  else
    none

/-- Any table frame reachable at any level `0, 1, 2` in `high_paging`. -/
def LiveHighTable {V : Type} (st : HighState V) (f : BitVec 64) : Prop :=
  ∃ (p : Nat) (va : BitVec 48) (lvl : Nat), lvl ≤ 2 ∧ reachHigh st p va lvl = some f

/-- Any leaf PT frame (`targetLevel = 0`) reachable in `high_paging`. -/
def LiveHighLeafPT {V : Type} (st : HighState V) (f : BitVec 64) : Prop :=
  ∃ (p : Nat) (va : BitVec 48), reachHigh st p va 0 = some f

/-- Well-formedness invariant for `HighState V`. -/
structure HighWF {V : Type} (st : HighState V) : Prop where
  rootLen       : ∀ p, (st.roots p).length = 512
  tableLen      : ∀ f, (st.tables f).length = 512
  nextFreeBound : st.nextFree < 0x100_0000_0000#64
  freshTable    : ∀ f, LiveHighTable st f → f < st.nextFree
  freshData     : ∀ p va d, highWalk st p va = some d → d < st.nextFree
  dataSharedGe2 : ∀ pt1 i1 pt2 i2,
    LiveHighLeafPT st pt1 → LiveHighLeafPT st pt2 →
    i1 < 512 → i2 < 512 →
    (pt1 ≠ pt2 ∨ i1 ≠ i2) →
    entry64Owns (st.tables pt1).val[i1]! = true →
    entry64Owns (st.tables pt2).val[i2]! = true →
    pteFrame64 (st.tables pt1).val[i1]! = pteFrame64 (st.tables pt2).val[i2]! →
    st.refCount (pteFrame64 (st.tables pt1).val[i1]!) ≥ 2

-- ============================================================================
-- 4. Generic Walk Lemmas for Sparse 4-Level Trees
-- ============================================================================

/-- Entry equivalence for `highWalkEntry`: same `isPresent`, `isReserved`, `isBlocked`,
    and `pteFrame64` whenever present or reserved-unblocked. -/
def entryWalkEq (e1 e2 : Entry64) : Prop :=
  isPresent e1 = isPresent e2 ∧
  isReserved e1 = isReserved e2 ∧
  isBlocked e1 = isBlocked e2 ∧
  ((isPresent e1 = true ∨ (isReserved e1 = true ∧ isBlocked e1 = false)) →
    pteFrame64 e1 = pteFrame64 e2)

private theorem entryWalkEq_refl (e : Entry64) : entryWalkEq e e :=
  ⟨rfl, rfl, rfl, fun _ => rfl⟩

/-- `highShareAndCopy64`: runs real Aeneas-extracted Rust
    `share_and_copy_from_phys_low_loop0 Entry64.Insts.Arch_x86_corePagingEntry` on a 512-entry `Entry64`
    table encoded into a 4096-byte page buffer. -/
def highShareAndCopy64 {S : Type}
    (ops : PagingOps S Entry64)
    (src dst : Slice Entry64) (supply : S) : Result (Slice Entry64 × Slice Entry64 × S) := do
  let (dst', supply', buf') ←
    shareAndCopyLoops Entry64.Insts.Arch_x86_corePagingEntry ops
      dst supply src.len 8#usize (encodePage64 src)
  let l := List.ofFn (fun i : Fin src.length => decodeEntry64 buf' i.val)
  let src' : Slice Entry64 := ⟨l.length, Aeneas.Data.ListN.ListN.fromList l, by
    have : l.length = src.length := List.length_ofFn
    have := src.bound
    scalar_tac⟩
  ok (src', dst', supply')

private theorem uscalar_eq_of_bv {ty : UScalarTy} {a b : UScalar ty} (h : a.bv = b.bv) : a = b := by
  cases a; cases b; simp at h; subst h; rfl

private theorem usize_max_ge_4096 : 4096 ≤ Usize.max := by
  scalar_tac

private theorem usize_max_ge_2m : 2000000 ≤ UScalar.max .Usize := by
  scalar_tac

private theorem listN_toList_fromList {α : Type} (l : List α) :
    (Aeneas.Data.ListN.ListN.fromList l).toList = l := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [Aeneas.Data.ListN.ListN.fromList, Aeneas.Data.ListN.ListN.toList, ih]

private theorem decodeEntry64_reconstruct (v : BitVec 64) :
    let b := fun (j : Nat) => BitVec.setWidth 64 (BitVec.setWidth 8 (v >>> (j * 8)))
    b 0 ||| (b 1 <<< 8) ||| (b 2 <<< 16) ||| (b 3 <<< 24) |||
    (b 4 <<< 32) ||| (b 5 <<< 40) ||| (b 6 <<< 48) ||| (b 7 <<< 56) = v := by
  bv_decide

private theorem decodeEntry64_encodePage64 (src : Slice Entry64) (k : Nat)
    (hk : k < src.length) (h512 : src.length ≤ 512) :
    decodeEntry64 (encodePage64 src) k = src.val[k]! := by
  unfold decodeEntry64
  have hval : (encodePage64 src).val = List.ofFn (fun i : Fin 4096 =>
      let k' := i.val / 8
      let j' := i.val % 8
      let v : BitVec 64 := if k' < src.length then (src.val[k']!).bv else 0#64
      (⟨BitVec.setWidth 8 (v >>> (j' * 8))⟩ : Std.U8)) := by
    unfold encodePage64 Array.make
    exact Array.from_val _ _
  have hbyte : ∀ j, j < 8 →
      ((encodePage64 src).val[k * 8 + j]!).bv =
      BitVec.setWidth 8 ((src.val[k]!).bv >>> (j * 8)) := by
    intro j hj
    rw [hval]
    have hlt : k * 8 + j < 4096 := by omega
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem (by rw [List.length_ofFn]; exact hlt),
        Option.getD_some, List.getElem_ofFn]
    have hdiv : (k * 8 + j) / 8 = k := by omega
    have hmod : (k * 8 + j) % 8 = j := by omega
    simp only [hdiv, hmod, hk, ↓reduceIte]
  generalize encodePage64 src = buf at hbyte ⊢
  cases hslot : src.val[k]! with
  | mk bv =>
    dsimp only
    apply congrArg (UScalar.mk (ty := .U64))
    rw [hbyte 0 (by omega), hbyte 1 (by omega), hbyte 2 (by omega), hbyte 3 (by omega),
        hbyte 4 (by omega), hbyte 5 (by omega), hbyte 6 (by omega), hbyte 7 (by omega), hslot]
    exact decodeEntry64_reconstruct bv

private theorem read_le_u64_spec (s : Slice Std.U8) (hs : s.length = 8) :
    read_le_u64 s 0#usize ⦃ v =>
      let b := fun j => BitVec.setWidth 64 (s.val[j]!).bv
      v.bv = b 0 ||| (b 1 <<< 8) ||| (b 2 <<< 16) ||| (b 3 <<< 24) |||
             (b 4 <<< 32) ||| (b 5 <<< 40) ||| (b 6 <<< 48) ||| (b 7 <<< 56) ⦄ := by
  unfold read_le_u64
  have hmax := usize_max_ge_2m
  have hsl : s.val.length = 8 := hs
  step*
  have hget : ∀ j (hj : j < 8), s.val[j]'(by omega) = s.val[j]! := fun j hj => by
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem (by omega), Option.getD_some]
  simp only [hget 0 (by omega)] at *
  grind

private theorem write_le_u64_spec (s : Slice Std.U8) (v : Std.U64) (hs : s.length = 8) :
    write_le_u64 s 0#usize v ⦃ s' =>
      s'.length = 8 ∧
      (∀ j, j < 8 → (s'.val[j]!).bv = BitVec.setWidth 8 (v.bv >>> (j * 8))) ⦄ := by
  unfold write_le_u64
  have hmax := usize_max_ge_2m
  have hsl : s.val.length = 8 := hs
  step*
  · scalar_tac
  · scalar_tac
  · scalar_tac
  · scalar_tac
  · scalar_tac
  · refine ⟨by simp [Slice.set, Slice.setAtNat, *], fun j hj => ?_⟩
    have : j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7 := by omega
    rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp [Slice.set, Slice.setAtNat, *]

/-- `share_and_copy_from_phys_low_loop0 Entry64.Insts.Arch_x86_corePagingEntry` preserves `entryWalkEq`
    on EVERY slot (present, reserved, blocked, or empty)! -/
private theorem share_and_copy_loop_e64_preserves_entryWalkEq
    {H : Type _} (ops : PagingOps H Entry64)
    {bufOf : H → Array Std.U8 4096#usize} {setBuf : H → Array Std.U8 4096#usize → H}
    (hm : MappedBuffer ops bufOf setBuf)
    (hw : H) (dst : Slice Entry64)
    (n : Std.Usize) (hn512 : n.val ≤ 512) (hlen : dst.length = n.val) :
    share_and_copy_from_phys_low_loop0 Entry64.Insts.Arch_x86_corePagingEntry
      (withSlots ops) (hw, dst) 0#usize n 8#usize 0#usize ⦃ s' =>
      s'.1 = setBuf hw (bufOf s'.1) ∧
      s'.2.length = dst.length ∧
      (∀ k, k < n.val →
        s'.2.val[k]! = decodeEntry64 (bufOf s'.1) k ∧
        entryWalkEq (decodeEntry64 (bufOf s'.1) k) (decodeEntry64 (bufOf hw) k)) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold share_and_copy_from_phys_low_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : (H × Slice Entry64) × Std.Usize) => n.val - i.val)
    (inv := fun ((st, i) : (H × Slice Entry64) × Std.Usize) =>
      st.1 = setBuf hw (bufOf st.1) ∧
      i.val ≤ n.val ∧
      st.2.length = dst.length ∧
      (∀ k, k < n.val → i.val ≤ k → decodeEntry64 (bufOf st.1) k = decodeEntry64 (bufOf hw) k) ∧
      (∀ k, k < n.val → k < i.val →
        st.2.val[k]! = decodeEntry64 (bufOf st.1) k ∧
        entryWalkEq (decodeEntry64 (bufOf st.1) k) (decodeEntry64 (bufOf hw) k)))
  · intro ⟨⟨hcur, dst_cur⟩, i⟩ ⟨hhw, hile, hdlen, hrem, hdone⟩
    dsimp only at hhw hdlen hrem hdone
    generalize hbc : bufOf hcur = buf_cur at hrem hdone
    generalize hbuf : bufOf hw = buf at hrem hdone ⊢
    unfold share_and_copy_from_phys_low_loop0.body
    dsimp only
    by_cases hilt : i < n
    · simp only [hilt, ↓reduceIte]
      have hi_lt : i.val < n.val := hilt
      have hd_lt : i.val < dst_cur.val.length := by change i.val < dst_cur.length; omega
      rw [withSlots_mapped_buffer hm, Std.bind_ok]
      dsimp only
      rw [hbc]
      step as ⟨off, hoff⟩
      step as ⟨off_end, hoff_end⟩
      step as ⟨sl, hsl, hsl_len'⟩
      have hsl_len : sl.length = 8 := by omega
      have hsl_elem : ∀ j, j < 8 → sl.val[j]! = buf_cur.val[i.val * 8 + j]! := fun j hj => by
        rw [hsl, List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD]
        simp [List.slice, Array.to_slice, List.getElem?_drop, hoff, hoff_end, hj]
      have hfrom_ne_spec : Entry64.Insts.Arch_x86_corePagingEntry.from_ne_bytes sl ⦃ e =>
          e = decodeEntry64 buf_cur i.val ⦄ := by
        dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
        unfold Entry64.Insts.Arch_x86_corePagingEntry.is_pae Entry64.Insts.Arch_x86_corePagingEntry.from_raw
        simp only [↓reduceIte, Std.bind_ok]
        step with read_le_u64_spec sl hsl_len as ⟨e, he_bv⟩
        apply uscalar_eq_of_bv
        change e.bv = _
        rw [he_bv]
        unfold decodeEntry64
        simp only [hsl_elem 0 (by omega), hsl_elem 1 (by omega), hsl_elem 2 (by omega),
          hsl_elem 3 (by omega), hsl_elem 4 (by omega), hsl_elem 5 (by omega),
          hsl_elem 6 (by omega), hsl_elem 7 (by omega)]
      step with hfrom_ne_spec as ⟨e, he_eq⟩
      have he_orig : e = decodeEntry64 buf i.val := by rw [he_eq, hrem i.val hi_lt (by omega)]
      step as ⟨bown, hbown⟩
      by_cases hbownt : bown = true
      · simp only [hbownt, ↓reduceIte]
        have hClear := entry64_clear_hw_writable_exact e
        step with hClear as ⟨e2, he2_bv⟩
        step as ⟨sb1, hsl1, hsl1_len', hback1⟩
        rcases sb1 with ⟨sl1, back1⟩
        dsimp only at hsl1 hsl1_len' hback1
        have hsl1_len : sl1.length = 8 := by omega
        have hwrite_ne_spec : Entry64.Insts.Arch_x86_corePagingEntry.write_ne_bytes e2 sl1 ⦃ s' =>
            s'.length = 8 ∧
            (∀ j, j < 8 → (s'.val[j]!).bv = BitVec.setWidth 8 (e2.bv >>> (j * 8))) ⦄ := by
          dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
          unfold Entry64.Insts.Arch_x86_corePagingEntry.is_pae Entry64.Insts.Arch_x86_corePagingEntry.raw
          simp only [↓reduceIte, Std.bind_ok]
          exact write_le_u64_spec sl1 e2 hsl1_len
        step with hwrite_ne_spec as ⟨sl2, hsl2_len, hsl2_elem⟩
        step as ⟨idx_dst, hidx_dst⟩
        have hidx_dst_eq : idx_dst = i := by scalar_tac
        rw [hidx_dst_eq]
        step with store_swap_spec as ⟨_, st, _, hr1, hd_next⟩
        rcases st with ⟨h_next, d_next⟩
        try dsimp only at hr1 hd_next
        subst hr1
        step as ⟨i_next, hi_next⟩
        let buf_next := back1 sl2
        have hbuf_set : ∀ m, m < 4096 →
            buf_next.val[m]! =
              if off.val ≤ m ∧ m < off_end.val then sl2.val[m - off.val]! else buf_cur.val[m]! := by
          intro m hm
          have hset := hback1 sl2
          rw [show buf_next = back1 sl2 from rfl, hset]
          have hbuf_len : buf_cur.val.length = 4096 := buf_cur.property
          have hsl2_l : sl2.val.length = 8 := hsl2_len
          split_ifs with h1
          · simp_lists
          · by_cases hlt_off : m < off.val <;> simp_lists
        have hbuf_self : decodeEntry64 buf_next i.val = e2 := by
          apply uscalar_eq_of_bv
          unfold decodeEntry64
          have hb : ∀ j, j < 8 → (buf_next.val[i.val * 8 + j]!).bv = BitVec.setWidth 8 (e2.bv >>> (j * 8)) := by
            intro j hj
            rw [hbuf_set (i.val * 8 + j) (by omega), ite_eq_left_iff.mpr (fun h => absurd (by omega) h)]
            have : i.val * 8 + j - off.val = j := by omega
            rw [this]; exact hsl2_elem j hj
          simp only [hb 0 (by omega), hb 1 (by omega), hb 2 (by omega), hb 3 (by omega),
            hb 4 (by omega), hb 5 (by omega), hb 6 (by omega), hb 7 (by omega)]
          exact decodeEntry64_reconstruct e2.bv
        have hbuf_ne : ∀ k, k < n.val → k ≠ i.val → decodeEntry64 buf_next k = decodeEntry64 buf_cur k := by
          intro k hk hne
          unfold decodeEntry64
          have hb : ∀ j, j < 8 → buf_next.val[k * 8 + j]! = buf_cur.val[k * 8 + j]! := by
            intro j hj
            rw [hbuf_set (k * 8 + j) (by omega), ite_eq_right_iff.mpr (fun h => absurd h (by omega))]
          simp only [hb 0 (by omega), hb 1 (by omega), hb 2 (by omega), hb 3 (by omega),
            hb 4 (by omega), hb 5 (by omega), hb 6 (by omega), hb 7 (by omega)]
        have hset_d : d_next.val = dst_cur.val.set i.val e2 := by
          simp [hd_next, Slice.set, Slice.setAtNat]
        have hweq : entryWalkEq e2 (decodeEntry64 buf i.val) := by
          rw [← he_orig]
          unfold entryWalkEq isPresent isReserved isBlocked pteFrame64
          refine ⟨?_, ?_, ?_, fun _ => ?_⟩ <;> (rw [he2_bv]; bv_decide)
        have hi_le' : i_next.val ≤ n.val := by clear * - hi_lt hi_next; omega
        have hdecr' : n.val - i_next.val < n.val - i.val := by clear * - hi_lt hi_next; omega
        have hdlen' : d_next.length = dst.length := by clear * - hd_next hdlen; simpa [hd_next]
        have hbn : bufOf (setBuf hcur (back1 sl2)) = buf_next := hm.get_set _ _
        simp only [hbn]
        refine ⟨?_, hi_le', hdlen', ?_, ?_, hdecr'⟩
        · conv_lhs => rw [hhw]
          rw [hm.set_set]
        · intro k hk hge
          rw [hbuf_ne k hk (by omega)]
          exact hrem k hk (by omega)
        · intro k hk hlt
          by_cases hki : k = i.val
          · subst hki
            rw [hset_d, hbuf_self, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hd_lt, Option.getD_some]
            exact ⟨rfl, hweq⟩
          · rw [hset_d, hbuf_ne k hk hki, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_ne (Ne.symm hki), ← List.getElem!_eq_getElem?_getD]
            exact hdone k hk (by omega)
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hbownt)]
        simp only [Std.bind_ok]
        step as ⟨idx_dst, hidx_dst⟩
        have hidx_dst_eq : idx_dst = i := by scalar_tac
        rw [hidx_dst_eq]
        step with store_swap_spec as ⟨_, st, _, hr1, hd_next⟩
        rcases st with ⟨h_next, d_next⟩
        try dsimp only at hr1 hd_next
        subst hr1
        rw [← hbc, hm.set_get]
        step as ⟨i_next, hi_next⟩
        have hset_d : d_next.val = dst_cur.val.set i.val e := by
          simp [hd_next, Slice.set, Slice.setAtNat]
        have hi_le' : i_next.val ≤ n.val := by clear * - hi_lt hi_next; omega
        have hdecr' : n.val - i_next.val < n.val - i.val := by clear * - hi_lt hi_next; omega
        have hdlen' : d_next.length = dst.length := by clear * - hd_next hdlen; simpa [hd_next]
        rw [hbc]
        refine ⟨by rw [← hbc]; exact hhw, hi_le', hdlen', fun k hk hge => hrem k hk (by omega), ?_, hdecr'⟩
        · intro k hk hlt
          by_cases hki : k = i.val
          · subst hki
            rw [hset_d, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hd_lt, Option.getD_some, he_eq]
            rw [hrem i.val hi_lt (by omega)]
            exact ⟨rfl, entryWalkEq_refl _⟩
          · rw [hset_d, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone k hk (by omega)
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hilt)]
      simp only [WP.spec_ok]
      have hieq : i.val = n.val := by scalar_tac
      try dsimp only
      rw [hbc]
      exact ⟨by rw [← hbc]; exact hhw, hdlen, fun k hk => hdone k hk (by omega)⟩
  · exact ⟨(hm.set_get hw).symm, by scalar_tac, rfl, fun _ _ _ => rfl, fun _ _ hlt => by scalar_tac⟩

/-- `highShareAndCopy64` preserves `entryWalkEq` on EVERY slot (present, reserved, blocked, or empty)! -/
private theorem share_and_copy_e64_preserves_entryWalkEq
    (src dst : Slice Entry64) (rc : BitVec 64 → Nat)
    (h512 : src.length ≤ 512) (hlen : src.length = dst.length) :
    highShareAndCopy64 refShareOps src dst rc ⦃ (src', dst', _rc') =>
      src'.length = src.length ∧
      dst'.length = dst.length ∧
      (∀ k, k < src.length →
        dst'.val[k]! = src'.val[k]! ∧
        entryWalkEq src'.val[k]! src.val[k]!) ⦄ := by
  unfold highShareAndCopy64
  have hlen_val : src.len.val = src.length := by scalar_tac
  have hn512 : src.len.val ≤ 512 := by omega
  have hdst : dst.length = src.len.val := by omega
  have h := share_and_copy_loop_e64_preserves_entryWalkEq (withBuf refShareOps) (withBuf_mapped _)
    (rc, encodePage64 src) dst src.len hn512 hdst
  unfold shareAndCopyLoops
  step with h as ⟨r0, _, hd, hslots⟩
  obtain ⟨⟨rc0, buf'⟩, dst'⟩ := r0
  dsimp only at hd hslots ⊢
  step with share_and_copy_e64_loop1_spec refShareOps (fun rc f => rc f)
    (fun rc p => by simp [refShareOps]) dst' rc0 buf' src.len (by omega) as ⟨s2, hd2, hb2, _⟩
  try simp only [WP.spec_ok]
  rw [hd2, hb2]
  refine ⟨by simp [Slice.length, Slice.val, listN_toList_fromList], hd, fun k hk => ?_⟩
  have hsrc'_k : ∀ (hb : (List.ofFn (fun i : Fin src.length => decodeEntry64 buf' i.val)).length ≤ Usize.max),
      (Slice.mk (List.ofFn (fun i : Fin src.length => decodeEntry64 buf' i.val)).length
        (Aeneas.Data.ListN.ListN.fromList (List.ofFn (fun i : Fin src.length => decodeEntry64 buf' i.val)))
        hb).val[k]! = decodeEntry64 buf' k := by
    intro hb
    simp only [Slice.val, listN_toList_fromList]
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem (by rw [List.length_ofFn]; exact hk),
        Option.getD_some, List.getElem_ofFn]
  have hdec := decodeEntry64_encodePage64 src k hk h512
  rcases hslots k (by omega) with ⟨h1, h2⟩
  rw [hsrc'_k]
  rw [hdec] at h2
  exact ⟨h1, h2⟩

/-- Congruence for `highWalkEntry`: if `e'` agrees with `e` on `entryWalkEq` and
    `tables'` agrees with `tables` on `entryWalkEq` at every reachable table frame,
    then `highWalkEntry` returns the exact same result! -/
private theorem highWalkEntry_congr
    (tables tables' : BitVec 64 → Slice Entry64) (va : BitVec 48)
    (level : Nat) (e e' : Entry64)
    (hCur : entryWalkEq e' e)
    (hInner : ∀ (t : Nat) (f : BitVec 64), t < level →
      reachHighFrom tables va t level e = some f →
      entryWalkEq (tables' f).val[highLevelIdx t va]! (tables f).val[highLevelIdx t va]!) :
    highWalkEntry tables' va level e' = highWalkEntry tables va level e := by
  induction level generalizing e e' with
  | zero =>
    unfold highWalkEntry isMappedLeaf
    rcases hCur with ⟨hp, hr, hb, hfr⟩
    rw [hp, hr, hb]
    cases hpe : isPresent e
    · cases hre : isReserved e
      · simp
      · cases hbe : isBlocked e
        · simp only [Bool.false_or, Bool.true_and, Bool.not_false, ↓reduceIte]
          congr 1; exact hfr (Or.inr ⟨by rw [hr]; exact hre, by rw [hb]; exact hbe⟩)
        · simp
    · simp only [Bool.true_or, ↓reduceIte]
      congr 1; exact hfr (Or.inl (by rw [hp]; exact hpe))
  | succ lvl ih =>
    unfold highWalkEntry
    rcases hCur with ⟨hp, hr, hb, hfr⟩
    rw [hp]
    cases hpe : isPresent e
    · simp only [Bool.false_eq_true, ↓reduceIte, hr, hb]
      cases hre : isReserved e
      · simp
      · cases hbe : isBlocked e
        · simp only [Bool.true_and, Bool.not_false, ↓reduceIte]
          congr 1; exact hfr (Or.inr ⟨by rw [hr]; exact hre, by rw [hb]; exact hbe⟩)
        · simp
    · simp only [↓reduceIte, hfr (Or.inl (by rw [hp]; exact hpe))]
      have hReachNext : reachHighFrom tables va lvl (lvl + 1) e = some (pteFrame64 e) := by
        unfold reachHighFrom; simp [hpe]
      have hNextEq := hInner lvl (pteFrame64 e) (Nat.lt_succ_self lvl) hReachNext
      apply ih _ _ hNextEq
      intro t f ht hrf
      apply hInner t f (by omega)
      unfold reachHighFrom
      have hne : lvl ≠ t := by omega
      simp only [hpe, ↓reduceIte, hne]
      exact hrf

/-- Expanding a non-present `RESERVED` marker `e` into a 512-entry table filled with 512 copies
    of `e` leaves `highWalkEntry` IDENTICAL! -/
private theorem highWalkEntry_expand_reserved
    (tables : BitVec 64 → Slice Entry64) (va : BitVec 48)
    (lvl : Nat) (e : Entry64) (newTbl : BitVec 64)
    (hNotPres : isPresent e = false)
    (hNewBound : newTbl < 0x100_0000_0000#64)
    (hFilled : ∀ k, k < 512 → (tables newTbl).val[k]! = e) :
    highWalkEntry tables va (lvl + 1) (mkTableEntry newTbl) =
    highWalkEntry tables va (lvl + 1) e := by
  unfold highWalkEntry
  simp only [isPresent_mkTableEntry, ↓reduceIte, pteFrame64_mkTableEntry newTbl hNewBound,
             hFilled _ (highLevelIdx_lt lvl va), hNotPres, Bool.false_eq_true]
  cases lvl with
  | zero =>
    unfold highWalkEntry isMappedLeaf
    simp only [hNotPres, Bool.false_or]
  | succ lvl' =>
    unfold highWalkEntry
    simp only [hNotPres, Bool.false_eq_true, ↓reduceIte]

-- ============================================================================
-- 5. Theorem 1: Low (`PML4[0]`) and Upper (`PML4[256..511]`) Isolation
-- ============================================================================

/-- **Theorem 1 (48-Bit Boundary Isolation)**:
    For every process `p` and every `va` outside `[512 GiB, 128 TiB)` — i.e., both
    `va < 512 GiB` (`PML4[0]`: 32-bit user + 1 GiB kernel) and `va ≥ 128 TiB`
    (`PML4[256..511]`: unused upper canonical half) — `highWalk st p va = none`
    and `interpHigh st p va = none`. -/
theorem high_isolation_low_and_upper {V : Type}
    (st : HighState V) (p : Nat) (va : BitVec 48)
    (hOut : va < HIGH_START ∨ HIGH_END ≤ va) :
    highWalk st p va = none ∧ interpHigh st p va = none := by
  have hnot : ¬(1 ≤ pml4Idx va ∧ pml4Idx va < 256) := by
    intro h
    have ⟨hlo, hhi⟩ := (high_range_iff_pml4 va).mpr h
    rcases hOut with hlt | hge
    · clear * - hlo hlt; bv_decide
    · clear * - hhi hge; bv_decide
  have hw : highWalk st p va = none := by unfold highWalk; simp [hnot]
  exact ⟨hw, by unfold interpHigh; rw [hw]; rfl⟩

-- ============================================================================
-- 6. Theorem 2: Sparse `RESERVED` Expansion Is a Silent Step (`high_paging.rs::table`)
-- ============================================================================

/-- **Theorem 2a (Root-Level Sparse Expansion)**:
    Expanding a non-present `RESERVED` uniform-subtree marker `e = (st.roots p)[i]`
    (`1 ≤ i < 256`) into a fresh 512-entry table `newTbl = st.nextFree` filled with
    512 copies of `e` and setting `(st.roots p)[i] := Entry64::new(newTbl, true, true)`
    leaves `interpHigh st' = interpHigh st` across ALL 256 TiB AND leaves `PML4[0]`
    and `PML4[256..511]` untouched! -/
theorem high_expand_reserved_root_preserves_interp {V : Type}
    (st : HighState V) (p i : Nat) (filled : Slice Entry64)
    (hWf : HighWF st) (hi1 : 1 ≤ i) (hi256 : i < 256)
    (hNotPres : isPresent (st.roots p).val[i]! = false)
    (_hFilledLen : filled.length = 512)
    (hFilled : ∀ k, k < 512 → filled.val[k]! = (st.roots p).val[i]!) :
    let newTbl := st.nextFree
    let st' : HighState V := {
      st with
      roots := fun q => if q = p then (st.roots p).setAtNat i (mkTableEntry newTbl) else st.roots q
      tables := fun f => if f = newTbl then filled else st.tables f
      refCount := fun f => if f = newTbl then 1 else st.refCount f
      nextFree := newTbl + 1#64
    }
    interpHigh st' = interpHigh st ∧
    (st'.roots p).val[0]! = (st.roots p).val[0]! ∧
    (∀ k, 256 ≤ k → k < 512 → (st'.roots p).val[k]! = (st.roots p).val[k]!) := by
  intro newTbl st'
  have hi_len : i < (st.roots p).val.length := by
    have := hWf.rootLen p; change i < (st.roots p).length; omega
  have hset_val : ((st.roots p).setAtNat i (mkTableEntry newTbl)).val =
      (st.roots p).val.set i (mkTableEntry newTbl) := by simp [Slice.setAtNat]
  refine ⟨?_, ?_, ?_⟩
  · funext q va
    unfold interpHigh highWalk
    by_cases hrange : 1 ≤ pml4Idx va ∧ pml4Idx va < 256
    · simp only [hrange, and_self, ↓reduceIte]
      congr 1
      by_cases hHit : q = p ∧ pml4Idx va = i
      · rcases hHit with ⟨rfl, hi_eq⟩
        dsimp only [st']
        simp only [↓reduceIte, hi_eq]
        rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some]
        rw [highWalkEntry_expand_reserved st'.tables va 2 (st.roots q).val[i]! newTbl hNotPres hWf.nextFreeBound
          (fun k hk => by dsimp only [st']; simp only [↓reduceIte]; exact hFilled k hk)]
        unfold highWalkEntry; simp only [hNotPres, Bool.false_eq_true, ↓reduceIte]
      · have hRootEq : (st'.roots q).val[pml4Idx va]! = (st.roots q).val[pml4Idx va]! := by
          dsimp only [st']
          by_cases hqp : q = p
          · subst hqp
            have hne : pml4Idx va ≠ i := fun h => hHit ⟨rfl, h⟩
            simp only [↓reduceIte]
            rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne),
                ← List.getElem!_eq_getElem?_getD]
          · simp [hqp]
        rw [hRootEq]
        apply highWalkEntry_congr st.tables st'.tables va 3 _ _ (entryWalkEq_refl _)
        intro t f ht hrf
        have hLive : LiveHighTable st f := ⟨q, va, t, by omega, by unfold reachHigh; simp only [hrange, and_self, ↓reduceIte]; exact hrf⟩
        have hne : f ≠ newTbl := by
          have hlt := hWf.freshTable f hLive
          intro heq; rw [heq] at hlt; exact BitVec.lt_irrefl _ hlt
        dsimp only [st']; simp only [hne, ↓reduceIte]; exact entryWalkEq_refl _
    · simp only [hrange, ↓reduceIte]; rfl
  · dsimp only [st']; simp only [↓reduceIte]
    rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
        ← List.getElem!_eq_getElem?_getD]
  · intro k hk _
    dsimp only [st']; simp only [↓reduceIte]
    rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
        ← List.getElem!_eq_getElem?_getD]

-- ============================================================================
-- 7. Theorem 3: 64-Bit `fork` (`high_paging.rs::fork`) Refines `absFork48`
-- ============================================================================

/-- **Theorem 3 (64-Bit `fork` over `PML4[1..255]`)**:
    Running Rust `share_and_copy Entry64.Insts.Arch_x86_corePagingEntry` on `parent`'s PML4 and copying ONLY slots `1..255`
    to `child` (leaving `PML4[0]` and `PML4[256..511]` untouched) **exactly refines
    `absFork48`** across ALL 256 TiB (`va : BitVec 48`)! -/
theorem high_fork_refines {V : Type}
    (st : HighState V) (parent child : Nat)
    (hWf : HighWF st) (hNe : parent ≠ child) :
    highShareAndCopy64 refShareOps (st.roots parent) (st.roots child) st.refCount
      ⦃ (parentRoot', childRoot', rc') =>
        -- Keep `PML4[0]` unchanged in both parent and child:
        let st' : HighState V := {
          st with
          roots := fun q =>
            if q = parent then parentRoot'.setAtNat 0 (st.roots parent).val[0]!
            else if q = child then childRoot'.setAtNat 0 (st.roots child).val[0]!
            else st.roots q
          refCount := rc'
        }
        interpHigh st' = absFork48 (interpHigh st) parent child ∧
        (st'.roots child).val[0]! = (st.roots child).val[0]! ∧
        (st'.roots parent).val[0]! = (st.roots parent).val[0]! ⦄ := by
  have hLen : (st.roots parent).length = (st.roots child).length := by
    rw [hWf.rootLen parent, hWf.rootLen child]
  have h512 : (st.roots parent).length ≤ 512 := by rw [hWf.rootLen parent]
  have hSpec := share_and_copy_e64_preserves_entryWalkEq (st.roots parent) (st.roots child) st.refCount h512 hLen
  step as ⟨parentRoot', childRoot', rc', hpar_len', hch_len', hslots⟩
  have hParLen : (st.roots parent).length = 512 := hWf.rootLen parent
  have hParLen' : 0 < parentRoot'.val.length := by change 0 < parentRoot'.length; omega
  have hChLen' : 0 < childRoot'.val.length := by
    have := hWf.rootLen child; change 0 < childRoot'.length; omega
  have hSetPar : (parentRoot'.setAtNat 0 (st.roots parent).val[0]!).val =
      parentRoot'.val.set 0 (st.roots parent).val[0]! := by simp [Slice.setAtNat]
  have hSetCh : (childRoot'.setAtNat 0 (st.roots child).val[0]!).val =
      childRoot'.val.set 0 (st.roots child).val[0]! := by simp [Slice.setAtNat]
  refine ⟨?_, ?_, ?_⟩
  · funext q va
    unfold interpHigh absFork48 highWalk
    by_cases hrange : 1 ≤ pml4Idx va ∧ pml4Idx va < 256
    · have hidx_lt : pml4Idx va < 512 := by omega
      have hidx_ne0 : pml4Idx va ≠ 0 := by omega
      rcases hslots (pml4Idx va) (by rw [hParLen]; exact hidx_lt) with ⟨hdst, hweq⟩
      by_cases hqc : q = child
      · subst hqc
        have hne_sym : ¬(q = parent) := Ne.symm hNe
        simp only [hne_sym, ↓reduceIte, hrange]
        congr 1
        rw [hSetCh, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hidx_ne0),
            ← List.getElem!_eq_getElem?_getD, hdst]
        exact highWalkEntry_congr st.tables st.tables va 3 _ _ hweq (fun _ _ _ _ => entryWalkEq_refl _)
      · by_cases hqp : q = parent
        · subst hqp
          simp only [hqc, ↓reduceIte, hrange]
          congr 1
          rw [hSetPar, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hidx_ne0),
              ← List.getElem!_eq_getElem?_getD]
          exact highWalkEntry_congr st.tables st.tables va 3 _ _ hweq (fun _ _ _ _ => entryWalkEq_refl _)
        · simp only [hqp, hqc, ↓reduceIte, hrange]
    · by_cases hqc : q = child <;> simp [hqc, hrange]
  · have hne_sym : ¬(child = parent) := Ne.symm hNe
    simp only [hne_sym, ↓reduceIte]
    rw [hSetCh, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hChLen', Option.getD_some]
  · simp only [↓reduceIte]
    rw [hSetPar, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hParLen', Option.getD_some]

-- ============================================================================
-- 8. Theorem 4: Shared Table COW Split (`high_paging.rs::table`) Is a Silent Step
-- ============================================================================

/-- **Theorem 4 (Shared `PML4[i]` Child-Table COW Split)**:
    Splitting a shared present `PML4[i]` child table (`1 ≤ i < 256`) into fresh
    `newTbl = st.nextFree` via Rust `share_and_copy Entry64.Insts.Arch_x86_corePagingEntry` leaves `interpHigh st' = interpHigh st`
    across ALL 256 TiB (preserving both present subtrees AND sparse `RESERVED` markers)! -/
theorem high_split_root_child_preserves_interp {V : Type}
    (st : HighState V) (p i : Nat)
    (hWf : HighWF st) (hi1 : 1 ≤ i) (hi256 : i < 256)
    (hPres : isPresent (st.roots p).val[i]! = true) :
    let oldTbl := pteFrame64 (st.roots p).val[i]!
    let newTbl := st.nextFree
    highShareAndCopy64 refShareOps (st.tables oldTbl) (st.tables newTbl) st.refCount
      ⦃ (oldTbl', newTbl', rc') =>
        let st' : HighState V := {
          st with
          roots := fun q => if q = p then (st.roots p).setAtNat i (mkTableEntry newTbl) else st.roots q
          tables := fun f => if f = oldTbl then oldTbl' else if f = newTbl then newTbl' else st.tables f
          refCount := rc'
          nextFree := newTbl + 1#64
        }
        interpHigh st' = interpHigh st ⦄ := by
  intro oldTbl newTbl
  have hLen : (st.tables oldTbl).length = (st.tables newTbl).length := by
    rw [hWf.tableLen oldTbl, hWf.tableLen newTbl]
  have h512 : (st.tables oldTbl).length ≤ 512 := by rw [hWf.tableLen oldTbl]
  have hSpec := share_and_copy_e64_preserves_entryWalkEq (st.tables oldTbl) (st.tables newTbl) st.refCount h512 hLen
  step as ⟨oldTbl', newTbl', rc', _, _, hslots⟩
  have hOldLen : (st.tables oldTbl).length = 512 := hWf.tableLen oldTbl
  have hi_len : i < (st.roots p).val.length := by
    have := hWf.rootLen p; change i < (st.roots p).length; omega
  let tables' : BitVec 64 → Slice Entry64 :=
    fun f => if f = oldTbl then oldTbl' else if f = newTbl then newTbl' else st.tables f
  have hInnerEq : ∀ (q : Nat) (va : BitVec 48) (t : Nat) (f : BitVec 64),
      t ≤ 2 → reachHigh st q va t = some f →
      entryWalkEq (tables' f).val[highLevelIdx t va]! (st.tables f).val[highLevelIdx t va]! := by
    intro q va t f ht hrf
    have hne_new : f ≠ newTbl := by
      have hlt := hWf.freshTable f ⟨q, va, t, ht, hrf⟩
      intro heq; rw [heq] at hlt; exact BitVec.lt_irrefl _ hlt
    dsimp only [tables']
    by_cases hfo : f = oldTbl
    · subst hfo; simp only [↓reduceIte]
      exact (hslots _ (by rw [hOldLen]; exact highLevelIdx_lt t va)).2
    · simp only [hfo, hne_new, ↓reduceIte]; exact entryWalkEq_refl _
  funext q va
  unfold interpHigh highWalk
  by_cases hrange : 1 ≤ pml4Idx va ∧ pml4Idx va < 256
  · simp only [hrange, and_self, ↓reduceIte]
    congr 1
    by_cases hHit : q = p ∧ pml4Idx va = i
    · rcases hHit with ⟨rfl, hi_eq⟩
      have hset_val : ((st.roots q).setAtNat i (mkTableEntry newTbl)).val =
          (st.roots q).val.set i (mkTableEntry newTbl) := by simp [Slice.setAtNat]
      have hReachOld : reachHigh st q va 2 = some oldTbl := by
        unfold reachHigh reachHighFrom
        simp only [hrange, and_self, ↓reduceIte]
        rw [hi_eq]; simp only [hPres, ↓reduceIte]; rfl
      have hOldNeNew : oldTbl ≠ newTbl := by
        have hlt := hWf.freshTable oldTbl ⟨q, va, 2, le_rfl, hReachOld⟩
        intro heq; rw [heq] at hlt; exact BitVec.lt_irrefl _ hlt
      simp only [↓reduceIte, hi_eq]
      rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some]
      unfold highWalkEntry
      simp only [isPresent_mkTableEntry, hPres, ↓reduceIte, pteFrame64_mkTableEntry newTbl hWf.nextFreeBound]
      have hne_sym : ¬(st.nextFree = oldTbl) := Ne.symm hOldNeNew
      simp only [newTbl, hne_sym, ↓reduceIte]
      rcases hslots (highLevelIdx 2 va) (by rw [hOldLen]; exact highLevelIdx_lt 2 va) with ⟨hdst, hweq⟩
      rw [hdst]
      apply highWalkEntry_congr st.tables tables' va 2 _ _ hweq
      intro t f ht hrf
      apply hInnerEq q va t f (by omega)
      unfold reachHigh reachHighFrom
      have hne2 : (2 : Nat) ≠ t := by omega
      simp only [hrange, and_self, ↓reduceIte]
      rw [hi_eq]; simp only [hPres, hne2, ↓reduceIte]
      exact hrf
    · have hRootEq : (if q = p then (st.roots p).setAtNat i (mkTableEntry newTbl) else st.roots q).val[pml4Idx va]! =
          (st.roots q).val[pml4Idx va]! := by
        by_cases hqp : q = p
        · subst hqp
          have hne : pml4Idx va ≠ i := fun h => hHit ⟨rfl, h⟩
          have hset_val : ((st.roots q).setAtNat i (mkTableEntry newTbl)).val =
              (st.roots q).val.set i (mkTableEntry newTbl) := by simp [Slice.setAtNat]
          simp only [↓reduceIte]
          rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne),
              ← List.getElem!_eq_getElem?_getD]
        · simp [hqp]
      rw [hRootEq]
      apply highWalkEntry_congr st.tables tables' va 3 _ _ (entryWalkEq_refl _)
      intro t f ht hrf
      apply hInnerEq q va t f (by omega)
      unfold reachHigh; simp only [hrange, and_self, ↓reduceIte]; exact hrf
  · simp only [hrange, ↓reduceIte]

-- ============================================================================
-- 9. Theorem 5: 64-Bit Write (`materializeLeaf` + `cow_leaf Entry64.Insts.Arch_x86_corePagingEntry` + Store) Refines `absWrite48`
-- ============================================================================

private theorem highWalkEntry_eq_reachLeaf
    (tables : BitVec 64 → Slice Entry64) (va : BitVec 48)
    (e : Entry64) (leafPt : BitVec 64)
    (hReach : reachHighFrom tables va 0 3 e = some leafPt) :
    highWalkEntry tables va 3 e =
      if isMappedLeaf (tables leafPt).val[ptIdx va]! then
        some (pteFrame64 (tables leafPt).val[ptIdx va]!)
      else none := by
  unfold reachHighFrom at hReach
  unfold highWalkEntry
  cases hp3 : isPresent e
  · simp only [hp3, Bool.false_eq_true, ↓reduceIte, reduceCtorEq] at hReach
  · simp only [hp3, ↓reduceIte, OfNat.ofNat_ne_zero] at hReach ⊢
    unfold reachHighFrom at hReach
    unfold highWalkEntry
    cases hp2 : isPresent (tables (pteFrame64 e)).val[highLevelIdx 2 va]!
    · simp only [hp2, Bool.false_eq_true, ↓reduceIte, reduceCtorEq] at hReach
    · simp only [hp2, ↓reduceIte, Nat.one_ne_zero] at hReach ⊢
      unfold reachHighFrom at hReach
      unfold highWalkEntry
      cases hp1 : isPresent (tables (pteFrame64 (tables (pteFrame64 e)).val[highLevelIdx 2 va]!)).val[highLevelIdx 1 va]!
      · simp only [hp1, Bool.false_eq_true, ↓reduceIte, reduceCtorEq] at hReach
      · simp only [hp1, ↓reduceIte] at hReach ⊢
        have hpt := Option.some.inj hReach
        rw [hpt]
        unfold highWalkEntry highLevelIdx; rfl

private theorem copy_phys_page_low_ram_spec {E V : Type} [HasEntry E]
    (entries : Slice E) (ram : BitVec 64 → V) (rc : BitVec 64 → Nat) (src dst : Std.U64) :
    copy_phys_page_low HasEntry.entryInst (withSlots (cowRamPagingOps V))
      ({ ram := ram, pendingSrc := none, refCount := rc }, entries) src dst ⦃ s' =>
        s'.2 = entries ∧
        s'.1.ram = (fun f => if f = dst.bv then ram src.bv else ram f) ⦄ := by
  unfold copy_phys_page_low withSlots cowRamPagingOps
  generalize Array.repeat 4096#usize 0#u8 = z0
  dsimp only
  simp only [lift, Array.to_slice_mut, Array.to_slice, Std.bind_ok]
  step as ⟨s2, _⟩
  step as ⟨s5, _⟩

/-- Wrapper running real Aeneas-extracted Rust `cow_leaf Entry64.Insts.Arch_x86_corePagingEntry`
    on a single 64-bit leaf PTE slot. -/
def highCowLeaf64 {V : Type}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps (BitVec 64))
    (slot : Entry64) (phys0 : PhysState V) : Result (Entry64 × PhysState V) := do
  let entries : Slice Entry64 := ⟨1, .cons slot .nil, by have := usize_max_ge_4096; omega⟩
  let hw0 : CowRamHw V := { ram := phys0.ram, pendingSrc := none, refCount := phys0.refCount }
  let (nf1, _, (hw1, entries')) ←
    cow_leaf Entry64.Insts.Arch_x86_corePagingEntry sOps (withSlots (cowRamPagingOps V))
      phys0.nextFree emptyPageInput (hw0, entries) 0#usize
  ok (entries'.val[0]!, { ram := hw1.ram, refCount := hw1.refCount, nextFree := nf1 })

/-- Spec of Rust `cow_leaf Entry64.Insts.Arch_x86_corePagingEntry` on `PhysState V` when `matSlot` is both present and owned. -/
private theorem cow_leaf_e64_high_spec {V : Type} (slot : Entry64) (phys0 : PhysState V)
    (hPres : isPresent slot = true)
    (hOwns : entry64Owns slot = true)
    (hBound : phys0.nextFree < 0x100_0000_0000#64) :
    highCowLeaf64 physCowOps slot phys0 ⦃ (slot', phys1) =>
      isPresent slot' = true ∧
      (phys0.refCount (pteFrame64 slot) = 1 →
        pteFrame64 slot' = pteFrame64 slot ∧ phys1.ram = phys0.ram) ∧
      (phys0.refCount (pteFrame64 slot) ≠ 1 →
        pteFrame64 slot' = phys0.nextFree ∧
        phys1.ram = (fun f => if f = phys0.nextFree then phys0.ram (pteFrame64 slot) else phys0.ram f)) ⦄ := by
  have hNotFor : (slot.bv &&& 0x800#64) = 0#64 := by
    unfold entry64Owns at hOwns
    generalize U64.bv slot = c at hOwns ⊢
    clear * - hOwns; bv_decide
  have hPub : ∀ (hw : CowRamHw V) (s : Std.Usize) (e : Entry64),
      (cowRamPagingOps (E := Entry64) V).publish_kernel_root hw s e = ok hw :=
    fun _ _ _ => rfl
  unfold highCowLeaf64 cow_leaf
  dsimp only
  let entries : Slice Entry64 := ⟨1, .cons slot .nil, by have := usize_max_ge_4096; omega⟩
  have hidx0 : (0#usize).val < entries.length := by
    simp [entries, Slice.length, Slice.val, Aeneas.Data.ListN.ListN.toList]
  step with store_load_spec as ⟨old, hold⟩
  have hold_slot : old = slot := by
    simpa [entries, Slice.val, Aeneas.Data.ListN.ListN.toList] using hold
  subst hold_slot
  step as ⟨old_phys, hold_phys⟩
  have hold_eq : old_phys.bv = pteFrame64 old := hold_phys
  have hGetRef : (cowRamPagingOps (E := Entry64) V).arch_abibackendpage_supplyFrameRefsInst.references
      { ram := phys0.ram, pendingSrc := none, refCount := phys0.refCount } old_phys ⦃ r =>
      r.val = min (phys0.refCount old_phys.bv) 4294967295 ⦄ := by
    simp only [cowRamPagingOps, WP.spec_ok]
    change (BitVec.ofNat 32 (min (phys0.refCount old_phys.bv) 4294967295)).toNat = _
    rw [BitVec.toNat_ofNat]; omega
  rw [withSlots_references]
  step with hGetRef as ⟨r, hr_val⟩
  by_cases hr1 : r = 1#u32
  · have hrc1 : phys0.refCount (pteFrame64 old) = 1 := by
      have h1 : r.val = 1 := by rw [hr1]; rfl
      rw [← hold_eq]; omega
    simp only [hr1, ↓reduceIte]
    step as ⟨bfor, hbfor⟩
    have hbfor_f : bfor = false := by rw [hbfor, hNotFor]; rfl
    rw [ite_eq_right_iff.mpr (fun h => by rw [hbfor_f] at h; cases h)]
    step as ⟨slot1, _, hs1_phys, hs1_flags⟩
    step with write_entry_e64_spec (cowRamPagingOps V) hPub entries
        { ram := phys0.ram, pendingSrc := none, refCount := phys0.refCount } 0#usize slot1 hidx0 as ⟨wres, _, he1, hhw1⟩
    rcases wres with ⟨_, hw1, entries1⟩
    dsimp only at he1 hhw1 ⊢
    change (do let (nf1, _, (hw1, entries')) ← ok (phys0.nextFree, emptyPageInput, (hw1, entries1))
               ok (entries'.val[0]!, ({ ram := hw1.ram, refCount := hw1.refCount, nextFree := nf1 } : PhysState V))) ⦃ _ => _ ⦄
    rw [Std.bind_ok]
    change ok (entries1.val[0]!, ({ ram := hw1.ram, refCount := hw1.refCount, nextFree := phys0.nextFree } : PhysState V)) ⦃ _ => _ ⦄
    rw [WP.spec_ok]
    have hslot1_eq : entries1.val[0]! = slot1 := by
      rw [he1]; simp only [Slice.set, Slice.setAtNat, Slice.from_val]
      simp [Slice.val, Aeneas.Data.ListN.ListN.toList]
    rw [hslot1_eq, hhw1]
    have hpres1 : isPresent slot1 = true := by
      unfold isPresent at hPres ⊢
      generalize U64.bv slot1 = a at hs1_flags ⊢
      generalize U64.bv old = c at hs1_flags hPres ⊢
      clear * - hs1_flags hPres; bv_decide
    exact ⟨hpres1, fun _ => ⟨hs1_phys, rfl⟩, fun hne => absurd hrc1 hne⟩
  · have hrc_ne1 : phys0.refCount (pteFrame64 old) ≠ 1 := by
      intro h1
      have hrv : r.val = 1 := by rw [hr_val, hold_eq, h1]; decide
      apply hr1; scalar_tac
    rw [ite_eq_right_iff.mpr (fun h => absurd h hr1)]
    have hTake : physCowOps.take_page phys0.nextFree emptyPageInput =
        ok (some ⟨phys0.nextFree⟩, phys0.nextFree + 1#64, emptyPageInput) := rfl
    rw [hTake, Std.bind_ok]
    simp only [core.option.Option.expect, ofOption]
    step with copy_phys_page_low_ram_spec (E := Entry64) entries phys0.ram phys0.refCount old_phys ⟨phys0.nextFree⟩
      as ⟨cres, he1, hram1⟩
    rcases cres with ⟨hw1, entries1⟩
    dsimp only at he1 hram1
    rw [he1]
    step as ⟨slot1, hs1_phys, _, hs1_nf, hs1_pres⟩
    step with write_entry_e64_spec (cowRamPagingOps V) hPub entries hw1 0#usize slot1 hidx0
      as ⟨wres, _, he2, hhw2⟩
    rcases wres with ⟨_, hw2, entries2⟩
    dsimp only at he2 hhw2
    step as ⟨bowns, hbowns⟩
    have hbowns_t : bowns = true := by rw [hbowns]; exact hOwns
    rw [ite_eq_left_iff.mpr (fun h => absurd hbowns_t h)]
    have hRelNone : (cowRamPagingOps (E := Entry64) V).arch_abibackendpage_supplyFrameRefsInst.release_unless_unique hw2 old_phys =
        ok (false, { hw2 with refCount := fun f => if f = old_phys.bv then hw2.refCount f - 1 else hw2.refCount f }) := rfl
    step with release_page_low_none_spec Entry64.Insts.Arch_x86_corePagingEntry physCowOps
        (withSlots (cowRamPagingOps V)) (phys0.nextFree + 1#64) (hw2, entries2) _ old_phys
        (withSlots_release _ _ _ entries2 _ hRelNone) as ⟨rres, _, hst3⟩
    rcases rres with ⟨s3, hw3, entries3⟩
    have he3 : entries3 = entries2 := congrArg Prod.snd hst3
    have hhw3 := congrArg Prod.fst hst3
    dsimp only at he3 hhw3 ⊢
    change (do let (nf1, _, (hw1, entries')) ← ok (s3, emptyPageInput, (hw3, entries3))
               ok (entries'.val[0]!, ({ ram := hw1.ram, refCount := hw1.refCount, nextFree := nf1 } : PhysState V))) ⦃ _ => _ ⦄
    rw [Std.bind_ok]
    change ok (entries3.val[0]!, ({ ram := hw3.ram, refCount := hw3.refCount, nextFree := s3 } : PhysState V)) ⦃ _ => _ ⦄
    rw [WP.spec_ok]
    have hslot1_eq : entries3.val[0]! = slot1 := by
      rw [he3, he2]; simp only [Slice.set, Slice.setAtNat, Slice.from_val]
      simp [Slice.val, Aeneas.Data.ListN.ListN.toList]
    rw [hslot1_eq, hhw3, hhw2]
    have hpres1 : isPresent slot1 = true := by
      unfold isPresent at hPres ⊢
      generalize U64.bv slot1 = a at hs1_pres ⊢
      generalize U64.bv old = c at hs1_pres hPres ⊢
      clear * - hs1_pres hPres; bv_decide
    refine ⟨hpres1, fun h1 => absurd h1 hrc_ne1, fun _ => ⟨?_, ?_⟩⟩
    · unfold pteFrame64; exact hs1_phys
    · rw [hram1, hold_eq]

/-- **Theorem 5 (64-Bit Write — Materialize + `cow_leaf Entry64.Insts.Arch_x86_corePagingEntry` + Store)**:
    Once `p`'s leaf PT frame `leafPt` along `va ∈ [512 GiB, 128 TiB)` is exclusive
    and distinct from non-leaf tables, materializing a lazy `RESERVED` leaf if needed,
    running Rust `cow_leaf Entry64.Insts.Arch_x86_corePagingEntry`, and storing `val` into `ram` **exactly refines
    `absWrite48`** across ALL 256 TiB (`va' : BitVec 48`)! -/
theorem high_write_refines {V : Type}
    (st : HighState V) (p : Nat) (va : BitVec 48) (val : V) (leafPt : BitVec 64)
    (hWf : HighWF st)
    (hRange : HIGH_START ≤ va ∧ va < HIGH_END)
    (hReachLeaf : reachHigh st p va 0 = some leafPt)
    (hLeafOwned : entry64Owns (st.tables leafPt).val[ptIdx va]! = true)
    (hLeafExclusive : ∀ (q : Nat) (va' : BitVec 48),
      reachHigh st q va' 0 = some leafPt →
      q = p ∧ pml4Idx va' = pml4Idx va ∧ pdptIdx va' = pdptIdx va ∧ pdIdx va' = pdIdx va)
    (hLeafNotInner : ∀ (q : Nat) (va' : BitVec 48) (lvl : Nat),
      (lvl = 1 ∨ lvl = 2) → reachHigh st q va' lvl = some leafPt → False)
    (hMappedOwns : ∀ (q : Nat) (va' : BitVec 48) (pt : BitVec 64),
      reachHigh st q va' 0 = some pt →
      isMappedLeaf (st.tables pt).val[ptIdx va']! = true →
      pteFrame64 (st.tables pt).val[ptIdx va']! = pteFrame64 (st.tables leafPt).val[ptIdx va]! →
      entry64Owns (st.tables pt).val[ptIdx va']! = true)
    (hNoReservedAlias : ∀ (q : Nat) (va' : BitVec 48),
      reachHigh st q va' 0 = none →
      highWalk st q va' = some (pteFrame64 (st.tables leafPt).val[ptIdx va]!) →
      st.refCount (pteFrame64 (st.tables leafPt).val[ptIdx va]!) ≥ 2) :
    let leafSlot := (st.tables leafPt).val[ptIdx va]!
    let matSlot := if isPresent leafSlot then leafSlot else materializeLeaf leafSlot
    let phys0 : PhysState V := { ram := st.ram, refCount := st.refCount, nextFree := st.nextFree }
    highCowLeaf64 physCowOps matSlot phys0
      ⦃ (slot', phys1) =>
        let pt' := (st.tables leafPt).setAtNat (ptIdx va) slot'
        let st' : HighState V := {
          st with
          tables := fun f => if f = leafPt then pt' else st.tables f
          ram := fun f => if f = pteFrame64 slot' then val else phys1.ram f
          refCount := phys1.refCount
          nextFree := phys1.nextFree
        }
        interpHigh st' = absWrite48 (interpHigh st) p va val ⦄ := by
  intro leafSlot matSlot phys0
  have hPml4Range : 1 ≤ pml4Idx va ∧ pml4Idx va < 256 := (high_range_iff_pml4 va).mp hRange
  have hPtLt : ptIdx va < 512 := highLevelIdx_lt 0 va
  have hPtLen : ptIdx va < (st.tables leafPt).val.length := by
    have := hWf.tableLen leafPt; change ptIdx va < (st.tables leafPt).length; omega
  have hLiveLeaf : LiveHighLeafPT st leafPt := ⟨p, va, hReachLeaf⟩
  have hMatOwns : entry64Owns matSlot = true := by
    dsimp only [matSlot]
    by_cases hp : isPresent leafSlot = true
    · simp only [hp, ↓reduceIte]; exact hLeafOwned
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hp)]
      unfold entry64Owns at hLeafOwned ⊢; unfold materializeLeaf
      generalize U64.bv leafSlot = c at hLeafOwned ⊢
      clear * - hLeafOwned; bv_decide
  have hMatFrame : pteFrame64 matSlot = pteFrame64 leafSlot := by
    dsimp only [matSlot]
    by_cases hp : isPresent leafSlot = true
    · simp only [hp, ↓reduceIte]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hp)]
      unfold pteFrame64 materializeLeaf
      generalize U64.bv leafSlot = c
      bv_decide
  have hMatPres : isPresent matSlot = true := by
    dsimp only [matSlot]
    by_cases hp : isPresent leafSlot = true
    · simp only [hp, ↓reduceIte]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hp)]
      unfold isPresent materializeLeaf
      generalize U64.bv leafSlot = c
      bv_decide
  have hSpec := cow_leaf_e64_high_spec matSlot phys0 hMatPres hMatOwns hWf.nextFreeBound
  step as ⟨slot', phys1, hslot'_pres, hcase1, hcase2⟩
  let pt' := (st.tables leafPt).setAtNat (ptIdx va) slot'
  let tables' : BitVec 64 → Slice Entry64 := fun f => if f = leafPt then pt' else st.tables f
  have hset_val : pt'.val = (st.tables leafPt).val.set (ptIdx va) slot' := by simp [pt', Slice.setAtNat]
  have hslot'_mapped : isMappedLeaf slot' = true := by
    unfold isMappedLeaf; simp [hslot'_pres]
  funext q va'
  unfold interpHigh absWrite48 highWalk
  by_cases hHit : q = p ∧ vpage48 va' = vpage48 va
  · rcases hHit with ⟨rfl, hvp⟩
    rcases (vpage48_eq_iff_indices va va').mp hvp with ⟨h3, h2, h1, h0⟩
    simp only [hvp, and_self, ↓reduceIte, h3, hPml4Range]
    have hReachSame : reachHighFrom tables' va' 0 3 (st.roots q).val[pml4Idx va]! = some leafPt := by
      unfold reachHigh at hReachLeaf
      simp only [hPml4Range, and_self, ↓reduceIte] at hReachLeaf
      unfold reachHighFrom at hReachLeaf ⊢
      cases hp3 : isPresent (st.roots q).val[pml4Idx va]!
      · simp only [hp3, Bool.false_eq_true, ↓reduceIte, reduceCtorEq] at hReachLeaf
      · simp only [hp3, ↓reduceIte, OfNat.ofNat_ne_zero] at hReachLeaf ⊢
        have hne2 : pteFrame64 (st.roots q).val[pml4Idx va]! ≠ leafPt := fun heq =>
          hLeafNotInner q va 2 (Or.inr rfl) (by
            unfold reachHigh reachHighFrom
            simp only [hPml4Range, and_self, hp3, ↓reduceIte, heq])
        dsimp only [tables']; simp only [hne2, ↓reduceIte]
        have hidx2 : highLevelIdx 2 va' = highLevelIdx 2 va := h2
        rw [hidx2]
        unfold reachHighFrom at hReachLeaf ⊢
        cases hp2 : isPresent (st.tables (pteFrame64 (st.roots q).val[pml4Idx va]!)).val[highLevelIdx 2 va]!
        · simp only [hp2, Bool.false_eq_true, ↓reduceIte, reduceCtorEq] at hReachLeaf
        · simp only [hp2, ↓reduceIte, Nat.one_ne_zero] at hReachLeaf ⊢
          have hne1 : pteFrame64 (st.tables (pteFrame64 (st.roots q).val[pml4Idx va]!)).val[highLevelIdx 2 va]! ≠ leafPt := fun heq =>
            hLeafNotInner q va 1 (Or.inl rfl) (by
              unfold reachHigh reachHighFrom; simp only [hPml4Range, and_self, hp3, ↓reduceIte]
              unfold reachHighFrom; simp only [hp2, ↓reduceIte, heq, OfNat.ofNat_ne_one])
          simp only [hne1, ↓reduceIte]
          have hidx1 : highLevelIdx 1 va' = highLevelIdx 1 va := h1
          rw [hidx1]
          unfold reachHighFrom at hReachLeaf ⊢
          exact hReachLeaf
    rw [highWalkEntry_eq_reachLeaf tables' va' _ leafPt hReachSame, h0]
    dsimp only [tables']; simp only [↓reduceIte]
    rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hPtLen, Option.getD_some]
    simp [hslot'_mapped]
  · simp only [hHit, ↓reduceIte]
    by_cases hrange' : 1 ≤ pml4Idx va' ∧ pml4Idx va' < 256
    · simp only [hrange', and_self, ↓reduceIte]
      -- First show `highWalkEntry tables' va' 3 ... = highWalkEntry st.tables va' 3 ...`!
      have hWalkEq : highWalkEntry tables' va' 3 (st.roots q).val[pml4Idx va']! =
                     highWalkEntry st.tables va' 3 (st.roots q).val[pml4Idx va']! := by
        apply highWalkEntry_congr st.tables tables' va' 3 _ _ (entryWalkEq_refl _)
        intro t f ht hrf
        by_cases ht0 : t = 0
        · subst ht0
          by_cases hfl : f = leafPt
          · subst hfl
            have hrf_full : reachHigh st q va' 0 = some f := by
              unfold reachHigh; simp only [hrange', and_self, ↓reduceIte]; exact hrf
            rcases hLeafExclusive q va' hrf_full with ⟨rfl, h3, h2, h1⟩
            have hne0 : ptIdx va' ≠ ptIdx va := by
              intro h0; apply hHit
              exact ⟨rfl, (vpage48_eq_iff_indices va va').mpr ⟨h3, h2, h1, h0⟩⟩
            dsimp only [tables', highLevelIdx]; simp only [↓reduceIte]
            rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne0),
                ← List.getElem!_eq_getElem?_getD]
            exact entryWalkEq_refl _
          · dsimp only [tables']; simp only [hfl, ↓reduceIte]; exact entryWalkEq_refl _
        · have hne : f ≠ leafPt := fun heq =>
            hLeafNotInner q va' t (by omega) (by unfold reachHigh; simp only [hrange', and_self, ↓reduceIte]; rw [← heq]; exact hrf)
          dsimp only [tables']; simp only [hne, ↓reduceIte]; exact entryWalkEq_refl _
      rw [hWalkEq]
      cases hw : highWalkEntry st.tables va' 3 (st.roots q).val[pml4Idx va']!
      · rfl
      · rename_i d
        simp only [Option.map_some]
        have hWalkFull : highWalk st q va' = some d := by
          unfold highWalk; simp only [hrange', and_self, ↓reduceIte]; exact hw
        by_cases hrc1 : st.refCount (pteFrame64 leafSlot) = 1
        · have hrc1' : phys0.refCount (pteFrame64 matSlot) = 1 := by rw [hMatFrame]; exact hrc1
          rcases hcase1 hrc1' with ⟨hfr_eq, hram_eq⟩
          have hne_d : d ≠ pteFrame64 slot' := by
            intro heq
            have hd_eq : d = pteFrame64 leafSlot := by rw [heq, hfr_eq, hMatFrame]
            cases hrf : reachHigh st q va' 0
            · have hge2 := hNoReservedAlias q va' hrf (by rw [← hd_eq]; exact hWalkFull)
              dsimp only [leafSlot] at hrc1; omega
            · rename_i pt_q
              have hWalkQ : highWalkEntry st.tables va' 3 (st.roots q).val[pml4Idx va']! =
                  if isMappedLeaf (st.tables pt_q).val[ptIdx va']! then
                    some (pteFrame64 (st.tables pt_q).val[ptIdx va']!) else none := by
                apply highWalkEntry_eq_reachLeaf
                unfold reachHigh at hrf; simp only [hrange', and_self, ↓reduceIte] at hrf; exact hrf
              rw [hWalkQ] at hw
              cases hm : isMappedLeaf (st.tables pt_q).val[ptIdx va']!
              · simp only [hm, Bool.false_eq_true, ↓reduceIte, reduceCtorEq] at hw
              · simp only [hm, ↓reduceIte] at hw
                have hfr_q : pteFrame64 (st.tables pt_q).val[ptIdx va']! = pteFrame64 leafSlot := by
                  rw [Option.some.inj hw, hd_eq]
                have hOwnsQ := hMappedOwns q va' pt_q hrf hm hfr_q
                have hDistinct : leafPt ≠ pt_q ∨ ptIdx va ≠ ptIdx va' := by
                  by_cases hEqPt : pt_q = leafPt
                  · subst hEqPt
                    rcases hLeafExclusive q va' hrf with ⟨rfl, h3, h2, h1⟩
                    refine Or.inr (fun h0 => hHit ⟨rfl, (vpage48_eq_iff_indices va va').mpr ⟨h3, h2, h1, h0.symm⟩⟩)
                  · exact Or.inl (Ne.symm hEqPt)
                have hge2 := hWf.dataSharedGe2 leafPt (ptIdx va) pt_q (ptIdx va')
                  hLiveLeaf ⟨q, va', hrf⟩ hPtLt (highLevelIdx_lt 0 va') hDistinct hLeafOwned hOwnsQ hfr_q.symm
                dsimp only [leafSlot] at hrc1; omega
          simp only [hne_d, ↓reduceIte, hram_eq]
        · have hrc_ne1' : phys0.refCount (pteFrame64 matSlot) ≠ 1 := by rw [hMatFrame]; exact hrc1
          rcases hcase2 hrc_ne1' with ⟨hfr_eq, hram_eq⟩
          have hlt_nf := hWf.freshData q va' d hWalkFull
          have hne_nf : d ≠ st.nextFree := by intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
          simp only [hfr_eq, hram_eq, hne_nf, ↓reduceIte]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hrange'), ite_eq_right_iff.mpr (fun h => absurd h hrange')]; rfl

-- ============================================================================
-- 10. Theorem 6: Full Recursive 64-Bit `clean` / `release` (`high_paging.rs`)
-- ============================================================================

/-- Clear and recursively release slots `start .. start + count` of a 512-entry `Entry64` table. -/
def highFreeSlots
    (freeChild : Entry64 → (BitVec 64 → Slice Entry64) → (BitVec 64 → Nat) →
      Result ((BitVec 64 → Slice Entry64) × (BitVec 64 → Nat)))
    (tbl : Slice Entry64) (start : Nat) :
    Nat → (BitVec 64 → Slice Entry64) → (BitVec 64 → Nat) →
    Result (Slice Entry64 × (BitVec 64 → Slice Entry64) × (BitVec 64 → Nat))
  | 0, tables, rc => ok (tbl, tables, rc)
  | n + 1, tables, rc => do
    let (tbl1, tables1, rc1) ← highFreeSlots freeChild tbl start n tables rc
    let idx := start + n
    let e := tbl1.val[idx]!
    let (tables2, rc2) ← freeChild e tables1 rc1
    ok (tbl1.setAtNat idx 0#u64, tables2, rc2)

/-- Recursive `high_paging.rs::release(entry, level)` for `level ∈ {3, 2, 1}`:
    - Non-present entry (including non-leaf `RESERVED` markers!): returns immediately without
      touching `tables` or `rc`!
    - Present entry with `rc f == 1` and `level == 1` (sole-owned leaf PT): calls real Rust
      `free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry` to release all owned data frames and zero the PT, then decrements `rc f`.
    - Present entry with `rc f == 1` and `level > 1` (sole-owned PDPT/PD): recursively frees
      all 512 child slots, writes back cleared table, and decrements `rc f`.
    - Present entry with `rc f ≠ 1` (shared table): stops immediately and only decrements `rc f`. -/
def highRelease :
    Nat → Entry64 → (BitVec 64 → Slice Entry64) → (BitVec 64 → Nat) →
    Result ((BitVec 64 → Slice Entry64) × (BitVec 64 → Nat))
  | 0, _, tables, rc => ok (tables, rc)
  | 1, e, tables, rc => do
    if isPresent e then
      let f := pteFrame64 e
      if rc f = 1 then
        let (_, (rel, tbl')) ←
          free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry unitSupplyOps (withSlots relCountOps)
            () ((fun _ => 0), tables f) 0#usize (tables f).len
        ok (fun g => if g = f then tbl' else tables g,
            fun g => (rc g - rel g) - (if g = f then 1 else 0))
      else
        ok (tables, fun g => if g = f then rc g - 1 else rc g)
    else
      ok (tables, rc)
  | level + 2, e, tables, rc => do
    if isPresent e then
      let f := pteFrame64 e
      if rc f = 1 then
        let (tbl', tables1, rc1) ← highFreeSlots (highRelease (level + 1)) (tables f) 0 512 tables rc
        ok (fun g => if g = f then tbl' else tables1 g,
            fun g => if g = f then rc1 g - 1 else rc1 g)
      else
        ok (tables, fun g => if g = f then rc g - 1 else rc g)
    else
      ok (tables, rc)

/-- Full 64-bit `high_paging.rs::clean()` on process `p`: clears `PML4[1..255]`
    (slots `start = 1`, `count = 255`), leaving `PML4[0]` and `PML4[256..511]` untouched! -/
def highClean {V : Type} (st : HighState V) (p : Nat) : Result (HighState V) := do
  let (root', tables', rc') ← highFreeSlots (highRelease 3) (st.roots p) 1 255 st.tables st.refCount
  ok { st with
    roots    := fun q => if q = p then root' else st.roots q
    tables   := tables'
    refCount := rc'
  }

/-- Any frame (table or data) still in use by any surviving process `q ≠ p` in `high_paging`. -/
def HighProtected {V : Type} (st : HighState V) (p : Nat) (g : BitVec 64) : Prop :=
  (∃ (q : Nat) (_ : q ≠ p) (va : BitVec 48) (lvl : Nat), lvl ≤ 2 ∧ reachHigh st q va lvl = some g) ∨
  (∃ (q : Nat) (_ : q ≠ p) (va : BitVec 48), highWalk st q va = some g)

def highSlotsMaxReleases (childBound : Entry64 → BitVec 64 → Nat) (tbl : Slice Entry64)
    (start : Nat) : Nat → BitVec 64 → Nat
  | 0, _ => 0
  | n + 1, g => highSlotsMaxReleases childBound tbl start n g + childBound tbl.val[start + n]! g

noncomputable def highReleaseMax (tables : BitVec 64 → Slice Entry64)
    (Prot : BitVec 64 → Prop) [DecidablePred Prot] :
    Nat → Entry64 → BitVec 64 → Nat
  | 0, _, _ => 0
  | 1, e, g =>
    if isPresent e then
      let f := pteFrame64 e
      (if g = f then 1 else 0) +
      if Prot f then 0 else ownedCountSlice entry64Owns pteFrame64 (tables f).val (tables f).length g
    else 0
  | level + 2, e, g =>
    if isPresent e then
      let f := pteFrame64 e
      (if g = f then 1 else 0) +
      if Prot f then 0 else highSlotsMaxReleases (highReleaseMax tables Prot (level + 1)) (tables f) 0 512 g
    else 0

noncomputable def highCleanMaxReleases {V : Type} (st : HighState V) (p : Nat)
    [DecidablePred (HighProtected st p)] (g : BitVec 64) : Nat :=
  highSlotsMaxReleases (highReleaseMax st.tables (HighProtected st p) 3) (st.roots p) 1 255 g

private def HighTablesMono (st_tables tables : BitVec 64 → Slice Entry64)
    (Prot : BitVec 64 → Prop) : Prop :=
  (∀ f, (tables f).length = 512) ∧
  (∀ g, Prot g → tables g = st_tables g) ∧
  (∀ f j, j < 512 →
    (isPresent (tables f).val[j]! = true ∨ entry64Owns (tables f).val[j]! = true) →
    (tables f).val[j]! = (st_tables f).val[j]!)

private theorem highOwnedCount_le_of_sub (xs ys : List Entry64) (n : Nat) (g : BitVec 64)
    (hlen : xs.length = ys.length)
    (hSub : ∀ j, j < n → entry64Owns xs[j]! = true → xs[j]! = ys[j]!) :
    ownedCountSlice entry64Owns pteFrame64 xs n g ≤
    ownedCountSlice entry64Owns pteFrame64 ys n g := by
  induction n with
  | zero => exact Nat.le_refl 0
  | succ k ih =>
    unfold ownedCountSlice
    have h1 := ih (fun j hj => hSub j (by omega))
    rw [hlen]
    by_cases hlt : k < ys.length
    · simp only [hlt, ↓reduceIte]
      cases ho : entry64Owns xs[k]!
      · simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte]; omega
      · have heq := hSub k (Nat.lt_succ_self k) ho
        rw [heq]; simp only [heq] at ho; simp only [ho]; omega
    · simp only [hlt, ↓reduceIte]; omega

private theorem highSlotsMax_le_of_sub
    (childBound : Entry64 → BitVec 64 → Nat)
    (hNotPres : ∀ e g, isPresent e = false → childBound e g = 0)
    (tbl1 tbl2 : Slice Entry64) (n : Nat) (g : BitVec 64)
    (hSub : ∀ j, j < n → isPresent tbl1.val[j]! = true → tbl1.val[j]! = tbl2.val[j]!) :
    highSlotsMaxReleases childBound tbl1 0 n g ≤ highSlotsMaxReleases childBound tbl2 0 n g := by
  induction n with
  | zero => exact Nat.le_refl 0
  | succ k ih =>
    unfold highSlotsMaxReleases
    have h1 := ih (fun j hj => hSub j (by omega))
    simp only [Nat.zero_add]
    cases hp : isPresent tbl1.val[k]!
    · rw [hNotPres _ g hp]; omega
    · rw [hSub k (Nat.lt_succ_self k) hp]; omega

private theorem highReleaseMax_not_present (tables : BitVec 64 → Slice Entry64)
    (Prot : BitVec 64 → Prop) [DecidablePred Prot] (lvl : Nat) (e : Entry64) (g : BitVec 64)
    (hnp : isPresent e = false) :
    highReleaseMax tables Prot lvl e g = 0 := by
  cases lvl with
  | zero => rfl
  | succ l =>
    cases l with
    | zero => unfold highReleaseMax; simp [hnp]
    | succ l' => unfold highReleaseMax; simp [hnp]

private theorem highFreeSlots_spec
    (st_tables : BitVec 64 → Slice Entry64) (Prot : BitVec 64 → Prop)
    (freeChild : Entry64 → (BitVec 64 → Slice Entry64) → (BitVec 64 → Nat) →
      Result ((BitVec 64 → Slice Entry64) × (BitVec 64 → Nat)))
    (childBound : Entry64 → BitVec 64 → Nat)
    (hChild : ∀ (e : Entry64) (tables : BitVec 64 → Slice Entry64) (rc rem : BitVec 64 → Nat),
      HighTablesMono st_tables tables Prot →
      (∀ g, Prot g → rc g ≥ 1 + childBound e g + rem g) →
      freeChild e tables rc ⦃ (tables', rc') =>
        HighTablesMono st_tables tables' Prot ∧
        (∀ g, Prot g → rc' g ≥ 1 + rem g) ⦄)
    (tbl : Slice Entry64) (start n : Nat) (hn : start + n ≤ tbl.length)
    (tables : BitVec 64 → Slice Entry64) (rc rem : BitVec 64 → Nat)
    (hMono : HighTablesMono st_tables tables Prot)
    (hRC : ∀ g, Prot g → rc g ≥ 1 + highSlotsMaxReleases childBound tbl start n g + rem g) :
    highFreeSlots freeChild tbl start n tables rc ⦃ (tbl', tables', rc') =>
      tbl'.length = tbl.length ∧
      (∀ j, start ≤ j → j < start + n → tbl'.val[j]! = 0#u64) ∧
      (∀ j, (j < start ∨ start + n ≤ j) → j < tbl.length → tbl'.val[j]! = tbl.val[j]!) ∧
      HighTablesMono st_tables tables' Prot ∧
      (∀ g, Prot g → rc' g ≥ 1 + rem g) ⦄ := by
  induction n generalizing rem with
  | zero =>
    unfold highFreeSlots
    simp only [WP.spec_ok]
    exact ⟨rfl, fun _ h1 h2 => by omega, fun _ _ _ => rfl, hMono,
      fun g hg => by have := hRC g hg; unfold highSlotsMaxReleases at this; omega⟩
  | succ k ih =>
    unfold highFreeSlots
    let rem1 : BitVec 64 → Nat := fun g => childBound tbl.val[start + k]! g + rem g
    have hRC1 : ∀ g, Prot g → rc g ≥ 1 + highSlotsMaxReleases childBound tbl start k g + rem1 g := by
      intro g hg
      have := hRC g hg; unfold highSlotsMaxReleases at this; dsimp only [rem1]; omega
    have hStep1 := ih (by omega) rem1 hRC1
    step as ⟨tbl1, tables1, rc1, hlen1, hclr1, hrem1, hMono1, hRC1'⟩
    have heq_k : tbl1.val[start + k]! = tbl.val[start + k]! := hrem1 (start + k) (Or.inr (Nat.le_refl _)) (by omega)
    rw [heq_k]
    have hStep2 := hChild tbl.val[start + k]! tables1 rc1 rem hMono1 (fun g hg => by have := hRC1' g hg; omega)
    step as ⟨tables2, rc2, hMono2, hRC2'⟩
    have hset_val : (tbl1.setAtNat (start + k) 0#u64).val = tbl1.val.set (start + k) 0#u64 := by simp [Slice.setAtNat]
    have hk_len : start + k < tbl1.val.length := by change start + k < tbl1.length; omega
    refine ⟨by simpa [Slice.length, hset_val] using hlen1, ?_, ?_, hMono2, hRC2'⟩
    · intro j hge hlt
      rw [hset_val]
      by_cases hjk : j = start + k
      · subst hjk; rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_self hk_len, Option.getD_some]
      · rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hjk), ← List.getElem!_eq_getElem?_getD]
        exact hclr1 j hge (by omega)
    · intro j hout hlt
      have hne : j ≠ start + k := by omega
      rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne),
          ← List.getElem!_eq_getElem?_getD]
      exact hrem1 j (by omega) hlt

private theorem highRelease_spec
    (st_tables : BitVec 64 → Slice Entry64) (hStLen : ∀ f, (st_tables f).length = 512)
    (Prot : BitVec 64 → Prop) [DecidablePred Prot]
    (lvl : Nat) (e : Entry64)
    (tables : BitVec 64 → Slice Entry64) (rc rem : BitVec 64 → Nat)
    (hMono : HighTablesMono st_tables tables Prot)
    (hRC : ∀ g, Prot g → rc g ≥ 1 + highReleaseMax st_tables Prot lvl e g + rem g) :
    highRelease lvl e tables rc ⦃ (tables', rc') =>
      HighTablesMono st_tables tables' Prot ∧
      (∀ g, Prot g → rc' g ≥ 1 + rem g) ⦄ := by
  induction lvl generalizing e tables rc rem with
  | zero =>
    unfold highRelease; simp only [WP.spec_ok]
    exact ⟨hMono, fun g hg => by have := hRC g hg; unfold highReleaseMax at this; omega⟩
  | succ l ih =>
    cases l with
    | zero =>
      unfold highRelease
      by_cases hp : isPresent e = true
      · simp only [hp, ↓reduceIte]
        set f := pteFrame64 e with hf_def
        by_cases hProt : Prot f
        · have hge2 : rc f ≥ 2 := by
            have h := hRC f hProt; unfold highReleaseMax at h; dsimp only at h
            rw [← hf_def] at h; simp only [hp, hProt, ↓reduceIte] at h; omega
          have hne1 : ¬(rc f = 1) := by omega
          simp only [hne1, ↓reduceIte, WP.spec_ok]
          refine ⟨hMono, fun g hg => ?_⟩
          have h := hRC g hg; unfold highReleaseMax at h; dsimp only at h
          rw [← hf_def] at h; simp only [hp, hProt, ↓reduceIte] at h
          by_cases hgf : g = f
          · subst hgf; simp only [↓reduceIte] at h ⊢; omega
          · simp only [hgf, ↓reduceIte] at h ⊢; omega
        · by_cases hrc1 : rc f = 1
          · simp only [hrc1, ↓reduceIte]
            have hLeaf := free_leaf_table_e64_spec unitSupplyOps relCountOps (fun r f => r f)
              (fun _ _ _ => rfl) (fun r p => ⟨_, rfl, fun _ => rfl⟩) (tables f) () (fun _ => 0)
            step with hLeaf as ⟨rel, tbl', hlen', hclr', hrel⟩
            refine ⟨⟨?_, ?_, ?_⟩, ?_⟩
            · intro g; by_cases hgf : g = f
              · subst hgf; simp only [↓reduceIte]; rw [hlen', hMono.1 f]
              · simp only [hgf, ↓reduceIte]; exact hMono.1 g
            · intro g hg
              have hne : g ≠ f := fun heq => hProt (heq ▸ hg)
              simp only [hne, ↓reduceIte]; exact hMono.2.1 g hg
            · intro g j hj hpo
              by_cases hgf : g = f
              · subst hgf; simp only [↓reduceIte] at hpo
                have hj' : j < (tables f).length := by rw [hMono.1 f]; exact hj
                rcases hclr' j hj' with ⟨hno_own, hno_pres, _⟩
                rcases hpo with hp_new | ho_new
                · unfold isPresent at hp_new; rw [hno_pres] at hp_new; exact absurd hp_new (by decide)
                · exact absurd ho_new (by rw [hno_own]; decide)
              · simp only [hgf, ↓reduceIte] at hpo ⊢; exact hMono.2.2 g j hj hpo
            · intro g hg
              have hne : g ≠ f := fun heq => hProt (heq ▸ hg)
              have h := hRC g hg
              unfold highReleaseMax at h; dsimp only at h
              rw [← hf_def] at h
              simp only [hp, hProt, hne, ↓reduceIte] at h ⊢
              have hrel_g : rel g = ownedCountSlice entry64Owns pteFrame64 (tables f).val (tables f).length g := by
                rw [hrel g, Nat.zero_add]
                induction (tables f).length with
                | zero => rfl
                | succ n ihn => unfold ownedCountPrefix ownedCountSlice; rw [ihn]; rfl
              have hlen_eq : (tables f).length = (st_tables f).length := by rw [hMono.1 f, hStLen f]
              have hle : ownedCountSlice entry64Owns pteFrame64 (tables f).val (tables f).length g ≤
                         ownedCountSlice entry64Owns pteFrame64 (st_tables f).val (st_tables f).length g := by
                rw [hlen_eq]
                apply highOwnedCount_le_of_sub _ _ _ _ hlen_eq
                intro j hj ho
                exact hMono.2.2 f j (by rw [← hlen_eq, hMono.1 f] at hj; exact hj) (Or.inr ho)
              omega
          · simp only [hrc1, ↓reduceIte, WP.spec_ok]
            refine ⟨hMono, fun g hg => ?_⟩
            have hne : g ≠ f := fun heq => hProt (heq ▸ hg)
            have h := hRC g hg; simp only [hne, ↓reduceIte] at h ⊢; omega
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hp)]
        simp only [WP.spec_ok]
        exact ⟨hMono, fun g hg => by have := hRC g hg; unfold highReleaseMax at this; rw [ite_eq_right_iff.mpr (fun h => absurd h hp)] at this; omega⟩
    | succ l' =>
      unfold highRelease
      by_cases hp : isPresent e = true
      · simp only [hp, ↓reduceIte]
        set f := pteFrame64 e with hf_def
        by_cases hProt : Prot f
        · have hge2 : rc f ≥ 2 := by
            have h := hRC f hProt; unfold highReleaseMax at h; dsimp only at h
            rw [← hf_def] at h; simp only [hp, hProt, ↓reduceIte] at h; omega
          have hne1 : ¬(rc f = 1) := by omega
          simp only [hne1, ↓reduceIte, WP.spec_ok]
          refine ⟨hMono, fun g hg => ?_⟩
          have h := hRC g hg; unfold highReleaseMax at h; dsimp only at h
          rw [← hf_def] at h; simp only [hp, hProt, ↓reduceIte] at h
          by_cases hgf : g = f
          · subst hgf; simp only [↓reduceIte] at h ⊢; omega
          · simp only [hgf, ↓reduceIte] at h ⊢; omega
        · by_cases hrc1 : rc f = 1
          · simp only [hrc1, ↓reduceIte]
            have hlen_f : 0 + 512 ≤ (tables f).length := by rw [hMono.1 f]
            have hRC_slots : ∀ g, Prot g →
                rc g ≥ 1 + highSlotsMaxReleases (highReleaseMax st_tables Prot (l' + 1)) (tables f) 0 512 g + rem g := by
              intro g hg
              have h := hRC g hg; unfold highReleaseMax at h; dsimp only at h
              rw [← hf_def] at h; simp only [hp, hProt, ↓reduceIte] at h
              have hle := highSlotsMax_le_of_sub (highReleaseMax st_tables Prot (l' + 1))
                (highReleaseMax_not_present st_tables Prot (l' + 1)) (tables f) (st_tables f) 512 g
                (fun j hj hp' => hMono.2.2 f j hj (Or.inl hp'))
              omega
            have hSlots := highFreeSlots_spec st_tables Prot (highRelease (l' + 1))
              (highReleaseMax st_tables Prot (l' + 1))
              (fun e' t' rc' rem' hm' hr' => ih e' t' rc' rem' hm' hr')
              (tables f) 0 512 hlen_f tables rc rem hMono hRC_slots
            step as ⟨tbl', tables1, rc1, hlen', hclr', _, hMono1, hRC1⟩
            refine ⟨⟨?_, ?_, ?_⟩, ?_⟩
            · intro g; by_cases hgf : g = f
              · subst hgf; simp only [↓reduceIte]; rw [hlen', hMono.1 f]
              · simp only [hgf, ↓reduceIte]; exact hMono1.1 g
            · intro g hg
              have hne : g ≠ f := fun heq => hProt (heq ▸ hg)
              simp only [hne, ↓reduceIte]; exact hMono1.2.1 g hg
            · intro g j hj hpo
              by_cases hgf : g = f
              · subst hgf; simp only [↓reduceIte] at hpo
                have hz := hclr' j (Nat.zero_le _) hj
                rw [hz] at hpo
                rcases hpo with hp0 | ho0
                · exact absurd hp0 (by decide)
                · exact absurd ho0 (by decide)
              · simp only [hgf, ↓reduceIte] at hpo ⊢; exact hMono1.2.2 g j hj hpo
            · intro g hg
              have hne : g ≠ f := fun heq => hProt (heq ▸ hg)
              simp only [hne, ↓reduceIte]; exact hRC1 g hg
          · simp only [hrc1, ↓reduceIte, WP.spec_ok]
            refine ⟨hMono, fun g hg => ?_⟩
            have hne : g ≠ f := fun heq => hProt (heq ▸ hg)
            have h := hRC g hg; simp only [hne, ↓reduceIte] at h ⊢; omega
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hp)]
        simp only [WP.spec_ok]
        exact ⟨hMono, fun g hg => by have := hRC g hg; unfold highReleaseMax at this; rw [ite_eq_right_iff.mpr (fun h => absurd h hp)] at this; omega⟩

/-- **Theorem 6 (Full Recursive 64-Bit `clean` / `release`)**:
    Running `highClean st p` across `PML4[1..255]`:
    1. **Exactly refines `absExit48`** across ALL 256 TiB (`interpHigh st' = absExit48 (interpHigh st) p`),
    2. **Preserves `refCount ≥ 1`** on every table and data frame of every surviving process `q ≠ p`
       (zero use-after-free),
    3. **Leaves `PML4[0]` (32-bit user + 1 GiB kernel) and `PML4[256..511]` 100% untouched**! -/
theorem high_clean_refines {V : Type}
    (st : HighState V) (p : Nat) (hWf : HighWF st)
    [DecidablePred (HighProtected st p)]
    (hProtectedRC : ∀ g, HighProtected st p g →
      st.refCount g ≥ 1 + highCleanMaxReleases st p g) :
    highClean st p ⦃ st' =>
      interpHigh st' = absExit48 (interpHigh st) p ∧
      (∀ g, HighProtected st p g → st'.refCount g ≥ 1) ∧
      (st'.roots p).val[0]! = (st.roots p).val[0]! ∧
      (∀ k, 256 ≤ k → k < 512 → (st'.roots p).val[k]! = (st.roots p).val[k]!) ⦄ := by
  unfold highClean
  have hLen : 1 + 255 ≤ (st.roots p).length := by rw [hWf.rootLen p]; decide
  have hMono0 : HighTablesMono st.tables st.tables (HighProtected st p) :=
    ⟨hWf.tableLen, fun _ _ => rfl, fun _ _ _ _ => rfl⟩
  have hSlots := highFreeSlots_spec st.tables (HighProtected st p) (highRelease 3)
    (highReleaseMax st.tables (HighProtected st p) 3)
    (fun e t rc rem hm hr => highRelease_spec st.tables hWf.tableLen (HighProtected st p) 3 e t rc rem hm hr)
    (st.roots p) 1 255 hLen st.tables st.refCount (fun _ => 0) hMono0
    (fun g hg => by simpa [highCleanMaxReleases] using hProtectedRC g hg)
  step as ⟨root', tables', rc', _, hclr, hrem, hMono', hRC'⟩
  refine ⟨?_, fun g hg => by simpa using hRC' g hg, ?_, ?_⟩
  · funext q va
    unfold interpHigh absExit48 highWalk
    by_cases hqp : q = p
    · subst hqp
      simp only [↓reduceIte]
      by_cases hrange : 1 ≤ pml4Idx va ∧ pml4Idx va < 256
      · simp only [hrange, and_self, ↓reduceIte, hclr (pml4Idx va) hrange.1 hrange.2]
        unfold highWalkEntry; simp [isPresent_zero, isReserved_zero]
      · simp only [hrange, ↓reduceIte, Option.map_none]
    · simp only [hqp, ↓reduceIte]
      by_cases hrange : 1 ≤ pml4Idx va ∧ pml4Idx va < 256
      · simp only [hrange, and_self, ↓reduceIte]
        congr 1
        apply highWalkEntry_congr st.tables tables' va 3 _ _ (entryWalkEq_refl _)
        intro t f ht hrf
        have hProtF : HighProtected st p f :=
          Or.inl ⟨q, hqp, va, t, by omega, by unfold reachHigh; simp only [hrange, and_self, ↓reduceIte]; exact hrf⟩
        rw [hMono'.2.1 f hProtF]
        exact entryWalkEq_refl _
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hrange), ite_eq_right_iff.mpr (fun h => absurd h hrange)]
  · simp only [↓reduceIte]
    exact hrem 0 (Or.inl (by decide)) (by rw [hWf.rootLen p]; decide)
  · intro k hk1 hk2
    simp only [↓reduceIte]
    exact hrem k (Or.inr (by omega)) (by rw [hWf.rootLen p]; exact hk2)

end X86.HighTreeRefinement
