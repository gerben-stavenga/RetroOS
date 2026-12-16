import X86.ArchX86Core
import X86.Proofs
import X86.PageWalk

/-!
# Unified 4 GiB Parameterized Multi-Level Page-Tree Refinement

This file models the **entire 4 GiB 32-bit virtual address space**
(`va : BitVec 32`, `0x0000_0000 .. 0xFFFF_FFFF`) and the **full hardware
multi-level page-table hierarchy**, parameterized by a single `PagingFormat`
that unifies **all three x86 paging modes** supported by RetroOS:

* **`legacyFormat`** — 32-bit Legacy 2-level paging (`Entry32`, `PD[0..767] → PT[0..1023]`),
  wired to Rust `share_and_copy Entry32.Insts.Arch_x86_corePagingEntry` and `cow_leaf Entry32.Insts.Arch_x86_corePagingEntry`.
* **`paeFormat`** — 32-bit PAE 3-level paging (`Entry64`, `PDPT[0..2] → PD[0..511] → PT[0..511]`),
  wired to Rust `share_and_copy Entry64.Insts.Arch_x86_corePagingEntry` and `cow_leaf Entry64.Insts.Arch_x86_corePagingEntry`.
* **`compatFormat`** — 64-bit Compat/Long 4-level paging (`Entry64`,
  `PML4[0] → PDPT[0..2] → PD[0..511] → PT[0..511]`),
  wired to Rust `share_and_copy Entry64.Insts.Arch_x86_corePagingEntry` and `cow_leaf Entry64.Insts.Arch_x86_corePagingEntry`.

## Generic Theorems (proved ONCE for ALL three paging modes)

1. **`tree_guest_cannot_access_kernel`**: For every process `p` and every
   `va ≥ 0xC000_0000`, `hwWalk st p va = none` and `interp st p va = none`.
2. **`tree_fork_refines`**: Running the real Rust `share_and_copy` on **only
   the root table** refines `absFork32` across all 4 GiB.
3. **`tree_split_root_child_preserves_interp`** & **`tree_split_inner_preserves_interp`**:
   Top-down COW splitting of ANY shared non-leaf table (PDPT, PD, or PT) via
   Rust `share_and_copy` into a fresh frame is a **silent refinement step**
   (`interp st' = interp st`) across all 4 GiB.
4. **`tree_write_refines`**: Running the real Rust `cow_leaf` on an exclusive
   leaf PT + storing `val` into `ram` refines `absWrite32` across all 4 GiB
   (both sole-owner promotion and shared COW copy).
-/

namespace X86.TreeRefinement

open Aeneas Aeneas.Std Aeneas.Std.Result
open arch_x86_core arch_x86_core.paging
open X86.Proofs

set_option allowUnsafeReducibility true in
attribute [local semireducible] Entry64.Insts.Arch_x86_corePagingEntry Entry32.Insts.Arch_x86_corePagingEntry

-- ============================================================================
-- 1. Pure Hardware-Free Abstract 4 GiB Specification (All `va : BitVec 32`)
-- ============================================================================

/-- The 4 KiB virtual page number of a 32-bit virtual address (`va >> 12`). -/
def vpageOf (va : BitVec 32) : BitVec 20 :=
  BitVec.extractLsb 31 12 va

/-- Pure mathematical specification of per-process 4 GiB virtual memory:
    process ID `p` and 32-bit virtual address `va` map to `Option V`. -/
abbrev AbstractSpace32 (V : Type) := Nat → BitVec 32 → Option V

/-- Abstract `fork`: `child` gets an exact copy of `parent`'s entire 4 GiB
    virtual address space; all other processes are unchanged. -/
def absFork32 {V : Type} (abs : AbstractSpace32 V) (parent child : Nat) :
    AbstractSpace32 V :=
  fun q va => if q = child then abs parent va else abs q va

/-- Abstract `write`: process `p` writes `val` to the 4 KiB virtual page
    containing `va`; all other pages and all other processes are unchanged. -/
def absWrite32 {V : Type} (abs : AbstractSpace32 V) (p : Nat) (va : BitVec 32) (val : V) :
    AbstractSpace32 V :=
  fun q va' => if q = p ∧ vpageOf va' = vpageOf va then some val else abs q va'

/-- Abstract `exit`: process `p`'s entire 4 GiB virtual address space becomes
    unmapped (`none`); all other processes `q ≠ p` are completely unchanged. -/
def absExit32 {V : Type} (abs : AbstractSpace32 V) (p : Nat) : AbstractSpace32 V :=
  fun q va => if q = p then none else abs q va

-- ============================================================================
-- 2. Concrete Physical Memory & RefCount Callbacks (Shared by ALL Formats)
-- ============================================================================

/-- Typeclass linking `Entry32`/`Entry64` to their Aeneas `arch_x86_core.paging.Entry` instance. -/
class HasEntry (E : Type _) where
  entryInst : arch_x86_core.paging.Entry E

instance : HasEntry Entry32 := ⟨Entry32.Insts.Arch_x86_corePagingEntry⟩
instance : HasEntry Entry64 := ⟨Entry64.Insts.Arch_x86_corePagingEntry⟩

/-- Physical state passed through Aeneas `PageSupplyOps` and `PagingOps`. -/
structure PhysState (V : Type) where
  ram      : BitVec 64 → V
  refCount : BitVec 64 → Nat
  nextFree : BitVec 64

/-- `FrameRefs` incrementing `refCount` on each shared frame (the counts are
    hardware-side state, so fork's retains act on the `PagingOps` state). -/
def refShareOps {E : Type _} [HasEntry E] : PagingOps (BitVec 64 → Nat) E :=
  { stubPagingOps HasEntry.entryInst with
    arch_abibackendpage_supplyFrameRefsInst := { stubFrameRefs with
      retain := fun rc phys => ok (true, fun f => rc f + (if f = phys.bv then 1 else 0)) } }

/-- The per-CPU supply as a fresh-frame cursor: `take_page` hands out the frame
    at the cursor (it already carries the supply's reference). -/
def physCowOps : arch_abi.backend.page_supply.PageSupplyOps (BitVec 64) :=
  { stubPageSupplyOps with
    take_page := fun nf input => ok (some ⟨nf⟩, nf + 1#64, input) }

/-- `PagingOps` counting cumulative releases per physical frame (never the last
    owner, so nothing is retired); `publish_kernel_root` is a no-op. -/
def relCountOps {E : Type _} [HasEntry E] : PagingOps (BitVec 64 → Nat) E :=
  { stubPagingOps HasEntry.entryInst with
    arch_abibackendpage_supplyFrameRefsInst := { stubFrameRefs with
      release_unless_unique := fun rel phys => ok (false, fun f => rel f + (if f = phys.bv then 1 else 0)) }
    publish_kernel_root := fun hw _ _ => ok hw }

/-- Teardown never takes or retires a page, so its supply is trivial. -/
def unitSupplyOps : arch_abi.backend.page_supply.PageSupplyOps Unit := stubPageSupplyOps

/-- Minimal `PagingOps` whose `publish_kernel_root` is a no-op. -/
def noopPagingOps {E : Type _} [HasEntry E] : PagingOps Unit E :=
  { stubPagingOps HasEntry.entryInst with
    publish_kernel_root := fun hw _ _ => ok hw }

/-- Hardware state tracking abstract `V`-valued physical RAM across `copy_phys_page_low`,
    plus the resident frame reference counts. -/
structure CowRamHw (V : Type) where
  ram        : BitVec 64 → V
  pendingSrc : Option (BitVec 64)
  refCount   : BitVec 64 → Nat

/-- `PagingOps` realizing `copy_phys_page_low` on abstract `V`-valued `ram`, with
    saturating `references` and a release that is never the last owner. -/
def cowRamPagingOps {E : Type _} [HasEntry E] (V : Type) : PagingOps (CowRamHw V) E :=
  { stubPagingOps HasEntry.entryInst with
    arch_abibackendpage_supplyFrameRefsInst := { stubFrameRefs with
      references := fun hw phys => ok ⟨BitVec.ofNat 32 (min (hw.refCount phys.bv) 4294967295)⟩
      release_unless_unique := fun hw phys =>
        ok (false, { hw with refCount := fun f => if f = phys.bv then hw.refCount f - 1 else hw.refCount f }) }
    publish_kernel_root := fun hw _ _ => ok hw
    temp_swap_in := fun hw frame =>
      let hw' :=
        match hw.pendingSrc with
        | none => { hw with pendingSrc := some frame.bv }
        | some src =>
          { hw with ram := fun f => if f = frame.bv then hw.ram src else hw.ram f
                    pendingSrc := none }
      ok ((0#u64, Array.repeat 4096#usize 0#u8), fun _ => hw') }

/-- Empty `PageInput` batch for `cow_leaf`. -/
def emptyPageInput : arch_abi.page_supply.PageInput :=
  { pages := Array.repeat 64#usize 0#u64, count := 0#usize }

/-- Generic owned-frame count over the first `n` entries of a slice. -/
def ownedCountSlice {Entry : Type} [Inhabited Entry]
    (owns : Entry → Bool) (frame : Entry → BitVec 64)
    (xs : List Entry) : Nat → BitVec 64 → Nat
  | 0, _ => 0
  | n + 1, f =>
    ownedCountSlice owns frame xs n f +
    (if n < xs.length then
      if owns xs[n]! && (frame xs[n]! == f) then 1 else 0
     else 0)

-- ============================================================================
-- 3. Parameterized Paging Format (`Entry32` / `Entry64`, 2 / 3 / 4 levels)
-- ============================================================================

/-- Abstract interface capturing an x86 multi-level paging format (Legacy 2-level,
    PAE 3-level, or Compat/Long 4-level) wired directly to Aeneas-translated
    Rust `share_and_copy`, `cow_leaf`, and `free_leaf_table`. -/
structure PagingFormat where
  Entry : Type
  instInhab : Inhabited Entry
  instEntry : HasEntry Entry
  owns : Entry → Bool
  owns_default : owns instInhab.default = false
  frame : Entry → BitVec 64
  /-- Maximum physical frame number accepted by `cow_leaf` (`2^20` for 32-bit, `2^40` for 64-bit). -/
  frameBound : BitVec 64
  /-- Number of levels below the root (`1` = Legacy, `2` = PAE, `3` = Compat/Long). -/
  depth : Nat
  /-- Number of entries in the root table (level 0). -/
  rootSize : Nat
  /-- Number of entries in every non-root table (levels `1 .. depth`). -/
  innerSize : Nat
  /-- Maximum entries per 4 KiB page (`1024` for `Entry32`, `512` for `Entry64`). -/
  maxTableSize : Nat
  rootSize_le : rootSize ≤ maxTableSize
  innerSize_le : innerSize ≤ maxTableSize
  /-- User-accessible slot bound at level `l` (slots `≥ userLimit l` are kernel-only). -/
  userLimit : Fin (depth + 1) → Nat
  userLimit_root_le : userLimit ⟨0, Nat.zero_lt_succ _⟩ ≤ rootSize
  userLimit_inner_le : ∀ (l : Fin (depth + 1)), l.val > 0 → userLimit l ≤ innerSize
  /-- Extract the page-table index at level `l` from `va : BitVec 32`. -/
  levelIdx : Fin (depth + 1) → BitVec 32 → Nat
  levelIdx_root_lt : ∀ va, levelIdx ⟨0, Nat.zero_lt_succ _⟩ va < rootSize
  levelIdx_inner_lt : ∀ (l : Fin (depth + 1)) (va : BitVec 32), l.val > 0 → levelIdx l va < innerSize
  /-- Exact 3 GiB / 1 GiB kernel boundary: all level indices are user-valid iff `va < 0xC000_0000`. -/
  userValid_iff : ∀ va : BitVec 32,
    (∀ l, levelIdx l va < userLimit l) ↔ va < 0xC000_0000#32
  /-- Exact 4 KiB virtual-page injectivity across all levels. -/
  vpage_iff : ∀ va va' : BitVec 32,
    vpageOf va' = vpageOf va ↔ ∀ l, levelIdx l va' = levelIdx l va
  /-- Real Aeneas-translated Rust `share_and_copy_from_phys_low_loop`. -/
  shareAndCopy : {S : Type} → PagingOps S Entry →
    Slice Entry → Slice Entry → S → Result (Slice Entry × Slice Entry × S)
  shareAndCopy_spec : ∀ (src dst : Slice Entry) (rc : BitVec 64 → Nat),
    src.length ≤ maxTableSize →
    src.length = dst.length →
    shareAndCopy refShareOps src dst rc ⦃ (src', dst', _rc') =>
      src'.length = src.length ∧
      dst'.length = dst.length ∧
      (∀ k, k < src.length →
        dst'.val[k]! = src'.val[k]! ∧
        owns src'.val[k]! = owns src.val[k]! ∧
        (owns src.val[k]! = true → frame src'.val[k]! = frame src.val[k]!)) ⦄
  /-- Real Aeneas-translated Rust `cow_leaf`. -/
  cowLeaf : {V : Type} → arch_abi.backend.page_supply.PageSupplyOps (BitVec 64) →
    Entry → PhysState V → Result (Entry × PhysState V)
  cowLeaf_spec : ∀ {V : Type} (slot : Entry) (phys0 : PhysState V),
    owns slot = true →
    phys0.nextFree < frameBound →
    cowLeaf physCowOps slot phys0 ⦃ (slot', phys1) =>
      owns slot' = true ∧
      (phys0.refCount (frame slot) = 1 →
        frame slot' = frame slot ∧ phys1.ram = phys0.ram) ∧
      (phys0.refCount (frame slot) ≠ 1 →
        frame slot' = phys0.nextFree ∧
        phys1.ram = (fun f => if f = phys0.nextFree then phys0.ram (frame slot) else phys0.ram f)) ⦄
  /-- Real Aeneas-translated Rust `free_leaf_table`. -/
  freeLeafTable : {S : Type} → PagingOps S Entry →
    Slice Entry → S → Result (Slice Entry × S)
  freeLeafTable_spec : ∀ (tbl : Slice Entry) (rel : BitVec 64 → Nat),
    freeLeafTable relCountOps tbl rel ⦃ (tbl', rel') =>
      tbl'.length = tbl.length ∧
      (∀ k, k < tbl.length → owns tbl'.val[k]! = false) ∧
      (∀ f, rel' f = rel f + @ownedCountSlice Entry instInhab owns frame tbl.val tbl.length f) ⦄

instance (fmt : PagingFormat) : Inhabited fmt.Entry := fmt.instInhab
instance (fmt : PagingFormat) : HasEntry fmt.Entry := fmt.instEntry

-- ============================================================================
-- 4. Generic Multi-Level Machine State & Recursive Hardware Page Walk
-- ============================================================================

/-- Complete multi-level page-table machine state for ANY `fmt : PagingFormat`. -/
structure MachineState (fmt : PagingFormat) (V : Type) where
  roots    : Nat → Slice fmt.Entry
  tables   : BitVec 64 → Slice fmt.Entry
  ram      : BitVec 64 → V
  refCount : BitVec 64 → Nat
  nextFree : BitVec 64

/-- Recursive hardware page walk starting from table `tbl` at level `k` (`0 ≤ k ≤ fmt.depth`). -/
def walkFrom {fmt : PagingFormat} (tables : BitVec 64 → Slice fmt.Entry)
    (va : BitVec 32) : (k : Nat) → (hk : k ≤ fmt.depth) → Slice fmt.Entry → Option (BitVec 64)
  | k, hk, tbl =>
    let l : Fin (fmt.depth + 1) := ⟨k, Nat.lt_succ_of_le hk⟩
    if fmt.levelIdx l va < fmt.userLimit l then
      let e := tbl.val[fmt.levelIdx l va]!
      if fmt.owns e then
        if hlt : k < fmt.depth then
          walkFrom tables va (k + 1) hlt (tables (fmt.frame e))
        else
          some (fmt.frame e)
      else none
    else none
termination_by k _ _ => fmt.depth - k

/-- Full hardware page walk from process `p`'s root table for ANY `va : BitVec 32`. -/
def hwWalk {fmt : PagingFormat} {V : Type} (st : MachineState fmt V)
    (p : Nat) (va : BitVec 32) : Option (BitVec 64) :=
  walkFrom st.tables va 0 (Nat.zero_le _) (st.roots p)

/-- Abstraction function mapping concrete multi-level state to `AbstractSpace32 V`. -/
def interp {fmt : PagingFormat} {V : Type} (st : MachineState fmt V) : AbstractSpace32 V :=
  fun p va => (hwWalk st p va).map st.ram

/-- Physical frame of the table reached at level `target` (`1 ≤ target ≤ fmt.depth`)
    along `(p, va)`, if every ancestor slot along the path is owned and user-valid. -/
def reachFrameFrom {fmt : PagingFormat} (tables : BitVec 64 → Slice fmt.Entry)
    (va : BitVec 32) (target : Nat) :
    (k : Nat) → (hk : k < target) → (ht : target ≤ fmt.depth) → Slice fmt.Entry → Option (BitVec 64)
  | k, hk, ht, tbl =>
    let l : Fin (fmt.depth + 1) := ⟨k, by omega⟩
    if fmt.levelIdx l va < fmt.userLimit l then
      let e := tbl.val[fmt.levelIdx l va]!
      if fmt.owns e then
        if hlt : k + 1 < target then
          reachFrameFrom tables va target (k + 1) hlt ht (tables (fmt.frame e))
        else
          some (fmt.frame e)
      else none
    else none
termination_by k _ _ _ => target - k

/-- Frame of the table at level `target` (`1 ≤ target ≤ fmt.depth`) reached by `(p, va)`. -/
def reachFrame {fmt : PagingFormat} {V : Type} (st : MachineState fmt V)
    (p : Nat) (va : BitVec 32) (target : Nat) (h0 : 0 < target) (ht : target ≤ fmt.depth) :
    Option (BitVec 64) :=
  reachFrameFrom st.tables va target 0 h0 ht (st.roots p)

/-- Predicate: frame `f` is reachable as an inner table at some level `1 ≤ l ≤ fmt.depth`. -/
def LiveTable {fmt : PagingFormat} {V : Type} (st : MachineState fmt V) (f : BitVec 64) : Prop :=
  ∃ (p : Nat) (va : BitVec 32) (target : Nat) (h0 : 0 < target) (ht : target ≤ fmt.depth),
    reachFrame st p va target h0 ht = some f

/-- Predicate: frame `f` is reachable as a leaf PT (level `fmt.depth`). -/
def LiveLeafPT {fmt : PagingFormat} {V : Type} (st : MachineState fmt V)
    (hdepth : 0 < fmt.depth) (f : BitVec 64) : Prop :=
  ∃ p va, reachFrame st p va fmt.depth hdepth (Nat.le_refl _) = some f

/-- Well-formedness invariant for ANY `PagingFormat`. -/
structure TreeWF {fmt : PagingFormat} {V : Type} (st : MachineState fmt V) : Prop where
  rootLen       : ∀ p, (st.roots p).length = fmt.rootSize
  tableLen      : ∀ f, (st.tables f).length = fmt.innerSize
  nextFreeBound : st.nextFree < fmt.frameBound
  /-- `st.nextFree` is strictly above every live table frame at every level. -/
  freshTable    : ∀ f, LiveTable st f → f < st.nextFree
  /-- `st.nextFree` is strictly above every live data frame across all 4 GiB. -/
  freshData     : ∀ p va d, hwWalk st p va = some d → d < st.nextFree
  /-- Any data frame mapped by two distinct `(leafPt, idx)` pairs has `refCount ≥ 2`. -/
  dataSharedGe2 : ∀ (hdepth : 0 < fmt.depth) pt1 i1 pt2 i2,
    LiveLeafPT st hdepth pt1 → LiveLeafPT st hdepth pt2 →
    i1 < fmt.innerSize → i2 < fmt.innerSize →
    (pt1 ≠ pt2 ∨ i1 ≠ i2) →
    fmt.owns (st.tables pt1).val[i1]! = true →
    fmt.owns (st.tables pt2).val[i2]! = true →
    fmt.frame (st.tables pt1).val[i1]! = fmt.frame (st.tables pt2).val[i2]! →
    st.refCount (fmt.frame (st.tables pt1).val[i1]!) ≥ 2

-- ============================================================================
-- 5. Generic Walk Lemmas (Work for ALL Depths & Entry Types)
-- ============================================================================

private theorem walkFrom_none_of_invalid {fmt : PagingFormat}
    (tables : BitVec 64 → Slice fmt.Entry) (va : BitVec 32)
    (k : Nat) (hk : k ≤ fmt.depth) (tbl : Slice fmt.Entry)
    (hbad : ∃ l : Fin (fmt.depth + 1), k ≤ l.val ∧ ¬(fmt.levelIdx l va < fmt.userLimit l)) :
    walkFrom tables va k hk tbl = none := by
  unfold walkFrom
  by_cases hcur : fmt.levelIdx ⟨k, Nat.lt_succ_of_le hk⟩ va < fmt.userLimit ⟨k, Nat.lt_succ_of_le hk⟩
  · simp only [hcur, ↓reduceIte]
    cases hown : fmt.owns tbl.val[fmt.levelIdx ⟨k, Nat.lt_succ_of_le hk⟩ va]!
    · simp
    · simp only [↓reduceIte]
      rcases hbad with ⟨l, hkl, hlbad⟩
      have hne : l.val ≠ k := by
        intro heq
        have hfin : l = ⟨k, Nat.lt_succ_of_le hk⟩ := Fin.ext heq
        rw [hfin] at hlbad; exact hlbad hcur
      have hlt : k < fmt.depth := by omega
      simp only [hlt, ↓reduceDIte]
      exact walkFrom_none_of_invalid tables va (k + 1) hlt _ ⟨l, by omega, hlbad⟩
  · simp [hcur]
termination_by fmt.depth - k

/-- If `tables'` agrees with `tables` on `owns` and `frame` for every frame reachable
    from `(k, tbl)` (and `tbl'` agrees with `tbl` at level `k`), then `walkFrom` agrees. -/
private theorem walkFrom_congr {fmt : PagingFormat}
    (tables tables' : BitVec 64 → Slice fmt.Entry) (va : BitVec 32)
    (k : Nat) (hk : k ≤ fmt.depth) (tbl tbl' : Slice fmt.Entry)
    (hCur :
      let e  := tbl.val[fmt.levelIdx ⟨k, Nat.lt_succ_of_le hk⟩ va]!
      let e' := tbl'.val[fmt.levelIdx ⟨k, Nat.lt_succ_of_le hk⟩ va]!
      fmt.owns e' = fmt.owns e ∧ (fmt.owns e = true → fmt.frame e' = fmt.frame e))
    (hInner : ∀ (t : Nat) (hkt : k < t) (ht : t ≤ fmt.depth) (f : BitVec 64),
      reachFrameFrom tables va t k hkt ht tbl = some f →
      let l : Fin (fmt.depth + 1) := ⟨t, Nat.lt_succ_of_le ht⟩
      let e  := (tables f).val[fmt.levelIdx l va]!
      let e' := (tables' f).val[fmt.levelIdx l va]!
      fmt.owns e' = fmt.owns e ∧ (fmt.owns e = true → fmt.frame e' = fmt.frame e)) :
    walkFrom tables' va k hk tbl' = walkFrom tables va k hk tbl := by
  unfold walkFrom
  by_cases hlim : fmt.levelIdx ⟨k, Nat.lt_succ_of_le hk⟩ va < fmt.userLimit ⟨k, Nat.lt_succ_of_le hk⟩
  · simp only [hlim, ↓reduceIte]
    rcases hCur with ⟨howns, hfr⟩
    rw [howns]
    cases ho : fmt.owns tbl.val[fmt.levelIdx ⟨k, Nat.lt_succ_of_le hk⟩ va]!
    · simp
    · simp only [↓reduceIte, hfr ho]
      by_cases hlt : k < fmt.depth
      · simp only [hlt, ↓reduceDIte]
        have hReachNext : reachFrameFrom tables va (k + 1) k (Nat.lt_succ_self k) hlt tbl =
            some (fmt.frame tbl.val[fmt.levelIdx ⟨k, Nat.lt_succ_of_le hk⟩ va]!) := by
          unfold reachFrameFrom
          simp only [hlim, ho, ↓reduceIte, Nat.lt_irrefl, ↓reduceDIte]
        have hCurNext := hInner (k + 1) (Nat.lt_succ_self k) hlt _ hReachNext
        apply walkFrom_congr tables tables' va (k + 1) hlt _ _ hCurNext
        intro t hkt ht f hrf
        apply hInner t (by omega) ht f
        unfold reachFrameFrom
        simp only [hlim, ho, ↓reduceIte, hkt, ↓reduceDIte]
        exact hrf
      · simp only [hlt, ↓reduceDIte]
  · simp only [hlim, ↓reduceIte]
termination_by fmt.depth - k

/-- Relating `walkFrom` to `reachFrameFrom` at the leaf level `fmt.depth`. -/
private theorem walkFrom_eq_reachLeaf {fmt : PagingFormat}
    (tables : BitVec 64 → Slice fmt.Entry) (va : BitVec 32)
    (k : Nat) (hk : k < fmt.depth) (tbl : Slice fmt.Entry) :
    walkFrom tables va k (Nat.le_of_lt hk) tbl =
      match reachFrameFrom tables va fmt.depth k hk (Nat.le_refl _) tbl with
      | none => none
      | some leafPt =>
        let lLeaf : Fin (fmt.depth + 1) := ⟨fmt.depth, Nat.lt_succ_self _⟩
        if fmt.levelIdx lLeaf va < fmt.userLimit lLeaf then
          let e := (tables leafPt).val[fmt.levelIdx lLeaf va]!
          if fmt.owns e then some (fmt.frame e) else none
        else none := by
  unfold walkFrom reachFrameFrom
  by_cases hlim : fmt.levelIdx ⟨k, Nat.lt_succ_of_le (Nat.le_of_lt hk)⟩ va <
      fmt.userLimit ⟨k, Nat.lt_succ_of_le (Nat.le_of_lt hk)⟩
  · simp only [hlim, ↓reduceIte]
    cases ho : fmt.owns tbl.val[fmt.levelIdx ⟨k, Nat.lt_succ_of_le (Nat.le_of_lt hk)⟩ va]!
    · simp
    · simp only [↓reduceIte, hk, ↓reduceDIte]
      by_cases hlt1 : k + 1 < fmt.depth
      · simp only [hlt1, ↓reduceDIte]
        exact walkFrom_eq_reachLeaf tables va (k + 1) hlt1 _
      · have heq : k + 1 = fmt.depth := by omega
        simp only [hlt1, ↓reduceDIte]
        unfold walkFrom
        have hnotlt : ¬(k + 1 < fmt.depth) := hlt1
        simp only [hnotlt, ↓reduceDIte]
        have hfin : (⟨k + 1, Nat.lt_succ_of_le hk⟩ : Fin (fmt.depth + 1)) = ⟨fmt.depth, Nat.lt_succ_self _⟩ :=
          Fin.ext heq
        simp only [hfin]
  · simp only [hlim, ↓reduceIte]
termination_by fmt.depth - k

/-- Stepping `reachFrameFrom` one level deeper when the slot at level `t` is valid and owned. -/
private theorem reachFrameFrom_step {fmt : PagingFormat}
    (tables : BitVec 64 → Slice fmt.Entry) (va : BitVec 32)
    (t : Nat) (ht : t < fmt.depth) (k : Nat) (hk : k < t) (tbl : Slice fmt.Entry)
    (f : BitVec 64)
    (hReach : reachFrameFrom tables va t k hk (Nat.le_of_lt ht) tbl = some f)
    (hLim : fmt.levelIdx ⟨t, Nat.lt_succ_of_le (Nat.le_of_lt ht)⟩ va <
            fmt.userLimit ⟨t, Nat.lt_succ_of_le (Nat.le_of_lt ht)⟩)
    (hOwns : fmt.owns (tables f).val[fmt.levelIdx ⟨t, Nat.lt_succ_of_le (Nat.le_of_lt ht)⟩ va]! = true) :
    reachFrameFrom tables va (t + 1) k (by omega) ht tbl =
      some (fmt.frame (tables f).val[fmt.levelIdx ⟨t, Nat.lt_succ_of_le (Nat.le_of_lt ht)⟩ va]!) := by
  unfold reachFrameFrom at hReach ⊢
  by_cases hcur : fmt.levelIdx ⟨k, by omega⟩ va < fmt.userLimit ⟨k, by omega⟩
  · simp only [hcur, ↓reduceIte] at hReach ⊢
    cases ho : fmt.owns tbl.val[fmt.levelIdx ⟨k, by omega⟩ va]!
    · simp only [ho, Bool.false_eq_true, ↓reduceIte, reduceCtorEq] at hReach
    · simp only [ho, ↓reduceIte] at hReach ⊢
      have hlt_next : k + 1 < t + 1 := by omega
      simp only [hlt_next, ↓reduceDIte]
      by_cases hlt1 : k + 1 < t
      · simp only [hlt1, ↓reduceDIte] at hReach
        exact reachFrameFrom_step tables va t ht (k + 1) hlt1 _ f hReach hLim hOwns
      · have hkt : k + 1 = t := by omega
        simp only [hlt1, ↓reduceDIte] at hReach
        have hf : fmt.frame tbl.val[fmt.levelIdx ⟨k, by omega⟩ va]! = f := Option.some.inj hReach
        rw [hf]
        unfold reachFrameFrom
        subst hkt
        simp only [hLim, hOwns, ↓reduceIte, Nat.lt_irrefl, ↓reduceDIte]
  · simp [hcur] at hReach
termination_by t - k

/-- If `tables'` agrees with `tables` on every frame reachable at levels `k + 1 .. target - 1`,
    then `reachFrameFrom` to `target` produces the exact same frame. -/
private theorem reachFrameFrom_congr {fmt : PagingFormat}
    (tables tables' : BitVec 64 → Slice fmt.Entry) (va : BitVec 32)
    (target : Nat) (ht : target ≤ fmt.depth)
    (k : Nat) (hk : k < target) (tbl : Slice fmt.Entry)
    (hSame : ∀ (t : Nat) (hkt : k < t) (htt : t < target) (f : BitVec 64),
      reachFrameFrom tables va t k hkt (by omega) tbl = some f →
      tables' f = tables f) :
    reachFrameFrom tables' va target k hk ht tbl =
    reachFrameFrom tables va target k hk ht tbl := by
  unfold reachFrameFrom
  by_cases hlim : fmt.levelIdx ⟨k, by omega⟩ va < fmt.userLimit ⟨k, by omega⟩
  · simp only [hlim, ↓reduceIte]
    cases ho : fmt.owns tbl.val[fmt.levelIdx ⟨k, by omega⟩ va]!
    · simp
    · simp only [↓reduceIte]
      by_cases hlt1 : k + 1 < target
      · simp only [hlt1, ↓reduceDIte]
        have hReachNext : reachFrameFrom tables va (k + 1) k (Nat.lt_succ_self k) (by omega) tbl =
            some (fmt.frame tbl.val[fmt.levelIdx ⟨k, by omega⟩ va]!) := by
          unfold reachFrameFrom; simp only [hlim, ho, ↓reduceIte, Nat.lt_irrefl, ↓reduceDIte]
        rw [hSame (k + 1) (Nat.lt_succ_self k) hlt1 _ hReachNext]
        apply reachFrameFrom_congr tables tables' va target ht (k + 1) hlt1 _
        intro t hkt htt f hrf
        apply hSame t (by omega) htt f
        unfold reachFrameFrom
        simp only [hlim, ho, ↓reduceIte, hkt, ↓reduceDIte]
        exact hrf
      · simp only [hlt1, ↓reduceDIte]
  · simp only [hlim, ↓reduceIte]
termination_by target - k

/-- If `va'` and `va` agree on all levels `k .. target - 1`, then `reachFrameFrom` agrees. -/
private theorem reachFrameFrom_eq_of_indices {fmt : PagingFormat}
    (tables : BitVec 64 → Slice fmt.Entry) (va va' : BitVec 32)
    (target : Nat) (ht : target ≤ fmt.depth)
    (k : Nat) (hk : k < target) (tbl : Slice fmt.Entry)
    (hIdx : ∀ (l : Fin (fmt.depth + 1)), k ≤ l.val → l.val < target →
      fmt.levelIdx l va' = fmt.levelIdx l va) :
    reachFrameFrom tables va' target k hk ht tbl =
    reachFrameFrom tables va target k hk ht tbl := by
  unfold reachFrameFrom
  dsimp only
  have hcur : fmt.levelIdx ⟨k, by omega⟩ va' = fmt.levelIdx ⟨k, by omega⟩ va :=
    hIdx ⟨k, by omega⟩ (Nat.le_refl k) hk
  rw [hcur]
  by_cases hlim : fmt.levelIdx ⟨k, by omega⟩ va < fmt.userLimit ⟨k, by omega⟩
  · simp only [hlim, ↓reduceIte]
    cases ho : fmt.owns tbl.val[fmt.levelIdx ⟨k, by omega⟩ va]!
    · simp
    · simp only [↓reduceIte]
      by_cases hlt1 : k + 1 < target
      · simp only [hlt1, ↓reduceDIte]
        exact reachFrameFrom_eq_of_indices tables va va' target ht (k + 1) hlt1 _
          (fun l hge hlt => hIdx l (by omega) hlt)
      · simp only [hlt1, ↓reduceDIte]
  · simp only [hlim, ↓reduceIte]
termination_by target - k

-- ============================================================================
-- 6. Theorem 1: Kernel Isolation Across All 4 GiB (ALL Formats)
-- ============================================================================

/-- **Theorem 1 (Kernel Isolation — ALL Paging Modes)**:
    For EVERY `fmt : PagingFormat`, EVERY process `p`, and EVERY kernel virtual
    address `va ≥ 0xC000_0000`, `hwWalk st p va = none` and `interp st p va = none`. -/
theorem tree_guest_cannot_access_kernel {fmt : PagingFormat} {V : Type}
    (st : MachineState fmt V) (p : Nat) (va : BitVec 32)
    (hKern : va ≥ 0xC000_0000#32) :
    hwWalk st p va = none ∧ interp st p va = none := by
  have hnotlt : ¬(va < 0xC000_0000#32) := by clear * - hKern; bv_decide
  have hnotall : ¬(∀ l, fmt.levelIdx l va < fmt.userLimit l) := by
    intro hall; exact hnotlt ((fmt.userValid_iff va).mp hall)
  have hex : ∃ l : Fin (fmt.depth + 1), 0 ≤ l.val ∧ ¬(fmt.levelIdx l va < fmt.userLimit l) := by
    by_contra hnone
    apply hnotall
    intro l
    by_contra hge
    exact hnone ⟨l, Nat.zero_le _, hge⟩
  have hw : hwWalk st p va = none := walkFrom_none_of_invalid st.tables va 0 (Nat.zero_le _) _ hex
  exact ⟨hw, by unfold interp; rw [hw]; rfl⟩

-- ============================================================================
-- 7. Theorem 2: Multi-Level `fork` Refines `absFork32` (ALL Formats)
-- ============================================================================

/-- **Theorem 2 (Multi-Level Fork — ALL Paging Modes)**:
    Running Rust `fmt.shareAndCopy` on ONLY the root table (`st.roots parent` →
    `st.roots child`) — without touching any lower-level table or data frame —
    **exactly refines `absFork32`** across ALL 4 GiB (`va : BitVec 32`)! -/
theorem tree_fork_refines {fmt : PagingFormat} {V : Type}
    (st : MachineState fmt V) (parent child : Nat)
    (hWf : TreeWF st) (hNe : parent ≠ child) :
    fmt.shareAndCopy refShareOps (st.roots parent) (st.roots child) st.refCount
      ⦃ (parentRoot', childRoot', rc') =>
        let st' : MachineState fmt V := {
          st with
          roots := fun q =>
            if q = parent then parentRoot'
            else if q = child then childRoot'
            else st.roots q
          refCount := rc'
        }
        interp st' = absFork32 (interp st) parent child ⦄ := by
  have hLen : (st.roots parent).length = (st.roots child).length := by
    rw [hWf.rootLen parent, hWf.rootLen child]
  have hLe : (st.roots parent).length ≤ fmt.maxTableSize := by
    rw [hWf.rootLen parent]; exact fmt.rootSize_le
  have hSpec := fmt.shareAndCopy_spec (st.roots parent) (st.roots child) st.refCount hLe hLen
  step as ⟨parentRoot', childRoot', rc', _, _, hslots⟩
  have hRootLen : (st.roots parent).length = fmt.rootSize := hWf.rootLen parent
  funext q va
  unfold interp absFork32 hwWalk
  have hidx_lt : fmt.levelIdx ⟨0, Nat.zero_lt_succ _⟩ va < (st.roots parent).length := by
    rw [hRootLen]; exact fmt.levelIdx_root_lt va
  rcases hslots _ hidx_lt with ⟨hdst, howns, hfr⟩
  by_cases hqc : q = child
  · subst hqc
    have hne_sym : ¬(q = parent) := Ne.symm hNe
    simp only [hne_sym, ↓reduceIte]
    congr 1
    apply walkFrom_congr st.tables st.tables va 0 (Nat.zero_le _) (st.roots parent) childRoot'
    · rw [hdst]; exact ⟨howns, hfr⟩
    · intro _ _ _ _ _; exact ⟨rfl, fun _ => rfl⟩
  · by_cases hqp : q = parent
    · subst hqp
      simp only [hqc, ↓reduceIte]
      congr 1
      apply walkFrom_congr st.tables st.tables va 0 (Nat.zero_le _) (st.roots q) parentRoot'
      · exact ⟨howns, hfr⟩
      · intro _ _ _ _ _; exact ⟨rfl, fun _ => rfl⟩
    · simp only [hqp, hqc, ↓reduceIte]

-- ============================================================================
-- 8. Theorem 3: Top-Down Table COW Split Is a Silent Step (ALL Formats & Levels)
-- ============================================================================

/-- **Theorem 3a (Top-Down Root-Child Split — ALL Paging Modes)**:
    Splitting a shared level-1 table `oldTbl` (pointed to by `(st.roots p)[i0]`)
    into fresh `newTbl = st.nextFree` via Rust `fmt.shareAndCopy` leaves
    `interp st' = interp st` across ALL 4 GiB!
    - In Legacy: splits a shared PT (from root PD).
    - In PAE: splits a shared PD (from root PDPT).
    - In Compat/Long: splits a shared PDPT (from root PML4). -/
theorem tree_split_root_child_preserves_interp {fmt : PagingFormat} {V : Type}
    (st : MachineState fmt V) (p i0 : Nat) (newSlot : fmt.Entry)
    (hWf : TreeWF st) (hdepth : 0 < fmt.depth)
    (hi0 : i0 < fmt.userLimit ⟨0, Nat.zero_lt_succ _⟩)
    (hOwned : fmt.owns (st.roots p).val[i0]! = true)
    (hNewOwns : fmt.owns newSlot = true)
    (hNewFrame : fmt.frame newSlot = st.nextFree) :
    let oldTbl := fmt.frame (st.roots p).val[i0]!
    let newTbl := st.nextFree
    fmt.shareAndCopy refShareOps (st.tables oldTbl) (st.tables newTbl) st.refCount
      ⦃ (oldTbl', newTbl', rc') =>
        let st' : MachineState fmt V := {
          st with
          roots := fun q => if q = p then (st.roots p).setAtNat i0 newSlot else st.roots q
          tables := fun f => if f = oldTbl then oldTbl' else if f = newTbl then newTbl' else st.tables f
          refCount := rc'
          nextFree := st.nextFree + 1#64
        }
        interp st' = interp st ⦄ := by
  intro oldTbl newTbl
  have hLen : (st.tables oldTbl).length = (st.tables newTbl).length := by
    rw [hWf.tableLen oldTbl, hWf.tableLen newTbl]
  have hLe : (st.tables oldTbl).length ≤ fmt.maxTableSize := by
    rw [hWf.tableLen oldTbl]; exact fmt.innerSize_le
  have hSpec := fmt.shareAndCopy_spec (st.tables oldTbl) (st.tables newTbl) st.refCount hLe hLen
  step as ⟨oldTbl', newTbl', rc', _, _, hslots⟩
  have hOldLen : (st.tables oldTbl).length = fmt.innerSize := hWf.tableLen oldTbl
  have hi0_len : i0 < (st.roots p).val.length := by
    have h1 := hWf.rootLen p
    have h2 := fmt.userLimit_root_le
    change i0 < (st.roots p).length; omega
  have hOldEq : ∀ k, k < fmt.innerSize →
      fmt.owns oldTbl'.val[k]! = fmt.owns (st.tables oldTbl).val[k]! ∧
      (fmt.owns (st.tables oldTbl).val[k]! = true →
        fmt.frame oldTbl'.val[k]! = fmt.frame (st.tables oldTbl).val[k]!) := by
    intro k hk
    rcases hslots k (by rw [hOldLen]; exact hk) with ⟨_, ho, hfr⟩
    exact ⟨ho, hfr⟩
  have hNewEq : ∀ k, k < fmt.innerSize →
      fmt.owns newTbl'.val[k]! = fmt.owns (st.tables oldTbl).val[k]! ∧
      (fmt.owns (st.tables oldTbl).val[k]! = true →
        fmt.frame newTbl'.val[k]! = fmt.frame (st.tables oldTbl).val[k]!) := by
    intro k hk
    rcases hslots k (by rw [hOldLen]; exact hk) with ⟨hdst, ho, hfr⟩
    rw [hdst]; exact ⟨ho, hfr⟩
  let tables' : BitVec 64 → Slice fmt.Entry :=
    fun f => if f = oldTbl then oldTbl' else if f = newTbl then newTbl' else st.tables f
  have hInnerLive : ∀ (q : Nat) (va : BitVec 32) (t : Nat) (h0 : 0 < t) (ht : t ≤ fmt.depth)
      (f : BitVec 64), reachFrame st q va t h0 ht = some f →
      let l : Fin (fmt.depth + 1) := ⟨t, Nat.lt_succ_of_le ht⟩
      let e  := (st.tables f).val[fmt.levelIdx l va]!
      let e' := (tables' f).val[fmt.levelIdx l va]!
      fmt.owns e' = fmt.owns e ∧ (fmt.owns e = true → fmt.frame e' = fmt.frame e) := by
    intro q va t h0 ht f hrf
    have hne_new : f ≠ newTbl := by
      have hlt := hWf.freshTable f ⟨q, va, t, h0, ht, hrf⟩
      intro heq; rw [heq] at hlt; exact BitVec.lt_irrefl _ hlt
    dsimp only [tables']
    by_cases hfeq : f = oldTbl
    · subst hfeq; simp only [↓reduceIte]
      exact hOldEq _ (fmt.levelIdx_inner_lt ⟨t, Nat.lt_succ_of_le ht⟩ va h0)
    · simp [hfeq, hne_new]
  funext q va
  unfold interp hwWalk
  congr 1
  by_cases hTarget : q = p ∧ fmt.levelIdx ⟨0, Nat.zero_lt_succ _⟩ va = i0
  · rcases hTarget with ⟨rfl, hi0_eq⟩
    have hset_val : ((st.roots q).setAtNat i0 newSlot).val = (st.roots q).val.set i0 newSlot := by
      simp [Slice.setAtNat]
    have hReachOld : reachFrame st q va 1 Nat.zero_lt_one hdepth = some oldTbl := by
      unfold reachFrame reachFrameFrom
      simp only [hi0_eq, hi0, hOwned, ↓reduceIte, Nat.lt_irrefl, ↓reduceDIte, oldTbl]
    have hOldNeNew : oldTbl ≠ newTbl := by
      have hlt := hWf.freshTable oldTbl ⟨q, va, 1, Nat.zero_lt_one, hdepth, hReachOld⟩
      intro heq; rw [heq] at hlt; exact BitVec.lt_irrefl _ hlt
    have hne_sym : ¬(st.nextFree = oldTbl) := Ne.symm hOldNeNew
    unfold walkFrom
    simp only [hi0_eq, hi0, ↓reduceIte]
    rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi0_len, Option.getD_some]
    simp only [hNewOwns, hOwned, ↓reduceIte, hdepth, ↓reduceDIte, hNewFrame]
    have hTblNew : tables' st.nextFree = newTbl' := by
      dsimp only [tables', newTbl]; simp [hne_sym]
    change walkFrom tables' va 1 hdepth (tables' st.nextFree) =
           walkFrom st.tables va 1 hdepth (st.tables oldTbl)
    rw [hTblNew]
    apply walkFrom_congr st.tables tables' va 1 hdepth (st.tables oldTbl) newTbl'
    · exact hNewEq _ (fmt.levelIdx_inner_lt ⟨1, Nat.lt_succ_of_le hdepth⟩ va Nat.zero_lt_one)
    · intro t h1t ht f hrf
      apply hInnerLive q va t (by omega) ht f
      unfold reachFrame reachFrameFrom
      simp only [hi0_eq, hi0, hOwned, ↓reduceIte, h1t, ↓reduceDIte]
      exact hrf
  · have hRootEq : (if q = p then (st.roots p).setAtNat i0 newSlot else st.roots q).val[
        fmt.levelIdx ⟨0, Nat.zero_lt_succ _⟩ va]! =
        (st.roots q).val[fmt.levelIdx ⟨0, Nat.zero_lt_succ _⟩ va]! := by
      by_cases hqp : q = p
      · subst hqp
        have hne_i0 : fmt.levelIdx ⟨0, Nat.zero_lt_succ _⟩ va ≠ i0 := fun h => hTarget ⟨rfl, h⟩
        have hset_val : ((st.roots q).setAtNat i0 newSlot).val = (st.roots q).val.set i0 newSlot := by
          simp [Slice.setAtNat]
        simp only [↓reduceIte]
        rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne_i0),
            ← List.getElem!_eq_getElem?_getD]
      · simp [hqp]
    apply walkFrom_congr st.tables tables' va 0 (Nat.zero_le _) (st.roots q)
      (if q = p then (st.roots p).setAtNat i0 newSlot else st.roots q)
    · rw [hRootEq]; exact ⟨rfl, fun _ => rfl⟩
    · intro t h0t ht f hrf
      exact hInnerLive q va t h0t ht f hrf

/-- Helper for `tree_split_inner_preserves_interp`: splitting a child table `oldTbl`
    pointed to by an inner non-leaf table `parentTbl[parentIdx]` preserves `walkFrom`
    from any reachable frame `f` at any level `k ≥ 1`. -/
private theorem walkFrom_split_inner_aux {fmt : PagingFormat} {V : Type}
    (st : MachineState fmt V) (hWf : TreeWF st) (hdepth : 0 < fmt.depth)
    (parentTbl oldTbl newTbl : BitVec 64) (parentIdx : Nat) (newSlot : fmt.Entry)
    (oldTbl' newTbl' : Slice fmt.Entry)
    (hNewFresh : newTbl = st.nextFree)
    (hParentIdxLt : parentIdx < fmt.innerSize)
    (hParentOwns : fmt.owns (st.tables parentTbl).val[parentIdx]! = true)
    (hParentOld : fmt.frame (st.tables parentTbl).val[parentIdx]! = oldTbl)
    (hNewSlotOwns : fmt.owns newSlot = true)
    (hNewSlotFrame : fmt.frame newSlot = newTbl)
    (hParentNotLeaf : ¬LiveLeafPT st hdepth parentTbl)
    (hParentNeOld : parentTbl ≠ oldTbl)
    (hParentNeNew : parentTbl ≠ newTbl)
    (hOldEq : ∀ j, j < fmt.innerSize →
      fmt.owns oldTbl'.val[j]! = fmt.owns (st.tables oldTbl).val[j]! ∧
      (fmt.owns (st.tables oldTbl).val[j]! = true →
        fmt.frame oldTbl'.val[j]! = fmt.frame (st.tables oldTbl).val[j]!))
    (hNewEq : ∀ j, j < fmt.innerSize →
      fmt.owns newTbl'.val[j]! = fmt.owns (st.tables oldTbl).val[j]! ∧
      (fmt.owns (st.tables oldTbl).val[j]! = true →
        fmt.frame newTbl'.val[j]! = fmt.frame (st.tables oldTbl).val[j]!))
    (q : Nat) (va : BitVec 32) (k : Nat) (hk : 0 < k) (hkle : k ≤ fmt.depth)
    (f : BitVec 64) (hReach : reachFrame st q va k hk hkle = some f)
    (tbl' : Slice fmt.Entry)
    (hTbl' : tbl' = (if f = parentTbl then (st.tables parentTbl).setAtNat parentIdx newSlot
                     else if f = oldTbl then oldTbl'
                     else if f = newTbl then newTbl'
                     else st.tables f) ∨
             (f = oldTbl ∧ tbl' = newTbl')) :
    let tables' : BitVec 64 → Slice fmt.Entry := fun g =>
      if g = parentTbl then (st.tables parentTbl).setAtNat parentIdx newSlot
      else if g = oldTbl then oldTbl'
      else if g = newTbl then newTbl'
      else st.tables g
    walkFrom tables' va k hkle tbl' = walkFrom st.tables va k hkle (st.tables f) := by
  intro tables'
  have hf_ne_new : f ≠ newTbl := by
    have hlt := hWf.freshTable f ⟨q, va, k, hk, hkle, hReach⟩
    intro heq; rw [heq, hNewFresh] at hlt; exact BitVec.lt_irrefl _ hlt
  have hParentLen : parentIdx < (st.tables parentTbl).val.length := by
    have := hWf.tableLen parentTbl; change parentIdx < (st.tables parentTbl).length; omega
  have hidx_lt : fmt.levelIdx ⟨k, Nat.lt_succ_of_le hkle⟩ va < fmt.innerSize :=
    fmt.levelIdx_inner_lt ⟨k, Nat.lt_succ_of_le hkle⟩ va hk
  unfold walkFrom
  by_cases hlim : fmt.levelIdx ⟨k, Nat.lt_succ_of_le hkle⟩ va < fmt.userLimit ⟨k, Nat.lt_succ_of_le hkle⟩
  · simp only [hlim, ↓reduceIte]
    rcases hTbl' with rfl | ⟨rfl, rfl⟩
    · by_cases hfp : f = parentTbl
      · subst hfp
        simp only [↓reduceIte]
        have hset_val : ((st.tables f).setAtNat parentIdx newSlot).val =
            (st.tables f).val.set parentIdx newSlot := by simp [Slice.setAtNat]
        by_cases his : fmt.levelIdx ⟨k, Nat.lt_succ_of_le hkle⟩ va = parentIdx
        · rw [his, hset_val, List.getElem!_eq_getElem?_getD,
              List.getElem?_set_self hParentLen, Option.getD_some]
          simp only [hNewSlotOwns, hParentOwns, ↓reduceIte, hNewSlotFrame, hParentOld]
          have hlt : k < fmt.depth := by
            by_contra hge
            have hkd : k = fmt.depth := by omega
            subst hkd
            exact hParentNotLeaf ⟨q, va, hReach⟩
          simp only [hlt, ↓reduceDIte]
          have hReachOld : reachFrame st q va (k + 1) (by omega) hlt = some oldTbl := by
            have hstep := reachFrameFrom_step st.tables va k hlt 0 hk (st.roots q) f hReach hlim
              (by rw [his]; exact hParentOwns)
            rw [his, hParentOld] at hstep
            exact hstep
          have hOldNeNew : oldTbl ≠ newTbl := by
            have hlt' := hWf.freshTable oldTbl ⟨q, va, k + 1, by omega, hlt, hReachOld⟩
            intro heq; rw [heq, hNewFresh] at hlt'; exact BitVec.lt_irrefl _ hlt'
          have hTblNew : tables' newTbl = newTbl' := by
            dsimp only [tables']
            simp [Ne.symm hParentNeNew, Ne.symm hOldNeNew]
          rw [hTblNew]
          exact walkFrom_split_inner_aux st hWf hdepth f oldTbl newTbl parentIdx newSlot
            oldTbl' newTbl' hNewFresh hParentIdxLt hParentOwns hParentOld hNewSlotOwns hNewSlotFrame
            hParentNotLeaf hParentNeOld hParentNeNew hOldEq hNewEq q va (k + 1) (by omega) hlt
            oldTbl hReachOld newTbl' (Or.inr ⟨rfl, rfl⟩)
        · rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm his),
              ← List.getElem!_eq_getElem?_getD]
          cases ho : fmt.owns (st.tables f).val[fmt.levelIdx ⟨k, Nat.lt_succ_of_le hkle⟩ va]!
          · simp
          · simp only [↓reduceIte]
            by_cases hlt : k < fmt.depth
            · simp only [hlt, ↓reduceDIte]
              have hReachNext := reachFrameFrom_step st.tables va k hlt 0 hk (st.roots q) f hReach hlim ho
              exact walkFrom_split_inner_aux st hWf hdepth f oldTbl newTbl parentIdx newSlot
                oldTbl' newTbl' hNewFresh hParentIdxLt hParentOwns hParentOld hNewSlotOwns hNewSlotFrame
                hParentNotLeaf hParentNeOld hParentNeNew hOldEq hNewEq q va (k + 1) (by omega) hlt
                _ hReachNext _ (Or.inl rfl)
            · simp only [hlt, ↓reduceDIte]
      · simp only [hfp, ↓reduceIte]
        have hCurEq :
            let e' := (if f = oldTbl then oldTbl' else if f = newTbl then newTbl' else st.tables f).val[
                        fmt.levelIdx ⟨k, Nat.lt_succ_of_le hkle⟩ va]!
            let e  := (st.tables f).val[fmt.levelIdx ⟨k, Nat.lt_succ_of_le hkle⟩ va]!
            fmt.owns e' = fmt.owns e ∧ (fmt.owns e = true → fmt.frame e' = fmt.frame e) := by
          dsimp only
          by_cases hfo : f = oldTbl
          · subst hfo; simp only [↓reduceIte]; exact hOldEq _ hidx_lt
          · simp [hfo, hf_ne_new]
        rcases hCurEq with ⟨hco, hcfr⟩
        rw [hco]
        cases ho : fmt.owns (st.tables f).val[fmt.levelIdx ⟨k, Nat.lt_succ_of_le hkle⟩ va]!
        · simp
        · simp only [↓reduceIte, hcfr ho]
          by_cases hlt : k < fmt.depth
          · simp only [hlt, ↓reduceDIte]
            have hReachNext := reachFrameFrom_step st.tables va k hlt 0 hk (st.roots q) f hReach hlim ho
            exact walkFrom_split_inner_aux st hWf hdepth parentTbl oldTbl newTbl parentIdx newSlot
              oldTbl' newTbl' hNewFresh hParentIdxLt hParentOwns hParentOld hNewSlotOwns hNewSlotFrame
              hParentNotLeaf hParentNeOld hParentNeNew hOldEq hNewEq q va (k + 1) (by omega) hlt
              _ hReachNext _ (Or.inl rfl)
          · simp only [hlt, ↓reduceDIte]
    · rcases hNewEq _ hidx_lt with ⟨hco, hcfr⟩
      rw [hco]
      cases ho : fmt.owns (st.tables f).val[fmt.levelIdx ⟨k, Nat.lt_succ_of_le hkle⟩ va]!
      · simp
      · simp only [↓reduceIte, hcfr ho]
        by_cases hlt : k < fmt.depth
        · simp only [hlt, ↓reduceDIte]
          have hReachNext := reachFrameFrom_step st.tables va k hlt 0 hk (st.roots q) f hReach hlim ho
          exact walkFrom_split_inner_aux st hWf hdepth parentTbl f newTbl parentIdx newSlot
            oldTbl' tbl' hNewFresh hParentIdxLt hParentOwns hParentOld hNewSlotOwns hNewSlotFrame
            hParentNotLeaf hParentNeOld hParentNeNew hOldEq hNewEq q va (k + 1) (by omega) hlt
            _ hReachNext _ (Or.inl rfl)
        · simp only [hlt, ↓reduceDIte]
  · simp only [hlim, ↓reduceIte]
termination_by fmt.depth - k

/-- **Theorem 3b (Top-Down Inner-Table Split — ALL Paging Modes & Levels)**:
    Splitting ANY shared inner table `oldTbl` (pointed to by a non-leaf table
    `parentTbl[parentIdx]`, e.g., a PT inside a PD in PAE/Compat, or a PD inside
    a PDPT in Compat) into fresh `newTbl = st.nextFree` via Rust `fmt.shareAndCopy`
    leaves `interp st' = interp st` across ALL 4 GiB! -/
theorem tree_split_inner_preserves_interp {fmt : PagingFormat} {V : Type}
    (st : MachineState fmt V) (parentTbl : BitVec 64) (parentIdx : Nat) (newSlot : fmt.Entry)
    (hWf : TreeWF st) (hdepth : 0 < fmt.depth)
    (hParentIdxLt : parentIdx < fmt.innerSize)
    (hParentOwns : fmt.owns (st.tables parentTbl).val[parentIdx]! = true)
    (hNewOwns : fmt.owns newSlot = true)
    (hNewFrame : fmt.frame newSlot = st.nextFree)
    (hParentNotLeaf : ¬LiveLeafPT st hdepth parentTbl)
    (hParentNeOld : parentTbl ≠ fmt.frame (st.tables parentTbl).val[parentIdx]!)
    (hParentNeNew : parentTbl ≠ st.nextFree) :
    let oldTbl := fmt.frame (st.tables parentTbl).val[parentIdx]!
    let newTbl := st.nextFree
    fmt.shareAndCopy refShareOps (st.tables oldTbl) (st.tables newTbl) st.refCount
      ⦃ (oldTbl', newTbl', rc') =>
        let st' : MachineState fmt V := {
          st with
          tables := fun g =>
            if g = parentTbl then (st.tables parentTbl).setAtNat parentIdx newSlot
            else if g = oldTbl then oldTbl'
            else if g = newTbl then newTbl'
            else st.tables g
          refCount := rc'
          nextFree := st.nextFree + 1#64
        }
        interp st' = interp st ⦄ := by
  intro oldTbl newTbl
  have hLen : (st.tables oldTbl).length = (st.tables newTbl).length := by
    rw [hWf.tableLen oldTbl, hWf.tableLen newTbl]
  have hLe : (st.tables oldTbl).length ≤ fmt.maxTableSize := by
    rw [hWf.tableLen oldTbl]; exact fmt.innerSize_le
  have hSpec := fmt.shareAndCopy_spec (st.tables oldTbl) (st.tables newTbl) st.refCount hLe hLen
  step as ⟨oldTbl', newTbl', rc', _, _, hslots⟩
  have hOldLen : (st.tables oldTbl).length = fmt.innerSize := hWf.tableLen oldTbl
  have hOldEq : ∀ k, k < fmt.innerSize →
      fmt.owns oldTbl'.val[k]! = fmt.owns (st.tables oldTbl).val[k]! ∧
      (fmt.owns (st.tables oldTbl).val[k]! = true →
        fmt.frame oldTbl'.val[k]! = fmt.frame (st.tables oldTbl).val[k]!) := by
    intro k hk
    rcases hslots k (by rw [hOldLen]; exact hk) with ⟨_, ho, hfr⟩
    exact ⟨ho, hfr⟩
  have hNewEq : ∀ k, k < fmt.innerSize →
      fmt.owns newTbl'.val[k]! = fmt.owns (st.tables oldTbl).val[k]! ∧
      (fmt.owns (st.tables oldTbl).val[k]! = true →
        fmt.frame newTbl'.val[k]! = fmt.frame (st.tables oldTbl).val[k]!) := by
    intro k hk
    rcases hslots k (by rw [hOldLen]; exact hk) with ⟨hdst, ho, hfr⟩
    rw [hdst]; exact ⟨ho, hfr⟩
  funext q va
  unfold interp hwWalk
  congr 1
  unfold walkFrom
  by_cases hlim : fmt.levelIdx ⟨0, Nat.zero_lt_succ _⟩ va < fmt.userLimit ⟨0, Nat.zero_lt_succ _⟩
  · simp only [hlim, ↓reduceIte]
    cases ho : fmt.owns (st.roots q).val[fmt.levelIdx ⟨0, Nat.zero_lt_succ _⟩ va]!
    · simp
    · simp only [↓reduceIte, hdepth, ↓reduceDIte]
      have hReach1 : reachFrame st q va 1 Nat.zero_lt_one hdepth =
          some (fmt.frame (st.roots q).val[fmt.levelIdx ⟨0, Nat.zero_lt_succ _⟩ va]!) := by
        unfold reachFrame reachFrameFrom; simp only [hlim, ho, ↓reduceIte, Nat.lt_irrefl, ↓reduceDIte]
      exact walkFrom_split_inner_aux st hWf hdepth parentTbl oldTbl newTbl parentIdx newSlot
        oldTbl' newTbl' rfl hParentIdxLt hParentOwns rfl hNewOwns hNewFrame
        hParentNotLeaf hParentNeOld hParentNeNew hOldEq hNewEq q va 1 Nat.zero_lt_one hdepth
        _ hReach1 _ (Or.inl rfl)
  · simp only [hlim, ↓reduceIte]

-- ============================================================================
-- 9. Theorem 4: Multi-Level Write (`cow_leaf` + Store) Refines `absWrite32`
-- ============================================================================

/-- **Theorem 4 (Multi-Level Write — ALL Paging Modes)**:
    Once top-down splits have made `p`'s leaf PT frame `leafPt` along `va`
    exclusive (no other `(q, va')` reaches `leafPt` unless `q = p` and all
    non-leaf indices match) and distinct from all non-leaf tables, running
    Rust `fmt.cowLeaf` + storing `val` into `ram` **exactly refines `absWrite32`**
    across ALL 4 GiB (`va' : BitVec 32`)! -/
theorem tree_write_refines {fmt : PagingFormat} {V : Type}
    (st : MachineState fmt V) (p : Nat) (va : BitVec 32) (val : V)
    (leafPt : BitVec 64)
    (hWf : TreeWF st) (hdepth : 0 < fmt.depth)
    (hUserVa : va < 0xC000_0000#32)
    (hReachLeaf : reachFrame st p va fmt.depth hdepth (Nat.le_refl _) = some leafPt)
    (hLeafOwned : fmt.owns (st.tables leafPt).val[fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va]! = true)
    -- `leafPt` is exclusively owned by `(p, va)`'s prefix of non-leaf indices.
    (hLeafExclusive : ∀ (q : Nat) (va' : BitVec 32),
      reachFrame st q va' fmt.depth hdepth (Nat.le_refl _) = some leafPt →
      q = p ∧ ∀ (l : Fin (fmt.depth + 1)), l.val < fmt.depth →
        fmt.levelIdx l va' = fmt.levelIdx l va)
    -- `leafPt` does not alias any non-leaf table frame (level separation).
    (hLeafNotInner : ∀ (q : Nat) (va' : BitVec 32) (t : Nat) (h0 : 0 < t) (ht : t < fmt.depth),
      reachFrame st q va' t h0 (Nat.le_of_lt ht) = some leafPt → False) :
    let leafIdx := fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va
    let leafSlot := (st.tables leafPt).val[leafIdx]!
    let phys0 : PhysState V := { ram := st.ram, refCount := st.refCount, nextFree := st.nextFree }
    fmt.cowLeaf physCowOps leafSlot phys0
      ⦃ (slot', phys1) =>
        let pt' := (st.tables leafPt).setAtNat leafIdx slot'
        let st' : MachineState fmt V := {
          st with
          tables := fun f => if f = leafPt then pt' else st.tables f
          ram := fun f => if f = fmt.frame slot' then val else phys1.ram f
          refCount := phys1.refCount
          nextFree := phys1.nextFree
        }
        interp st' = absWrite32 (interp st) p va val ⦄ := by
  intro leafIdx leafSlot phys0
  have hAllValid : ∀ l, fmt.levelIdx l va < fmt.userLimit l := (fmt.userValid_iff va).mpr hUserVa
  have hLeafIdxLt : leafIdx < fmt.innerSize :=
    fmt.levelIdx_inner_lt ⟨fmt.depth, Nat.lt_succ_self _⟩ va hdepth
  have hLeafIdxLen : leafIdx < (st.tables leafPt).val.length := by
    have := hWf.tableLen leafPt; change leafIdx < (st.tables leafPt).length; omega
  have hLiveLeaf : LiveLeafPT st hdepth leafPt := ⟨p, va, hReachLeaf⟩
  have hSpec := fmt.cowLeaf_spec leafSlot phys0 hLeafOwned hWf.nextFreeBound
  step as ⟨slot', phys1, hslot'_owns, hcase1, hcase2⟩
  let pt' := (st.tables leafPt).setAtNat leafIdx slot'
  let tables' : BitVec 64 → Slice fmt.Entry := fun f => if f = leafPt then pt' else st.tables f
  have hset_val : pt'.val = (st.tables leafPt).val.set leafIdx slot' := by simp [pt', Slice.setAtNat]
  -- For EVERY `(q, va')`, `reachFrame` to `fmt.depth` is unchanged because `leafPt` is never an inner table!
  have hReachUnchanged : ∀ q va',
      reachFrameFrom tables' va' fmt.depth 0 hdepth (Nat.le_refl _) (st.roots q) =
      reachFrameFrom st.tables va' fmt.depth 0 hdepth (Nat.le_refl _) (st.roots q) := by
    intro q va'
    apply reachFrameFrom_congr st.tables tables' va' fmt.depth (Nat.le_refl _) 0 hdepth (st.roots q)
    intro t h0t htt f hrf
    dsimp only [tables']
    have hne : f ≠ leafPt := fun heq => hLeafNotInner q va' t h0t htt (by rw [← heq]; exact hrf)
    simp [hne]
  funext q va'
  unfold interp absWrite32 hwWalk
  dsimp only
  have hWalk' := walkFrom_eq_reachLeaf tables' va' 0 hdepth (st.roots q)
  have hWalk  := walkFrom_eq_reachLeaf st.tables va' 0 hdepth (st.roots q)
  rw [hWalk', hWalk, hReachUnchanged q va']
  by_cases hHit : q = p ∧ vpageOf va' = vpageOf va
  · rcases hHit with ⟨rfl, hvp⟩
    have hAllIdx : ∀ l, fmt.levelIdx l va' = fmt.levelIdx l va := (fmt.vpage_iff va va').mp hvp
    have hReachSame : reachFrameFrom st.tables va' fmt.depth 0 hdepth (Nat.le_refl _) (st.roots q) = some leafPt := by
      rw [reachFrameFrom_eq_of_indices st.tables va va' fmt.depth (Nat.le_refl _) 0 hdepth (st.roots q)
            (fun l _ _ => hAllIdx l)]
      exact hReachLeaf
    simp only [hvp, and_self, ↓reduceIte, hReachSame]
    have hLeafLim : fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va' <
                    fmt.userLimit ⟨fmt.depth, Nat.lt_succ_self _⟩ := by
      rw [hAllIdx]; exact hAllValid ⟨fmt.depth, Nat.lt_succ_self _⟩
    have hLeafEq : fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va' = leafIdx := hAllIdx _
    simp only [hLeafLim, ↓reduceIte]
    rw [hLeafEq]
    dsimp only [tables']
    simp only [↓reduceIte]
    rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hLeafIdxLen, Option.getD_some]
    simp [hslot'_owns]
  · simp only [hHit, ↓reduceIte]
    cases hrf : reachFrameFrom st.tables va' fmt.depth 0 hdepth (Nat.le_refl _) (st.roots q)
    · rfl
    · rename_i pt_q
      have hLivePtQ : LiveLeafPT st hdepth pt_q := ⟨q, va', hrf⟩
      have hIdxQ_lt : fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va' < fmt.innerSize :=
        fmt.levelIdx_inner_lt ⟨fmt.depth, Nat.lt_succ_self _⟩ va' hdepth
      by_cases hLimQ : fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va' <
                       fmt.userLimit ⟨fmt.depth, Nat.lt_succ_self _⟩
      · simp only [hLimQ, ↓reduceIte]
        have hEntrySame : (tables' pt_q).val[fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va']! =
                          (st.tables pt_q).val[fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va']! ∧
                          (pt_q ≠ leafPt ∨ fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va' ≠ leafIdx) := by
          by_cases hEqPt : pt_q = leafPt
          · subst hEqPt
            rcases hLeafExclusive q va' hrf with ⟨rfl, hPre⟩
            have hne_leaf : fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va' ≠ leafIdx := by
              intro hleaf_eq
              apply hHit
              refine ⟨rfl, (fmt.vpage_iff va va').mpr ?_⟩
              intro l
              by_cases hlt : l.val < fmt.depth
              · exact hPre l hlt
              · have heq : l = ⟨fmt.depth, Nat.lt_succ_self _⟩ := Fin.ext (by have := l.isLt; dsimp; omega)
                rw [heq]; exact hleaf_eq
            refine ⟨?_, Or.inr hne_leaf⟩
            dsimp only [tables']; simp only [↓reduceIte]
            rw [hset_val, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_ne (Ne.symm hne_leaf), ← List.getElem!_eq_getElem?_getD]
          · refine ⟨?_, Or.inl hEqPt⟩
            dsimp only [tables']; simp [hEqPt]
        rcases hEntrySame with ⟨hSlotEq, hDistinct⟩
        rw [hSlotEq]
        cases ho : fmt.owns (st.tables pt_q).val[fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va']!
        · rfl
        · simp only [↓reduceIte, Option.map_some]
          by_cases hrc1 : st.refCount (fmt.frame leafSlot) = 1
          · rcases hcase1 hrc1 with ⟨hfr_eq, hram_eq⟩
            have hne_fr : fmt.frame (st.tables pt_q).val[fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va']! ≠
                          fmt.frame slot' := by
              intro heq
              have hge2 := hWf.dataSharedGe2 hdepth leafPt leafIdx pt_q
                (fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va')
                hLiveLeaf hLivePtQ hLeafIdxLt hIdxQ_lt
                (by rcases hDistinct with h | h; exact Or.inl (Ne.symm h); exact Or.inr (Ne.symm h))
                hLeafOwned ho (by rw [← hfr_eq, heq])
              dsimp only [leafSlot] at hrc1
              omega
            simp only [hne_fr, ↓reduceIte, hram_eq]
          · rcases hcase2 hrc1 with ⟨hfr_eq, hram_eq⟩
            have hWalkQ : hwWalk st q va' =
                some (fmt.frame (st.tables pt_q).val[fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va']!) := by
              unfold hwWalk
              rw [walkFrom_eq_reachLeaf st.tables va' 0 hdepth (st.roots q), hrf]
              simp only [hLimQ, ho, ↓reduceIte]
            have hlt_nf := hWf.freshData q va' _ hWalkQ
            have hne_nf : fmt.frame (st.tables pt_q).val[fmt.levelIdx ⟨fmt.depth, Nat.lt_succ_self _⟩ va']! ≠
                          st.nextFree := by
              intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
            simp only [hfr_eq, hram_eq, hne_nf, ↓reduceIte]
      · simp only [hLimQ, ↓reduceIte]; rfl

-- ============================================================================
-- 9b. Theorem 5: Full Recursive Multi-Level `exit` (`free_subtree`) Refines `absExit32`
--     Matches `paging2.rs::free_generic` + `free_subtree` line-for-line across
--     ALL levels (2-level Legacy, 3-level PAE, 4-level Compat/Long), calling
--     real Rust `free_leaf_table Entry32.Insts.Arch_x86_corePagingEntry`/`e64` at every sole-owned leaf PT!
-- ============================================================================

/-- Clear and recursively free the first `n` slots of `tbl`. -/
def freeSlots {fmt : PagingFormat}
    (freeChild : BitVec 64 → (BitVec 64 → Slice fmt.Entry) → (BitVec 64 → Nat) →
      Result ((BitVec 64 → Slice fmt.Entry) × (BitVec 64 → Nat)))
    (tbl : Slice fmt.Entry) :
    Nat → (BitVec 64 → Slice fmt.Entry) → (BitVec 64 → Nat) →
    Result (Slice fmt.Entry × (BitVec 64 → Slice fmt.Entry) × (BitVec 64 → Nat))
  | 0, tables, rc => ok (tbl, tables, rc)
  | n + 1, tables, rc => do
    let (tbl1, tables1, rc1) ← freeSlots freeChild tbl n tables rc
    let e := tbl1.val[n]!
    if fmt.owns e then
      let (tables2, rc2) ← freeChild (fmt.frame e) tables1 rc1
      ok (tbl1.setAtNat n default, tables2, rc2)
    else
      ok (tbl1, tables1, rc1)

/-- Recursively free a page-table subtree rooted at frame `f` at level `k` (`1 ≤ k ≤ fmt.depth`):
    - If `rc f == 1` and `k < fmt.depth` (sole-owned inner table): recursively free all
      `innerSize` child slots and update `tables f`.
    - If `rc f == 1` and `k == fmt.depth` (sole-owned leaf PT): call real Aeneas-translated
      Rust `fmt.freeLeafTable` (`free_leaf_table Entry32.Insts.Arch_x86_corePagingEntry` / `free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry`), release all
      owned data frames, and clear every slot.
    - If `rc f ≠ 1` (shared table): do NOT descend or modify `tables f` at all.
    - In all cases, decrement `rc f` by 1. -/
def freeSubtree {fmt : PagingFormat} :
    (k : Nat) → (hk : k ≤ fmt.depth) → BitVec 64 →
    (BitVec 64 → Slice fmt.Entry) → (BitVec 64 → Nat) →
    Result ((BitVec 64 → Slice fmt.Entry) × (BitVec 64 → Nat))
  | k, _hk, f, tables, rc => do
    if rc f = 1 then
      if hlt : k < fmt.depth then
        let (tbl', tables1, rc1) ←
          freeSlots (freeSubtree (k + 1) hlt) (tables f) fmt.innerSize tables rc
        ok (fun g => if g = f then tbl' else tables1 g,
            fun g => if g = f then rc1 g - 1 else rc1 g)
      else
        let (tbl', rel) ← fmt.freeLeafTable relCountOps (tables f) (fun _ => 0)
        ok (fun g => if g = f then tbl' else tables g,
            fun g => (rc g - rel g) - (if g = f then 1 else 0))
    else
      ok (tables, fun g => if g = f then rc g - 1 else rc g)
termination_by k _ _ _ _ => fmt.depth - k

/-- Full multi-level process teardown (`free_user_pages` / `free_generic`):
    recursively frees all user root slots `0 .. userLimit[0]` of process `p`. -/
def treeExit {fmt : PagingFormat} {V : Type} (st : MachineState fmt V) (p : Nat)
    (hdepth : 0 < fmt.depth) : Result (MachineState fmt V) := do
  let (root', tables', rc') ←
    freeSlots (freeSubtree 1 hdepth) (st.roots p)
      (fmt.userLimit ⟨0, Nat.zero_lt_succ _⟩) st.tables st.refCount
  ok { st with
    roots    := fun q => if q = p then root' else st.roots q
    tables   := tables'
    refCount := rc'
  }

/-- Any table frame reachable from a surviving process `q ≠ p`. -/
def ProtectedTable {fmt : PagingFormat} {V : Type} (st : MachineState fmt V)
    (p : Nat) (g : BitVec 64) : Prop :=
  ∃ (q : Nat) (_ : q ≠ p) (va : BitVec 32) (t : Nat) (h0 : 0 < t) (ht : t ≤ fmt.depth),
    reachFrame st q va t h0 ht = some g

/-- Any data frame mapped by a surviving process `q ≠ p`. -/
def ProtectedData {fmt : PagingFormat} {V : Type} (st : MachineState fmt V)
    (p : Nat) (d : BitVec 64) : Prop :=
  ∃ (q : Nat) (_ : q ≠ p) (va : BitVec 32), hwWalk st q va = some d

/-- Any frame (table OR data) still in use by any surviving process `q ≠ p`. -/
def Protected {fmt : PagingFormat} {V : Type} (st : MachineState fmt V)
    (p : Nat) (g : BitVec 64) : Prop :=
  ProtectedTable st p g ∨ ProtectedData st p g

/-- Upper bound on the number of references to `g` dropped when freeing the first `n` slots
    of `tbl`, given a per-child release bound `childBound`. -/
def slotsMaxReleases {fmt : PagingFormat}
    (childBound : BitVec 64 → BitVec 64 → Nat) (tbl : Slice fmt.Entry) :
    Nat → BitVec 64 → Nat
  | 0, _ => 0
  | n + 1, g =>
    slotsMaxReleases childBound tbl n g +
    (if fmt.owns tbl.val[n]! then childBound (fmt.frame tbl.val[n]!) g else 0)

/-- Upper bound on the number of references to `g` dropped when `freeSubtree k f` runs
    against `st.tables` without descending into any `Protected` frame. -/
noncomputable def subtreeMaxReleases {fmt : PagingFormat} (tables : BitVec 64 → Slice fmt.Entry)
    (Prot : BitVec 64 → Prop) [DecidablePred Prot] :
    (k : Nat) → (hk : k ≤ fmt.depth) → BitVec 64 → BitVec 64 → Nat
  | k, hk, f, g =>
    (if g = f then 1 else 0) +
    if Prot f then 0
    else if hlt : k < fmt.depth then
      slotsMaxReleases (subtreeMaxReleases tables Prot (k + 1) hlt) (tables f) fmt.innerSize g
    else
      ownedCountSlice fmt.owns fmt.frame (tables f).val (tables f).length g
termination_by k _ _ _ => fmt.depth - k

/-- Total maximum references to `g` dropped by `treeExit st p`. -/
noncomputable def exitMaxReleases {fmt : PagingFormat} {V : Type}
    (st : MachineState fmt V) (p : Nat) (hdepth : 0 < fmt.depth)
    [DecidablePred (Protected st p)] (g : BitVec 64) : Nat :=
  slotsMaxReleases (subtreeMaxReleases st.tables (Protected st p) 1 hdepth)
    (st.roots p) (fmt.userLimit ⟨0, Nat.zero_lt_succ _⟩) g

/-- Monotonicity of `ownedCountSlice`: clearing entries can only decrease or preserve counts. -/
private theorem ownedCountSlice_le_of_sub {fmt : PagingFormat}
    (xs ys : List fmt.Entry) (n : Nat) (g : BitVec 64)
    (hlen : xs.length = ys.length)
    (hSub : ∀ j, j < n → fmt.owns xs[j]! = true → xs[j]! = ys[j]!) :
    ownedCountSlice fmt.owns fmt.frame xs n g ≤ ownedCountSlice fmt.owns fmt.frame ys n g := by
  induction n with
  | zero => exact Nat.le_refl 0
  | succ k ih =>
    unfold ownedCountSlice
    have h1 := ih (fun j hj => hSub j (by omega))
    rw [hlen]
    by_cases hlt : k < ys.length
    · simp only [hlt, ↓reduceIte]
      cases ho : fmt.owns xs[k]!
      · simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte]; omega
      · have heq := hSub k (Nat.lt_succ_self k) ho
        rw [heq]; simp only [heq] at ho; simp only [ho]; omega
    · simp only [hlt, ↓reduceIte]; omega

/-- Monotonicity of `slotsMaxReleases`: clearing entries can only decrease or preserve counts. -/
private theorem slotsMaxReleases_le_of_sub {fmt : PagingFormat}
    (childBound : BitVec 64 → BitVec 64 → Nat) (tbl1 tbl2 : Slice fmt.Entry) (n : Nat) (g : BitVec 64)
    (hSub : ∀ j, j < n → fmt.owns tbl1.val[j]! = true → tbl1.val[j]! = tbl2.val[j]!) :
    slotsMaxReleases childBound tbl1 n g ≤ slotsMaxReleases childBound tbl2 n g := by
  induction n with
  | zero => exact Nat.le_refl 0
  | succ k ih =>
    unfold slotsMaxReleases
    have h1 := ih (fun j hj => hSub j (by omega))
    cases ho : fmt.owns tbl1.val[k]!
    · simp only [Bool.false_eq_true, ↓reduceIte]; omega
    · have heq := hSub k (Nat.lt_succ_self k) ho
      rw [heq]; simp only [heq] at ho; simp only [ho]; omega

/-- Invariant preserved across every recursive call of `freeSlots` and `freeSubtree`:
    1. Every table frame keeps length `fmt.innerSize`.
    2. Every `Prot` table frame is 100% untouched (`tables g = st_tables g`).
    3. Every non-`Prot` table frame has only had slots cleared (never overwritten with a new owned entry). -/
private def TablesMono {fmt : PagingFormat} (st_tables tables : BitVec 64 → Slice fmt.Entry)
    (Prot : BitVec 64 → Prop) : Prop :=
  (∀ f, (tables f).length = fmt.innerSize) ∧
  (∀ g, Prot g → tables g = st_tables g) ∧
  (∀ f j, j < fmt.innerSize → fmt.owns (tables f).val[j]! = true →
    (tables f).val[j]! = (st_tables f).val[j]!)

private theorem freeSlots_spec {fmt : PagingFormat}
    (st_tables : BitVec 64 → Slice fmt.Entry) (Prot : BitVec 64 → Prop)
    (freeChild : BitVec 64 → (BitVec 64 → Slice fmt.Entry) → (BitVec 64 → Nat) →
      Result ((BitVec 64 → Slice fmt.Entry) × (BitVec 64 → Nat)))
    (childBound : BitVec 64 → BitVec 64 → Nat)
    (hChild : ∀ (f : BitVec 64) (tables : BitVec 64 → Slice fmt.Entry)
        (rc rem : BitVec 64 → Nat),
      TablesMono st_tables tables Prot →
      (∀ g, Prot g → rc g ≥ 1 + childBound f g + rem g) →
      freeChild f tables rc ⦃ (tables', rc') =>
        TablesMono st_tables tables' Prot ∧
        (∀ g, Prot g → rc' g ≥ 1 + rem g) ⦄)
    (tbl : Slice fmt.Entry) (n : Nat) (hn : n ≤ tbl.length)
    (tables : BitVec 64 → Slice fmt.Entry) (rc rem : BitVec 64 → Nat)
    (hMono : TablesMono st_tables tables Prot)
    (hRC : ∀ g, Prot g → rc g ≥ 1 + slotsMaxReleases childBound tbl n g + rem g) :
    freeSlots freeChild tbl n tables rc ⦃ (tbl', tables', rc') =>
      tbl'.length = tbl.length ∧
      (∀ j, j < n → fmt.owns tbl'.val[j]! = false) ∧
      (∀ j, n ≤ j → j < tbl.length → tbl'.val[j]! = tbl.val[j]!) ∧
      TablesMono st_tables tables' Prot ∧
      (∀ g, Prot g → rc' g ≥ 1 + rem g) ⦄ := by
  induction n generalizing rem with
  | zero =>
    unfold freeSlots
    simp only [WP.spec_ok]
    exact ⟨rfl, fun _ hj => absurd hj (Nat.not_lt_zero _), fun _ _ _ => rfl, hMono,
      fun g hg => by have := hRC g hg; unfold slotsMaxReleases at this; omega⟩
  | succ k ih =>
    unfold freeSlots
    let rem1 : BitVec 64 → Nat :=
      fun g => (if fmt.owns tbl.val[k]! then childBound (fmt.frame tbl.val[k]!) g else 0) + rem g
    have hRC1 : ∀ g, Prot g → rc g ≥ 1 + slotsMaxReleases childBound tbl k g + rem1 g := by
      intro g hg
      have := hRC g hg
      unfold slotsMaxReleases at this
      dsimp only [rem1]; omega
    have hStep1 := ih (by omega) rem1 hRC1
    step as ⟨tbl1, tables1, rc1, hlen1, hclr1, hrem1, hMono1, hRC1'⟩
    have heq_k : tbl1.val[k]! = tbl.val[k]! := hrem1 k (Nat.le_refl k) (by omega)
    rw [heq_k]
    cases ho : fmt.owns tbl.val[k]!
    · simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
      refine ⟨hlen1, ?_, fun j hj hlt => hrem1 j (by omega) hlt, hMono1, fun g hg => ?_⟩
      · intro j hj
        by_cases hjk : j = k
        · subst hjk; rw [heq_k]; exact ho
        · exact hclr1 j (by omega)
      · have := hRC1' g hg; simp only [ho, Bool.false_eq_true, ↓reduceIte] at this; omega
    · simp only [↓reduceIte]
      have hRC2 : ∀ g, Prot g → rc1 g ≥ 1 + childBound (fmt.frame tbl.val[k]!) g + rem g := by
        intro g hg
        have := hRC1' g hg; simp only [ho, ↓reduceIte] at this; omega
      have hStep2 := hChild (fmt.frame tbl.val[k]!) tables1 rc1 rem hMono1 hRC2
      step as ⟨tables2, rc2, hMono2, hRC2'⟩
      have hset_val : (tbl1.setAtNat k default).val = tbl1.val.set k default := by simp [Slice.setAtNat]
      have hk_len : k < tbl1.val.length := by change k < tbl1.length; omega
      refine ⟨by simpa [Slice.length, hset_val] using hlen1, ?_, ?_, hMono2, hRC2'⟩
      · intro j hj
        rw [hset_val]
        by_cases hjk : j = k
        · subst hjk
          rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_self hk_len, Option.getD_some]
          exact fmt.owns_default
        · rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hjk), ← List.getElem!_eq_getElem?_getD]
          exact hclr1 j (by omega)
      · intro j hj hlt
        rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
            ← List.getElem!_eq_getElem?_getD]
        exact hrem1 j (by omega) hlt

private theorem freeSubtree_spec {fmt : PagingFormat}
    (st_tables : BitVec 64 → Slice fmt.Entry) (hStLen : ∀ f, (st_tables f).length = fmt.innerSize)
    (Prot : BitVec 64 → Prop) [DecidablePred Prot]
    (k : Nat) (hk : k ≤ fmt.depth) (f : BitVec 64)
    (tables : BitVec 64 → Slice fmt.Entry) (rc rem : BitVec 64 → Nat)
    (hMono : TablesMono st_tables tables Prot)
    (hRC : ∀ g, Prot g → rc g ≥ 1 + subtreeMaxReleases st_tables Prot k hk f g + rem g) :
    freeSubtree k hk f tables rc ⦃ (tables', rc') =>
      TablesMono st_tables tables' Prot ∧
      (∀ g, Prot g → rc' g ≥ 1 + rem g) ⦄ := by
  unfold freeSubtree
  by_cases hProt : Prot f
  · -- Protected frame: `rc f ≥ 2`, so `rc f ≠ 1`! Never descends or modifies `tables`!
    have hrc_ge2 : rc f ≥ 2 := by
      have h := hRC f hProt
      unfold subtreeMaxReleases at h
      simp only [↓reduceIte] at h
      omega
    have hne1 : ¬(rc f = 1) := by omega
    simp only [hne1, ↓reduceIte, WP.spec_ok]
    refine ⟨hMono, fun g hg => ?_⟩
    have h := hRC g hg
    unfold subtreeMaxReleases at h
    simp only [hProt, ↓reduceIte] at h
    by_cases hgf : g = f
    · subst hgf; simp only [↓reduceIte] at h ⊢; omega
    · simp only [hgf, ↓reduceIte] at h ⊢; omega
  · -- Unprotected frame (`¬Prot f`): safe to descend when `rc f = 1`!
    by_cases hrc1 : rc f = 1
    · simp only [hrc1, ↓reduceIte]
      by_cases hlt : k < fmt.depth
      · simp only [hlt, ↓reduceDIte]
        have hlen_f : fmt.innerSize ≤ (tables f).length := by rw [hMono.1 f]
        have hRC_slots : ∀ g, Prot g →
            rc g ≥ 1 + slotsMaxReleases (subtreeMaxReleases st_tables Prot (k + 1) hlt)
              (tables f) fmt.innerSize g + rem g := by
          intro g hg
          have h := hRC g hg
          unfold subtreeMaxReleases at h
          simp only [hProt, ↓reduceIte, hlt, ↓reduceDIte] at h
          have hle := slotsMaxReleases_le_of_sub
            (subtreeMaxReleases st_tables Prot (k + 1) hlt)
            (tables f) (st_tables f) fmt.innerSize g (fun j hj ho => hMono.2.2 f j hj ho)
          omega
        have hSlots := freeSlots_spec st_tables Prot (freeSubtree (k + 1) hlt)
          (subtreeMaxReleases st_tables Prot (k + 1) hlt)
          (fun f' t' rc' rem' hm' hr' => freeSubtree_spec st_tables hStLen Prot (k + 1) hlt f' t' rc' rem' hm' hr')
          (tables f) fmt.innerSize hlen_f tables rc rem hMono hRC_slots
        step as ⟨tbl', tables1, rc1, hlen', hclr', _, hMono1, hRC1⟩
        refine ⟨⟨?_, ?_, ?_⟩, ?_⟩
        · intro g; by_cases hgf : g = f
          · subst hgf; simp only [↓reduceIte]; rw [hlen', hMono.1 g]
          · simp only [hgf, ↓reduceIte]; exact hMono1.1 g
        · intro g hg
          have hne : g ≠ f := fun heq => hProt (heq ▸ hg)
          simp only [hne, ↓reduceIte]; exact hMono1.2.1 g hg
        · intro g j hj ho
          by_cases hgf : g = f
          · subst hgf; simp only [↓reduceIte] at ho
            exact absurd ho (by rw [hclr' j hj]; decide)
          · simp only [hgf, ↓reduceIte] at ho ⊢
            exact hMono1.2.2 g j hj ho
        · intro g hg
          have hne : g ≠ f := fun heq => hProt (heq ▸ hg)
          simp only [hne, ↓reduceIte]; exact hRC1 g hg
      · -- Sole-owned leaf PT (`k = fmt.depth`): call real Rust `fmt.freeLeafTable`!
        simp only [hlt, ↓reduceDIte]
        have hLeaf := fmt.freeLeafTable_spec (tables f) (fun _ => 0)
        step as ⟨tbl', rel, hlen', hclr', hrel⟩
        refine ⟨⟨?_, ?_, ?_⟩, ?_⟩
        · intro g; by_cases hgf : g = f
          · subst hgf; simp only [↓reduceIte]; rw [hlen', hMono.1 g]
          · simp only [hgf, ↓reduceIte]; exact hMono.1 g
        · intro g hg
          have hne : g ≠ f := fun heq => hProt (heq ▸ hg)
          simp only [hne, ↓reduceIte]; exact hMono.2.1 g hg
        · intro g j hj ho
          by_cases hgf : g = f
          · subst hgf; simp only [↓reduceIte] at ho
            have hj' : j < (tables g).length := by rw [hMono.1 g]; exact hj
            exact absurd ho (by rw [hclr' j hj']; decide)
          · simp only [hgf, ↓reduceIte] at ho ⊢
            exact hMono.2.2 g j hj ho
        · intro g hg
          have hne : g ≠ f := fun heq => hProt (heq ▸ hg)
          have h := hRC g hg
          unfold subtreeMaxReleases at h
          simp only [hProt, hne, ↓reduceIte, hlt, ↓reduceDIte] at h ⊢
          have hlen_eq : (tables f).length = (st_tables f).length := by
            rw [hMono.1 f, hStLen f]
          have hle : ownedCountSlice fmt.owns fmt.frame (tables f).val (tables f).length g ≤
                     ownedCountSlice fmt.owns fmt.frame (st_tables f).val (st_tables f).length g := by
            rw [hlen_eq]
            apply ownedCountSlice_le_of_sub
            · exact hlen_eq
            · intro j hj ho
              exact hMono.2.2 f j (by rw [← hlen_eq, hMono.1 f] at hj; exact hj) ho
          have hrel_g := hrel g
          omega
    · simp only [hrc1, ↓reduceIte, WP.spec_ok]
      refine ⟨hMono, fun g hg => ?_⟩
      have hne : g ≠ f := fun heq => hProt (heq ▸ hg)
      have h := hRC g hg
      simp only [hne, ↓reduceIte] at h ⊢
      omega
termination_by fmt.depth - k

/-- **Theorem 5 (Full Recursive Multi-Level `exit` — ALL Paging Modes)**:
    Running full recursive `treeExit st p` across ALL levels (calling real Rust
    `free_leaf_table Entry32.Insts.Arch_x86_corePagingEntry`/`e64` at every sole-owned leaf PT and stopping at every
    shared table):
    1. **Exactly refines `absExit32`** across ALL 4 GiB (`interp st' = absExit32 (interp st) p`),
    2. **Preserves all surviving processes' refcounts ≥ 1** (zero use-after-free on any
       table or data frame of any surviving process `q ≠ p`). -/
theorem tree_exit_refines {fmt : PagingFormat} {V : Type}
    (st : MachineState fmt V) (p : Nat)
    (hWf : TreeWF st) (hdepth : 0 < fmt.depth)
    [DecidablePred (Protected st p)]
    (hProtectedRC : ∀ g, Protected st p g →
      st.refCount g ≥ 1 + exitMaxReleases st p hdepth g) :
    treeExit st p hdepth ⦃ st' =>
      interp st' = absExit32 (interp st) p ∧
      (∀ g, Protected st p g → st'.refCount g ≥ 1) ⦄ := by
  unfold treeExit
  have hLimLe : fmt.userLimit ⟨0, Nat.zero_lt_succ _⟩ ≤ (st.roots p).length := by
    rw [hWf.rootLen p]; exact fmt.userLimit_root_le
  have hMono0 : TablesMono st.tables st.tables (Protected st p) :=
    ⟨hWf.tableLen, fun _ _ => rfl, fun _ _ _ _ => rfl⟩
  have hSlots := freeSlots_spec st.tables (Protected st p) (freeSubtree 1 hdepth)
    (subtreeMaxReleases st.tables (Protected st p) 1 hdepth)
    (fun f t rc rem hm hr => freeSubtree_spec st.tables hWf.tableLen (Protected st p) 1 hdepth f t rc rem hm hr)
    (st.roots p) (fmt.userLimit ⟨0, Nat.zero_lt_succ _⟩) hLimLe st.tables st.refCount (fun _ => 0)
    hMono0 (fun g hg => by simpa [exitMaxReleases] using hProtectedRC g hg)
  step as ⟨root', tables', rc', _, hclr_root, _, hMono', hRC'⟩
  refine ⟨?_, fun g hg => by simpa using hRC' g hg⟩
  funext q va
  unfold interp absExit32 hwWalk
  by_cases hqp : q = p
  · subst hqp
    simp only [↓reduceIte]
    unfold walkFrom
    by_cases hlim : fmt.levelIdx ⟨0, Nat.zero_lt_succ _⟩ va < fmt.userLimit ⟨0, Nat.zero_lt_succ _⟩
    · simp only [hlim, ↓reduceIte, hclr_root _ hlim, Bool.false_eq_true, Option.map_none]
    · simp only [hlim, ↓reduceIte, Option.map_none]
  · simp only [hqp, ↓reduceIte]
    congr 1
    apply walkFrom_congr st.tables tables' va 0 (Nat.zero_le _) (st.roots q) (st.roots q)
    · exact ⟨rfl, fun _ => rfl⟩
    · intro t h0t ht f hrf
      have hProtF : Protected st p f := Or.inl ⟨q, hqp, va, t, h0t, ht, hrf⟩
      rw [hMono'.2.1 f hProtF]
      exact ⟨rfl, fun _ => rfl⟩

-- ============================================================================
-- 10. Concrete Instantiations for ALL THREE x86 Paging Modes!
-- ============================================================================

/-- Physical page frame number of a 64-bit PTE (`Entry64`). -/
def pteFrame64 (e : Entry64) : BitVec 64 := (e.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12

/-- Physical page frame number of a 32-bit PTE (`Entry32`), zero-extended to `BitVec 64`. -/
def pteFrame32 (e : Entry32) : BitVec 64 := entry32PageNum e

private theorem usize_max_ge_4096 : 4096 ≤ Usize.max := by
  scalar_tac

private theorem listN_toList_fromList {α : Type} (l : List α) :
    (Aeneas.Data.ListN.ListN.fromList l).toList = l := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [Aeneas.Data.ListN.ListN.fromList, Aeneas.Data.ListN.ListN.toList, ih]

/-- Encode a slice of up to 512 `Entry64` entries into a 4096-byte little-endian page buffer. -/
def encodePage64 (src : Slice Entry64) : Array Std.U8 4096#usize :=
  Array.make 4096#usize (List.ofFn (fun i : Fin 4096 =>
    let k := i.val / 8
    let j := i.val % 8
    let v : BitVec 64 := if k < src.length then (src.val[k]!).bv else 0#64
    ⟨BitVec.setWidth 8 (v >>> (j * 8))⟩)) (by rw [List.length_ofFn]; rfl)

/-- Encode a slice of up to 1024 `Entry32` entries into a 4096-byte little-endian page buffer. -/
def encodePage32 (src : Slice Entry32) : Array Std.U8 4096#usize :=
  Array.make 4096#usize (List.ofFn (fun i : Fin 4096 =>
    let k := i.val / 4
    let j := i.val % 4
    let v : BitVec 32 := if k < src.length then (src.val[k]!).bv else 0#32
    ⟨BitVec.setWidth 8 (v >>> (j * 8))⟩)) (by rw [List.length_ofFn]; rfl)

private theorem bv64_reconstruct (v : BitVec 64) :
    let b := fun (j : Nat) => BitVec.setWidth 64 (BitVec.setWidth 8 (v >>> (j * 8)))
    b 0 ||| (b 1 <<< 8) ||| (b 2 <<< 16) ||| (b 3 <<< 24) |||
    (b 4 <<< 32) ||| (b 5 <<< 40) ||| (b 6 <<< 48) ||| (b 7 <<< 56) = v := by
  bv_decide

private theorem bv32_reconstruct (v : BitVec 32) :
    let b := fun (j : Nat) => BitVec.setWidth 32 (BitVec.setWidth 8 (v >>> (j * 8)))
    b 0 ||| (b 1 <<< 8) ||| (b 2 <<< 16) ||| (b 3 <<< 24) = v := by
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
    exact bv64_reconstruct bv

private theorem decodeEntry32_encodePage32 (src : Slice Entry32) (k : Nat)
    (hk : k < src.length) (h1024 : src.length ≤ 1024) :
    decodeEntry32 (encodePage32 src) k = src.val[k]! := by
  unfold decodeEntry32
  have hval : (encodePage32 src).val = List.ofFn (fun i : Fin 4096 =>
      let k' := i.val / 4
      let j' := i.val % 4
      let v : BitVec 32 := if k' < src.length then (src.val[k']!).bv else 0#32
      (⟨BitVec.setWidth 8 (v >>> (j' * 8))⟩ : Std.U8)) := by
    unfold encodePage32 Array.make
    exact Array.from_val _ _
  have hbyte : ∀ j, j < 4 →
      ((encodePage32 src).val[k * 4 + j]!).bv =
      BitVec.setWidth 8 ((src.val[k]!).bv >>> (j * 8)) := by
    intro j hj
    rw [hval]
    have hlt : k * 4 + j < 4096 := by omega
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem (by rw [List.length_ofFn]; exact hlt),
        Option.getD_some, List.getElem_ofFn]
    have hdiv : (k * 4 + j) / 4 = k := by omega
    have hmod : (k * 4 + j) % 4 = j := by omega
    simp only [hdiv, hmod, hk, ↓reduceIte]
  generalize encodePage32 src = buf at hbyte ⊢
  cases hslot : src.val[k]! with
  | mk bv =>
    dsimp only
    apply congrArg (UScalar.mk (ty := .U32))
    rw [hbyte 0 (by omega), hbyte 1 (by omega), hbyte 2 (by omega), hbyte 3 (by omega), hslot]
    exact bv32_reconstruct bv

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

/-- Wrapper running real Rust `cow_leaf Entry64.Insts.Arch_x86_corePagingEntry` on a single slot. -/
private def cowLeaf64 {V : Type}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps (BitVec 64))
    (slot : Entry64) (phys0 : PhysState V) : Result (Entry64 × PhysState V) := do
  let entries : Slice Entry64 := ⟨1, .cons slot .nil, by have := usize_max_ge_4096; omega⟩
  let hw0 : CowRamHw V := { ram := phys0.ram, pendingSrc := none, refCount := phys0.refCount }
  let (nf1, _, (hw1, entries')) ←
    cow_leaf Entry64.Insts.Arch_x86_corePagingEntry sOps (withSlots (cowRamPagingOps V))
      phys0.nextFree emptyPageInput (hw0, entries) 0#usize
  ok (entries'.val[0]!, { ram := hw1.ram, refCount := hw1.refCount, nextFree := nf1 })

/-- Wrapper running real Rust `cow_leaf Entry32.Insts.Arch_x86_corePagingEntry` on a single slot. -/
private def cowLeaf32 {V : Type}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps (BitVec 64))
    (slot : Entry32) (phys0 : PhysState V) : Result (Entry32 × PhysState V) := do
  let entries : Slice Entry32 := ⟨1, .cons slot .nil, by have := usize_max_ge_4096; omega⟩
  let hw0 : CowRamHw V := { ram := phys0.ram, pendingSrc := none, refCount := phys0.refCount }
  let (nf1, _, (hw1, entries')) ←
    cow_leaf Entry32.Insts.Arch_x86_corePagingEntry sOps (withSlots (cowRamPagingOps V))
      phys0.nextFree emptyPageInput (hw0, entries) 0#usize
  ok (entries'.val[0]!, { ram := hw1.ram, refCount := hw1.refCount, nextFree := nf1 })

/-- Proof that Rust `cow_leaf Entry64.Insts.Arch_x86_corePagingEntry` satisfies the generic `PagingFormat.cowLeaf_spec`. -/
private theorem cow_leaf_e64_phys_spec {V : Type} (slot : Entry64) (phys0 : PhysState V)
    (hOwns : entry64Owns slot = true) (hBound : phys0.nextFree < 0x100_0000_0000#64) :
    cowLeaf64 physCowOps slot phys0 ⦃ (slot', phys1) =>
      entry64Owns slot' = true ∧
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
  unfold cowLeaf64 cow_leaf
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
    have howns1 : entry64Owns slot1 = true := by
      unfold entry64Owns at hOwns ⊢
      generalize U64.bv slot1 = a at hs1_flags ⊢
      generalize U64.bv old = c at hs1_flags hOwns ⊢
      clear * - hs1_flags hOwns; bv_decide
    exact ⟨howns1, fun _ => ⟨hs1_phys, rfl⟩, fun hne => absurd hrc1 hne⟩
  · have hrc_ne1 : phys0.refCount (pteFrame64 old) ≠ 1 := by
      intro h1
      have hrv : r.val = 1 := by rw [hr_val, hold_eq, h1]; decide
      apply hr1
      scalar_tac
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
    have howns1 : entry64Owns slot1 = true := by
      unfold entry64Owns at hOwns ⊢
      generalize U64.bv slot1 = a at hs1_pres hs1_nf ⊢
      generalize U64.bv old = c at hs1_pres hOwns ⊢
      clear * - hs1_pres hs1_nf hOwns; bv_decide
    refine ⟨howns1, fun h1 => absurd h1 hrc_ne1, fun _ => ⟨?_, ?_⟩⟩
    · unfold pteFrame64; exact hs1_phys
    · rw [hram1, hold_eq]

/-- Proof that Rust `cow_leaf Entry32.Insts.Arch_x86_corePagingEntry` satisfies the generic `PagingFormat.cowLeaf_spec`. -/
private theorem cow_leaf_e32_phys_spec {V : Type} (slot : Entry32) (phys0 : PhysState V)
    (hOwns : entry32Owns slot = true) (hBound : phys0.nextFree < 0x10_0000#64) :
    cowLeaf32 physCowOps slot phys0 ⦃ (slot', phys1) =>
      entry32Owns slot' = true ∧
      (phys0.refCount (pteFrame32 slot) = 1 →
        pteFrame32 slot' = pteFrame32 slot ∧ phys1.ram = phys0.ram) ∧
      (phys0.refCount (pteFrame32 slot) ≠ 1 →
        pteFrame32 slot' = phys0.nextFree ∧
        phys1.ram = (fun f => if f = phys0.nextFree then phys0.ram (pteFrame32 slot) else phys0.ram f)) ⦄ := by
  have hNotFor : (slot.bv &&& 0x800#32) = 0#32 := by
    unfold entry32Owns at hOwns
    generalize U32.bv slot = c at hOwns ⊢
    clear * - hOwns; bv_decide
  have hPub : ∀ (hw : CowRamHw V) (s : Std.Usize) (e : Entry32),
      (cowRamPagingOps (E := Entry32) V).publish_kernel_root hw s e = ok hw :=
    fun _ _ _ => rfl
  unfold cowLeaf32 cow_leaf
  dsimp only
  let entries : Slice Entry32 := ⟨1, .cons slot .nil, by have := usize_max_ge_4096; omega⟩
  have hidx0 : (0#usize).val < entries.length := by
    simp [entries, Slice.length, Slice.val, Aeneas.Data.ListN.ListN.toList]
  step with store_load_spec as ⟨old, hold⟩
  have hold_slot : old = slot := by
    simpa [entries, Slice.val, Aeneas.Data.ListN.ListN.toList] using hold
  subst hold_slot
  step as ⟨old_phys, hold_phys⟩
  have hold_eq : old_phys.bv = pteFrame32 old := hold_phys
  have hGetRef : (cowRamPagingOps (E := Entry32) V).arch_abibackendpage_supplyFrameRefsInst.references
      { ram := phys0.ram, pendingSrc := none, refCount := phys0.refCount } old_phys ⦃ r =>
      r.val = min (phys0.refCount old_phys.bv) 4294967295 ⦄ := by
    simp only [cowRamPagingOps, WP.spec_ok]
    change (BitVec.ofNat 32 (min (phys0.refCount old_phys.bv) 4294967295)).toNat = _
    rw [BitVec.toNat_ofNat]; omega
  rw [withSlots_references]
  step with hGetRef as ⟨r, hr_val⟩
  by_cases hr1 : r = 1#u32
  · have hrc1 : phys0.refCount (pteFrame32 old) = 1 := by
      have h1 : r.val = 1 := by rw [hr1]; rfl
      rw [← hold_eq]; omega
    simp only [hr1, ↓reduceIte]
    step as ⟨bfor, hbfor⟩
    have hbfor_f : bfor = false := by rw [hbfor, hNotFor]; rfl
    rw [ite_eq_right_iff.mpr (fun h => by rw [hbfor_f] at h; cases h)]
    step as ⟨slot1, _, hs1_phys, hs1_flags⟩
    step with write_entry_e32_spec (cowRamPagingOps V) hPub entries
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
    have howns1 : entry32Owns slot1 = true := by
      unfold entry32Owns at hOwns ⊢
      generalize U32.bv slot1 = a at hs1_flags ⊢
      generalize U32.bv old = c at hs1_flags hOwns ⊢
      clear * - hs1_flags hOwns; bv_decide
    have hfr1 : pteFrame32 slot1 = pteFrame32 old := by
      unfold pteFrame32 entry32PageNum
      generalize U32.bv slot1 = a at hs1_phys ⊢
      generalize U32.bv old = c at hs1_phys ⊢
      clear * - hs1_phys; bv_decide
    exact ⟨howns1, fun _ => ⟨hfr1, rfl⟩, fun hne => absurd hrc1 hne⟩
  · have hrc_ne1 : phys0.refCount (pteFrame32 old) ≠ 1 := by
      intro h1
      have hrv : r.val = 1 := by rw [hr_val, hold_eq, h1]; decide
      apply hr1
      scalar_tac
    rw [ite_eq_right_iff.mpr (fun h => absurd h hr1)]
    have hTake : physCowOps.take_page phys0.nextFree emptyPageInput =
        ok (some ⟨phys0.nextFree⟩, phys0.nextFree + 1#64, emptyPageInput) := rfl
    rw [hTake, Std.bind_ok]
    simp only [core.option.Option.expect, ofOption]
    step with copy_phys_page_low_ram_spec (E := Entry32) entries phys0.ram phys0.refCount old_phys ⟨phys0.nextFree⟩
      as ⟨cres, he1, hram1⟩
    rcases cres with ⟨hw1, entries1⟩
    dsimp only at he1 hram1
    rw [he1]
    step as ⟨slot1, hs1_phys, _, hs1_nf, hs1_pres⟩
    step with write_entry_e32_spec (cowRamPagingOps V) hPub entries hw1 0#usize slot1 hidx0
      as ⟨wres, _, he2, hhw2⟩
    rcases wres with ⟨_, hw2, entries2⟩
    dsimp only at he2 hhw2
    step as ⟨bowns, hbowns⟩
    have hbowns_t : bowns = true := by rw [hbowns]; exact hOwns
    rw [ite_eq_left_iff.mpr (fun h => absurd hbowns_t h)]
    have hRelNone : (cowRamPagingOps (E := Entry32) V).arch_abibackendpage_supplyFrameRefsInst.release_unless_unique hw2 old_phys =
        ok (false, { hw2 with refCount := fun f => if f = old_phys.bv then hw2.refCount f - 1 else hw2.refCount f }) := rfl
    step with release_page_low_none_spec Entry32.Insts.Arch_x86_corePagingEntry physCowOps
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
    have howns1 : entry32Owns slot1 = true := by
      unfold entry32Owns at hOwns ⊢
      generalize U32.bv slot1 = a at hs1_pres hs1_nf ⊢
      generalize U32.bv old = c at hs1_pres hOwns ⊢
      clear * - hs1_pres hs1_nf hOwns; bv_decide
    refine ⟨howns1, fun h1 => absurd h1 hrc_ne1, fun _ => ⟨?_, ?_⟩⟩
    · unfold pteFrame32
      unfold entry32PageNum at hs1_phys ⊢
      generalize U32.bv slot1 = a at hs1_phys ⊢
      generalize phys0.nextFree = n at hs1_phys hBound ⊢
      clear * - hs1_phys hBound; bv_decide
    · rw [hram1, hold_eq]

/-- Wrapper running real Rust `share_and_copy_from_phys_low_loop Entry64.Insts.Arch_x86_corePagingEntry`. -/
private def shareAndCopy64 {S : Type}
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

/-- Wrapper running real Rust `share_and_copy_from_phys_low_loop Entry32.Insts.Arch_x86_corePagingEntry`. -/
private def shareAndCopy32 {S : Type}
    (ops : PagingOps S Entry32)
    (src dst : Slice Entry32) (supply : S) : Result (Slice Entry32 × Slice Entry32 × S) := do
  let (dst', supply', buf') ←
    shareAndCopyLoops Entry32.Insts.Arch_x86_corePagingEntry ops
      dst supply src.len 4#usize (encodePage32 src)
  let l := List.ofFn (fun i : Fin src.length => decodeEntry32 buf' i.val)
  let src' : Slice Entry32 := ⟨l.length, Aeneas.Data.ListN.ListN.fromList l, by
    have : l.length = src.length := List.length_ofFn
    have := src.bound
    scalar_tac⟩
  ok (src', dst', supply')

/-- Shared `shareAndCopy_spec` proof for `Entry64` (used by both PAE and Compat/Long). -/
private theorem share_and_copy_e64_format_spec
    (src dst : Slice Entry64) (rc : BitVec 64 → Nat)
    (h512 : src.length ≤ 512) (hlen : src.length = dst.length) :
    shareAndCopy64 refShareOps src dst rc ⦃ (src', dst', _rc') =>
      src'.length = src.length ∧ dst'.length = dst.length ∧
      (∀ k, k < src.length →
        dst'.val[k]! = src'.val[k]! ∧
        entry64Owns src'.val[k]! = entry64Owns src.val[k]! ∧
        (entry64Owns src.val[k]! = true → pteFrame64 src'.val[k]! = pteFrame64 src.val[k]!)) ⦄ := by
  unfold shareAndCopy64
  have hlen_val : src.len.val = src.length := by scalar_tac
  have hn512 : src.len.val ≤ 512 := by omega
  have hdst : dst.length = src.len.val := by omega
  have h := share_and_copy_e64_spec refShareOps (fun rc f => rc f)
    (fun rc p => by simp [refShareOps]) dst rc (encodePage64 src) src.len hn512 hdst
  step with h as ⟨dst', rc', buf', hd, hslots, _⟩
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
  rcases hslots k (by omega) with ⟨h1, h2, h3⟩
  rw [hsrc'_k]
  rw [hdec] at h2 h3
  exact ⟨h1, h2, fun ho => (h3 ho).2⟩

/-- Shared `shareAndCopy_spec` proof for `Entry32` (used by Legacy). -/
private theorem share_and_copy_e32_format_spec
    (src dst : Slice Entry32) (rc : BitVec 64 → Nat)
    (h1024 : src.length ≤ 1024) (hlen : src.length = dst.length) :
    shareAndCopy32 refShareOps src dst rc ⦃ (src', dst', _rc') =>
      src'.length = src.length ∧ dst'.length = dst.length ∧
      (∀ k, k < src.length →
        dst'.val[k]! = src'.val[k]! ∧
        entry32Owns src'.val[k]! = entry32Owns src.val[k]! ∧
        (entry32Owns src.val[k]! = true → pteFrame32 src'.val[k]! = pteFrame32 src.val[k]!)) ⦄ := by
  unfold shareAndCopy32
  have hlen_val : src.len.val = src.length := by scalar_tac
  have hn1024 : src.len.val ≤ 1024 := by omega
  have hdst : dst.length = src.len.val := by omega
  have h := share_and_copy_e32_spec refShareOps (fun rc f => rc f)
    (fun rc p => by simp [refShareOps]) dst rc (encodePage32 src) src.len hn1024 hdst
  step with h as ⟨dst', rc', buf', hd, hslots, _⟩
  refine ⟨by simp [Slice.length, Slice.val, listN_toList_fromList], hd, fun k hk => ?_⟩
  have hsrc'_k : ∀ (hb : (List.ofFn (fun i : Fin src.length => decodeEntry32 buf' i.val)).length ≤ Usize.max),
      (Slice.mk (List.ofFn (fun i : Fin src.length => decodeEntry32 buf' i.val)).length
        (Aeneas.Data.ListN.ListN.fromList (List.ofFn (fun i : Fin src.length => decodeEntry32 buf' i.val)))
        hb).val[k]! = decodeEntry32 buf' k := by
    intro hb
    simp only [Slice.val, listN_toList_fromList]
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem (by rw [List.length_ofFn]; exact hk),
        Option.getD_some, List.getElem_ofFn]
  have hdec := decodeEntry32_encodePage32 src k hk h1024
  rcases hslots k (by omega) with ⟨h1, h2, h3⟩
  rw [hsrc'_k]
  rw [hdec] at h2 h3
  refine ⟨h1, h2, fun ho => ?_⟩
  have hfr32 := (h3 ho).2.1
  unfold pteFrame32 entry32PageNum
  generalize U32.bv (decodeEntry32 buf' k) = a at hfr32 ⊢
  generalize U32.bv src.val[k]! = c at hfr32 ⊢
  clear * - hfr32; bv_decide

/-- **Mode 1: 32-bit Legacy 2-level Paging** (`Entry32`, `PD[0..767] → PT[0..1023]`). -/
def legacyFormat : PagingFormat where
  Entry := Entry32
  instInhab := inferInstance
  instEntry := inferInstance
  owns := entry32Owns
  frame := pteFrame32
  frameBound := 0x10_0000#64
  depth := 1
  rootSize := 1024
  innerSize := 1024
  maxTableSize := 1024
  rootSize_le := by decide
  innerSize_le := by decide
  userLimit := fun l => if l.1 = 0 then 768 else 1024
  userLimit_root_le := by decide
  userLimit_inner_le := fun ⟨l, hlt⟩ hl => by
    match l with
    | 0 => simp at hl
    | 1 => simp
  levelIdx := fun l va =>
    if l.1 = 0 then (va >>> 22).toNat else ((va >>> 12) &&& 0x3FF#32).toNat
  levelIdx_root_lt := fun va => by
    simp only [↓reduceIte]
    have : va >>> 22 < 1024#32 := by bv_decide
    simpa [BitVec.lt_def] using this
  levelIdx_inner_lt := fun ⟨l, hlt⟩ va hl => by
    match l with
    | 0 => simp at hl
    | 1 =>
      have : ((va >>> 12) &&& 0x3FF#32) < 1024#32 := by clear * - va; bv_decide
      simpa [BitVec.lt_def] using this
  userValid_iff := fun va => by
    constructor
    · intro hall
      have h0 := hall ⟨0, by decide⟩
      simp only [↓reduceIte] at h0
      have h0bv : va >>> 22 < 768#32 := by simpa [BitVec.lt_def] using h0
      clear * - h0bv; bv_decide
    · intro hlt l
      rcases l with ⟨l, hl_lt⟩
      match l with
      | 0 =>
        simp only [↓reduceIte]
        have : va >>> 22 < 768#32 := by clear * - hlt; bv_decide
        simpa [BitVec.lt_def] using this
      | 1 =>
        have : ((va >>> 12) &&& 0x3FF#32) < 1024#32 := by clear * - va; bv_decide
        simpa [BitVec.lt_def] using this
  vpage_iff := fun va va' => by
    unfold vpageOf
    constructor
    · intro hvp l
      rcases l with ⟨l, hl_lt⟩
      match l with
      | 0 =>
        simp only [↓reduceIte]
        have : va' >>> 22 = va >>> 22 := by clear * - hvp; bv_decide
        exact congrArg BitVec.toNat this
      | 1 =>
        have : ((va' >>> 12) &&& 0x3FF#32) = ((va >>> 12) &&& 0x3FF#32) := by clear * - hvp; bv_decide
        exact congrArg BitVec.toNat this
    · intro hall
      have h0 := hall ⟨0, by decide⟩
      have h1 := hall ⟨1, by decide⟩
      simp only [↓reduceIte] at h0 h1
      have hb0 : va' >>> 22 = va >>> 22 := BitVec.eq_of_toNat_eq h0
      have hb1 : ((va' >>> 12) &&& 0x3FF#32) = ((va >>> 12) &&& 0x3FF#32) := BitVec.eq_of_toNat_eq h1
      clear * - hb0 hb1; bv_decide
  shareAndCopy := fun sOps src dst supply => shareAndCopy32 sOps src dst supply
  shareAndCopy_spec := share_and_copy_e32_format_spec
  cowLeaf := fun sOps slot phys0 => cowLeaf32 sOps slot phys0
  cowLeaf_spec := fun slot phys0 hOwns hBound => cow_leaf_e32_phys_spec slot phys0 hOwns hBound
  owns_default := by decide
  freeLeafTable := fun sOps tbl supply => do
    let (_, (supply', tbl')) ←
      free_leaf_table Entry32.Insts.Arch_x86_corePagingEntry unitSupplyOps (withSlots sOps) () (supply, tbl) 0#usize tbl.len
    ok (tbl', supply')
  freeLeafTable_spec := fun tbl rel => by
    have h := free_leaf_table_e32_spec unitSupplyOps relCountOps (fun r f => r f)
      (fun _ _ _ => rfl) (fun r p => ⟨_, rfl, fun _ => rfl⟩) tbl () rel
    step with h as ⟨rel', tbl', hlen, hclr, hrel⟩
    refine ⟨hlen, fun k hk => (hclr k hk).1, fun f => ?_⟩
    rw [hrel f]
    congr 1
    induction tbl.length with
    | zero => rfl
    | succ n ih =>
      unfold ownedCountPrefix32 ownedCountSlice
      rw [ih]; rfl

/-- **Mode 2: 32-bit PAE 3-level Paging** (`Entry64`, `PDPT[0..2] → PD[0..511] → PT[0..511]`). -/
def paeFormat : PagingFormat where
  Entry := Entry64
  instInhab := inferInstance
  instEntry := inferInstance
  owns := entry64Owns
  frame := pteFrame64
  frameBound := 0x100_0000_0000#64
  depth := 2
  rootSize := 4
  innerSize := 512
  maxTableSize := 512
  rootSize_le := by decide
  innerSize_le := by decide
  userLimit := fun l => if l.1 = 0 then 3 else 512
  userLimit_root_le := by decide
  userLimit_inner_le := fun ⟨l, hlt⟩ hl => by
    match l with
    | 0 => simp at hl
    | 1 => simp
    | 2 => simp
  levelIdx := fun l va =>
    match l.1 with
    | 0 => (va >>> 30).toNat
    | 1 => ((va >>> 21) &&& 0x1FF#32).toNat
    | _ => ((va >>> 12) &&& 0x1FF#32).toNat
  levelIdx_root_lt := fun va => by
    have : va >>> 30 < 4#32 := by bv_decide
    simpa [BitVec.lt_def] using this
  levelIdx_inner_lt := fun ⟨l, hlt⟩ va hl => by
    match l with
    | 0 => simp at hl
    | 1 =>
      have : ((va >>> 21) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
      simpa [BitVec.lt_def] using this
    | 2 =>
      have : ((va >>> 12) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
      simpa [BitVec.lt_def] using this
  userValid_iff := fun va => by
    constructor
    · intro hall
      have h0 : (va >>> 30).toNat < 3 := by simpa using hall ⟨0, by decide⟩
      have h0bv : va >>> 30 < 3#32 := by simpa [BitVec.lt_def] using h0
      clear * - h0bv; bv_decide
    · intro hlt ⟨l, hl_lt⟩
      match l with
      | 0 =>
        simp only [↓reduceIte]
        have : va >>> 30 < 3#32 := by clear * - hlt; bv_decide
        simpa [BitVec.lt_def] using this
      | 1 =>
        have : ((va >>> 21) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
        simpa [BitVec.lt_def] using this
      | 2 =>
        simp only [OfNat.ofNat_ne_zero, ↓reduceIte]
        have : ((va >>> 12) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
        simpa [BitVec.lt_def] using this
  vpage_iff := fun va va' => by
    unfold vpageOf
    constructor
    · intro hvp ⟨l, hl_lt⟩
      match l with
      | 0 =>
        have : va' >>> 30 = va >>> 30 := by clear * - hvp; bv_decide
        exact congrArg BitVec.toNat this
      | 1 =>
        have : ((va' >>> 21) &&& 0x1FF#32) = ((va >>> 21) &&& 0x1FF#32) := by clear * - hvp; bv_decide
        exact congrArg BitVec.toNat this
      | 2 =>
        have : ((va' >>> 12) &&& 0x1FF#32) = ((va >>> 12) &&& 0x1FF#32) := by clear * - hvp; bv_decide
        exact congrArg BitVec.toNat this
    · intro hall
      have h0 : (va' >>> 30).toNat = (va >>> 30).toNat := by simpa using hall ⟨0, by decide⟩
      have h1 : ((va' >>> 21) &&& 0x1FF#32).toNat = ((va >>> 21) &&& 0x1FF#32).toNat := by
        simpa using hall ⟨1, by decide⟩
      have h2 : ((va' >>> 12) &&& 0x1FF#32).toNat = ((va >>> 12) &&& 0x1FF#32).toNat := by
        simpa using hall ⟨2, by decide⟩
      have hb0 : va' >>> 30 = va >>> 30 := BitVec.eq_of_toNat_eq h0
      have hb1 : ((va' >>> 21) &&& 0x1FF#32) = ((va >>> 21) &&& 0x1FF#32) := BitVec.eq_of_toNat_eq h1
      have hb2 : ((va' >>> 12) &&& 0x1FF#32) = ((va >>> 12) &&& 0x1FF#32) := BitVec.eq_of_toNat_eq h2
      clear * - hb0 hb1 hb2; bv_decide
  shareAndCopy := fun sOps src dst supply => shareAndCopy64 sOps src dst supply
  shareAndCopy_spec := share_and_copy_e64_format_spec
  cowLeaf := fun sOps slot phys0 => cowLeaf64 sOps slot phys0
  cowLeaf_spec := fun slot phys0 hOwns hBound => cow_leaf_e64_phys_spec slot phys0 hOwns hBound
  owns_default := by decide
  freeLeafTable := fun sOps tbl supply => do
    let (_, (supply', tbl')) ←
      free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry unitSupplyOps (withSlots sOps) () (supply, tbl) 0#usize tbl.len
    ok (tbl', supply')
  freeLeafTable_spec := fun tbl rel => by
    have h := free_leaf_table_e64_spec unitSupplyOps relCountOps (fun r f => r f)
      (fun _ _ _ => rfl) (fun r p => ⟨_, rfl, fun _ => rfl⟩) tbl () rel
    step with h as ⟨rel', tbl', hlen, hclr, hrel⟩
    refine ⟨hlen, fun k hk => (hclr k hk).1, fun f => ?_⟩
    rw [hrel f]
    congr 1
    induction tbl.length with
    | zero => rfl
    | succ n ih =>
      unfold ownedCountPrefix ownedCountSlice
      rw [ih]; rfl

/-- **Mode 3: 64-bit Compat/Long 4-level Paging**
    (`Entry64`, `PML4[0] → PDPT[0..2] → PD[0..511] → PT[0..511]`). -/
def compatFormat : PagingFormat where
  Entry := Entry64
  instInhab := inferInstance
  instEntry := inferInstance
  owns := entry64Owns
  frame := pteFrame64
  frameBound := 0x100_0000_0000#64
  depth := 3
  rootSize := 512
  innerSize := 512
  maxTableSize := 512
  rootSize_le := by decide
  innerSize_le := by decide
  userLimit := fun l =>
    match l.1 with
    | 0 => 1
    | 1 => 3
    | _ => 512
  userLimit_root_le := by decide
  userLimit_inner_le := fun ⟨l, hlt⟩ hl => by
    match l with
    | 0 => simp at hl
    | 1 => simp
    | 2 => simp
    | 3 => simp
  levelIdx := fun l va =>
    match l.1 with
    | 0 => 0
    | 1 => (va >>> 30).toNat
    | 2 => ((va >>> 21) &&& 0x1FF#32).toNat
    | _ => ((va >>> 12) &&& 0x1FF#32).toNat
  levelIdx_root_lt := fun _ => by simp
  levelIdx_inner_lt := fun ⟨l, hlt⟩ va hl => by
    match l with
    | 0 => simp at hl
    | 1 =>
      have : va >>> 30 < 512#32 := by clear * - va; bv_decide
      simpa [BitVec.lt_def] using this
    | 2 =>
      have : ((va >>> 21) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
      simpa [BitVec.lt_def] using this
    | 3 =>
      have : ((va >>> 12) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
      simpa [BitVec.lt_def] using this
  userValid_iff := fun va => by
    constructor
    · intro hall
      have h1 : (va >>> 30).toNat < 3 := by simpa using hall ⟨1, by decide⟩
      have h1bv : va >>> 30 < 3#32 := by simpa [BitVec.lt_def] using h1
      clear * - h1bv; bv_decide
    · intro hlt ⟨l, hl_lt⟩
      match l with
      | 0 => simp
      | 1 =>
        have : va >>> 30 < 3#32 := by clear * - hlt; bv_decide
        simpa [BitVec.lt_def] using this
      | 2 =>
        have : ((va >>> 21) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
        simpa [BitVec.lt_def] using this
      | 3 =>
        have : ((va >>> 12) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
        simpa [BitVec.lt_def] using this
  vpage_iff := fun va va' => by
    unfold vpageOf
    constructor
    · intro hvp ⟨l, hl_lt⟩
      match l with
      | 0 => rfl
      | 1 =>
        have : va' >>> 30 = va >>> 30 := by clear * - hvp; bv_decide
        exact congrArg BitVec.toNat this
      | 2 =>
        have : ((va' >>> 21) &&& 0x1FF#32) = ((va >>> 21) &&& 0x1FF#32) := by clear * - hvp; bv_decide
        exact congrArg BitVec.toNat this
      | 3 =>
        have : ((va' >>> 12) &&& 0x1FF#32) = ((va >>> 12) &&& 0x1FF#32) := by clear * - hvp; bv_decide
        exact congrArg BitVec.toNat this
    · intro hall
      have h1 : (va' >>> 30).toNat = (va >>> 30).toNat := by simpa using hall ⟨1, by decide⟩
      have h2 : ((va' >>> 21) &&& 0x1FF#32).toNat = ((va >>> 21) &&& 0x1FF#32).toNat := by
        simpa using hall ⟨2, by decide⟩
      have h3 : ((va' >>> 12) &&& 0x1FF#32).toNat = ((va >>> 12) &&& 0x1FF#32).toNat := by
        simpa using hall ⟨3, by decide⟩
      have hb1 : va' >>> 30 = va >>> 30 := BitVec.eq_of_toNat_eq h1
      have hb2 : ((va' >>> 21) &&& 0x1FF#32) = ((va >>> 21) &&& 0x1FF#32) := BitVec.eq_of_toNat_eq h2
      have hb3 : ((va' >>> 12) &&& 0x1FF#32) = ((va >>> 12) &&& 0x1FF#32) := BitVec.eq_of_toNat_eq h3
      clear * - hb1 hb2 hb3; bv_decide
  shareAndCopy := fun sOps src dst supply => shareAndCopy64 sOps src dst supply
  shareAndCopy_spec := share_and_copy_e64_format_spec
  cowLeaf := fun sOps slot phys0 => cowLeaf64 sOps slot phys0
  cowLeaf_spec := fun slot phys0 hOwns hBound => cow_leaf_e64_phys_spec slot phys0 hOwns hBound
  owns_default := by decide
  freeLeafTable := fun sOps tbl supply => do
    let (_, (supply', tbl')) ←
      free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry unitSupplyOps (withSlots sOps) () (supply, tbl) 0#usize tbl.len
    ok (tbl', supply')
  freeLeafTable_spec := fun tbl rel => by
    have h := free_leaf_table_e64_spec unitSupplyOps relCountOps (fun r f => r f)
      (fun _ _ _ => rfl) (fun r p => ⟨_, rfl, fun _ => rfl⟩) tbl () rel
    step with h as ⟨rel', tbl', hlen, hclr, hrel⟩
    refine ⟨hlen, fun k hk => (hclr k hk).1, fun f => ?_⟩
    rw [hrel f]
    congr 1
    induction tbl.length with
    | zero => rfl
    | succ n ih =>
      unfold ownedCountPrefix ownedCountSlice
      rw [ih]; rfl

end X86.TreeRefinement
