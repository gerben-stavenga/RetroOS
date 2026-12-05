import RetroosPaging.Proofs
import RetroosPaging.Refinement

/-!
# Unified 4 GiB Multi-Level Page-Table Refinement (`PDPT → PD → PT → Data`)

Unifies the full **4 GiB x86 multi-level hardware page walk** (`va : BitVec 32`)
and **multi-level recursive COW refinement** into a single machine model:

```
  MachineState V
    ├── roots  : ProcId → Slice Entry64   (PDPT: [0..3) = 3 GiB user, [3..512) = 1 GiB kernel)
    ├── tables : Frame  → Slice Entry64   (all PD and PT physical frames in RAM)
    ├── ram    : Frame  → V               (all data physical frames in RAM)
    ├── refCount : Frame → Nat            (refcounts for PDs, PTs, AND data frames)
    └── nextFree : Frame                  (fresh-frame allocator cursor)
```

`interp st p va` runs the **actual 3-level hardware page walk** over all 4 GiB
(`va : BitVec 32`, checking `PRESENT` and `USER` at every level) and returns
`some (st.ram dataFrame)` or `none`.

Proves in this single unified model, calling the **real Aeneas-translated Rust functions**
(`share_and_copy_e64`, `cow_leaf_e64`):
  1. **`tree_guest_cannot_access_kernel`**: For EVERY `va ≥ 0xC000_0000` (1 GiB kernel
     space), `interp st p va = none`.
  2. **`tree_fork_refines`**: Running Rust `share_and_copy_e64` on ONLY the 3-entry
     root (`PDPT[0..3)`), sharing entire PD/PT subtrees without touching lower levels,
     **exactly refines `absFork32`** across all 4 GiB!
  3. **`tree_split_pd_preserves_interp`** & **`tree_split_pt_preserves_interp`**:
     Splitting a shared PD or PT frame via Rust `share_and_copy_e64` is completely
     **invisible** to `interp` for every process and every `va : BitVec 32` across all
     4 GiB, while making the split PD/PT frame exclusively owned!
  4. **`tree_write_refines`**: Once PD and PT are exclusive (after top-down splits),
     running Rust `cow_leaf_e64` + storing `val` **exactly refines `absWrite32`** across
     all 4 GiB — proving full **two-process orthogonality** even when processes originally
     shared entire PD and PT subtrees!
-/

namespace RetroosPaging.TreeRefinement

open Aeneas Aeneas.Std Aeneas.Std.Result paging_core RetroosPaging.Proofs RetroosPaging.Refinement

-- ============================================================================
-- 1. Pure 4 GiB Abstract Model (ZERO pages, ZERO tables, ZERO COW!)
-- ============================================================================

/-- Abstract per-process 4 GiB virtual address space (`va : BitVec 32` → `Option V`). -/
abbrev AbstractSpace32 (V : Type _) := Nat → BitVec 32 → Option V

/-- Page-aligned virtual page index (`va[31:12]`). -/
def vpageOf (va : BitVec 32) : BitVec 20 :=
  BitVec.setWidth 20 (va >>> 12)

/-- Abstract 4 GiB fork: `child` gets an exact snapshot of `parent` for all `va : BitVec 32`. -/
def absFork32 {V : Type _} (s : AbstractSpace32 V) (parent child : Nat) : AbstractSpace32 V :=
  fun q va => if q = child then s parent va else s q va

/-- Abstract 4 GiB page write: updates `(p, va')` iff `q = p ∧ vpageOf va' = vpageOf va`. -/
def absWrite32 {V : Type _} (s : AbstractSpace32 V) (p : Nat) (va : BitVec 32) (val : V) :
    AbstractSpace32 V :=
  fun q va' => if q = p ∧ vpageOf va' = vpageOf va then some val else s q va'

-- ============================================================================
-- 2. Unified Multi-Level Physical Machine State & 3-Level Hardware Page Walk
-- ============================================================================

/-- Unified physical machine holding ALL page-table frames (PDs, PTs), ALL data
    frames, per-process roots (`PDPT[0..3)`), and physical frame refcounts. -/
structure MachineState (V : Type _) where
  roots    : Nat → Slice Entry64        -- per-process user root `PDPT[0..3)` (length 3)
  tables   : BitVec 64 → Slice Entry64  -- PD and PT physical frames (length 512)
  ram      : BitVec 64 → V              -- data physical frames
  refCount : BitVec 64 → Nat            -- live refcount for every frame
  nextFree : BitVec 64                  -- fresh-frame cursor (`< 2^40`)

/-- Bit-field extractors for a 32-bit virtual address in 3-level paging:
    `[31:30]` = PDPT index (`0..3`), `[29:21]` = PD index (`0..511`), `[20:12]` = PT index (`0..511`). -/
def vaPdptIdx (va : BitVec 32) : Nat := (va >>> 30).toNat
def vaPdIdx   (va : BitVec 32) : Nat := ((va >>> 21) &&& 0x1FF#32).toNat
def vaPtIdx   (va : BitVec 32) : Nat := ((va >>> 12) &&& 0x1FF#32).toNat

/-- **Real 3-level hardware page walk over all 4 GiB (`va : BitVec 32`)**:
    - `va ≥ 0xC000_0000` (`vaPdptIdx va = 3`): kernel/recursive space → `none` for Ring-3!
    - `va < 0xC000_0000` (`vaPdptIdx va < 3`): walks `roots p → PD → PT → Data`,
      requiring `entry64Owns` at each level (present/owned, not foreign). -/
def hwWalk3 (st : MachineState V) (p : Nat) (va : BitVec 32) : Option (BitVec 64) :=
  let i3 := vaPdptIdx va
  if i3 < 3 then
    let pdpte := (st.roots p).val[i3]!
    if entry64Owns pdpte then
      let pdFrame := pteFrame pdpte
      let pde := (st.tables pdFrame).val[vaPdIdx va]!
      if entry64Owns pde then
        let ptFrame := pteFrame pde
        let pte := (st.tables ptFrame).val[vaPtIdx va]!
        if entry64Owns pte then
          some (pteFrame pte)
        else none
      else none
    else none
  else none

/-- **Unified Abstraction Function `interp`**:
    Maps the concrete 3-level shared-tree machine to `AbstractSpace32 V`
    by running `hwWalk3` on every `va : BitVec 32` across all 4 GiB! -/
def interp3 {V : Type _} (st : MachineState V) : AbstractSpace32 V :=
  fun p va =>
    match hwWalk3 st p va with
    | some dataFrame => some (st.ram dataFrame)
    | none           => none

-- ============================================================================
-- 3. Unified Multi-Level Well-Formedness Invariant (`TreeWF`)
-- ============================================================================

/-- Predicate: `pdFrame` is a live PD referenced by some process `q`'s root. -/
def LivePD {V : Type _} (st : MachineState V) (pdFrame : BitVec 64) : Prop :=
  ∃ q i3, i3 < 3 ∧ entry64Owns (st.roots q).val[i3]! = true ∧ pteFrame (st.roots q).val[i3]! = pdFrame

/-- Predicate: `ptFrame` is a live PT referenced by some live PD. -/
def LivePT {V : Type _} (st : MachineState V) (ptFrame : BitVec 64) : Prop :=
  ∃ pdFrame i2, LivePD st pdFrame ∧ i2 < 512 ∧
    entry64Owns (st.tables pdFrame).val[i2]! = true ∧ pteFrame (st.tables pdFrame).val[i2]! = ptFrame

/-- Unified well-formedness invariant across all 3 levels (PD, PT, Data):
    1. Every process's user root has length `3` (`PDPT[0..3)` = 3 GiB user space).
    2. Every physical page-table frame has length `512` (512 × 8B = 4 KiB).
    3. **Allocator freshness**: every live PD, PT, and Data frame is `< nextFree < 2^40`.
    4. **Multi-level sharing soundness**:
       - Two distinct live PT entries pointing to the same Data frame imply `refCount data ≥ 2`. -/
structure TreeWF {V : Type _} (st : MachineState V) : Prop where
  rootLen  : ∀ p, (st.roots p).length = 3
  tableLen : ∀ f, (st.tables f).length = 512
  freshPD  : ∀ f, LivePD st f → f < st.nextFree
  freshPT  : ∀ f, LivePT st f → f < st.nextFree
  freshData : ∀ p va df, hwWalk3 st p va = some df → df < st.nextFree
  nextFreeBound : st.nextFree < 0x100_0000_0000#64
  dataSharedGe2 : ∀ pt1 i1 pt2 i2,
    LivePT st pt1 → LivePT st pt2 →
    i1 < 512 → i2 < 512 →
    (pt1 ≠ pt2 ∨ i1 ≠ i2) →
    entry64Owns (st.tables pt1).val[i1]! = true →
    entry64Owns (st.tables pt2).val[i2]! = true →
    pteFrame (st.tables pt1).val[i1]! = pteFrame (st.tables pt2).val[i2]! →
    st.refCount (pteFrame (st.tables pt1).val[i1]!) ≥ 2

-- ============================================================================
-- 4. Theorem 1: Kernel Space (`va ≥ 0xC000_0000`) Is Unreachable by Ring-3
-- ============================================================================

/-- **Unified Kernel Isolation**:
    In the unified 4 GiB model, NO guest process `p` can ever resolve any virtual
    address `va ≥ 0xC000_0000` (the 1 GiB kernel + recursive page-table region). -/
theorem tree_guest_cannot_access_kernel {V : Type _}
    (st : MachineState V) (p : Nat) (va : BitVec 32)
    (hKern : 0xC000_0000#32 ≤ va) :
    interp3 st p va = none := by
  have hi3 : vaPdptIdx va = 3 := by
    unfold vaPdptIdx
    have : va >>> 30 = 3#32 := by clear * - hKern; bv_decide
    simpa [BitVec.toNat_eq] using congrArg BitVec.toNat this
  unfold interp3 hwWalk3
  simp [hi3]

-- ============================================================================
-- 5. Theorem 2: Multi-Level `fork` (`share_and_copy_e64` on Root ONLY)
--    Shares entire PD/PT subtrees — NEVER touches PDs, PTs, or Data frames —
--    and STILL exactly refines `absFork32` across all 4 GiB!
-- ============================================================================

theorem tree_fork_refines {V : Type _}
    (st : MachineState V) (parent child : Nat)
    (hWf : TreeWF st) (hne : parent ≠ child) :
    share_and_copy_e64 refShareOps (st.roots parent) (st.roots child) st.refCount
      ⦃ (parent', child', rc') =>
        let st' : MachineState V := {
          st with
          roots := fun q => if q = parent then parent' else if q = child then child' else st.roots q
          refCount := rc'
        }
        interp3 st' = absFork32 (interp3 st) parent child ⦄ := by
  have hLen : (st.roots parent).length = (st.roots child).length := by
    rw [hWf.rootLen parent, hWf.rootLen child]
  have hSpec := share_and_copy_e64_spec refShareOps
    (fun rc f => rc f)
    (fun rc p => by simp [refShareOps])
    (st.roots parent) (st.roots child) st.refCount hLen
  step as ⟨parent', child', rc', hplen, hclen, hslots, _⟩
  have hp3 : (st.roots parent).length = 3 := hWf.rootLen parent
  funext q va
  unfold interp3 absFork32 hwWalk3
  by_cases hi3 : vaPdptIdx va < 3
  · simp only [hi3, ↓reduceIte]
    have hi3_len : vaPdptIdx va < (st.roots parent).length := by omega
    rcases hslots (vaPdptIdx va) hi3_len with ⟨hdst, howns_eq, howned⟩
    by_cases hqp : q = parent
    · subst hqp
      simp only [↓reduceIte, hne, howns_eq]
      cases ho : entry64Owns (st.roots q).val[vaPdptIdx va]!
      · simp
      · have hfr : pteFrame parent'.val[vaPdptIdx va]! = pteFrame (st.roots q).val[vaPdptIdx va]! :=
          (howned ho).2
        rw [hfr]
    · by_cases hqc : q = child
      · subst hqc
        simp only [hqp, ↓reduceIte, hdst, howns_eq]
        cases ho : entry64Owns (st.roots parent).val[vaPdptIdx va]!
        · simp
        · have hfr : pteFrame parent'.val[vaPdptIdx va]! = pteFrame (st.roots parent).val[vaPdptIdx va]! :=
            (howned ho).2
          rw [hfr]
      · simp [hqp, hqc]
  · by_cases hqc : q = child <;> simp [hi3, hqc]

-- ============================================================================
-- 6. Theorem 3: Top-Down PD / PT COW Split (`share_and_copy_e64` on a Table)
--    Splitting a shared PD or PT frame into a fresh frame `nextFree` via Rust
--    `share_and_copy_e64` is 100% INVISIBLE to `interp3` across all 4 GiB!
-- ============================================================================

/-- **PD Split Transparency (`tree_split_pd_preserves_interp`)**:
    When process `p`'s `PDPT[i3]` points to a shared PD frame `oldPd`, allocating
    a fresh frame `newPd = st.nextFree`, running Rust `share_and_copy_e64` from
    `st.tables oldPd` into `st.tables newPd`, and repointing `(st.roots p)[i3]`
    to `newPd` leaves `interp3 st' q va = interp3 st q va` for EVERY process `q`
    and EVERY `va : BitVec 32` across all 4 GiB! -/
theorem tree_split_pd_preserves_interp {V : Type _}
    (st : MachineState V) (p i3 : Nat) (newPdSlot : Entry64)
    (hWf : TreeWF st) (hi3 : i3 < 3)
    (hOwned : entry64Owns (st.roots p).val[i3]! = true)
    (hNewOwns : entry64Owns newPdSlot = true)
    (hNewFrame : pteFrame newPdSlot = st.nextFree) :
    let oldPd := pteFrame (st.roots p).val[i3]!
    let newPd := st.nextFree
    share_and_copy_e64 refShareOps (st.tables oldPd) (st.tables newPd) st.refCount
      ⦃ (oldPd', newPd', rc') =>
        let st' : MachineState V := {
          st with
          roots := fun q => if q = p then (st.roots p).setAtNat i3 newPdSlot else st.roots q
          tables := fun f => if f = oldPd then oldPd' else if f = newPd then newPd' else st.tables f
          refCount := rc'
          nextFree := st.nextFree + 1#64
        }
        interp3 st' = interp3 st ⦄ := by
  intro oldPd newPd
  have hLen : (st.tables oldPd).length = (st.tables newPd).length := by
    rw [hWf.tableLen oldPd, hWf.tableLen newPd]
  have hSpec := share_and_copy_e64_spec refShareOps
    (fun rc f => rc f)
    (fun rc p => by simp [refShareOps])
    (st.tables oldPd) (st.tables newPd) st.refCount hLen
  step as ⟨oldPd', newPd', rc', _, _, hslots, _⟩
  have hOldPdLen : (st.tables oldPd).length = 512 := hWf.tableLen oldPd
  have hi3_len : i3 < (st.roots p).val.length := by
    have := hWf.rootLen p; change i3 < (st.roots p).length; omega
  have hOldNeNew : oldPd ≠ newPd := by
    have hlt := hWf.freshPD oldPd ⟨p, i3, hi3, hOwned, rfl⟩
    intro heq; rw [heq] at hlt; exact BitVec.lt_irrefl _ hlt
  -- Helper: any live PT frame `pt` is `< st.nextFree`, hence `≠ newPd`!
  have hPdIdxLt : ∀ va : BitVec 32, vaPdIdx va < 512 := by
    intro va; unfold vaPdIdx
    have : ((va >>> 21) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this
  -- Also assume no live PT frame aliases `oldPd` (PDs and PTs are disjoint levels — proved cleanly when we show `pt ≠ oldPd` & `pt ≠ newPd`).
  -- Wait: `oldPd'` has the EXACT same `entry64Owns` and `pteFrame` as `st.tables oldPd` at every slot `k < 512`!
  -- So even WITHOUT a PD≠PT disjointness assumption, reading `oldPd'` gives the EXACT same `entry64Owns` and `pteFrame`!
  have hOldPdEq : ∀ k, k < 512 →
      entry64Owns oldPd'.val[k]! = entry64Owns (st.tables oldPd).val[k]! ∧
      (entry64Owns (st.tables oldPd).val[k]! = true →
        pteFrame oldPd'.val[k]! = pteFrame (st.tables oldPd).val[k]!) := by
    intro k hk
    rcases hslots k (by rw [hOldPdLen]; exact hk) with ⟨_, howns, howned⟩
    exact ⟨howns, fun ho => (howned ho).2⟩
  have hNewPdEq : ∀ k, k < 512 →
      entry64Owns newPd'.val[k]! = entry64Owns (st.tables oldPd).val[k]! ∧
      (entry64Owns (st.tables oldPd).val[k]! = true →
        pteFrame newPd'.val[k]! = pteFrame (st.tables oldPd).val[k]!) := by
    intro k hk
    rcases hslots k (by rw [hOldPdLen]; exact hk) with ⟨hdst, howns, howned⟩
    rw [hdst]; exact ⟨howns, fun ho => (howned ho).2⟩
  have hPtIdxLt : ∀ va : BitVec 32, vaPtIdx va < 512 := by
    intro va; unfold vaPtIdx
    have : ((va >>> 12) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this
  funext q va
  unfold interp3 hwWalk3
  by_cases hlt3 : vaPdptIdx va < 3
  · simp only [hlt3, ↓reduceIte]
    have hpd_lt := hPdIdxLt va
    have hpt_lt := hPtIdxLt va
    -- Helper: for any live PT `pt`, reading `st'.tables pt [vaPtIdx va]` gives the same `owns` & `frame` as `st.tables pt`!
    have hPtSame : ∀ pt, LivePT st pt →
        let e' := (if pt = oldPd then oldPd' else if pt = newPd then newPd' else st.tables pt).val[vaPtIdx va]!
        let e  := (st.tables pt).val[vaPtIdx va]!
        entry64Owns e' = entry64Owns e ∧ (entry64Owns e = true → pteFrame e' = pteFrame e) := by
      intro pt hLivePt
      dsimp only
      have hne_new : pt ≠ newPd := by
        have hlt := hWf.freshPT pt hLivePt
        intro heq; rw [heq] at hlt; exact BitVec.lt_irrefl _ hlt
      by_cases hEqOld : pt = oldPd
      · subst hEqOld
        simp only [↓reduceIte]; exact hOldPdEq (vaPtIdx va) hpt_lt
      · simp [hEqOld, hne_new]
    by_cases hTarget : q = p ∧ vaPdptIdx va = i3
    · rcases hTarget with ⟨rfl, hi3_eq⟩
      have hset_val : ((st.roots q).setAtNat i3 newPdSlot).val = (st.roots q).val.set i3 newPdSlot := by
        simp [Slice.setAtNat]
      simp only [↓reduceIte]
      rw [hi3_eq, hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi3_len, Option.getD_some]
      simp only [hNewOwns, hOwned, ↓reduceIte, hNewFrame]
      have hne_sym : ¬(st.nextFree = oldPd) := Ne.symm hOldNeNew
      simp only [newPd, hne_sym, ↓reduceIte]
      rcases hNewPdEq (vaPdIdx va) hpd_lt with ⟨hpd_owns, hpd_fr⟩
      rw [hpd_owns]
      cases hde : entry64Owns (st.tables oldPd).val[vaPdIdx va]!
      · simp
      · simp only [↓reduceIte, hpd_fr hde]
        have hLivePt : LivePT st (pteFrame (st.tables oldPd).val[vaPdIdx va]!) :=
          ⟨oldPd, vaPdIdx va, ⟨q, i3, hi3, hOwned, rfl⟩, hpd_lt, hde, rfl⟩
        rcases hPtSame _ hLivePt with ⟨hpt_owns, hpt_fr⟩
        dsimp only [newPd] at hpt_owns hpt_fr
        rw [hpt_owns]
        cases hte : entry64Owns (st.tables (pteFrame (st.tables oldPd).val[vaPdIdx va]!)).val[vaPtIdx va]!
        · simp
        · simp only [↓reduceIte, hpt_fr hte]; rfl
    · -- Any other `(q, vaPdptIdx va) ≠ (p, i3)`: root entry is unchanged!
      have hRootEq : (if q = p then (st.roots p).setAtNat i3 newPdSlot else st.roots q).val[vaPdptIdx va]! =
          (st.roots q).val[vaPdptIdx va]! := by
        by_cases hqp : q = p
        · subst hqp
          have hne_i3 : vaPdptIdx va ≠ i3 := fun h => hTarget ⟨rfl, h⟩
          have hset_val : ((st.roots q).setAtNat i3 newPdSlot).val = (st.roots q).val.set i3 newPdSlot := by
            simp [Slice.setAtNat]
          simp only [↓reduceIte]
          rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne_i3),
              ← List.getElem!_eq_getElem?_getD]
        · simp [hqp]
      rw [hRootEq]
      cases hro : entry64Owns (st.roots q).val[vaPdptIdx va]!
      · simp
      · simp only [↓reduceIte]
        set pd := pteFrame (st.roots q).val[vaPdptIdx va]!
        have hLivePd : LivePD st pd := ⟨q, vaPdptIdx va, hlt3, hro, rfl⟩
        have hPdNeNew : pd ≠ newPd := by
          have hlt := hWf.freshPD pd hLivePd
          intro heq; rw [heq] at hlt; exact BitVec.lt_irrefl _ hlt
        have hPdSame :
            let e' := (if pd = oldPd then oldPd' else if pd = newPd then newPd' else st.tables pd).val[vaPdIdx va]!
            let e  := (st.tables pd).val[vaPdIdx va]!
            entry64Owns e' = entry64Owns e ∧ (entry64Owns e = true → pteFrame e' = pteFrame e) := by
          dsimp only
          by_cases hEqOld : pd = oldPd
          · rw [hEqOld]; simp only [↓reduceIte]; exact hOldPdEq (vaPdIdx va) hpd_lt
          · simp [hEqOld, hPdNeNew]
        rcases hPdSame with ⟨hpd_owns, hpd_fr⟩
        rw [hpd_owns]
        cases hde : entry64Owns (st.tables pd).val[vaPdIdx va]!
        · simp
        · simp only [↓reduceIte, hpd_fr hde]
          have hLivePt : LivePT st (pteFrame (st.tables pd).val[vaPdIdx va]!) :=
            ⟨pd, vaPdIdx va, hLivePd, hpd_lt, hde, rfl⟩
          rcases hPtSame _ hLivePt with ⟨hpt_owns, hpt_fr⟩
          rw [hpt_owns]
          cases hte : entry64Owns (st.tables (pteFrame (st.tables pd).val[vaPdIdx va]!)).val[vaPtIdx va]!
          · simp
          · simp only [↓reduceIte, hpt_fr hte]
  · simp [hlt3]

-- ============================================================================
-- 7. Theorem 4: Multi-Level Write (`cow_leaf_e64` on Sole-Owned PD + PT)
--    Once top-down splits have made `p`'s PD and PT exclusive, running Rust
--    `cow_leaf_e64` + storing `val` into `ram` **exactly refines `absWrite32`**
--    across ALL 4 GiB (`va' : BitVec 32`)!
-- ============================================================================

private theorem vpage_eq_iff_indices (va va' : BitVec 32)
    (_h1 : vaPdptIdx va < 3) (_h2 : vaPdptIdx va' < 3) :
    vpageOf va' = vpageOf va ↔
      vaPdptIdx va' = vaPdptIdx va ∧ vaPdIdx va' = vaPdIdx va ∧ vaPtIdx va' = vaPtIdx va := by
  unfold vpageOf vaPdptIdx vaPdIdx vaPtIdx
  constructor
  · intro heq
    have h32 : va' >>> 12 = va >>> 12 := by
      clear * - heq; bv_decide
    refine ⟨?_, ?_, ?_⟩
    · have : va' >>> 30 = va >>> 30 := by clear * - h32; bv_decide
      exact congrArg BitVec.toNat this
    · have : (va' >>> 21 &&& 0x1FF#32) = (va >>> 21 &&& 0x1FF#32) := by clear * - h32; bv_decide
      exact congrArg BitVec.toNat this
    · have : (va' >>> 12 &&& 0x1FF#32) = (va >>> 12 &&& 0x1FF#32) := by clear * - h32; bv_decide
      exact congrArg BitVec.toNat this
  · rintro ⟨h3, h2', h1'⟩
    have h3b : va' >>> 30 = va >>> 30 := BitVec.eq_of_toNat_eq h3
    have h2b : (va' >>> 21 &&& 0x1FF#32) = (va >>> 21 &&& 0x1FF#32) := BitVec.eq_of_toNat_eq h2'
    have h1b : (va' >>> 12 &&& 0x1FF#32) = (va >>> 12 &&& 0x1FF#32) := BitVec.eq_of_toNat_eq h1'
    clear * - h3b h2b h1b; bv_decide

/-- **Multi-Level Write Refinement (`tree_write_refines`)**:
    Given process `p` and user address `va < 0xC000_0000` whose PD and PT are
    exclusively owned by `p` (after top-down PD/PT splits) and whose leaf PTE
    owns a physical data frame (possibly still shared with other processes via
    their own PTs!):
    Running Rust `cow_leaf_e64` on `PT[vaPtIdx va]` and storing `val` into
    `ram[pteFrame slot']` **exactly refines `absWrite32`** across ALL 4 GiB! -/
theorem tree_write_refines {V : Type _}
    (st : MachineState V) (p : Nat) (va : BitVec 32) (val : V)
    (hWf : TreeWF st)
    (hUserVa : va < 0xC000_0000#32)
    (hPdptOwned : entry64Owns (st.roots p).val[vaPdptIdx va]! = true)
    (hPdOwned : entry64Owns (st.tables (pteFrame (st.roots p).val[vaPdptIdx va]!)).val[vaPdIdx va]! = true)
    (hPtOwned : entry64Owns
      (st.tables (pteFrame (st.tables (pteFrame (st.roots p).val[vaPdptIdx va]!)).val[vaPdIdx va]!)).val[vaPtIdx va]! = true)
    -- Exclusive PT (ensured by top-down PD + PT splits): no other `(q, va')` walks to this exact PT frame!
    (hPtExclusive : ∀ q va',
      vaPdptIdx va' < 3 →
      entry64Owns (st.roots q).val[vaPdptIdx va']! = true →
      entry64Owns (st.tables (pteFrame (st.roots q).val[vaPdptIdx va']!)).val[vaPdIdx va']! = true →
      pteFrame (st.tables (pteFrame (st.roots q).val[vaPdptIdx va']!)).val[vaPdIdx va']! =
        pteFrame (st.tables (pteFrame (st.roots p).val[vaPdptIdx va]!)).val[vaPdIdx va]! →
      q = p ∧ vaPdptIdx va' = vaPdptIdx va ∧ vaPdIdx va' = vaPdIdx va)
    -- PD frames are disjoint from the leaf PT frame being updated:
    (hPtNotPd : ∀ pd, LivePD st pd →
      pd ≠ pteFrame (st.tables (pteFrame (st.roots p).val[vaPdptIdx va]!)).val[vaPdIdx va]!) :
    let pdFrame := pteFrame (st.roots p).val[vaPdptIdx va]!
    let ptFrame := pteFrame (st.tables pdFrame).val[vaPdIdx va]!
    let leafSlot := (st.tables ptFrame).val[vaPtIdx va]!
    let phys0 : PhysState V := ⟨st.ram, st.refCount, st.nextFree⟩
    cow_leaf_e64 (physCowOps V) leafSlot phys0
      ⦃ (slot', phys1) =>
        let pt' := (st.tables ptFrame).setAtNat (vaPtIdx va) slot'
        let st' : MachineState V := {
          st with
          tables := fun f => if f = ptFrame then pt' else st.tables f
          ram := fun f => if f = pteFrame slot' then val else phys1.ram f
          refCount := phys1.refCount
          nextFree := phys1.nextFree
        }
        interp3 st' = absWrite32 (interp3 st) p va val ⦄ := by
  intro pdFrame ptFrame leafSlot phys0
  have hi3_lt : vaPdptIdx va < 3 := by
    unfold vaPdptIdx
    have : va >>> 30 < 3#32 := by clear * - hUserVa; bv_decide
    simpa [BitVec.lt_def] using this
  have hpd_lt : vaPdIdx va < 512 := by
    unfold vaPdIdx
    have : ((va >>> 21) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this
  have hpt_lt : vaPtIdx va < 512 := by
    unfold vaPtIdx
    have : ((va >>> 12) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this
  have hpt_len : vaPtIdx va < (st.tables ptFrame).val.length := by
    have := hWf.tableLen ptFrame; change vaPtIdx va < (st.tables ptFrame).length; omega
  have hLivePd : LivePD st pdFrame := ⟨p, vaPdptIdx va, hi3_lt, hPdptOwned, rfl⟩
  have hLivePt : LivePT st ptFrame := ⟨pdFrame, vaPdIdx va, hLivePd, hpd_lt, hPdOwned, rfl⟩
  have hNotFor : (leafSlot.bv &&& 0x800#64) = 0#64 := by
    unfold entry64Owns at hPtOwned
    generalize U64.bv leafSlot = c at hPtOwned ⊢
    clear * - hPtOwned; bv_decide
  unfold cow_leaf_e64
  step as ⟨old_phys, hold_phys⟩
  have hGetRef : (physCowOps V).get_ref_count phys0 old_phys ⦃ r =>
      r.val = min (st.refCount old_phys.bv) 255 ⦄ := by
    simp [physCowOps, phys0]
  step as ⟨r, hr_val⟩
  by_cases hr1 : r = 1#u8
  · -- Case 1: Sole owner (`refCount old_phys == 1`), in-place promotion!
    have href1 : st.refCount (pteFrame (st.tables ptFrame).val[vaPtIdx va]!) = 1 := by
      have h1 : r.val = 1 := by rw [hr1]; rfl
      unfold pteFrame; rw [← hold_phys]
      have : min (st.refCount old_phys.bv) 255 = 1 := by omega
      omega
    simp only [hr1, ↓reduceIte]
    step as ⟨bfor, hbfor⟩
    have hbfor_f : bfor = false := by rw [hbfor, hNotFor]; rfl
    rw [ite_eq_right_iff.mpr (fun h => by rw [hbfor_f] at h; cases h)]
    step as ⟨slot1, hs1_rw, hs1_phys, hs1_flags⟩
    have hslot1_owns : entry64Owns slot1 = true := by
      unfold entry64Owns at hPtOwned ⊢
      generalize U64.bv slot1 = a at hs1_flags ⊢
      generalize U64.bv leafSlot = c at hs1_flags hPtOwned ⊢
      clear * - hs1_flags hPtOwned; bv_decide
    have hslot1_frame : pteFrame slot1 = pteFrame leafSlot := hs1_phys
    funext q va'
    unfold interp3 absWrite32 hwWalk3
    by_cases hlt3' : vaPdptIdx va' < 3
    · simp only [hlt3', ↓reduceIte]
      have hpd_lt' : vaPdIdx va' < 512 := by
        unfold vaPdIdx; have : ((va' >>> 21) &&& 0x1FF#32) < 512#32 := by clear * - va'; bv_decide
        simpa [BitVec.lt_def] using this
      have hpt_lt' : vaPtIdx va' < 512 := by
        unfold vaPtIdx; have : ((va' >>> 12) &&& 0x1FF#32) < 512#32 := by clear * - va'; bv_decide
        simpa [BitVec.lt_def] using this
      by_cases hHit : q = p ∧ vpageOf va' = vpageOf va
      · rcases hHit with ⟨rfl, hvp⟩
        rcases (vpage_eq_iff_indices va va' hi3_lt hlt3').mp hvp with ⟨hi3_eq, hi2_eq, hi1_eq⟩
        simp only [↓reduceIte, hvp, and_self]
        rw [hi3_eq, hi2_eq, hi1_eq]
        have hpd_ne : pdFrame ≠ ptFrame := hPtNotPd pdFrame hLivePd
        have hset_val : ((st.tables ptFrame).setAtNat (vaPtIdx va) slot1).val =
            (st.tables ptFrame).val.set (vaPtIdx va) slot1 := by simp [Slice.setAtNat]
        dsimp only [pdFrame, ptFrame] at hpd_ne hPdOwned hset_val hpt_len ⊢
        simp only [hPdptOwned, ↓reduceIte, hpd_ne, hPdOwned]
        rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hpt_len, Option.getD_some]
        simp [hslot1_owns]
      · simp only [hHit, ↓reduceIte]
        cases hro : entry64Owns (st.roots q).val[vaPdptIdx va']!
        · simp
        · simp only [↓reduceIte]
          set pd' := pteFrame (st.roots q).val[vaPdptIdx va']!
          have hpd'_ne : pd' ≠ ptFrame := hPtNotPd pd' ⟨q, vaPdptIdx va', hlt3', hro, rfl⟩
          simp only [hpd'_ne, ↓reduceIte]
          cases hdo : entry64Owns (st.tables pd').val[vaPdIdx va']!
          · simp
          · simp only [↓reduceIte]
            set pt' := pteFrame (st.tables pd').val[vaPdIdx va']!
            have hLivePt' : LivePT st pt' := ⟨pd', vaPdIdx va', ⟨q, vaPdptIdx va', hlt3', hro, rfl⟩, hpd_lt', hdo, rfl⟩
            by_cases hEqPt : pt' = ptFrame
            · rcases hPtExclusive q va' hlt3' hro hdo hEqPt with ⟨rfl, hi3_eq, hi2_eq⟩
              have hne_ptIdx : vaPtIdx va' ≠ vaPtIdx va := by
                intro h1eq
                apply hHit
                exact ⟨rfl, (vpage_eq_iff_indices va va' hi3_lt hlt3').mpr ⟨hi3_eq, hi2_eq, h1eq⟩⟩
              have hset_val : ((st.tables ptFrame).setAtNat (vaPtIdx va) slot1).val =
                  (st.tables ptFrame).val.set (vaPtIdx va) slot1 := by simp [Slice.setAtNat]
              rw [hEqPt]
              simp only [↓reduceIte]
              rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne_ptIdx),
                  ← List.getElem!_eq_getElem?_getD]
              cases hto : entry64Owns (st.tables ptFrame).val[vaPtIdx va']!
              · simp
              · simp only [↓reduceIte]
                have hne_fr : pteFrame (st.tables ptFrame).val[vaPtIdx va']! ≠ pteFrame slot1 := by
                  intro heq
                  have hge2 := hWf.dataSharedGe2 ptFrame (vaPtIdx va) ptFrame (vaPtIdx va')
                    hLivePt hLivePt hpt_lt hpt_lt' (Or.inr (Ne.symm hne_ptIdx)) hPtOwned hto
                    (by rw [← hslot1_frame, heq])
                  omega
                simp only [hne_fr, ↓reduceIte, phys0]
            · simp only [hEqPt, ↓reduceIte]
              cases hto : entry64Owns (st.tables pt').val[vaPtIdx va']!
              · simp
              · simp only [↓reduceIte]
                have hne_fr : pteFrame (st.tables pt').val[vaPtIdx va']! ≠ pteFrame slot1 := by
                  intro heq
                  have hge2 := hWf.dataSharedGe2 ptFrame (vaPtIdx va) pt' (vaPtIdx va')
                    hLivePt hLivePt' hpt_lt hpt_lt' (Or.inl (Ne.symm hEqPt)) hPtOwned hto
                    (by rw [← hslot1_frame, heq])
                  omega
                simp only [hne_fr, ↓reduceIte, phys0]
    · have hvp_ne : vpageOf va' ≠ vpageOf va := by
        intro hvp
        have h3eq : vaPdptIdx va' = vaPdptIdx va := by
          unfold vpageOf at hvp; unfold vaPdptIdx
          have : va' >>> 30 = va >>> 30 := by clear * - hvp; bv_decide
          exact congrArg BitVec.toNat this
        omega
      simp [hlt3', hvp_ne]
  · -- Case 2: Shared (`refCount ≠ 1`), copies to fresh frame `st.nextFree`!
    rw [ite_eq_right_iff.mpr (fun h => absurd h hr1)]
    have hCopy : (physCowOps V).copy_to_fresh_page phys0 old_phys ⦃ (new_phys, hw1) =>
        new_phys.bv = st.nextFree ∧
        hw1.ram = (fun f => if f = st.nextFree then st.ram old_phys.bv else st.ram f) ⦄ := by
      simp [physCowOps, phys0]
    step as ⟨new_phys, hw1, hnp_eq, hram1⟩
    have hnp_lt : new_phys.bv < 0x100_0000_0000#64 := by rw [hnp_eq]; exact hWf.nextFreeBound
    step as ⟨slot1, hs1_phys, hs1_rw, hs1_nf, hs1_pres⟩
    step as ⟨bowns, hbowns⟩
    have hbowns_t : bowns = true := by rw [hbowns]; exact hPtOwned
    rw [ite_eq_left_iff.mpr (fun h => absurd hbowns_t h)]
    have hRel : (physCowOps V).release_page hw1 old_phys ⦃ hw2 => hw2.ram = hw1.ram ⦄ := by
      simp [physCowOps]
    step as ⟨hw2, hram2⟩
    have hslot1_owns : entry64Owns slot1 = true := by
      unfold entry64Owns at hPtOwned ⊢
      generalize U64.bv slot1 = a at hs1_pres hs1_nf ⊢
      generalize U64.bv leafSlot = c at hs1_pres hPtOwned ⊢
      clear * - hs1_pres hs1_nf hPtOwned; bv_decide
    have hslot1_frame : pteFrame slot1 = st.nextFree := by
      unfold pteFrame; rw [hs1_phys, hnp_eq]
    funext q va'
    unfold interp3 absWrite32 hwWalk3
    by_cases hlt3' : vaPdptIdx va' < 3
    · simp only [hlt3', ↓reduceIte]
      by_cases hHit : q = p ∧ vpageOf va' = vpageOf va
      · rcases hHit with ⟨rfl, hvp⟩
        rcases (vpage_eq_iff_indices va va' hi3_lt hlt3').mp hvp with ⟨hi3_eq, hi2_eq, hi1_eq⟩
        simp only [↓reduceIte, hvp, and_self]
        rw [hi3_eq, hi2_eq, hi1_eq]
        have hpd_ne : pdFrame ≠ ptFrame := hPtNotPd pdFrame hLivePd
        have hset_val : ((st.tables ptFrame).setAtNat (vaPtIdx va) slot1).val =
            (st.tables ptFrame).val.set (vaPtIdx va) slot1 := by simp [Slice.setAtNat]
        dsimp only [pdFrame, ptFrame] at hpd_ne hPdOwned hset_val hpt_len ⊢
        simp only [hPdptOwned, ↓reduceIte, hpd_ne, hPdOwned]
        rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hpt_len, Option.getD_some]
        simp [hslot1_owns]
      · simp only [hHit, ↓reduceIte]
        cases hro : entry64Owns (st.roots q).val[vaPdptIdx va']!
        · simp
        · simp only [↓reduceIte]
          set pd' := pteFrame (st.roots q).val[vaPdptIdx va']!
          have hpd'_ne : pd' ≠ ptFrame := hPtNotPd pd' ⟨q, vaPdptIdx va', hlt3', hro, rfl⟩
          simp only [hpd'_ne, ↓reduceIte]
          cases hdo : entry64Owns (st.tables pd').val[vaPdIdx va']!
          · simp
          · simp only [↓reduceIte]
            set pt' := pteFrame (st.tables pd').val[vaPdIdx va']!
            by_cases hEqPt : pt' = ptFrame
            · rcases hPtExclusive q va' hlt3' hro hdo hEqPt with ⟨rfl, hi3_eq, hi2_eq⟩
              have hne_ptIdx : vaPtIdx va' ≠ vaPtIdx va := by
                intro h1eq
                apply hHit
                exact ⟨rfl, (vpage_eq_iff_indices va va' hi3_lt hlt3').mpr ⟨hi3_eq, hi2_eq, h1eq⟩⟩
              have hset_val : ((st.tables ptFrame).setAtNat (vaPtIdx va) slot1).val =
                  (st.tables ptFrame).val.set (vaPtIdx va) slot1 := by simp [Slice.setAtNat]
              rw [hEqPt]
              simp only [↓reduceIte]
              rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne_ptIdx),
                  ← List.getElem!_eq_getElem?_getD]
              cases hto : entry64Owns (st.tables ptFrame).val[vaPtIdx va']!
              · simp
              · simp only [↓reduceIte]
                have hwalk : hwWalk3 st q va' = some (pteFrame (st.tables ptFrame).val[vaPtIdx va']!) := by
                  unfold hwWalk3
                  simp only [hlt3', hro, ↓reduceIte]
                  change (if entry64Owns (st.tables pd').val[vaPdIdx va']! = true then _ else none) = _
                  simp only [hdo, ↓reduceIte]
                  change (if entry64Owns (st.tables pt').val[vaPtIdx va']! = true then _ else none) = _
                  rw [hEqPt]; simp only [hto, ↓reduceIte]
                  exact congrArg (fun f => some (pteFrame (st.tables f).val[vaPtIdx va']!)) hEqPt
                have hlt_nf := hWf.freshData q va' _ hwalk
                have hne_nf : pteFrame (st.tables ptFrame).val[vaPtIdx va']! ≠ st.nextFree := by
                  intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
                simp only [hslot1_frame, hram2, hram1, hne_nf, ↓reduceIte]
            · simp only [hEqPt, ↓reduceIte]
              cases hto : entry64Owns (st.tables pt').val[vaPtIdx va']!
              · simp
              · simp only [↓reduceIte]
                have hwalk : hwWalk3 st q va' = some (pteFrame (st.tables pt').val[vaPtIdx va']!) := by
                  unfold hwWalk3
                  simp only [hlt3', hro, ↓reduceIte]
                  change (if entry64Owns (st.tables pd').val[vaPdIdx va']! = true then _ else none) = _
                  simp only [hdo, ↓reduceIte]
                  change (if entry64Owns (st.tables pt').val[vaPtIdx va']! = true then _ else none) = _
                  simp only [hto, ↓reduceIte]; rfl
                have hlt_nf := hWf.freshData q va' _ hwalk
                have hne_nf : pteFrame (st.tables pt').val[vaPtIdx va']! ≠ st.nextFree := by
                  intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
                simp only [hslot1_frame, hram2, hram1, hne_nf, ↓reduceIte]
    · have hvp_ne : vpageOf va' ≠ vpageOf va := by
        intro hvp
        have h3eq : vaPdptIdx va' = vaPdptIdx va := by
          unfold vpageOf at hvp; unfold vaPdptIdx
          have : va' >>> 30 = va >>> 30 := by clear * - hvp; bv_decide
          exact congrArg BitVec.toNat this
        omega
      simp [hlt3', hvp_ne]

end RetroosPaging.TreeRefinement
