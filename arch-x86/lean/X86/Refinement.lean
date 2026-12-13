import X86.Proofs

/-!
# Abstract Virtual-Memory Refinement & Process Orthogonality

Proves that despite physical frame sharing, copy-on-write, and teardown underneath,
the real Aeneas-translated Rust paging functions (`share_and_copy Entry64.Insts.Paging_coreEntry`, `cow_leaf Entry64.Insts.Paging_coreEntry`,
`free_leaf_table Entry64.Insts.Paging_coreEntry`) **exactly refine** a naive, completely orthogonal abstract model
of per-process virtual memory:

```
  AbstractSpaces V := ProcId → Slot → Option V
```

No `#PF`, no `READ_WRITE` bits, and no page-table mechanics appear in the abstract
specification or in the top-level orthogonality theorems:
  1. `fork_refines_absFork`:  `interp (rust_fork st parent child) = absFork (interp st) parent child`
  2. `write_refines_absWrite`: `interp (rust_write st p idx val)  = absWrite (interp st) p idx val`
  3. `exit_refines_absExit`:   `interp (rust_exit st p)           = absExit (interp st) p`
  4. `write_orthogonal` & `exit_orthogonal`: mutating or exiting process `p` NEVER
     affects `interp st' q k` for any other process `q ≠ p`!
-/

namespace X86.Refinement

open Aeneas Aeneas.Std Aeneas.Std.Result paging_core X86.Proofs

set_option allowUnsafeReducibility true in
attribute [local semireducible] Entry64.Insts.Paging_coreEntry Entry32.Insts.Paging_coreEntry

-- ============================================================================
-- 1. Pure Abstract Specification (ZERO pages, ZERO refcounts, ZERO COW!)
-- ============================================================================

/-- Abstract memory state: each process `p` has its own independent map `k ↦ Option V`. -/
abbrev AbstractSpaces (V : Type _) := Nat → Nat → Option V

/-- Abstract fork: `child` gets an exact logical snapshot of `parent`; all other
    processes are untouched. -/
def absFork {V : Type _} (s : AbstractSpaces V) (parent child : Nat) : AbstractSpaces V :=
  fun q k => if q = child then s parent k else s q k

/-- Abstract write: process `p` updates its own slot `idx` to `val`; every other
    process `q ≠ p` and every other slot `k ≠ idx` is completely untouched. -/
def absWrite {V : Type _} (s : AbstractSpaces V) (p idx : Nat) (val : V) : AbstractSpaces V :=
  fun q k => if q = p ∧ k = idx then some val else s q k

/-- Abstract process exit: process `p`'s slots become `none`; every other process
    `q ≠ p` is completely untouched. -/
def absExit {V : Type _} (s : AbstractSpaces V) (p : Nat) : AbstractSpaces V :=
  fun q k => if q = p then none else s q k

-- ============================================================================
-- 2. Concrete Machine State & Abstraction Function `interp`
-- ============================================================================

/-- Physical frame contents + refcount table + fresh-frame cursor. -/
structure PhysState (V : Type _) where
  ram      : BitVec 64 → V
  refCount : BitVec 64 → Nat
  nextFree : BitVec 64

/-- Concrete machine state: per-process 64-bit page tables (of length `N`)
    backed by shared physical memory `phys`. -/
structure ConcreteState (V : Type _) (N : Nat) where
  tables : Nat → Slice Entry64
  phys   : PhysState V

/-- Physical frame number extracted from a 64-bit PTE. -/
def pteFrame (e : Entry64) : BitVec 64 :=
  (e.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12

/-- **Abstraction function `interp`**: maps the concrete shared-frame machine
    to the pure abstract per-process memory `ProcId → Slot → Option V`. -/
def interp {V : Type _} {N : Nat} (st : ConcreteState V N) : AbstractSpaces V :=
  fun p k =>
    if k < (st.tables p).length then
      let e := (st.tables p).val[k]!
      if entry64Owns e then some (st.phys.ram (pteFrame e)) else none
    else none

/-- The minimal invariant connecting concrete tables and physical refcounts:
    1. Every process's table has length `N`.
    2. **Sharing soundness**: if two distinct live owned slots `(p, k) ≠ (q, j)`
       point to the same physical frame `f`, then `refCount f ≥ 2` (so neither
       process is sole owner!).
    3. **Allocator freshness**: `nextFree` is strictly greater than every
       currently owned physical frame (so fresh frames never collide with any
       live frame) and fits in x86's 40-bit frame space (`< 2^40`). -/
structure WellFormed {V : Type _} {N : Nat} (st : ConcreteState V N) : Prop where
  lenEq : ∀ p, (st.tables p).length = N
  sharedRefGe2 : ∀ p k q j,
    k < N → j < N →
    (p ≠ q ∨ k ≠ j) →
    entry64Owns (st.tables p).val[k]! = true →
    entry64Owns (st.tables q).val[j]! = true →
    pteFrame (st.tables p).val[k]! = pteFrame (st.tables q).val[j]! →
    st.phys.refCount (pteFrame (st.tables p).val[k]!) ≥ 2
  freshAbove : ∀ p k,
    k < N →
    entry64Owns (st.tables p).val[k]! = true →
    pteFrame (st.tables p).val[k]! < st.phys.nextFree
  nextFreeBound : st.phys.nextFree < 0x100_0000_0000#64

-- ============================================================================
-- 3. Concrete `PagingOps` Instances for `paging_core`
-- ============================================================================

/-- Pure refcount-table `PagingOps` (structurally cannot touch `ram`). -/
def refShareOps : PagingOps (BitVec 64 → Nat) Entry64 :=
  { stubPagingOps Entry64.Insts.Paging_coreEntry with
    inc_shared_count := fun rc p =>
      ok (fun f => rc f + (if f = p.bv then 1 else 0)) }

/-- Pure release-counter `PagingOps` (structurally cannot touch `ram`). -/
def refReleaseOps : PagingOps (BitVec 64 → Nat) Entry64 :=
  { stubPagingOps Entry64.Insts.Paging_coreEntry with
    release_page := fun rels p =>
      ok (fun f => rels f + (if f = p.bv then 1 else 0)) }

/-- Concrete `PagingOps` on `PhysState V` matching RetroOS's saturating `RefCount`
    and fresh-frame copy allocator. -/
def physCowOps (V : Type _) : PagingOps (PhysState V) Entry64 :=
  { stubPagingOps Entry64.Insts.Paging_coreEntry with
    get_ref_count := fun hw p =>
      let r := hw.refCount p.bv
      ok (UScalar.ofNatCore (min r 4294967295) (by scalar_tac))
    copy_to_fresh_page := fun hw old_phys =>
      let nf := hw.nextFree
      let hw' : PhysState V := {
        ram := fun f => if f = nf then hw.ram old_phys.bv else hw.ram f
        refCount := fun f => if f = nf then 1 else hw.refCount f
        nextFree := nf + 1#64
      }
      ok (⟨nf⟩, hw')
    release_page := fun hw p =>
      ok { hw with refCount := fun f => hw.refCount f - (if f = p.bv then 1 else 0) } }

-- ============================================================================
-- 4. Theorem 1: `share_and_copy Entry64.Insts.Paging_coreEntry` Refines `absFork`
-- ============================================================================

/-- **Fork Refinement**:
    Running the real Rust `share_and_copy Entry64.Insts.Paging_coreEntry` on `parent`'s and `child`'s tables
    **exactly refines `absFork`**:
      `interp st' = absFork (interp st) parent child`. -/
theorem fork_refines_absFork {V : Type _} {N : Nat}
    (st : ConcreteState V N) (parent child : Nat)
    (hWf : WellFormed st) (hne : parent ≠ child) :
    share_and_copy Entry64.Insts.Paging_coreEntry refShareOps (st.tables parent) (st.tables child) st.phys.refCount
      ⦃ (parent', child', rc') =>
        let st' : ConcreteState V N := {
          tables := fun q => if q = parent then parent' else if q = child then child' else st.tables q
          phys := { st.phys with refCount := rc' }
        }
        interp st' = absFork (interp st) parent child ⦄ := by
  have hLen : (st.tables parent).length = (st.tables child).length := by
    rw [hWf.lenEq parent, hWf.lenEq child]
  have hSpec := share_and_copy_e64_spec refShareOps
    (fun rc f => rc f)
    (fun rc p => by simp [refShareOps])
    (st.tables parent) (st.tables child) st.phys.refCount hLen
  step as ⟨parent', child', rc', hplen, hclen, hslots, _⟩
  funext q k
  unfold interp absFork
  by_cases hqp : q = parent
  · subst hqp
    have hqne : ¬(q = child) := hne
    simp only [↓reduceIte, hqne, hplen]
    by_cases hk : k < (st.tables q).length
    · simp only [hk, ↓reduceIte]
      rcases hslots k hk with ⟨_, howns_eq, howned⟩
      rw [howns_eq]
      cases ho : entry64Owns (st.tables q).val[k]!
      · simp
      · have hfr : pteFrame parent'.val[k]! = pteFrame (st.tables q).val[k]! := (howned ho).2
        rw [hfr]
    · simp [hk]
  · by_cases hqc : q = child
    · subst hqc
      simp only [hqp, ↓reduceIte, hclen]
      have hlen_eq : (st.tables q).length = (st.tables parent).length := by
        rw [hWf.lenEq q, hWf.lenEq parent]
      rw [hlen_eq]
      by_cases hk : k < (st.tables parent).length
      · simp only [hk, ↓reduceIte]
        rcases hslots k hk with ⟨hdst, howns_eq, howned⟩
        rw [hdst, howns_eq]
        cases ho : entry64Owns (st.tables parent).val[k]!
        · simp
        · have hfr : pteFrame parent'.val[k]! = pteFrame (st.tables parent).val[k]! := (howned ho).2
          rw [hfr]
      · simp [hk]
    · simp [hqp, hqc]

-- ============================================================================
-- 5. Theorem 2: `cow_leaf Entry64.Insts.Paging_coreEntry` + Hardware Store Refines `absWrite`
-- ============================================================================

private theorem entry64Owns_after_cow (e e' : Entry64)
    (hpres : (e'.bv &&& 0x8000_0000_0000_0605#64) = (e.bv &&& 0x8000_0000_0000_0605#64))
    (hnf : (e'.bv &&& 0x800#64) = 0#64)
    (howns : entry64Owns e = true) :
    entry64Owns e' = true := by
  unfold entry64Owns at howns ⊢
  generalize U64.bv e' = a at hpres hnf ⊢
  generalize U64.bv e = c at hpres howns ⊢
  clear * - hpres hnf howns; bv_decide

private theorem not_foreign_of_owns (e : Entry64) (howns : entry64Owns e = true) :
    (e.bv &&& 0x800#64) = 0#64 := by
  unfold entry64Owns at howns
  generalize U64.bv e = c at howns ⊢
  clear * - howns; bv_decide

/-- **Write (COW + Store) Refinement**:
    When process `p` writes `val` to an owned slot `idx < N`:
      1. First run the real Rust `cow_leaf Entry64.Insts.Paging_coreEntry` on `p`'s slot `idx` (which promotes
         in place iff sole owner, or copies to a fresh frame `nextFree` if shared).
      2. Update `p`'s table at `idx` with the resulting `slot'` and store `val`
         into `ram[pteFrame slot']`.
    This **exactly refines `absWrite`**:
      `interp st' = absWrite (interp st) p idx val`! -/
theorem write_refines_absWrite {V : Type _} {N : Nat}
    (st : ConcreteState V N) (p idx : Nat) (val : V)
    (hWf : WellFormed st)
    (hIdx : idx < N)
    (hOwned : entry64Owns (st.tables p).val[idx]! = true) :
    cow_leaf Entry64.Insts.Paging_coreEntry (physCowOps V) (st.tables p).val[idx]! st.phys
      ⦃ (slot', phys1) =>
        let tbl' := (st.tables p).setAtNat idx slot'
        let phys' : PhysState V := {
          phys1 with ram := fun f => if f = pteFrame slot' then val else phys1.ram f
        }
        let st' : ConcreteState V N := {
          tables := fun q => if q = p then tbl' else st.tables q
          phys := phys'
        }
        interp st' = absWrite (interp st) p idx val ⦄ := by
  -- Track both `ram` and `nextFree` directly through `cow_leaf Entry64.Insts.Paging_coreEntry`:
  have hNotFor : ((st.tables p).val[idx]!.bv &&& 0x800#64) = 0#64 :=
    not_foreign_of_owns _ hOwned
  unfold cow_leaf
  step as ⟨old_phys, hold_phys⟩
  have hGetRef : (physCowOps V).get_ref_count st.phys old_phys ⦃ r =>
      r.val = min (st.phys.refCount old_phys.bv) 4294967295 ⦄ := by
    simp [physCowOps]
  step as ⟨r, hr_val⟩
  by_cases hr1 : r = 1#u32
  · -- Case 1: Sole owner (`refCount old_phys == 1`), in-place promotion!
    have href1 : st.phys.refCount (pteFrame (st.tables p).val[idx]!) = 1 := by
      have h1 : r.val = 1 := by rw [hr1]; rfl
      unfold pteFrame; rw [← hold_phys]
      have : min (st.phys.refCount old_phys.bv) 4294967295 = 1 := by omega
      omega
    simp only [hr1, ↓reduceIte]
    step as ⟨bfor, hbfor⟩
    have hbfor_f : bfor = false := by
      rw [hbfor, hNotFor]; rfl
    rw [ite_eq_right_iff.mpr (fun h => by rw [hbfor_f] at h; cases h)]
    step as ⟨slot1, hs1_rw, hs1_phys, hs1_flags⟩
    -- Prove `slot1` still owns `old_phys` and has the exact same frame:
    have hslot1_owns : entry64Owns slot1 = true := by
      unfold entry64Owns at hOwned ⊢
      generalize U64.bv slot1 = a at hs1_flags ⊢
      generalize U64.bv (st.tables p).val[idx]! = c at hs1_flags hOwned ⊢
      clear * - hs1_flags hOwned; bv_decide
    have hslot1_frame : pteFrame slot1 = pteFrame (st.tables p).val[idx]! := hs1_phys
    funext q k
    unfold interp absWrite
    have hplen : (st.tables p).length = N := hWf.lenEq p
    have hqlen : (st.tables q).length = N := hWf.lenEq q
    by_cases hqp : q = p
    · subst hqp
      have hset_len : ((st.tables q).setAtNat idx slot1).length = N := by
        simp [Slice.setAtNat, hplen]
      have hset_val : ((st.tables q).setAtNat idx slot1).val = (st.tables q).val.set idx slot1 := by
        simp [Slice.setAtNat]
      simp only [↓reduceIte, hset_len, hplen]
      by_cases hk : k < N
      · simp only [hk, ↓reduceIte]
        by_cases hki : k = idx
        · subst hki
          have hlt_q : k < (st.tables q).val.length := by change k < (st.tables q).length; omega
          rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hlt_q, Option.getD_some]
          simp [hslot1_owns]
        · simp only [hki, and_false, ↓reduceIte]
          rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
              ← List.getElem!_eq_getElem?_getD]
          cases ho : entry64Owns (st.tables q).val[k]!
          · simp
          · -- Since `refCount = 1`, no other slot `k ≠ idx` can share `pteFrame slot1`!
            have hne_fr : pteFrame (st.tables q).val[k]! ≠ pteFrame slot1 := by
              intro heq
              have hge2 := hWf.sharedRefGe2 q idx q k hIdx hk (Or.inr (Ne.symm hki)) hOwned ho (by rw [← hslot1_frame, heq])
              omega
            simp only [hne_fr, ↓reduceIte]
      · have hki : k ≠ idx := by omega
        simp [hk, hki]
    · simp only [hqp, false_and, ↓reduceIte, hqlen]
      by_cases hk : k < N
      · simp only [hk, ↓reduceIte]
        cases ho : entry64Owns (st.tables q).val[k]!
        · simp
        · -- Since `refCount = 1`, no other process `q ≠ p` can share `pteFrame slot1`!
          have hne_fr : pteFrame (st.tables q).val[k]! ≠ pteFrame slot1 := by
            intro heq
            have hge2 := hWf.sharedRefGe2 p idx q k hIdx hk (Or.inl (Ne.symm hqp)) hOwned ho (by rw [← hslot1_frame, heq])
            omega
          simp only [hne_fr, ↓reduceIte]
      · simp [hk]
  · -- Case 2: Shared (`refCount ≠ 1`), copies to fresh frame `st.phys.nextFree`!
    rw [ite_eq_right_iff.mpr (fun h => absurd h hr1)]
    have hnf_bound : st.phys.nextFree < 0x100_0000_0000#64 := hWf.nextFreeBound
    have hCopy : (physCowOps V).copy_to_fresh_page st.phys old_phys ⦃ (new_phys, hw1) =>
        new_phys.bv = st.phys.nextFree ∧
        hw1.ram = (fun f => if f = st.phys.nextFree then st.phys.ram old_phys.bv else st.phys.ram f) ⦄ := by
      simp [physCowOps]
    step as ⟨new_phys, hw1, hnp_eq, hram1⟩
    have hnp_lt : new_phys.bv < 0x100_0000_0000#64 := by rw [hnp_eq]; exact hnf_bound
    step as ⟨slot1, hs1_phys, hs1_rw, hs1_nf, hs1_pres⟩
    step as ⟨bowns, hbowns⟩
    have hbowns_t : bowns = true := by rw [hbowns]; exact hOwned
    rw [ite_eq_left_iff.mpr (fun h => absurd hbowns_t h)]
    have hRel : (physCowOps V).release_page hw1 old_phys ⦃ hw2 => hw2.ram = hw1.ram ⦄ := by
      simp [physCowOps]
    step as ⟨hw2, hram2⟩
    have hslot1_owns : entry64Owns slot1 = true :=
      entry64Owns_after_cow _ _ hs1_pres hs1_nf hOwned
    have hslot1_frame : pteFrame slot1 = st.phys.nextFree := by
      unfold pteFrame; rw [hs1_phys, hnp_eq]
    funext q k
    unfold interp absWrite
    have hplen : (st.tables p).length = N := hWf.lenEq p
    have hqlen : (st.tables q).length = N := hWf.lenEq q
    by_cases hqp : q = p
    · subst hqp
      have hset_len : ((st.tables q).setAtNat idx slot1).length = N := by
        simp [Slice.setAtNat, hplen]
      have hset_val : ((st.tables q).setAtNat idx slot1).val = (st.tables q).val.set idx slot1 := by
        simp [Slice.setAtNat]
      simp only [↓reduceIte, hset_len, hplen]
      by_cases hk : k < N
      · simp only [hk, ↓reduceIte]
        by_cases hki : k = idx
        · subst hki
          have hlt_q : k < (st.tables q).val.length := by change k < (st.tables q).length; omega
          rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hlt_q, Option.getD_some]
          simp [hslot1_owns]
        · simp only [hki, and_false, ↓reduceIte]
          rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
              ← List.getElem!_eq_getElem?_getD]
          cases ho : entry64Owns (st.tables q).val[k]!
          · simp
          · have hlt_nf := hWf.freshAbove q k hk ho
            have hne_nf : pteFrame (st.tables q).val[k]! ≠ st.phys.nextFree := by
              intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
            simp only [hslot1_frame, hram2, hram1, hne_nf, ↓reduceIte]
      · have hki : k ≠ idx := by omega
        simp [hk, hki]
    · simp only [hqp, false_and, ↓reduceIte, hqlen]
      by_cases hk : k < N
      · simp only [hk, ↓reduceIte]
        cases ho : entry64Owns (st.tables q).val[k]!
        · simp
        · have hlt_nf := hWf.freshAbove q k hk ho
          have hne_nf : pteFrame (st.tables q).val[k]! ≠ st.phys.nextFree := by
            intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
          simp only [hslot1_frame, hram2, hram1, hne_nf, ↓reduceIte]
      · simp [hk]

-- ============================================================================
-- 6. Theorem 3: `free_leaf_table Entry64.Insts.Paging_coreEntry` Refines `absExit`
-- ============================================================================

/-- **Exit / Teardown Refinement**:
    Running the real Rust `free_leaf_table Entry64.Insts.Paging_coreEntry` on process `p`'s table
    **exactly refines `absExit`**:
      `interp st' = absExit (interp st) p`. -/
theorem exit_refines_absExit {V : Type _} {N : Nat}
    (st : ConcreteState V N) (p : Nat) :
    free_leaf_table Entry64.Insts.Paging_coreEntry refReleaseOps (st.tables p) (fun _ => 0)
      ⦃ (tbl', rels') =>
        let st' : ConcreteState V N := {
          tables := fun q => if q = p then tbl' else st.tables q
          phys := { st.phys with refCount := fun f => st.phys.refCount f - rels' f }
        }
        interp st' = absExit (interp st) p ⦄ := by
  have hSpec := free_leaf_table_e64_spec refReleaseOps
    (fun s f => s f)
    (fun s q => by unfold refReleaseOps; simp)
    (st.tables p) (fun _ => 0)
  step as ⟨tbl', rels', htlen, hcleared, _⟩
  funext q k
  unfold interp absExit
  by_cases hqp : q = p
  · subst hqp
    simp only [↓reduceIte, htlen]
    by_cases hk : k < (st.tables q).length
    · simp only [hk, ↓reduceIte, (hcleared k hk).1, Bool.false_eq_true]
    · simp [hk]
  · simp [hqp]

-- ============================================================================
-- 7. Pure Orthogonality Corollaries (ZERO Mention of Pages, Refcounts, or COW!)
-- ============================================================================

/-- **Orthogonality of Writes**:
    If `st'` refines `absWrite (interp st) p idx val`, then for EVERY other
    process `q ≠ p` and EVERY virtual slot `k`, `q`'s observable memory is
    bit-for-bit identical before and after `p`'s write! -/
theorem write_orthogonal {V : Type _} {N : Nat}
    (st st' : ConcreteState V N) (p idx : Nat) (val : V)
    (hRef : interp st' = absWrite (interp st) p idx val) :
    ∀ q k, q ≠ p → interp st' q k = interp st q k := by
  intro q k hne
  rw [hRef]; simp [absWrite, hne]

/-- **Orthogonality of Fork + Write**:
    After `fork(parent, child)` followed by `child` writing `val` to `idx`,
    `parent`'s entire observable address space is bit-for-bit unchanged! -/
theorem fork_then_child_write_orthogonal {V : Type _} {N : Nat}
    (st0 st1 st2 : ConcreteState V N) (parent child idx : Nat) (val : V)
    (hne : parent ≠ child)
    (hFork : interp st1 = absFork (interp st0) parent child)
    (hWrite : interp st2 = absWrite (interp st1) child idx val) :
    ∀ k, interp st2 parent k = interp st0 parent k := by
  intro k
  rw [hWrite, hFork]
  simp [absWrite, absFork, hne]

/-- **Orthogonality of Process Exit**:
    If `st'` refines `absExit (interp st) p`, then for EVERY other live process
    `q ≠ p` and EVERY virtual slot `k`, `q`'s observable memory is bit-for-bit
    unchanged! -/
theorem exit_orthogonal {V : Type _} {N : Nat}
    (st st' : ConcreteState V N) (p : Nat)
    (hRef : interp st' = absExit (interp st) p) :
    ∀ q k, q ≠ p → interp st' q k = interp st q k := by
  intro q k hne
  rw [hRef]; simp [absExit, hne]

-- ============================================================================
-- 8. Inductive Refcount Invariant (`InductiveWF`) & Multi-Step Trace Refinement
--    Proves `InductiveWF` is PRESERVED by `fork`, `write` (COW), and `exit`,
--    and therefore holds across ANY arbitrary sequence of operations!
-- ============================================================================

/-- Total number of live owned references to physical frame `f` across processes `[0..P)`. -/
def totalOwnedCount (tables : Nat → Slice Entry64) : Nat → Nat → BitVec 64 → Nat
  | 0, _, _ => 0
  | m + 1, N, f => totalOwnedCount tables m N f + ownedCountPrefix (tables m).val N f

private theorem ownedCountPrefix_ge_one (xs : List Entry64) (n k : Nat) (f : BitVec 64)
    (hkn : k < n) (hklen : k < xs.length)
    (howns : entry64Owns xs[k]! = true) (hfr : pteFrame xs[k]! = f) :
    1 ≤ ownedCountPrefix xs n f := by
  induction n with
  | zero => omega
  | succ m ih =>
    unfold ownedCountPrefix
    by_cases hkm : k = m
    · subst hkm
      have hbeq : (((xs[k]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) == f) = true := by
        simpa [pteFrame] using hfr
      simp only [hklen, howns, hbeq, Bool.and_self, ↓reduceIte]; omega
    · have hlt : k < m := by omega
      have := ih hlt; omega

private theorem ownedCountPrefix_ge_two (xs : List Entry64) (n k1 k2 : Nat) (f : BitVec 64)
    (hk1n : k1 < n) (hk2n : k2 < n) (hk1len : k1 < xs.length) (hk2len : k2 < xs.length)
    (hne : k1 ≠ k2)
    (howns1 : entry64Owns xs[k1]! = true) (hfr1 : pteFrame xs[k1]! = f)
    (howns2 : entry64Owns xs[k2]! = true) (hfr2 : pteFrame xs[k2]! = f) :
    2 ≤ ownedCountPrefix xs n f := by
  induction n with
  | zero => omega
  | succ m ih =>
    unfold ownedCountPrefix
    by_cases h1 : k1 = m
    · subst h1
      have h2lt : k2 < k1 := by omega
      have hge1 := ownedCountPrefix_ge_one xs k1 k2 f h2lt hk2len howns2 hfr2
      have hbeq : (((xs[k1]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) == f) = true := by
        simpa [pteFrame] using hfr1
      simp only [hk1len, howns1, hbeq, Bool.and_self, ↓reduceIte]; omega
    · by_cases h2 : k2 = m
      · subst h2
        have h1lt : k1 < k2 := by omega
        have hge1 := ownedCountPrefix_ge_one xs k2 k1 f h1lt hk1len howns1 hfr1
        have hbeq : (((xs[k2]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) == f) = true := by
          simpa [pteFrame] using hfr2
        simp only [hk2len, howns2, hbeq, Bool.and_self, ↓reduceIte]; omega
      · have := ih (by omega) (by omega); omega

private theorem ownedCountPrefix_zero_of_none (xs : List Entry64) (n : Nat) (f : BitVec 64)
    (hnone : ∀ k, k < n → entry64Owns xs[k]! = false) :
    ownedCountPrefix xs n f = 0 := by
  induction n with
  | zero => rfl
  | succ m ih =>
    unfold ownedCountPrefix
    have hm := hnone m (by omega)
    have hrest := ih (fun k hk => hnone k (by omega))
    rw [hrest]; simp only [hm, Bool.false_and, Bool.false_eq_true, ↓reduceIte, ite_self, Nat.add_zero]

private theorem ownedCountPrefix_congr (xs ys : List Entry64) (n : Nat) (f : BitVec 64)
    (hlen : xs.length = ys.length)
    (heq : ∀ k, k < n →
      entry64Owns xs[k]! = entry64Owns ys[k]! ∧
      (entry64Owns xs[k]! = true → pteFrame xs[k]! = pteFrame ys[k]!)) :
    ownedCountPrefix xs n f = ownedCountPrefix ys n f := by
  induction n with
  | zero => rfl
  | succ m ih =>
    unfold ownedCountPrefix
    have hrest := ih (fun k hk => heq k (by omega))
    rcases heq m (by omega) with ⟨howns, hfr⟩
    rw [hrest, hlen]
    by_cases hml : m < ys.length
    · simp only [hml, ↓reduceIte]
      cases hx : entry64Owns xs[m]!
      · have hy : entry64Owns ys[m]! = false := by rw [← howns, hx]
        simp only [hy, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
      · have hy : entry64Owns ys[m]! = true := by rw [← howns, hx]
        have hf : pteFrame xs[m]! = pteFrame ys[m]! := hfr hx
        unfold pteFrame at hf
        simp only [hy, hf, Bool.true_and]
    · simp [hml]

private theorem ownedCountPrefix_set (xs : List Entry64) (n idx : Nat) (e' : Entry64) (f : BitVec 64)
    (hidx_n : idx < n) (hidx_len : idx < xs.length)
    (howns_old : entry64Owns xs[idx]! = true)
    (howns_new : entry64Owns e' = true) :
    ownedCountPrefix (xs.set idx e') n f + (if pteFrame xs[idx]! = f then 1 else 0) =
      ownedCountPrefix xs n f + (if pteFrame e' = f then 1 else 0) := by
  induction n with
  | zero => omega
  | succ m ih =>
    unfold ownedCountPrefix
    by_cases hm : idx = m
    · subst hm
      have hrest : ownedCountPrefix (xs.set idx e') idx f = ownedCountPrefix xs idx f := by
        apply ownedCountPrefix_congr
        · simp
        · intro k hk
          have hne : k ≠ idx := by omega
          have hk_eq : (xs.set idx e')[k]! = xs[k]! := by
            rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne),
                ← List.getElem!_eq_getElem?_getD]
          rw [hk_eq]; exact ⟨rfl, fun _ => rfl⟩
      have hself : (xs.set idx e')[idx]! = e' := by
        rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_self hidx_len, Option.getD_some]
      have hset_len : (xs.set idx e').length = xs.length := List.length_set
      rw [hrest, hset_len, hself, howns_old, howns_new]
      simp only [hidx_len, ↓reduceIte, Bool.true_and, beq_iff_eq]
      unfold pteFrame; omega
    · have hne : m ≠ idx := Ne.symm hm
      have hml : (xs.set idx e').length = xs.length := List.length_set
      have hmk : (xs.set idx e')[m]! = xs[m]! := by
        rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hm,
            ← List.getElem!_eq_getElem?_getD]
      have hih := ih (by omega)
      rw [hml, hmk]; omega

private theorem totalOwnedCount_ge_one (tables : Nat → Slice Entry64) (P N p k : Nat) (f : BitVec 64)
    (hp : p < P) (hplen : (tables p).length = N) (hk : k < N)
    (howns : entry64Owns (tables p).val[k]! = true) (hfr : pteFrame (tables p).val[k]! = f) :
    1 ≤ totalOwnedCount tables P N f := by
  induction P with
  | zero => omega
  | succ m ih =>
    unfold totalOwnedCount
    by_cases hpm : p = m
    · subst hpm
      have hklen : k < (tables p).val.length := by change k < (tables p).length; omega
      have := ownedCountPrefix_ge_one (tables p).val N k f hk hklen howns hfr
      omega
    · have := ih (by omega); omega

private theorem totalOwnedCount_ge_two (tables : Nat → Slice Entry64) (P N p k q j : Nat) (f : BitVec 64)
    (hp : p < P) (hq : q < P) (hplen : (tables p).length = N) (hqlen : (tables q).length = N)
    (hk : k < N) (hj : j < N) (hne : p ≠ q ∨ k ≠ j)
    (howns1 : entry64Owns (tables p).val[k]! = true) (hfr1 : pteFrame (tables p).val[k]! = f)
    (howns2 : entry64Owns (tables q).val[j]! = true) (hfr2 : pteFrame (tables q).val[j]! = f) :
    2 ≤ totalOwnedCount tables P N f := by
  induction P with
  | zero => omega
  | succ m ih =>
    unfold totalOwnedCount
    by_cases hpm : p = m
    · subst hpm
      by_cases hqm : q = p
      · subst hqm
        have hkj : k ≠ j := by rcases hne with h | h; exact absurd rfl h; exact h
        have hklen : k < (tables q).val.length := by change k < (tables q).length; omega
        have hjlen : j < (tables q).val.length := by change j < (tables q).length; omega
        have := ownedCountPrefix_ge_two (tables q).val N k j f hk hj hklen hjlen hkj howns1 hfr1 howns2 hfr2
        omega
      · have hqlt : q < p := by omega
        have h1 := totalOwnedCount_ge_one tables p N q j f hqlt hqlen hj howns2 hfr2
        have hklen : k < (tables p).val.length := by change k < (tables p).length; omega
        have h2 := ownedCountPrefix_ge_one (tables p).val N k f hk hklen howns1 hfr1
        omega
    · by_cases hqm : q = m
      · subst hqm
        have hplt : p < q := by omega
        have h1 := totalOwnedCount_ge_one tables q N p k f hplt hplen hk howns1 hfr1
        have hjlen : j < (tables q).val.length := by change j < (tables q).length; omega
        have h2 := ownedCountPrefix_ge_one (tables q).val N j f hj hjlen howns2 hfr2
        omega
      · have := ih (by omega) (by omega); omega

private theorem totalOwnedCount_congr (t1 t2 : Nat → Slice Entry64) (P N : Nat) (f : BitVec 64)
    (heq : ∀ q, q < P → t1 q = t2 q) :
    totalOwnedCount t1 P N f = totalOwnedCount t2 P N f := by
  induction P with
  | zero => rfl
  | succ m ih =>
    unfold totalOwnedCount
    rw [ih (fun q hq => heq q (by omega)), heq m (by omega)]

private theorem totalOwnedCount_update (tables : Nat → Slice Entry64) (P N p : Nat)
    (tbl' : Slice Entry64) (f : BitVec 64) (hp : p < P) :
    totalOwnedCount (fun q => if q = p then tbl' else tables q) P N f +
      ownedCountPrefix (tables p).val N f =
    totalOwnedCount tables P N f + ownedCountPrefix tbl'.val N f := by
  induction P with
  | zero => omega
  | succ m ih =>
    unfold totalOwnedCount
    by_cases hpm : p = m
    · subst hpm
      have hrest : totalOwnedCount (fun q => if q = p then tbl' else tables q) p N f =
          totalOwnedCount tables p N f :=
        totalOwnedCount_congr _ _ p N f (fun q hq => by
          have hne : ¬(q = p) := by omega
          simp [hne])
      simp only [↓reduceIte, hrest]; omega
    · have hne : ¬(m = p) := Ne.symm hpm
      simp only [hne, ↓reduceIte]
      have := ih (by omega); omega

private theorem ownedCountPrefix_zero_of_lt_nextFree (xs : List Entry64) (n : Nat) (nf : BitVec 64)
    (hfresh : ∀ k, k < n → entry64Owns xs[k]! = true → pteFrame xs[k]! < nf) :
    ownedCountPrefix xs n nf = 0 := by
  induction n with
  | zero => rfl
  | succ m ih =>
    unfold ownedCountPrefix
    have hrest := ih (fun k hk => hfresh k (by omega))
    rw [hrest]
    by_cases hml : m < xs.length
    · simp only [hml, ↓reduceIte]
      cases ho : entry64Owns xs[m]!
      · simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
      · have hlt := hfresh m (by omega) ho
        have hne : pteFrame xs[m]! ≠ nf := fun heq => by rw [heq] at hlt; exact BitVec.lt_irrefl _ hlt
        have hbeq : (((xs[m]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) == nf) = false := by
          simpa [pteFrame] using hne
        simp only [hbeq, Bool.and_false, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
    · simp [hml]

private theorem totalOwnedCount_zero_of_fresh (tables : Nat → Slice Entry64) (P N : Nat) (nf : BitVec 64)
    (hfresh : ∀ p k, p < P → k < N → entry64Owns (tables p).val[k]! = true → pteFrame (tables p).val[k]! < nf) :
    totalOwnedCount tables P N nf = 0 := by
  induction P with
  | zero => rfl
  | succ m ih =>
    unfold totalOwnedCount
    rw [ih (fun p k hp => hfresh p k (by omega)),
        ownedCountPrefix_zero_of_lt_nextFree _ N nf (fun k hk => hfresh m k (by omega) hk)]

/-- **Inductive Well-Formedness Invariant** for processes `[0..P)`:
    1. Every process table has length `N`.
    2. Processes `p ≥ P` are empty (unallocated).
    3. **Exact global refcount conservation**: every frame `f`'s physical refcount
       EQUALS the exact sum of live owned references across all processes `[0..P)`.
       This simultaneously gives:
       - Lower bound (`≥`): **No Use-After-Free** and **No Double-Free**
       - Upper bound (`≤`): **No Page Leaks** (every unreferenced frame has `refCount = 0`)
    4. **Allocator freshness**: `nextFree` is strictly above every live owned frame
       and `< 2^40`. -/
structure InductiveWF {V : Type _} {N : Nat} (P : Nat) (st : ConcreteState V N) : Prop where
  lenEq : ∀ p, (st.tables p).length = N
  emptyOut : ∀ p, P ≤ p → ∀ k, k < N → entry64Owns (st.tables p).val[k]! = false
  refExact : ∀ f, st.phys.refCount f = totalOwnedCount st.tables P N f
  freshAbove : ∀ p k,
    k < N →
    entry64Owns (st.tables p).val[k]! = true →
    pteFrame (st.tables p).val[k]! < st.phys.nextFree
  nextFreeBound : st.phys.nextFree < 0x100_0000_0000#64

/-- `InductiveWF P st` immediately implies `WellFormed st`! -/
theorem InductiveWF.toWellFormed {V : Type _} {N P : Nat} {st : ConcreteState V N}
    (h : InductiveWF P st) : WellFormed st where
  lenEq := h.lenEq
  sharedRefGe2 := by
    intro p k q j hk hj hne howns1 howns2 hfr
    have hp : p < P := by
      by_contra hge
      have := h.emptyOut p (by omega) k hk
      rw [howns1] at this; cases this
    have hq : q < P := by
      by_contra hge
      have := h.emptyOut q (by omega) j hj
      rw [howns2] at this; cases this
    have htot := totalOwnedCount_ge_two st.tables P N p k q j (pteFrame (st.tables p).val[k]!)
      hp hq (h.lenEq p) (h.lenEq q) hk hj hne howns1 rfl howns2 hfr.symm
    have heq := h.refExact (pteFrame (st.tables p).val[k]!)
    omega
  freshAbove := h.freshAbove
  nextFreeBound := h.nextFreeBound

/-- **Inductive Preservation 1 — Fork**:
    Running Rust `share_and_copy Entry64.Insts.Paging_coreEntry` on `parent` and an empty `child`
    BOTH refines `absFork` AND preserves `InductiveWF P`! -/
theorem fork_step_refines {V : Type _} {N P : Nat}
    (st : ConcreteState V N) (parent child : Nat)
    (hWf : InductiveWF P st)
    (hp : parent < P) (hc : child < P) (hne : parent ≠ child)
    (hChildEmpty : ∀ k, k < N → entry64Owns (st.tables child).val[k]! = false) :
    share_and_copy Entry64.Insts.Paging_coreEntry refShareOps (st.tables parent) (st.tables child) st.phys.refCount
      ⦃ (parent', child', rc') =>
        let st' : ConcreteState V N := {
          tables := fun q => if q = parent then parent' else if q = child then child' else st.tables q
          phys := { st.phys with refCount := rc' }
        }
        InductiveWF P st' ∧ interp st' = absFork (interp st) parent child ⦄ := by
  have hLen : (st.tables parent).length = (st.tables child).length := by
    rw [hWf.lenEq parent, hWf.lenEq child]
  have hSpec := share_and_copy_e64_spec refShareOps
    (fun rc f => rc f)
    (fun rc p => by simp [refShareOps])
    (st.tables parent) (st.tables child) st.phys.refCount hLen
  step as ⟨parent', child', rc', hplen, hclen, hslots, hrc⟩
  have hpN : (st.tables parent).length = N := hWf.lenEq parent
  have hcN : (st.tables child).length = N := hWf.lenEq child
  refine ⟨?_, ?_⟩
  · -- Preserve `InductiveWF P st'`:
    refine ⟨?_, ?_, ?_, ?_, hWf.nextFreeBound⟩
    · intro q
      by_cases hqp : q = parent
      · subst hqp; simp [hplen, hpN]
      · by_cases hqc : q = child
        · subst hqc; simp [hqp, hclen, hcN]
        · simp [hqp, hqc, hWf.lenEq q]
    · intro q hq k hk
      have hqp : q ≠ parent := by omega
      have hqc : q ≠ child := by omega
      simp only [hqp, hqc, ↓reduceIte]
      exact hWf.emptyOut q hq k hk
    · intro f
      -- Relate `totalOwnedCount` after updating `parent` and `child`:
      let t1 := fun q => if q = child then child' else st.tables q
      have hsame_p : ownedCountPrefix parent'.val N f = ownedCountPrefix (st.tables parent).val N f := by
        apply ownedCountPrefix_congr
        · change parent'.length = (st.tables parent).length; exact hplen
        · intro k hk
          have hk' : k < (st.tables parent).length := by omega
          rcases hslots k hk' with ⟨_, howns, howned⟩
          refine ⟨howns, fun ho => ?_⟩
          have ho' : entry64Owns (st.tables parent).val[k]! = true := by rw [← howns, ho]
          exact (howned ho').2
      have hsame_c : ownedCountPrefix child'.val N f = ownedCountPrefix (st.tables parent).val N f := by
        apply ownedCountPrefix_congr
        · change child'.length = (st.tables parent).length; rw [hclen, hcN, hpN]
        · intro k hk
          have hk' : k < (st.tables parent).length := by omega
          rcases hslots k hk' with ⟨hdst, howns, howned⟩
          rw [hdst]
          refine ⟨howns, fun ho => ?_⟩
          have ho' : entry64Owns (st.tables parent).val[k]! = true := by rw [← howns, ho]
          exact (howned ho').2
      have hchild0 : ownedCountPrefix (st.tables child).val N f = 0 :=
        ownedCountPrefix_zero_of_none _ N f hChildEmpty
      have hupd1 := totalOwnedCount_update st.tables P N child child' f hc
      have hupd2 := totalOwnedCount_update t1 P N parent parent' f hp
      have ht1p : t1 parent = st.tables parent := by simp [t1, hne]
      have htbl_eq : (fun q => if q = parent then parent' else t1 q) =
          (fun q => if q = parent then parent' else if q = child then child' else st.tables q) := rfl
      rw [ht1p] at hupd2
      have hrc_f : rc' f = st.phys.refCount f + ownedCountPrefix (st.tables parent).val N f := by
        simpa [hpN] using hrc f
      have hge := hWf.refExact f
      dsimp only
      dsimp only [t1] at hupd2
      omega
    · intro q k hk ho
      by_cases hqp : q = parent
      · subst hqp
        simp only [↓reduceIte] at ho ⊢
        have hk' : k < (st.tables q).length := by omega
        rcases hslots k hk' with ⟨_, howns, howned⟩
        have ho' : entry64Owns (st.tables q).val[k]! = true := by rw [← howns, ho]
        unfold pteFrame; rw [(howned ho').2]
        exact hWf.freshAbove q k hk ho'
      · by_cases hqc : q = child
        · subst hqc
          simp only [hqp, ↓reduceIte] at ho ⊢
          have hk' : k < (st.tables parent).length := by omega
          rcases hslots k hk' with ⟨hdst, howns, howned⟩
          rw [hdst] at ho ⊢
          have ho' : entry64Owns (st.tables parent).val[k]! = true := by rw [← howns, ho]
          unfold pteFrame; rw [(howned ho').2]
          exact hWf.freshAbove parent k hk ho'
        · simp only [hqp, hqc, ↓reduceIte] at ho ⊢
          exact hWf.freshAbove q k hk ho
  · -- Abstract refinement `interp st' = absFork (interp st) parent child`:
    funext q k
    unfold interp absFork
    by_cases hqp : q = parent
    · subst hqp
      simp only [↓reduceIte, hne, hplen]
      by_cases hk : k < (st.tables q).length
      · simp only [hk, ↓reduceIte]
        rcases hslots k hk with ⟨_, howns_eq, howned⟩
        rw [howns_eq]
        cases ho : entry64Owns (st.tables q).val[k]!
        · simp
        · have hfr : pteFrame parent'.val[k]! = pteFrame (st.tables q).val[k]! := (howned ho).2
          rw [hfr]
      · simp [hk]
    · by_cases hqc : q = child
      · subst hqc
        simp only [hqp, ↓reduceIte, hclen, hcN, ← hpN]
        by_cases hk : k < (st.tables parent).length
        · simp only [hk, ↓reduceIte]
          rcases hslots k hk with ⟨hdst, howns_eq, howned⟩
          rw [hdst, howns_eq]
          cases ho : entry64Owns (st.tables parent).val[k]!
          · simp
          · have hfr : pteFrame parent'.val[k]! = pteFrame (st.tables parent).val[k]! := (howned ho).2
            rw [hfr]
        · simp [hk]
      · simp [hqp, hqc]

/-- **Inductive Preservation 2 — Write (COW + Store)**:
    Running Rust `cow_leaf Entry64.Insts.Paging_coreEntry` + storing `val` into `p`'s slot `idx`
    BOTH refines `absWrite` AND preserves `InductiveWF P`! -/
theorem write_step_refines {V : Type _} {N P : Nat}
    (st : ConcreteState V N) (p idx : Nat) (val : V)
    (hWf : InductiveWF P st)
    (hp : p < P) (hIdx : idx < N)
    (hOwned : entry64Owns (st.tables p).val[idx]! = true)
    (hNextBound : st.phys.nextFree + 1#64 < 0x100_0000_0000#64) :
    cow_leaf Entry64.Insts.Paging_coreEntry (physCowOps V) (st.tables p).val[idx]! st.phys
      ⦃ (slot', phys1) =>
        let tbl' := (st.tables p).setAtNat idx slot'
        let phys' : PhysState V := {
          phys1 with ram := fun f => if f = pteFrame slot' then val else phys1.ram f
        }
        let st' : ConcreteState V N := {
          tables := fun q => if q = p then tbl' else st.tables q
          phys := phys'
        }
        InductiveWF P st' ∧ interp st' = absWrite (interp st) p idx val ⦄ := by
  have hWfBase : WellFormed st := hWf.toWellFormed
  have hNotFor : ((st.tables p).val[idx]!.bv &&& 0x800#64) = 0#64 :=
    not_foreign_of_owns _ hOwned
  have hplen : (st.tables p).length = N := hWf.lenEq p
  have hidx_len : idx < (st.tables p).val.length := by change idx < (st.tables p).length; omega
  unfold cow_leaf
  step as ⟨old_phys, hold_phys⟩
  have hGetRef : (physCowOps V).get_ref_count st.phys old_phys ⦃ r =>
      r.val = min (st.phys.refCount old_phys.bv) 4294967295 ⦄ := by
    simp [physCowOps]
  step as ⟨r, hr_val⟩
  by_cases hr1 : r = 1#u32
  · -- Case 1: Sole owner (`refCount == 1`), in-place promotion!
    have href1 : st.phys.refCount (pteFrame (st.tables p).val[idx]!) = 1 := by
      have h1 : r.val = 1 := by rw [hr1]; rfl
      unfold pteFrame; rw [← hold_phys]
      have : min (st.phys.refCount old_phys.bv) 4294967295 = 1 := by omega
      omega
    simp only [hr1, ↓reduceIte]
    step as ⟨bfor, hbfor⟩
    have hbfor_f : bfor = false := by rw [hbfor, hNotFor]; rfl
    rw [ite_eq_right_iff.mpr (fun h => by rw [hbfor_f] at h; cases h)]
    step as ⟨slot1, hs1_rw, hs1_phys, hs1_flags⟩
    have hslot1_owns : entry64Owns slot1 = true := by
      unfold entry64Owns at hOwned ⊢
      generalize U64.bv slot1 = a at hs1_flags ⊢
      generalize U64.bv (st.tables p).val[idx]! = c at hs1_flags hOwned ⊢
      clear * - hs1_flags hOwned; bv_decide
    have hslot1_frame : pteFrame slot1 = pteFrame (st.tables p).val[idx]! := hs1_phys
    have hset_len : ((st.tables p).setAtNat idx slot1).length = N := by simp [Slice.setAtNat, hplen]
    have hset_val : ((st.tables p).setAtNat idx slot1).val = (st.tables p).val.set idx slot1 := by
      simp [Slice.setAtNat]
    refine ⟨?_, ?_⟩
    · refine ⟨?_, ?_, ?_, ?_, hWf.nextFreeBound⟩
      · intro q
        by_cases hqp : q = p
        · subst hqp; simp [hset_len]
        · simp [hqp, hWf.lenEq q]
      · intro q hq k hk
        have hqp : q ≠ p := by omega
        simp only [hqp, ↓reduceIte]; exact hWf.emptyOut q hq k hk
      · intro f
        have hupd := totalOwnedCount_update st.tables P N p ((st.tables p).setAtNat idx slot1) f hp
        have hset_cnt := ownedCountPrefix_set (st.tables p).val N idx slot1 f hIdx hidx_len hOwned hslot1_owns
        rw [hslot1_frame] at hset_cnt
        have hsame : ownedCountPrefix ((st.tables p).setAtNat idx slot1).val N f =
            ownedCountPrefix (st.tables p).val N f := by rw [hset_val]; omega
        have hge := hWf.refExact f
        dsimp only
        omega
      · intro q k hk ho
        by_cases hqp : q = p
        · subst hqp
          simp only [↓reduceIte] at ho ⊢
          by_cases hki : k = idx
          · subst hki
            rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hidx_len, Option.getD_some, hslot1_frame]
            exact hWf.freshAbove q k hk hOwned
          · rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD] at ho ⊢
            exact hWf.freshAbove q k hk ho
        · simp only [hqp, ↓reduceIte] at ho ⊢
          exact hWf.freshAbove q k hk ho
    · funext q k
      unfold interp absWrite
      have hqlen : (st.tables q).length = N := hWf.lenEq q
      by_cases hqp : q = p
      · subst hqp
        simp only [↓reduceIte, hset_len, hplen]
        by_cases hk : k < N
        · simp only [hk, ↓reduceIte]
          by_cases hki : k = idx
          · subst hki
            rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hidx_len, Option.getD_some]
            simp [hslot1_owns]
          · simp only [hki, and_false, ↓reduceIte]
            rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            cases ho : entry64Owns (st.tables q).val[k]!
            · simp
            · have hne_fr : pteFrame (st.tables q).val[k]! ≠ pteFrame slot1 := by
                intro heq
                have hge2 := hWfBase.sharedRefGe2 q idx q k hIdx hk (Or.inr (Ne.symm hki)) hOwned ho (by rw [← hslot1_frame, heq])
                omega
              simp only [hne_fr, ↓reduceIte]
        · have hki : k ≠ idx := by omega
          simp [hk, hki]
      · simp only [hqp, false_and, ↓reduceIte, hqlen]
        by_cases hk : k < N
        · simp only [hk, ↓reduceIte]
          cases ho : entry64Owns (st.tables q).val[k]!
          · simp
          · have hne_fr : pteFrame (st.tables q).val[k]! ≠ pteFrame slot1 := by
              intro heq
              have hge2 := hWfBase.sharedRefGe2 p idx q k hIdx hk (Or.inl (Ne.symm hqp)) hOwned ho (by rw [← hslot1_frame, heq])
              omega
            simp only [hne_fr, ↓reduceIte]
        · simp [hk]
  · -- Case 2: Shared (`refCount ≠ 1`), copies to fresh frame `st.phys.nextFree`!
    rw [ite_eq_right_iff.mpr (fun h => absurd h hr1)]
    have hCopy : (physCowOps V).copy_to_fresh_page st.phys old_phys ⦃ (new_phys, hw1) =>
        new_phys.bv = st.phys.nextFree ∧
        hw1.ram = (fun f => if f = st.phys.nextFree then st.phys.ram old_phys.bv else st.phys.ram f) ∧
        hw1.refCount = (fun f => if f = st.phys.nextFree then 1 else st.phys.refCount f) ∧
        hw1.nextFree = st.phys.nextFree + 1#64 ⦄ := by
      simp [physCowOps]
    step as ⟨new_phys, hw1, hnp_eq, hram1, hrc1, hnf1⟩
    have hnp_lt : new_phys.bv < 0x100_0000_0000#64 := by rw [hnp_eq]; exact hWf.nextFreeBound
    step as ⟨slot1, hs1_phys, hs1_rw, hs1_nf, hs1_pres⟩
    step as ⟨bowns, hbowns⟩
    have hbowns_t : bowns = true := by rw [hbowns]; exact hOwned
    rw [ite_eq_left_iff.mpr (fun h => absurd hbowns_t h)]
    have hRel : (physCowOps V).release_page hw1 old_phys ⦃ hw2 =>
        hw2.ram = hw1.ram ∧
        hw2.refCount = (fun f => hw1.refCount f - (if f = old_phys.bv then 1 else 0)) ∧
        hw2.nextFree = hw1.nextFree ⦄ := by
      simp [physCowOps]
    step as ⟨hw2, hram2, hrc2, hnf2⟩
    have hslot1_owns : entry64Owns slot1 = true :=
      entry64Owns_after_cow _ _ hs1_pres hs1_nf hOwned
    have hslot1_frame : pteFrame slot1 = st.phys.nextFree := by
      unfold pteFrame; rw [hs1_phys, hnp_eq]
    have hset_len : ((st.tables p).setAtNat idx slot1).length = N := by simp [Slice.setAtNat, hplen]
    have hset_val : ((st.tables p).setAtNat idx slot1).val = (st.tables p).val.set idx slot1 := by
      simp [Slice.setAtNat]
    have hnf_inc : st.phys.nextFree < st.phys.nextFree + 1#64 := by
      have hb := hWf.nextFreeBound
      generalize st.phys.nextFree = x at hb ⊢
      clear * - hb; bv_decide
    have hold_lt_nf : old_phys.bv < st.phys.nextFree := by
      have := hWf.freshAbove p idx hIdx hOwned
      unfold pteFrame at this; rw [hold_phys]; exact this
    have hold_ne_nf : old_phys.bv ≠ st.phys.nextFree := by
      intro heq; rw [heq] at hold_lt_nf; exact BitVec.lt_irrefl _ hold_lt_nf
    refine ⟨?_, ?_⟩
    · refine ⟨?_, ?_, ?_, ?_, by rw [hnf2, hnf1]; exact hNextBound⟩
      · intro q
        by_cases hqp : q = p
        · subst hqp; simp [hset_len]
        · simp [hqp, hWf.lenEq q]
      · intro q hq k hk
        have hqp : q ≠ p := by omega
        simp only [hqp, ↓reduceIte]; exact hWf.emptyOut q hq k hk
      · intro f
        have hupd := totalOwnedCount_update st.tables P N p ((st.tables p).setAtNat idx slot1) f hp
        have hset_cnt := ownedCountPrefix_set (st.tables p).val N idx slot1 f hIdx hidx_len hOwned hslot1_owns
        rw [hset_val] at hupd
        rw [hslot1_frame] at hset_cnt
        have hge := hWf.refExact f
        have hrc_f : hw2.refCount f =
            (if f = st.phys.nextFree then 1 else st.phys.refCount f) - (if f = old_phys.bv then 1 else 0) := by
          rw [hrc2, hrc1]
        have hold_eq : pteFrame (st.tables p).val[idx]! = old_phys.bv := by
          unfold pteFrame; exact hold_phys.symm
        rw [hold_eq] at hset_cnt
        dsimp only
        by_cases hfnf : f = st.phys.nextFree
        · subst hfnf
          have htot0 : totalOwnedCount st.tables P N st.phys.nextFree = 0 :=
            totalOwnedCount_zero_of_fresh st.tables P N st.phys.nextFree
              (fun q k _ hk ho => hWf.freshAbove q k hk ho)
          have hp0 : ownedCountPrefix (st.tables p).val N st.phys.nextFree = 0 :=
            ownedCountPrefix_zero_of_lt_nextFree _ N _ (fun k hk ho => hWf.freshAbove p k hk ho)
          have hne_old : ¬(st.phys.nextFree = old_phys.bv) := Ne.symm hold_ne_nf
          simp only [↓reduceIte, hne_old, hold_ne_nf] at hrc_f hset_cnt
          omega
        · by_cases hfold : f = old_phys.bv
          · subst hfold
            have hne_nf : ¬(old_phys.bv = st.phys.nextFree) := hold_ne_nf
            have hne_nf_sym : ¬(st.phys.nextFree = old_phys.bv) := Ne.symm hold_ne_nf
            simp only [hne_nf, hne_nf_sym, ↓reduceIte] at hrc_f hset_cnt
            omega
          · have hne_old_sym : ¬(old_phys.bv = f) := Ne.symm hfold
            have hne_nf_sym : ¬(st.phys.nextFree = f) := Ne.symm hfnf
            simp only [hfnf, hfold, hne_old_sym, hne_nf_sym, ↓reduceIte] at hrc_f hset_cnt
            omega
      · intro q k hk ho
        rw [hnf2, hnf1]
        by_cases hqp : q = p
        · subst hqp
          simp only [↓reduceIte] at ho ⊢
          by_cases hki : k = idx
          · subst hki
            rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hidx_len, Option.getD_some, hslot1_frame]
            exact hnf_inc
          · rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD] at ho ⊢
            exact BitVec.lt_trans (hWf.freshAbove q k hk ho) hnf_inc
        · simp only [hqp, ↓reduceIte] at ho ⊢
          exact BitVec.lt_trans (hWf.freshAbove q k hk ho) hnf_inc
    · funext q k
      unfold interp absWrite
      have hqlen : (st.tables q).length = N := hWf.lenEq q
      by_cases hqp : q = p
      · subst hqp
        simp only [↓reduceIte, hset_len, hplen]
        by_cases hk : k < N
        · simp only [hk, ↓reduceIte]
          by_cases hki : k = idx
          · subst hki
            rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hidx_len, Option.getD_some]
            simp [hslot1_owns]
          · simp only [hki, and_false, ↓reduceIte]
            rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            cases ho : entry64Owns (st.tables q).val[k]!
            · simp
            · have hlt_nf := hWf.freshAbove q k hk ho
              have hne_nf : pteFrame (st.tables q).val[k]! ≠ st.phys.nextFree := by
                intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
              simp only [hslot1_frame, hram2, hram1, hne_nf, ↓reduceIte]
        · have hki : k ≠ idx := by omega
          simp [hk, hki]
      · simp only [hqp, false_and, ↓reduceIte, hqlen]
        by_cases hk : k < N
        · simp only [hk, ↓reduceIte]
          cases ho : entry64Owns (st.tables q).val[k]!
          · simp
          · have hlt_nf := hWf.freshAbove q k hk ho
            have hne_nf : pteFrame (st.tables q).val[k]! ≠ st.phys.nextFree := by
              intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
            simp only [hslot1_frame, hram2, hram1, hne_nf, ↓reduceIte]
        · simp [hk]

/-- **Inductive Preservation 3 — Exit / Teardown**:
    Running Rust `free_leaf_table Entry64.Insts.Paging_coreEntry` on process `p`
    BOTH refines `absExit` AND preserves `InductiveWF P`! -/
theorem exit_step_refines {V : Type _} {N P : Nat}
    (st : ConcreteState V N) (p : Nat)
    (hWf : InductiveWF P st) (hp : p < P) :
    free_leaf_table Entry64.Insts.Paging_coreEntry refReleaseOps (st.tables p) (fun _ => 0)
      ⦃ (tbl', rels') =>
        let st' : ConcreteState V N := {
          tables := fun q => if q = p then tbl' else st.tables q
          phys := { st.phys with refCount := fun f => st.phys.refCount f - rels' f }
        }
        InductiveWF P st' ∧ interp st' = absExit (interp st) p ⦄ := by
  have hSpec := free_leaf_table_e64_spec refReleaseOps
    (fun s f => s f)
    (fun s q => by unfold refReleaseOps; simp)
    (st.tables p) (fun _ => 0)
  step as ⟨tbl', rels', htlen, hcleared, hrels⟩
  have hpN : (st.tables p).length = N := hWf.lenEq p
  refine ⟨?_, ?_⟩
  · refine ⟨?_, ?_, ?_, ?_, hWf.nextFreeBound⟩
    · intro q
      by_cases hqp : q = p
      · subst hqp; simp [htlen, hpN]
      · simp [hqp, hWf.lenEq q]
    · intro q hq k hk
      have hqp : q ≠ p := by omega
      simp only [hqp, ↓reduceIte]; exact hWf.emptyOut q hq k hk
    · intro f
      have hupd := totalOwnedCount_update st.tables P N p tbl' f hp
      have htbl0 : ownedCountPrefix tbl'.val N f = 0 :=
        ownedCountPrefix_zero_of_none _ N f (fun k hk => (hcleared k (by omega)).1)
      have hrel_f : rels' f = ownedCountPrefix (st.tables p).val N f := by
        simpa [hpN] using hrels f
      have hge := hWf.refExact f
      dsimp only
      omega
    · intro q k hk ho
      by_cases hqp : q = p
      · subst hqp
        simp only [↓reduceIte] at ho
        have := (hcleared k (by omega)).1
        rw [ho] at this; cases this
      · simp only [hqp, ↓reduceIte] at ho ⊢
        exact hWf.freshAbove q k hk ho
  · funext q k
    unfold interp absExit
    by_cases hqp : q = p
    · subst hqp
      simp only [↓reduceIte, htlen]
      by_cases hk : k < (st.tables q).length
      · simp only [hk, ↓reduceIte, (hcleared k hk).1, Bool.false_eq_true]
      · simp [hk]
    · simp [hqp]

-- ============================================================================
-- 9. Arbitrary-Length Trace Refinement Theorem
--    By induction over ANY sequence of `fork`, `write`, and `exit` operations,
--    the concrete shared-frame machine stays `InductiveWF` AND its observable
--    memory `interp` ALWAYS equals the pure orthogonal abstract execution!
-- ============================================================================

/-- High-level abstract operations on per-process address spaces. -/
inductive Op (V : Type _) where
  | fork  (parent child : Nat)
  | write (p idx : Nat) (val : V)
  | exit  (p : Nat)

/-- Pure abstract execution of an arbitrary operation trace (no pages, no COW!). -/
def execAbstract {V : Type _} : List (Op V) → AbstractSpaces V → AbstractSpaces V
  | [], s => s
  | Op.fork parent child :: rest, s => execAbstract rest (absFork s parent child)
  | Op.write p idx val :: rest, s   => execAbstract rest (absWrite s p idx val)
  | Op.exit p :: rest, s            => execAbstract rest (absExit s p)

/-- Single concrete transition relation backed by the verified Rust functions. -/
inductive ConcreteStep {V : Type _} {N P : Nat} :
    Op V → ConcreteState V N → ConcreteState V N → Prop where
  | fork (st : ConcreteState V N) (parent child : Nat)
      (hp : parent < P) (hc : child < P) (hne : parent ≠ child)
      (hEmpty : ∀ k, k < N → entry64Owns (st.tables child).val[k]! = false)
      (parent' child' : Slice Entry64) (rc' : BitVec 64 → Nat)
      (hRun : share_and_copy Entry64.Insts.Paging_coreEntry refShareOps (st.tables parent) (st.tables child) st.phys.refCount =
        ok (parent', child', rc')) :
      ConcreteStep (Op.fork parent child) st
        { tables := fun q => if q = parent then parent' else if q = child then child' else st.tables q
          phys := { st.phys with refCount := rc' } }
  | write (st : ConcreteState V N) (p idx : Nat) (val : V)
      (hp : p < P) (hIdx : idx < N)
      (hOwned : entry64Owns (st.tables p).val[idx]! = true)
      (hBound : st.phys.nextFree + 1#64 < 0x100_0000_0000#64)
      (slot' : Entry64) (phys1 : PhysState V)
      (hRun : cow_leaf Entry64.Insts.Paging_coreEntry (physCowOps V) (st.tables p).val[idx]! st.phys = ok (slot', phys1)) :
      ConcreteStep (Op.write p idx val) st
        { tables := fun q => if q = p then (st.tables p).setAtNat idx slot' else st.tables q
          phys := { phys1 with ram := fun f => if f = pteFrame slot' then val else phys1.ram f } }
  | exit (st : ConcreteState V N) (p : Nat) (hp : p < P)
      (tbl' : Slice Entry64) (rels' : BitVec 64 → Nat)
      (hRun : free_leaf_table Entry64.Insts.Paging_coreEntry refReleaseOps (st.tables p) (fun _ => 0) =
        ok (tbl', rels')) :
      ConcreteStep (Op.exit p) st
        { tables := fun q => if q = p then tbl' else st.tables q
          phys := { st.phys with refCount := fun f => st.phys.refCount f - rels' f } }

/-- Multi-step concrete execution along an arbitrary trace `ops`. -/
inductive ConcreteTrace {V : Type _} {N P : Nat} :
    List (Op V) → ConcreteState V N → ConcreteState V N → Prop where
  | nil (st : ConcreteState V N) : ConcreteTrace [] st st
  | cons {op : Op V} {ops : List (Op V)} {st0 st1 st2 : ConcreteState V N} :
      ConcreteStep (P := P) op st0 st1 →
      ConcreteTrace (P := P) ops st1 st2 →
      ConcreteTrace (P := P) (op :: ops) st0 st2

/-- **Main End-to-End Trace Refinement Theorem**:
    For ANY sequence `ops` of `fork`, `write`, and `exit` operations of arbitrary
    length, starting from ANY `InductiveWF P st₀`:
      1. The final concrete state `stₙ` STILL satisfies `InductiveWF P stₙ`, AND
      2. `interp stₙ = execAbstract ops (interp st₀)` — the shared-frame, COW,
         refcounted Rust implementation is **indistinguishable** from completely
         orthogonal per-process virtual address spaces! -/
theorem trace_refines_abstract {V : Type _} {N P : Nat}
    {ops : List (Op V)} {st0 stN : ConcreteState V N}
    (hWf0 : InductiveWF P st0)
    (hTrace : ConcreteTrace (P := P) ops st0 stN) :
    InductiveWF P stN ∧ interp stN = execAbstract ops (interp st0) := by
  induction hTrace with
  | nil st => exact ⟨hWf0, rfl⟩
  | @cons op ops st0 st1 st2 hStep _ ih =>
    have h1 : InductiveWF P st1 ∧ interp st1 = execAbstract [op] (interp st0) := by
      cases hStep with
      | fork _ parent child hp hc hne hEmpty parent' child' rc' hRun =>
        have h := fork_step_refines st0 parent child hWf0 hp hc hne hEmpty
        rw [hRun] at h; simpa [WP.spec_ok, execAbstract] using h
      | write _ p idx val hp hIdx hOwned hBound slot' phys1 hRun =>
        have h := write_step_refines st0 p idx val hWf0 hp hIdx hOwned hBound
        rw [hRun] at h; simpa [WP.spec_ok, execAbstract] using h
      | exit _ p hp tbl' rels' hRun =>
        have h := exit_step_refines st0 p hWf0 hp
        rw [hRun] at h; simpa [WP.spec_ok, execAbstract] using h
    rcases ih h1.1 with ⟨hWfN, hRefN⟩
    refine ⟨hWfN, ?_⟩
    rw [hRefN, h1.2]
    cases op <;> rfl

-- ============================================================================
-- 10. Memory Safety Corollaries: No Use-After-Free & No Double-Free
-- ============================================================================

/-- **No Use-After-Free (`no_use_after_free`)**:
    After ANY arbitrary trace `ops` of `fork`, `write` (COW), and `exit` from an
    `InductiveWF P` state, EVERY live owned mapping `(p, k)` in ANY process `p`
    points to a frame whose physical refcount is strictly positive (`≥ 1`).
    No live mapping can EVER dangle into a freed (`refCount = 0`) frame! -/
theorem no_use_after_free {V : Type _} {N P : Nat}
    {ops : List (Op V)} {st0 stN : ConcreteState V N}
    (hWf0 : InductiveWF P st0)
    (hTrace : ConcreteTrace (P := P) ops st0 stN) :
    ∀ p k, k < N →
      entry64Owns (stN.tables p).val[k]! = true →
      stN.phys.refCount (pteFrame (stN.tables p).val[k]!) ≥ 1 := by
  have hWfN := (trace_refines_abstract hWf0 hTrace).1
  intro p k hk howns
  have hp : p < P := by
    by_contra hge
    have := hWfN.emptyOut p (by omega) k hk
    rw [howns] at this; cases this
  have h1 := totalOwnedCount_ge_one stN.tables P N p k
    (pteFrame (stN.tables p).val[k]!) hp (hWfN.lenEq p) hk howns rfl
  have hge := hWfN.refExact (pteFrame (stN.tables p).val[k]!)
  omega

/-- **No Double-Free on Teardown (`no_double_free_on_exit`)**:
    On ANY reachable state `stN`, running Rust `free_leaf_table Entry64.Insts.Paging_coreEntry` on process `p`
    NEVER releases any frame more times than its live `refCount` (`rels' f ≤ refCount f`). -/
theorem no_double_free_on_exit {V : Type _} {N P : Nat}
    {ops : List (Op V)} {st0 stN : ConcreteState V N}
    (hWf0 : InductiveWF P st0)
    (hTrace : ConcreteTrace (P := P) ops st0 stN)
    (p : Nat) (hp : p < P) :
    free_leaf_table Entry64.Insts.Paging_coreEntry refReleaseOps (stN.tables p) (fun _ => 0)
      ⦃ (_, rels') => ∀ f, rels' f ≤ stN.phys.refCount f ⦄ := by
  have hWfN := (trace_refines_abstract hWf0 hTrace).1
  have hSpec := free_leaf_table_e64_spec refReleaseOps
    (fun s f => s f)
    (fun s q => by unfold refReleaseOps; simp)
    (stN.tables p) (fun _ => 0)
  step as ⟨tbl', rels', _, _, hrels⟩
  rename_i f
  have hpN : (stN.tables p).length = N := hWfN.lenEq p
  have hrel_f : rels' f = ownedCountPrefix (stN.tables p).val N f := by
    simpa [hpN] using hrels f
  have hle_tot : ownedCountPrefix (stN.tables p).val N f ≤ totalOwnedCount stN.tables P N f := by
    clear hWf0 hTrace hWfN hSpec hrels hrel_f hpN
    induction P with
    | zero => omega
    | succ m ih =>
      unfold totalOwnedCount
      by_cases hpm : p = m
      · subst hpm; omega
      · have := ih (by omega); omega
  have hge := hWfN.refExact f
  omega

/-- **No Double-Free on COW (`no_double_free_on_cow`)**:
    On ANY reachable state `stN`, whenever `cow_leaf Entry64.Insts.Paging_coreEntry` runs on an owned slot
    `(p, idx)` and releases `old_phys` (the shared branch), `old_phys` had
    `refCount ≥ 1` before the release — so `cow_leaf Entry64.Insts.Paging_coreEntry` can NEVER double-free! -/
theorem no_double_free_on_cow {V : Type _} {N P : Nat}
    {ops : List (Op V)} {st0 stN : ConcreteState V N}
    (hWf0 : InductiveWF P st0)
    (hTrace : ConcreteTrace (P := P) ops st0 stN)
    (p idx : Nat) (hIdx : idx < N)
    (hOwned : entry64Owns (stN.tables p).val[idx]! = true) :
    stN.phys.refCount (pteFrame (stN.tables p).val[idx]!) ≥ 1 :=
  no_use_after_free hWf0 hTrace p idx hIdx hOwned

-- ============================================================================
-- 11. No Page Leaks (Exact Frame Conservation — No Pages Disappear!)
-- ============================================================================

private theorem ownedCountPrefix_zero_of_unmapped (xs : List Entry64) (n : Nat) (f : BitVec 64)
    (hunmapped : ∀ k, k < n → entry64Owns xs[k]! = true → pteFrame xs[k]! ≠ f) :
    ownedCountPrefix xs n f = 0 := by
  induction n with
  | zero => rfl
  | succ m ih =>
    unfold ownedCountPrefix
    have hrest := ih (fun k hk => hunmapped k (by omega))
    rw [hrest]
    by_cases hml : m < xs.length
    · simp only [hml, ↓reduceIte]
      cases ho : entry64Owns xs[m]!
      · simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
      · have hne := hunmapped m (by omega) ho
        have hbeq : (((xs[m]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) == f) = false := by
          simpa [pteFrame] using hne
        simp only [hbeq, Bool.and_false, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
    · simp [hml]

private theorem totalOwnedCount_zero_of_unmapped (tables : Nat → Slice Entry64) (P N : Nat) (f : BitVec 64)
    (hunmapped : ∀ p k, p < P → k < N → entry64Owns (tables p).val[k]! = true → pteFrame (tables p).val[k]! ≠ f) :
    totalOwnedCount tables P N f = 0 := by
  induction P with
  | zero => rfl
  | succ m ih =>
    unfold totalOwnedCount
    rw [ih (fun p k hp => hunmapped p k (by omega)),
        ownedCountPrefix_zero_of_unmapped _ N f (fun k hk => hunmapped m k (by omega) hk)]

/-- **No Page Leaks (`no_page_leaks`)**:
    After ANY arbitrary trace `ops` of `fork`, `write` (COW), and `exit` from an
    `InductiveWF P` state, EVERY physical frame `f` that is no longer mapped by
    any live process `[0..P)` has `refCount f = 0` (completely returned to the
    free pool — zero pages disappear, modulo hardware `PERMANENT_SHARED` saturation!). -/
theorem no_page_leaks {V : Type _} {N P : Nat}
    {ops : List (Op V)} {st0 stN : ConcreteState V N}
    (hWf0 : InductiveWF P st0)
    (hTrace : ConcreteTrace (P := P) ops st0 stN)
    (f : BitVec 64)
    (hUnmapped : ∀ p k, p < P → k < N →
      entry64Owns (stN.tables p).val[k]! = true →
      pteFrame (stN.tables p).val[k]! ≠ f) :
    stN.phys.refCount f = 0 := by
  have hWfN := (trace_refines_abstract hWf0 hTrace).1
  rw [hWfN.refExact f]
  exact totalOwnedCount_zero_of_unmapped stN.tables P N f hUnmapped

/-- **Full Teardown Conservation (`all_exited_all_freed`)**:
    If after ANY trace `ops` every process `[0..P)` has exited (no live owned
    mappings remain), then EVERY physical frame `f` has `refCount f = 0`. -/
theorem all_exited_all_freed {V : Type _} {N P : Nat}
    {ops : List (Op V)} {st0 stN : ConcreteState V N}
    (hWf0 : InductiveWF P st0)
    (hTrace : ConcreteTrace (P := P) ops st0 stN)
    (hAllEmpty : ∀ p k, p < P → k < N → entry64Owns (stN.tables p).val[k]! = false) :
    ∀ f, stN.phys.refCount f = 0 := by
  intro f
  apply no_page_leaks hWf0 hTrace f
  intro p k hp hk ho
  have := hAllEmpty p k hp hk
  rw [ho] at this; cases this

end X86.Refinement
