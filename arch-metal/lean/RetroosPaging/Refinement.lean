import RetroosPaging.Proofs

/-!
# Abstract Virtual-Memory Refinement & Process Orthogonality

Proves that despite physical frame sharing, copy-on-write, and teardown underneath,
the real Aeneas-translated Rust paging functions (`share_and_copy_e64`, `cow_leaf_e64`,
`free_leaf_table_e64`) **exactly refine** a naive, completely orthogonal abstract model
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

namespace RetroosPaging.Refinement

open Aeneas Aeneas.Std Aeneas.Std.Result paging_core RetroosPaging.Proofs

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
-- 3. Concrete Trait Instances for `paging_core` (`ShareOps`, `ReleaseOps`, `CowLeafOps`)
-- ============================================================================

/-- Pure refcount-table `ShareOps` (structurally cannot touch `ram`). -/
def refShareOps : ShareOps (BitVec 64 → Nat) where
  inc_shared_count rc p :=
    ok (fun f => rc f + (if f = p.bv then 1 else 0))

/-- Pure refcount-table `ReleaseOps` tracking both updated refcounts and
    exact per-frame release counts (structurally cannot touch `ram`). -/
def refReleaseOps : ReleaseOps ((BitVec 64 → Nat) × (BitVec 64 → Nat)) where
  release_page st p :=
    ok (fun f => st.1 f - (if f = p.bv then 1 else 0),
        fun f => st.2 f + (if f = p.bv then 1 else 0))

/-- Concrete `CowLeafOps` on `PhysState V` matching RetroOS's saturating `RefCount`
    and fresh-frame copy allocator. -/
def physCowOps (V : Type _) : CowLeafOps (PhysState V) where
  get_ref_count hw p :=
    let r := hw.refCount p.bv
    ok (UScalar.ofNatCore (min r 255) (by scalar_tac))
  copy_to_fresh_page hw old_phys :=
    let nf := hw.nextFree
    let hw' : PhysState V := {
      ram := fun f => if f = nf then hw.ram old_phys.bv else hw.ram f
      refCount := fun f => if f = nf then 1 else hw.refCount f
      nextFree := nf + 1#64
    }
    ok (⟨nf⟩, hw')
  release_page hw p :=
    ok { hw with refCount := fun f => hw.refCount f - (if f = p.bv then 1 else 0) }

-- ============================================================================
-- 4. Theorem 1: `share_and_copy_e64` Refines `absFork`
-- ============================================================================

/-- **Fork Refinement**:
    Running the real Rust `share_and_copy_e64` on `parent`'s and `child`'s tables
    **exactly refines `absFork`**:
      `interp st' = absFork (interp st) parent child`. -/
theorem fork_refines_absFork {V : Type _} {N : Nat}
    (st : ConcreteState V N) (parent child : Nat)
    (hWf : WellFormed st) (hne : parent ≠ child) :
    share_and_copy_e64 refShareOps (st.tables parent) (st.tables child) st.phys.refCount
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
-- 5. Theorem 2: `cow_leaf_e64` + Hardware Store Refines `absWrite`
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
      1. First run the real Rust `cow_leaf_e64` on `p`'s slot `idx` (which promotes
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
    cow_leaf_e64 (physCowOps V) (st.tables p).val[idx]! st.phys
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
  -- Track both `ram` and `nextFree` directly through `cow_leaf_e64`:
  have hNotFor : ((st.tables p).val[idx]!.bv &&& 0x800#64) = 0#64 :=
    not_foreign_of_owns _ hOwned
  unfold cow_leaf_e64
  step as ⟨old_phys, hold_phys⟩
  have hGetRef : (physCowOps V).get_ref_count st.phys old_phys ⦃ r =>
      r.val = min (st.phys.refCount old_phys.bv) 255 ⦄ := by
    simp [physCowOps]
  step as ⟨r, hr_val⟩
  by_cases hr1 : r = 1#u8
  · -- Case 1: Sole owner (`refCount old_phys == 1`), in-place promotion!
    have href1 : st.phys.refCount (pteFrame (st.tables p).val[idx]!) = 1 := by
      have h1 : r.val = 1 := by rw [hr1]; rfl
      unfold pteFrame; rw [← hold_phys]
      have : min (st.phys.refCount old_phys.bv) 255 = 1 := by omega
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
-- 6. Theorem 3: `free_leaf_table_e64` Refines `absExit`
-- ============================================================================

/-- **Exit / Teardown Refinement**:
    Running the real Rust `free_leaf_table_e64` on process `p`'s table
    **exactly refines `absExit`**:
      `interp st' = absExit (interp st) p`. -/
theorem exit_refines_absExit {V : Type _} {N : Nat}
    (st : ConcreteState V N) (p : Nat) :
    free_leaf_table_e64 refReleaseOps (st.tables p) (st.phys.refCount, fun _ => 0)
      ⦃ (tbl', (rc', _)) =>
        let st' : ConcreteState V N := {
          tables := fun q => if q = p then tbl' else st.tables q
          phys := { st.phys with refCount := rc' }
        }
        interp st' = absExit (interp st) p ⦄ := by
  have hSpec := free_leaf_table_e64_spec refReleaseOps
    (fun s f => s.2 f)
    (fun s p => by unfold refReleaseOps; simp)
    (st.tables p) (st.phys.refCount, fun _ => 0)
  step as ⟨tbl', rc', rels', htlen, hcleared, _⟩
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

end RetroosPaging.Refinement
