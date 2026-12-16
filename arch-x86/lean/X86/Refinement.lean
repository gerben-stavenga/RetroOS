import X86.Proofs

/-!
# Abstract Virtual-Memory Refinement & Process Orthogonality

Proves that despite physical frame sharing, copy-on-write, and teardown underneath,
the real Aeneas-translated Rust paging functions (`share_and_copy_from_phys_low_loop`,
`cow_leaf`, `free_leaf_table`) **exactly refine** a naive, completely orthogonal abstract model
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

open Aeneas Aeneas.Std Aeneas.Std.Result arch_x86_core arch_x86_core.paging X86.Proofs

set_option allowUnsafeReducibility true in
attribute [local semireducible] Entry64.Insts.Arch_x86_corePagingEntry Entry32.Insts.Arch_x86_corePagingEntry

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

/-- Concrete 4096-byte physical page payload. -/
abbrev PageBytes := Array Std.U8 4096#usize

/-- Physical frame contents + refcount table + fresh-frame cursor. -/
structure PhysState where
  ram      : BitVec 64 → PageBytes
  refCount : BitVec 64 → Nat
  nextFree : BitVec 64

/-- Concrete machine state: per-process 64-bit page tables (of length `N`)
    backed by shared physical memory `phys`. -/
structure ConcreteState (N : Nat) where
  tables : Nat → Slice Entry64
  phys   : PhysState

/-- Physical frame number extracted from a 64-bit PTE. -/
def pteFrame (e : Entry64) : BitVec 64 :=
  (e.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12

/-- **Abstraction function `interp`**: maps the concrete shared-frame machine
    to the pure abstract per-process memory `ProcId → Slot → Option PageBytes`. -/
def interp {N : Nat} (st : ConcreteState N) : AbstractSpaces PageBytes :=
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
structure WellFormed {N : Nat} (st : ConcreteState N) : Prop where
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

private theorem listN_toList_fromList {α : Type _} (l : List α) :
    (Aeneas.Data.ListN.ListN.fromList l).toList = l := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [Aeneas.Data.ListN.ListN.fromList, Aeneas.Data.ListN.ListN.toList, ih]

/-- Build a `Slice Entry64` of length `n.val` by decoding entries `[0..n)` from a 4096-byte page buffer. -/
def sliceOfBuf (buf : PageBytes) (n : Std.Usize) : Slice Entry64 :=
  let l := List.ofFn (fun i : Fin n.val => decodeEntry64 buf i.val)
  Slice.mk l.length (Aeneas.Data.ListN.ListN.fromList l) (by simp only [l, List.length_ofFn]; scalar_tac)

private theorem sliceOfBuf_length (buf : PageBytes) (n : Std.Usize) :
    (sliceOfBuf buf n).length = n.val := by
  simp [sliceOfBuf, Slice.length, Slice.val, listN_toList_fromList]

private theorem sliceOfBuf_getElem! (buf : PageBytes) (n : Std.Usize) (k : Nat) (hk : k < n.val) :
    (sliceOfBuf buf n).val[k]! = decodeEntry64 buf k := by
  simp only [sliceOfBuf, Slice.val, listN_toList_fromList]
  rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem (by rw [List.length_ofFn]; exact hk),
      Option.getD_some, List.getElem_ofFn]

-- ============================================================================
-- 3. Concrete `PageSupplyOps` & `PagingOps` Instances for `paging_core`
-- ============================================================================

/-- Pure refcount-table `FrameRefs` (structurally cannot touch `ram`): the
    shared reference counts are hardware-side state now, so fork's retains act
    on the `PagingOps` state. -/
def refShareOps : PagingOps (BitVec 64 → Nat) Entry64 :=
  { stubPagingOps Entry64.Insts.Arch_x86_corePagingEntry with
    arch_abibackendpage_supplyFrameRefsInst := { stubFrameRefs with
      retain := fun rc p => ok (true, fun f => rc f + (if f = p.bv then 1 else 0)) } }

/-- Pure release-counter `PagingOps` for leaf-table teardown: records every
    release and reports it never was the last owner (no page is retired). -/
def releasePagingOps : PagingOps (BitVec 64 → Nat) Entry64 :=
  { stubPagingOps Entry64.Insts.Arch_x86_corePagingEntry with
    arch_abibackendpage_supplyFrameRefsInst := { stubFrameRefs with
      release_unless_unique := fun rels p => ok (false, fun f => rels f + (if f = p.bv then 1 else 0)) }
    publish_kernel_root := fun hw _ _ => ok hw }

/-- Teardown never takes or retires a page, so its supply is trivial. -/
def unitSupplyOps : arch_abi.backend.page_supply.PageSupplyOps Unit := stubPageSupplyOps

/-- Concrete RAM `PagingOps` backed by 4096-byte physical pages. -/
def ramPagingOps : PagingOps (BitVec 64 → PageBytes) Entry64 :=
  { stubPagingOps Entry64.Insts.Arch_x86_corePagingEntry with
    publish_kernel_root := fun ram _ _ => ok ram
    temp_swap_in := fun ram p =>
      ok ((0#u64, ram p.bv), fun buf' => fun f => if f = p.bv then buf' else ram f) }

/-- Physical memory as `cow_leaf` sees it: page contents plus the resident
    reference counts (both are hardware-side shared memory). -/
structure CowHw where
  ram      : BitVec 64 → PageBytes
  refCount : BitVec 64 → Nat

/-- `PagingOps` over `CowHw`, matching RetroOS's saturating `RefCount`. A release
    in `cow_leaf` only happens for a shared frame, so it is never the last owner. -/
def cowPagingOps : PagingOps CowHw Entry64 :=
  { stubPagingOps Entry64.Insts.Arch_x86_corePagingEntry with
    arch_abibackendpage_supplyFrameRefsInst := { stubFrameRefs with
      references := fun h p =>
        ok (UScalar.ofNatCore (min (h.refCount p.bv) 4294967295) (by scalar_tac))
      release_unless_unique := fun h p =>
        ok (false, { h with refCount := fun f => h.refCount f - (if f = p.bv then 1 else 0) }) }
    publish_kernel_root := fun h _ _ => ok h
    temp_swap_in := fun h p =>
      ok ((0#u64, h.ram p.bv),
        fun buf' => { h with ram := fun f => if f = p.bv then buf' else h.ram f }) }

/-- The per-CPU supply as a fresh-frame cursor. Frames at or above the cursor
    are held by the supply and already carry their reference (`supplyHeld`);
    `take_page` transfers one without touching any count. -/
def supplyCowOps : arch_abi.backend.page_supply.PageSupplyOps (BitVec 64) :=
  { stubPageSupplyOps with
    take_page := fun nf input => ok (some ⟨nf⟩, nf + 1#64, input) }

/-- The one reference the supply holds on each frame at or above the cursor. -/
def supplyHeld (nextFree f : BitVec 64) : Nat := if nextFree ≤ f then 1 else 0

/-- Taking the frame at the cursor moves its reference out of the supply. -/
theorem supplyHeld_take (nf : BitVec 64) (hb : nf < 0x100_0000_0000#64) :
    supplyHeld nf nf = 1 ∧ supplyHeld (nf + 1#64) nf = 0 := by
  unfold supplyHeld
  have h1 : nf ≤ nf := by bv_decide
  have h2 : ¬(nf + 1#64 ≤ nf) := by bv_decide
  simp [h1, h2]

theorem supplyHeld_below (nf f : BitVec 64) (hf : f < nf) (hb : nf < 0x100_0000_0000#64) :
    supplyHeld nf f = 0 ∧ supplyHeld (nf + 1#64) f = 0 := by
  unfold supplyHeld
  have h1 : ¬(nf ≤ f) := by bv_decide
  have h2 : ¬(nf + 1#64 ≤ f) := by bv_decide
  simp [h1, h2]

theorem supplyHeld_succ_ne (nf f : BitVec 64) (hb : nf < 0x100_0000_0000#64) (hne : f ≠ nf) :
    supplyHeld (nf + 1#64) f = supplyHeld nf f := by
  unfold supplyHeld
  have h : (nf + 1#64 ≤ f) ↔ (nf ≤ f) := by
    constructor
    · intro h; bv_decide
    · intro h; bv_decide
  simp only [h]

private theorem cow_copy_phys_page_spec
    (entries : Slice Entry64) (h : CowHw) (src dst : Std.U64) :
    copy_phys_page_low Entry64.Insts.Arch_x86_corePagingEntry (withSlots cowPagingOps) (h, entries) src dst
      ⦃ s' => s'.2 = entries ∧
        s'.1 = { h with ram := fun f => if f = dst.bv then h.ram src.bv else h.ram f } ⦄ := by
  have hc := copy_phys_page_low_spec Entry64.Insts.Arch_x86_corePagingEntry (withSlots cowPagingOps)
    (fun r f => r.1.ram f)
    (fun r p buf' => ({ r.1 with ram := fun f => if f = p then buf' else r.1.ram f }, r.2))
    (fun s p => withSlots_temp_swap_in cowPagingOps (fun r f => r.ram f)
      (fun r p buf' => { r with ram := fun f => if f = p then buf' else r.ram f }) (fun _ _ => rfl) s p)
    (fun r p => by
      rcases r with ⟨⟨ram, rc⟩, e⟩
      simp only [Prod.mk.injEq, CowHw.mk.injEq, and_true]; funext f; split_ifs with h <;> simp [h])
    (h, entries) src dst
  refine WP.spec_mono hc (fun s' hs => ?_)
  rw [hs]; exact ⟨rfl, rfl⟩

-- ============================================================================
-- 4. Theorem 1: `share_and_copy_from_phys_low_loop` Refines `absFork`
-- ============================================================================

/-- **Fork Refinement**:
    Running the real Rust `share_and_copy_from_phys_low_loop` on `parent`'s page buffer
    and `child`'s table **exactly refines `absFork`**:
      `interp st' = absFork (interp st) parent child`. -/
theorem fork_refines_absFork {N : Nat}
    (st : ConcreteState N) (parent child : Nat)
    (n : Std.Usize) (hn512 : n.val ≤ 512) (hN : N = n.val)
    (hWf : WellFormed st) (hne : parent ≠ child)
    (buf : PageBytes)
    (hBuf : ∀ k, k < n.val → decodeEntry64 buf k = (st.tables parent).val[k]!) :
    shareAndCopyLoops Entry64.Insts.Arch_x86_corePagingEntry refShareOps
      (st.tables child) st.phys.refCount n 8#usize buf
      ⦃ (child', rc', buf') =>
        let parent' := sliceOfBuf buf' n
        let st' : ConcreteState N := {
          tables := fun q => if q = parent then parent' else if q = child then child' else st.tables q
          phys := { st.phys with refCount := rc' }
        }
        interp st' = absFork (interp st) parent child ⦄ := by
  have hcLen : (st.tables child).length = n.val := by rw [hWf.lenEq child, hN]
  have hpLen : (st.tables parent).length = n.val := by rw [hWf.lenEq parent, hN]
  have hSpec := share_and_copy_e64_spec refShareOps
    (fun rc f => rc f)
    (fun rc p => by simp [refShareOps, WP.spec_ok])
    (st.tables child) st.phys.refCount buf n hn512 hcLen
  step with hSpec as ⟨child', rc', buf', hclen, hslots, _⟩
  funext q k
  unfold interp absFork
  by_cases hqp : q = parent
  · subst hqp
    have hqne : ¬(q = child) := hne
    simp only [↓reduceIte, hqne, sliceOfBuf_length, hpLen]
    by_cases hk : k < n.val
    · simp only [hk, ↓reduceIte, sliceOfBuf_getElem! buf' n k hk]
      rcases hslots k hk with ⟨_, howns_eq, howned⟩
      rw [howns_eq, hBuf k hk]
      cases ho : entry64Owns (st.tables q).val[k]!
      · simp
      · have ho_buf : entry64Owns (decodeEntry64 buf k) = true := by rw [hBuf k hk]; exact ho
        have hfr : pteFrame (decodeEntry64 buf' k) = pteFrame (st.tables q).val[k]! := by
          unfold pteFrame; rw [(howned ho_buf).2, hBuf k hk]
        rw [hfr]
    · simp [hk]
  · by_cases hqc : q = child
    · subst hqc
      simp only [hqp, ↓reduceIte, hclen, hcLen, hpLen]
      by_cases hk : k < n.val
      · simp only [hk, ↓reduceIte]
        rcases hslots k hk with ⟨hdst, howns_eq, howned⟩
        rw [hdst, howns_eq, hBuf k hk]
        cases ho : entry64Owns (st.tables parent).val[k]!
        · simp
        · have ho_buf : entry64Owns (decodeEntry64 buf k) = true := by rw [hBuf k hk]; exact ho
          have hfr : pteFrame (decodeEntry64 buf' k) = pteFrame (st.tables parent).val[k]! := by
            unfold pteFrame; rw [(howned ho_buf).2, hBuf k hk]
          rw [hfr]
      · simp [hk]
    · simp [hqp, hqc]

-- ============================================================================
-- 5. Theorem 2: `cow_leaf` + Hardware Store Refines `absWrite`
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
      1. First run the real Rust `cow_leaf` on `p`'s table at `idx` (which promotes
         in place iff sole owner, or copies via `copy_phys_page_low` to a fresh frame
         `nextFree` if shared).
      2. Store `val` into `ram[pteFrame tbl'[idx]]`.
    This **exactly refines `absWrite`**:
      `interp st' = absWrite (interp st) p idx.val val`! -/
theorem write_refines_absWrite {N : Nat}
    (st : ConcreteState N) (p : Nat) (idx : Std.Usize) (val : PageBytes)
    (input : arch_abi.page_supply.PageInput)
    (hWf : WellFormed st)
    (hIdx : idx.val < N)
    (hOwned : entry64Owns (st.tables p).val[idx.val]! = true) :
    cow_leaf Entry64.Insts.Arch_x86_corePagingEntry supplyCowOps (withSlots cowPagingOps)
      st.phys.nextFree input (⟨st.phys.ram, st.phys.refCount⟩, st.tables p) idx
      ⦃ (sup1, _, (ram1, tbl')) =>
        let slot' := tbl'.val[idx.val]!
        let phys' : PhysState := {
          ram := fun f => if f = pteFrame slot' then val else ram1.ram f
          refCount := ram1.refCount
          nextFree := sup1
        }
        let st' : ConcreteState N := {
          tables := fun q => if q = p then tbl' else st.tables q
          phys := phys'
        }
        interp st' = absWrite (interp st) p idx.val val ⦄ := by
  have hplen : (st.tables p).length = N := hWf.lenEq p
  have hidx_len : idx.val < (st.tables p).length := by omega
  have hidx_val_len : idx.val < (st.tables p).val.length := hidx_len
  have hNotFor : ((st.tables p).val[idx.val]!.bv &&& 0x800#64) = 0#64 :=
    not_foreign_of_owns _ hOwned
  have hslot_at : (st.tables p).val[idx.val]'hidx_val_len = (st.tables p).val[idx.val]! := by
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hidx_val_len, Option.getD_some]
  unfold cow_leaf
  step with store_load_spec as ⟨old, hold⟩
  have hold_eq : old = (st.tables p).val[idx.val]! := hold
  step as ⟨old_phys, hold_phys⟩
  rw [withSlots_references]
  have hGetRef : cowPagingOps.arch_abibackendpage_supplyFrameRefsInst.references
      ⟨st.phys.ram, st.phys.refCount⟩ old_phys ⦃ r =>
      r.val = min (st.phys.refCount old_phys.bv) 4294967295 ⦄ := by
    simp [cowPagingOps]
  step with hGetRef as ⟨r, hr_val⟩
  by_cases hr1 : r = 1#u32
  · -- Case 1: Sole owner (`refCount old_phys == 1`), in-place promotion!
    have href1 : st.phys.refCount (pteFrame (st.tables p).val[idx.val]!) = 1 := by
      have h1 : r.val = 1 := by rw [hr1]; rfl
      unfold pteFrame; rw [← hold_eq, ← hold_phys]
      have : min (st.phys.refCount old_phys.bv) 4294967295 = 1 := by omega
      omega
    simp only [hr1, ↓reduceIte]
    step as ⟨bfor, hbfor⟩
    have hbfor_f : bfor = false := by
      rw [hbfor, hold_eq, hNotFor]; rfl
    rw [ite_eq_right_iff.mpr (fun h => by rw [hbfor_f] at h; cases h)]
    step as ⟨slot1, hs1_rw, hs1_phys, hs1_flags⟩
    step with write_entry_e64_spec cowPagingOps (fun _ _ _ => rfl) (st.tables p) ⟨st.phys.ram, st.phys.refCount⟩ idx slot1 hidx_len
      as ⟨_, wst, _, htbl1, hram1⟩
    rcases wst with ⟨ram1, tbl1⟩
    dsimp only at htbl1 hram1
    subst hram1
    have hslot1_owns : entry64Owns slot1 = true := by
      unfold entry64Owns at hOwned ⊢
      rw [← hold_eq] at hOwned
      generalize U64.bv slot1 = a at hs1_flags ⊢
      generalize U64.bv old = c at hs1_flags hOwned ⊢
      clear * - hs1_flags hOwned; bv_decide
    have hslot1_frame : pteFrame slot1 = pteFrame (st.tables p).val[idx.val]! := by
      unfold pteFrame; rw [hs1_phys, hold_eq]
    have hset_len : tbl1.length = N := by rw [htbl1]; simp [Slice.set, Slice.setAtNat, hplen]
    have hset_val : tbl1.val = (st.tables p).val.set idx.val slot1 := by
      rw [htbl1]; simp [Slice.set, Slice.setAtNat]
    have htbl1_self : tbl1.val[idx.val]! = slot1 := by
      rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hidx_val_len, Option.getD_some]
    funext q k
    unfold interp absWrite
    have hqlen : (st.tables q).length = N := hWf.lenEq q
    by_cases hqp : q = p
    · subst hqp
      simp only [↓reduceIte, hset_len, hplen, htbl1_self]
      by_cases hk : k < N
      · simp only [hk, ↓reduceIte]
        by_cases hki : k = idx.val
        · subst hki
          rw [htbl1_self]
          simp [hslot1_owns]
        · simp only [hki, and_false, ↓reduceIte]
          rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
              ← List.getElem!_eq_getElem?_getD]
          cases ho : entry64Owns (st.tables q).val[k]!
          · simp
          · have hne_fr : pteFrame (st.tables q).val[k]! ≠ pteFrame slot1 := by
              intro heq
              have hge2 := hWf.sharedRefGe2 q idx.val q k hIdx hk (Or.inr (Ne.symm hki)) hOwned ho (by rw [← hslot1_frame, heq])
              omega
            simp only [hne_fr, ↓reduceIte]
      · have hki : k ≠ idx.val := by omega
        simp [hk, hki]
    · simp only [hqp, false_and, ↓reduceIte, hqlen, htbl1_self]
      by_cases hk : k < N
      · simp only [hk, ↓reduceIte]
        cases ho : entry64Owns (st.tables q).val[k]!
        · simp
        · have hne_fr : pteFrame (st.tables q).val[k]! ≠ pteFrame slot1 := by
            intro heq
            have hge2 := hWf.sharedRefGe2 p idx.val q k hIdx hk (Or.inl (Ne.symm hqp)) hOwned ho (by rw [← hslot1_frame, heq])
            omega
          simp only [hne_fr, ↓reduceIte]
      · simp [hk]
  · -- Case 2: Shared (`refCount ≠ 1`), copies via `copy_phys_page_low` to fresh frame `st.phys.nextFree`!
    rw [ite_eq_right_iff.mpr (fun h => absurd h hr1)]
    have hnf_bound : st.phys.nextFree < 0x100_0000_0000#64 := hWf.nextFreeBound
    have hTake : supplyCowOps.take_page st.phys.nextFree input ⦃ (opt, sup1, in1) =>
        opt = some ⟨st.phys.nextFree⟩ ∧ in1 = input ⦄ := by
      simp [supplyCowOps]
    step with hTake as ⟨opt, sup1, in1, hopt, hin1⟩
    subst hopt; subst hin1
    simp only [core.option.Option.expect, ofOption, Std.bind_ok]
    step with cow_copy_phys_page_spec (st.tables p) ⟨st.phys.ram, st.phys.refCount⟩ old_phys ⟨st.phys.nextFree⟩
      as ⟨cst, he1, hram1⟩
    rcases cst with ⟨ram1, e1⟩
    dsimp only at he1 hram1
    subst he1
    have hnp_lt : (⟨st.phys.nextFree⟩ : Std.U64).bv < 0x100_0000_0000#64 := hnf_bound
    step as ⟨slot1, hs1_phys, hs1_rw, hs1_nf, hs1_pres⟩
    step with write_entry_e64_spec cowPagingOps (fun _ _ _ => rfl) (st.tables p) ram1 idx slot1 hidx_len
      as ⟨_, wst, _, htbl2, hram2⟩
    rcases wst with ⟨ram2, tbl2⟩
    dsimp only at htbl2 hram2
    step as ⟨bowns, hbowns⟩
    have hbowns_t : bowns = true := by rw [hbowns, hold_eq]; exact hOwned
    rw [ite_eq_left_iff.mpr (fun h => absurd hbowns_t h)]
    have hRel : release_page_low Entry64.Insts.Arch_x86_corePagingEntry supplyCowOps (withSlots cowPagingOps)
        sup1 (ram2, tbl2) old_phys
        ⦃ (_, (ram3, e3)) => e3 = tbl2 ∧ ram3.ram = ram2.ram ⦄ := by
      simp [release_page_low, withSlots, cowPagingOps]
    step with hRel as ⟨sup2, rst, he3, hram3⟩
    rcases rst with ⟨ram3, e3⟩
    dsimp only at he3 hram3
    rw [he3, hram3, hram2]
    have hslot1_owns : entry64Owns slot1 = true :=
      entry64Owns_after_cow _ _ (by rw [hs1_pres, hold_eq]) hs1_nf hOwned
    have hslot1_frame : pteFrame slot1 = st.phys.nextFree := by
      unfold pteFrame; exact hs1_phys
    have hset_len : tbl2.length = N := by rw [htbl2]; simp [Slice.set, Slice.setAtNat, hplen]
    have hset_val : tbl2.val = (st.tables p).val.set idx.val slot1 := by
      rw [htbl2]; simp [Slice.set, Slice.setAtNat]
    have htbl2_self : tbl2.val[idx.val]! = slot1 := by
      rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hidx_val_len, Option.getD_some]
    funext q k
    unfold interp absWrite
    have hqlen : (st.tables q).length = N := hWf.lenEq q
    by_cases hqp : q = p
    · subst hqp
      simp only [↓reduceIte, hset_len, hplen, htbl2_self]
      by_cases hk : k < N
      · simp only [hk, ↓reduceIte]
        by_cases hki : k = idx.val
        · subst hki
          rw [htbl2_self]
          simp [hslot1_owns]
        · simp only [hki, and_false, ↓reduceIte]
          rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
              ← List.getElem!_eq_getElem?_getD]
          cases ho : entry64Owns (st.tables q).val[k]!
          · simp
          · have hlt_nf := hWf.freshAbove q k hk ho
            have hne_nf : pteFrame (st.tables q).val[k]! ≠ st.phys.nextFree := by
              intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
            simp only [hslot1_frame, hram1, hne_nf, ↓reduceIte]
      · have hki : k ≠ idx.val := by omega
        simp [hk, hki]
    · simp only [hqp, false_and, ↓reduceIte, hqlen, htbl2_self]
      by_cases hk : k < N
      · simp only [hk, ↓reduceIte]
        cases ho : entry64Owns (st.tables q).val[k]!
        · simp
        · have hlt_nf := hWf.freshAbove q k hk ho
          have hne_nf : pteFrame (st.tables q).val[k]! ≠ st.phys.nextFree := by
            intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
          simp only [hslot1_frame, hram1, hne_nf, ↓reduceIte]
      · simp [hk]

-- ============================================================================
-- 6. Theorem 3: `free_leaf_table` Refines `absExit`
-- ============================================================================

/-- **Exit / Teardown Refinement**:
    Running the real Rust `free_leaf_table` on process `p`'s table
    **exactly refines `absExit`**:
      `interp st' = absExit (interp st) p`. -/
theorem exit_refines_absExit {N : Nat}
    (st : ConcreteState N) (p : Nat) :
    free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry unitSupplyOps (withSlots releasePagingOps)
      () ((fun _ => 0), st.tables p) 0#usize (st.tables p).len
      ⦃ (_, (rels', tbl')) =>
        let st' : ConcreteState N := {
          tables := fun q => if q = p then tbl' else st.tables q
          phys := { st.phys with refCount := fun f => st.phys.refCount f - rels' f }
        }
        interp st' = absExit (interp st) p ⦄ := by
  have hSpec := free_leaf_table_e64_spec unitSupplyOps releasePagingOps
    (fun s f => s f)
    (fun _ _ _ => rfl)
    (fun s q => ⟨_, rfl, fun _ => rfl⟩)
    (st.tables p) () (fun _ => 0)
  step with hSpec as ⟨rels', tbl', htlen, hcleared, _⟩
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
theorem write_orthogonal {N : Nat}
    (st st' : ConcreteState N) (p idx : Nat) (val : PageBytes)
    (hRef : interp st' = absWrite (interp st) p idx val) :
    ∀ q k, q ≠ p → interp st' q k = interp st q k := by
  intro q k hne
  rw [hRef]; simp [absWrite, hne]

/-- **Orthogonality of Fork + Write**:
    After `fork(parent, child)` followed by `child` writing `val` to `idx`,
    `parent`'s entire observable address space is bit-for-bit unchanged! -/
theorem fork_then_child_write_orthogonal {N : Nat}
    (st0 st1 st2 : ConcreteState N) (parent child idx : Nat) (val : PageBytes)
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
theorem exit_orthogonal {N : Nat}
    (st st' : ConcreteState N) (p : Nat)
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

private theorem ownedCountPrefix_decodePage64_eq
    (buf : PageBytes) (xs : List Entry64) (n : Nat) (f : BitVec 64)
    (hn512 : n ≤ 512) (hlen : xs.length = n)
    (hBuf : ∀ k, k < n → decodeEntry64 buf k = xs[k]!) :
    ownedCountPrefix (decodePage64 buf) n f = ownedCountPrefix xs n f := by
  suffices ∀ m, m ≤ n → ownedCountPrefix (decodePage64 buf) m f = ownedCountPrefix xs m f from
    this n (Nat.le_refl n)
  intro m hm
  induction m with
  | zero => unfold ownedCountPrefix; rfl
  | succ k ih =>
    unfold ownedCountPrefix
    rw [ih (by omega)]
    have hlen512 : (decodePage64 buf).length = 512 := List.length_ofFn
    have hk512 : k < (decodePage64 buf).length := by omega
    have hkxs : k < xs.length := by omega
    have hdec : (decodePage64 buf)[k]! = decodeEntry64 buf k := by
      unfold decodePage64
      rw [List.getElem!_eq_getElem?_getD, List.getElem?_ofFn]
      have hlt512 : k < 512 := by omega
      simp only [hlt512, ↓reduceDIte, Option.getD_some]
    rw [ite_eq_left_iff.mpr (fun h => absurd hk512 h),
        ite_eq_left_iff.mpr (fun h => absurd hkxs h), hdec, hBuf k (by omega)]

/-- **Inductive Well-Formedness Invariant** for processes `[0..P)`:
    1. Every process table has length `N`.
    2. Processes `p ≥ P` are empty (unallocated).
    3. **Exact global refcount conservation**: every frame `f`'s physical refcount
       EQUALS the exact sum of live owned references across all processes `[0..P)`,
       plus the one reference the supply holds on each not-yet-taken frame.
       This simultaneously gives:
       - Lower bound (`≥`): **No Use-After-Free** and **No Double-Free**
       - Upper bound (`≤`): **No Page Leaks** (every unreferenced frame has `refCount = 0`)
    4. **Allocator freshness**: `nextFree` is strictly above every live owned frame
       and `< 2^40`. -/
structure InductiveWF {N : Nat} (P : Nat) (st : ConcreteState N) : Prop where
  lenEq : ∀ p, (st.tables p).length = N
  emptyOut : ∀ p, P ≤ p → ∀ k, k < N → entry64Owns (st.tables p).val[k]! = false
  refExact : ∀ f, st.phys.refCount f = totalOwnedCount st.tables P N f + supplyHeld st.phys.nextFree f
  freshAbove : ∀ p k,
    k < N →
    entry64Owns (st.tables p).val[k]! = true →
    pteFrame (st.tables p).val[k]! < st.phys.nextFree
  nextFreeBound : st.phys.nextFree < 0x100_0000_0000#64

/-- `InductiveWF P st` immediately implies `WellFormed st`! -/
theorem InductiveWF.toWellFormed {N P : Nat} {st : ConcreteState N}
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
    Running Rust `share_and_copy_from_phys_low_loop` on `parent`'s page buffer and an empty `child`
    BOTH refines `absFork` AND preserves `InductiveWF P`! -/
theorem fork_step_refines {N P : Nat}
    (st : ConcreteState N) (parent child : Nat)
    (n : Std.Usize) (hn512 : n.val ≤ 512) (hN : N = n.val)
    (hWf : InductiveWF P st)
    (hp : parent < P) (hc : child < P) (hne : parent ≠ child)
    (hChildEmpty : ∀ k, k < N → entry64Owns (st.tables child).val[k]! = false)
    (buf : PageBytes)
    (hBuf : ∀ k, k < n.val → decodeEntry64 buf k = (st.tables parent).val[k]!) :
    shareAndCopyLoops Entry64.Insts.Arch_x86_corePagingEntry refShareOps
      (st.tables child) st.phys.refCount n 8#usize buf
      ⦃ (child', rc', buf') =>
        let parent' := sliceOfBuf buf' n
        let st' : ConcreteState N := {
          tables := fun q => if q = parent then parent' else if q = child then child' else st.tables q
          phys := { st.phys with refCount := rc' }
        }
        InductiveWF P st' ∧ interp st' = absFork (interp st) parent child ⦄ := by
  have hpN : (st.tables parent).length = N := hWf.lenEq parent
  have hcN : (st.tables child).length = N := hWf.lenEq child
  have hcLen : (st.tables child).length = n.val := by omega
  have hpLen : (st.tables parent).length = n.val := by omega
  have hSpec := share_and_copy_e64_spec refShareOps
    (fun rc f => rc f)
    (fun rc p => by simp [refShareOps, WP.spec_ok])
    (st.tables child) st.phys.refCount buf n hn512 hcLen
  step with hSpec as ⟨child', rc', buf', hclen, hslots, hrc⟩
  refine ⟨?_, ?_⟩
  · -- Preserve `InductiveWF P st'`:
    refine ⟨?_, ?_, ?_, ?_, hWf.nextFreeBound⟩
    · intro q
      by_cases hqp : q = parent
      · subst hqp; simp [sliceOfBuf_length, hN]
      · by_cases hqc : q = child
        · subst hqc; simp [hqp, hclen, hcN]
        · simp [hqp, hqc, hWf.lenEq q]
    · intro q hq k hk
      have hqp : q ≠ parent := by omega
      have hqc : q ≠ child := by omega
      simp only [hqp, hqc, ↓reduceIte]
      exact hWf.emptyOut q hq k hk
    · intro f
      let parent' := sliceOfBuf buf' n
      let t1 := fun q => if q = child then child' else st.tables q
      have hsame_p : ownedCountPrefix parent'.val N f = ownedCountPrefix (st.tables parent).val N f := by
        apply ownedCountPrefix_congr
        · change parent'.length = (st.tables parent).length; rw [sliceOfBuf_length, hpLen]
        · intro k hk
          have hk' : k < n.val := by omega
          rcases hslots k hk' with ⟨_, howns, howned⟩
          rw [sliceOfBuf_getElem! buf' n k hk', hBuf k hk'] at *
          refine ⟨howns, fun ho => ?_⟩
          have ho' : entry64Owns (st.tables parent).val[k]! = true := by rw [← howns, ho]
          exact (howned ho').2
      have hsame_c : ownedCountPrefix child'.val N f = ownedCountPrefix (st.tables parent).val N f := by
        apply ownedCountPrefix_congr
        · change child'.length = (st.tables parent).length; rw [hclen, hcN, hpN]
        · intro k hk
          have hk' : k < n.val := by omega
          rcases hslots k hk' with ⟨hdst, howns, howned⟩
          rw [hdst, hBuf k hk'] at *
          refine ⟨howns, fun ho => ?_⟩
          have ho' : entry64Owns (st.tables parent).val[k]! = true := by rw [← howns, ho]
          exact (howned ho').2
      have hchild0 : ownedCountPrefix (st.tables child).val N f = 0 :=
        ownedCountPrefix_zero_of_none _ N f hChildEmpty
      have hupd1 := totalOwnedCount_update st.tables P N child child' f hc
      have hupd2 := totalOwnedCount_update t1 P N parent parent' f hp
      have ht1p : t1 parent = st.tables parent := by simp [t1, hne]
      rw [ht1p] at hupd2
      have hdec_cnt : ownedCountPrefix (decodePage64 buf) n.val f = ownedCountPrefix (st.tables parent).val n.val f :=
        ownedCountPrefix_decodePage64_eq buf (st.tables parent).val n.val f hn512 hpLen hBuf
      have hrc_f : rc' f = st.phys.refCount f + ownedCountPrefix (st.tables parent).val N f := by
        rw [hrc f, hdec_cnt, ← hN]
      have hge := hWf.refExact f
      dsimp only
      dsimp only [t1, parent'] at hupd2 hsame_p ⊢
      omega
    · intro q k hk ho
      by_cases hqp : q = parent
      · subst hqp
        simp only [↓reduceIte] at ho ⊢
        have hk' : k < n.val := by omega
        rw [sliceOfBuf_getElem! buf' n k hk'] at ho ⊢
        rcases hslots k hk' with ⟨_, howns, howned⟩
        rw [hBuf k hk'] at howns howned
        have ho' : entry64Owns (st.tables q).val[k]! = true := by rw [← howns, ho]
        unfold pteFrame; rw [(howned ho').2]
        exact hWf.freshAbove q k hk ho'
      · by_cases hqc : q = child
        · subst hqc
          simp only [hqp, ↓reduceIte] at ho ⊢
          have hk' : k < n.val := by omega
          rcases hslots k hk' with ⟨hdst, howns, howned⟩
          rw [hdst] at ho ⊢
          rw [hBuf k hk'] at howns howned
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
      simp only [↓reduceIte, hne, sliceOfBuf_length, hpLen]
      by_cases hk : k < n.val
      · simp only [hk, ↓reduceIte, sliceOfBuf_getElem! buf' n k hk]
        rcases hslots k hk with ⟨_, howns_eq, howned⟩
        rw [howns_eq, hBuf k hk]
        cases ho : entry64Owns (st.tables q).val[k]!
        · simp
        · have ho_buf : entry64Owns (decodeEntry64 buf k) = true := by rw [hBuf k hk]; exact ho
          have hfr : pteFrame (decodeEntry64 buf' k) = pteFrame (st.tables q).val[k]! := by
            unfold pteFrame; rw [(howned ho_buf).2, hBuf k hk]
          rw [hfr]
      · simp [hk]
    · by_cases hqc : q = child
      · subst hqc
        simp only [hqp, ↓reduceIte, hclen, hcLen, hpLen]
        by_cases hk : k < n.val
        · simp only [hk, ↓reduceIte]
          rcases hslots k hk with ⟨hdst, howns_eq, howned⟩
          rw [hdst, howns_eq, hBuf k hk]
          cases ho : entry64Owns (st.tables parent).val[k]!
          · simp
          · have ho_buf : entry64Owns (decodeEntry64 buf k) = true := by rw [hBuf k hk]; exact ho
            have hfr : pteFrame (decodeEntry64 buf' k) = pteFrame (st.tables parent).val[k]! := by
              unfold pteFrame; rw [(howned ho_buf).2, hBuf k hk]
            rw [hfr]
        · simp [hk]
      · simp [hqp, hqc]

/-- **Inductive Preservation 2 — Write (COW + Store)**:
    Running Rust `cow_leaf` + storing `val` into `p`'s slot `idx`
    BOTH refines `absWrite` AND preserves `InductiveWF P`! -/
theorem write_step_refines {N P : Nat}
    (st : ConcreteState N) (p : Nat) (idx : Std.Usize) (val : PageBytes)
    (input : arch_abi.page_supply.PageInput)
    (hWf : InductiveWF P st)
    (hp : p < P) (hIdx : idx.val < N)
    (hOwned : entry64Owns (st.tables p).val[idx.val]! = true)
    (hNextBound : st.phys.nextFree + 1#64 < 0x100_0000_0000#64) :
    cow_leaf Entry64.Insts.Arch_x86_corePagingEntry supplyCowOps (withSlots cowPagingOps)
      st.phys.nextFree input (⟨st.phys.ram, st.phys.refCount⟩, st.tables p) idx
      ⦃ (sup1, _, (ram1, tbl')) =>
        let slot' := tbl'.val[idx.val]!
        let phys' : PhysState := {
          ram := fun f => if f = pteFrame slot' then val else ram1.ram f
          refCount := ram1.refCount
          nextFree := sup1
        }
        let st' : ConcreteState N := {
          tables := fun q => if q = p then tbl' else st.tables q
          phys := phys'
        }
        InductiveWF P st' ∧ interp st' = absWrite (interp st) p idx.val val ⦄ := by
  have hWfBase : WellFormed st := hWf.toWellFormed
  have hNotFor : ((st.tables p).val[idx.val]!.bv &&& 0x800#64) = 0#64 :=
    not_foreign_of_owns _ hOwned
  have hplen : (st.tables p).length = N := hWf.lenEq p
  have hidx_len : idx.val < (st.tables p).length := by omega
  have hidx_val_len : idx.val < (st.tables p).val.length := hidx_len
  have hslot_at : (st.tables p).val[idx.val]'hidx_val_len = (st.tables p).val[idx.val]! := by
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hidx_val_len, Option.getD_some]
  unfold cow_leaf
  step with store_load_spec as ⟨old, hold⟩
  have hold_eq : old = (st.tables p).val[idx.val]! := hold
  step as ⟨old_phys, hold_phys⟩
  rw [withSlots_references]
  have hGetRef : cowPagingOps.arch_abibackendpage_supplyFrameRefsInst.references
      ⟨st.phys.ram, st.phys.refCount⟩ old_phys ⦃ r =>
      r.val = min (st.phys.refCount old_phys.bv) 4294967295 ⦄ := by
    simp [cowPagingOps]
  step with hGetRef as ⟨r, hr_val⟩
  by_cases hr1 : r = 1#u32
  · -- Case 1: Sole owner (`refCount == 1`), in-place promotion!
    have href1 : st.phys.refCount (pteFrame (st.tables p).val[idx.val]!) = 1 := by
      have h1 : r.val = 1 := by rw [hr1]; rfl
      unfold pteFrame; rw [← hold_eq, ← hold_phys]
      have : min (st.phys.refCount old_phys.bv) 4294967295 = 1 := by omega
      omega
    simp only [hr1, ↓reduceIte]
    step as ⟨bfor, hbfor⟩
    have hbfor_f : bfor = false := by rw [hbfor, hold_eq, hNotFor]; rfl
    rw [ite_eq_right_iff.mpr (fun h => by rw [hbfor_f] at h; cases h)]
    step as ⟨slot1, hs1_rw, hs1_phys, hs1_flags⟩
    step with write_entry_e64_spec cowPagingOps (fun _ _ _ => rfl) (st.tables p) ⟨st.phys.ram, st.phys.refCount⟩ idx slot1 hidx_len
      as ⟨_, wst, _, htbl1, hram1⟩
    rcases wst with ⟨ram1, tbl1⟩
    dsimp only at htbl1 hram1
    subst hram1
    have hslot1_owns : entry64Owns slot1 = true := by
      unfold entry64Owns at hOwned ⊢
      rw [← hold_eq] at hOwned
      generalize U64.bv slot1 = a at hs1_flags ⊢
      generalize U64.bv old = c at hs1_flags hOwned ⊢
      clear * - hs1_flags hOwned; bv_decide
    have hslot1_frame : pteFrame slot1 = pteFrame (st.tables p).val[idx.val]! := by
      unfold pteFrame; rw [hs1_phys, hold_eq]
    have hset_len : tbl1.length = N := by rw [htbl1]; simp [Slice.set, Slice.setAtNat, hplen]
    have hset_val : tbl1.val = (st.tables p).val.set idx.val slot1 := by
      rw [htbl1]; simp [Slice.set, Slice.setAtNat]
    have htbl1_self : tbl1.val[idx.val]! = slot1 := by
      rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hidx_val_len, Option.getD_some]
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
        have hupd := totalOwnedCount_update st.tables P N p tbl1 f hp
        have hset_cnt := ownedCountPrefix_set (st.tables p).val N idx.val slot1 f hIdx hidx_val_len hOwned hslot1_owns
        rw [hslot1_frame] at hset_cnt
        have hsame : ownedCountPrefix tbl1.val N f =
            ownedCountPrefix (st.tables p).val N f := by rw [hset_val]; omega
        have hge := hWf.refExact f
        dsimp only
        omega
      · intro q k hk ho
        by_cases hqp : q = p
        · subst hqp
          simp only [↓reduceIte] at ho ⊢
          by_cases hki : k = idx.val
          · subst hki
            rw [htbl1_self, hslot1_frame]
            exact hWf.freshAbove q idx.val hk hOwned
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
        simp only [↓reduceIte, hset_len, hplen, htbl1_self]
        by_cases hk : k < N
        · simp only [hk, ↓reduceIte]
          by_cases hki : k = idx.val
          · subst hki
            rw [htbl1_self]
            simp [hslot1_owns]
          · simp only [hki, and_false, ↓reduceIte]
            rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            cases ho : entry64Owns (st.tables q).val[k]!
            · simp
            · have hne_fr : pteFrame (st.tables q).val[k]! ≠ pteFrame slot1 := by
                intro heq
                have hge2 := hWfBase.sharedRefGe2 q idx.val q k hIdx hk (Or.inr (Ne.symm hki)) hOwned ho (by rw [← hslot1_frame, heq])
                omega
              simp only [hne_fr, ↓reduceIte]
        · have hki : k ≠ idx.val := by omega
          simp [hk, hki]
      · simp only [hqp, false_and, ↓reduceIte, hqlen, htbl1_self]
        by_cases hk : k < N
        · simp only [hk, ↓reduceIte]
          cases ho : entry64Owns (st.tables q).val[k]!
          · simp
          · have hne_fr : pteFrame (st.tables q).val[k]! ≠ pteFrame slot1 := by
              intro heq
              have hge2 := hWfBase.sharedRefGe2 p idx.val q k hIdx hk (Or.inl (Ne.symm hqp)) hOwned ho (by rw [← hslot1_frame, heq])
              omega
            simp only [hne_fr, ↓reduceIte]
        · simp [hk]
  · -- Case 2: Shared (`refCount ≠ 1`), copies via `copy_phys_page_low` to fresh frame `st.phys.nextFree`!
    rw [ite_eq_right_iff.mpr (fun h => absurd h hr1)]
    have hTake : supplyCowOps.take_page st.phys.nextFree input ⦃ (opt, sup1, in1) =>
        opt = some ⟨st.phys.nextFree⟩ ∧
        sup1 = st.phys.nextFree + 1#64 ∧
        in1 = input ⦄ := by
      simp [supplyCowOps]
    step with hTake as ⟨opt, sup1, in1, hopt, hnf1, hin1⟩
    subst hopt; subst hin1
    simp only [core.option.Option.expect, ofOption, Std.bind_ok]
    step with cow_copy_phys_page_spec (st.tables p) ⟨st.phys.ram, st.phys.refCount⟩ old_phys ⟨st.phys.nextFree⟩
      as ⟨cst, he1, hram1⟩
    rcases cst with ⟨ram1, e1⟩
    dsimp only at he1 hram1
    subst he1
    have hnp_lt : (⟨st.phys.nextFree⟩ : Std.U64).bv < 0x100_0000_0000#64 := hWf.nextFreeBound
    step as ⟨slot1, hs1_phys, hs1_rw, hs1_nf, hs1_pres⟩
    step with write_entry_e64_spec cowPagingOps (fun _ _ _ => rfl) (st.tables p) ram1 idx slot1 hidx_len
      as ⟨_, wst, _, htbl2, hram2⟩
    rcases wst with ⟨ram2, tbl2⟩
    dsimp only at htbl2 hram2
    step as ⟨bowns, hbowns⟩
    have hbowns_t : bowns = true := by rw [hbowns, hold_eq]; exact hOwned
    rw [ite_eq_left_iff.mpr (fun h => absurd hbowns_t h)]
    have hRel : release_page_low Entry64.Insts.Arch_x86_corePagingEntry supplyCowOps (withSlots cowPagingOps)
        sup1 (ram2, tbl2) old_phys
        ⦃ (sup2, (ram3, e3)) =>
          e3 = tbl2 ∧
          ram3.refCount = (fun f => ram2.refCount f - (if f = old_phys.bv then 1 else 0)) ∧
          sup2 = sup1 ∧
          ram3.ram = ram2.ram ⦄ := by
      simp [release_page_low, withSlots, cowPagingOps]
    step with hRel as ⟨sup2, rst, he3, hrc2, hnf2, hram3⟩
    rcases rst with ⟨ram3, e3⟩
    dsimp only at he3 hrc2 hram3
    rw [he3, hram3, hram2]
    have hslot1_owns : entry64Owns slot1 = true :=
      entry64Owns_after_cow _ _ (by rw [hs1_pres, hold_eq]) hs1_nf hOwned
    have hslot1_frame : pteFrame slot1 = st.phys.nextFree := by
      unfold pteFrame; exact hs1_phys
    have hset_len : tbl2.length = N := by rw [htbl2]; simp [Slice.set, Slice.setAtNat, hplen]
    have hset_val : tbl2.val = (st.tables p).val.set idx.val slot1 := by
      rw [htbl2]; simp [Slice.set, Slice.setAtNat]
    have htbl2_self : tbl2.val[idx.val]! = slot1 := by
      rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hidx_val_len, Option.getD_some]
    have hnf_inc : st.phys.nextFree < st.phys.nextFree + 1#64 := by
      have hb := hWf.nextFreeBound
      generalize st.phys.nextFree = x at hb ⊢
      clear * - hb; bv_decide
    have hold_lt_nf : old_phys.bv < st.phys.nextFree := by
      have := hWf.freshAbove p idx.val hIdx hOwned
      unfold pteFrame at this; rw [hold_phys, hold_eq]; exact this
    have hold_ne_nf : old_phys.bv ≠ st.phys.nextFree := by
      intro heq; rw [heq] at hold_lt_nf; exact BitVec.lt_irrefl _ hold_lt_nf
    refine ⟨?_, ?_⟩
    · refine ⟨?_, ?_, ?_, ?_, by dsimp only; rw [hnf2, hnf1]; exact hNextBound⟩
      · intro q
        by_cases hqp : q = p
        · subst hqp; simp [hset_len]
        · simp [hqp, hWf.lenEq q]
      · intro q hq k hk
        have hqp : q ≠ p := by omega
        simp only [hqp, ↓reduceIte]; exact hWf.emptyOut q hq k hk
      · intro f
        have hupd := totalOwnedCount_update st.tables P N p tbl2 f hp
        have hset_cnt := ownedCountPrefix_set (st.tables p).val N idx.val slot1 f hIdx hidx_val_len hOwned hslot1_owns
        rw [hset_val] at hupd
        rw [hslot1_frame] at hset_cnt
        have hge := hWf.refExact f
        have hrc_f : ram3.refCount f = st.phys.refCount f - (if f = old_phys.bv then 1 else 0) := by
          rw [hrc2, hram2, hram1]
        have hold_eq_fr : pteFrame (st.tables p).val[idx.val]! = old_phys.bv := by
          unfold pteFrame; rw [hold_phys, hold_eq]
        rw [hold_eq_fr] at hset_cnt
        dsimp only
        rw [hnf2, hnf1]
        by_cases hfnf : f = st.phys.nextFree
        · have hheld := supplyHeld_take _ hWf.nextFreeBound
          subst hfnf
          have htot0 : totalOwnedCount st.tables P N st.phys.nextFree = 0 :=
            totalOwnedCount_zero_of_fresh st.tables P N st.phys.nextFree
              (fun q k _ hk ho => hWf.freshAbove q k hk ho)
          have hp0 : ownedCountPrefix (st.tables p).val N st.phys.nextFree = 0 :=
            ownedCountPrefix_zero_of_lt_nextFree _ N _ (fun k hk ho => hWf.freshAbove p k hk ho)
          have hne_old : ¬(st.phys.nextFree = old_phys.bv) := Ne.symm hold_ne_nf
          simp only [↓reduceIte, hne_old, hold_ne_nf] at hrc_f hset_cnt
          omega
        · have hheld := supplyHeld_succ_ne _ f hWf.nextFreeBound hfnf
          by_cases hfold : f = old_phys.bv
          · have hheld0 := supplyHeld_below _ _ hold_lt_nf hWf.nextFreeBound
            subst hfold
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
          by_cases hki : k = idx.val
          · subst hki
            rw [htbl2_self, hslot1_frame]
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
        simp only [↓reduceIte, hset_len, hplen, htbl2_self]
        by_cases hk : k < N
        · simp only [hk, ↓reduceIte]
          by_cases hki : k = idx.val
          · subst hki
            rw [htbl2_self]
            simp [hslot1_owns]
          · simp only [hki, and_false, ↓reduceIte]
            rw [hset_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            cases ho : entry64Owns (st.tables q).val[k]!
            · simp
            · have hlt_nf := hWf.freshAbove q k hk ho
              have hne_nf : pteFrame (st.tables q).val[k]! ≠ st.phys.nextFree := by
                intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
              simp only [hslot1_frame, hram1, hne_nf, ↓reduceIte]
        · have hki : k ≠ idx.val := by omega
          simp [hk, hki]
      · simp only [hqp, false_and, ↓reduceIte, hqlen, htbl2_self]
        by_cases hk : k < N
        · simp only [hk, ↓reduceIte]
          cases ho : entry64Owns (st.tables q).val[k]!
          · simp
          · have hlt_nf := hWf.freshAbove q k hk ho
            have hne_nf : pteFrame (st.tables q).val[k]! ≠ st.phys.nextFree := by
              intro heq; rw [heq] at hlt_nf; exact BitVec.lt_irrefl _ hlt_nf
            simp only [hslot1_frame, hram1, hne_nf, ↓reduceIte]
        · simp [hk]

/-- **Inductive Preservation 3 — Exit / Teardown**:
    Running Rust `free_leaf_table` on process `p`
    BOTH refines `absExit` AND preserves `InductiveWF P`! -/
theorem exit_step_refines {N P : Nat}
    (st : ConcreteState N) (p : Nat)
    (hWf : InductiveWF P st) (hp : p < P) :
    free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry unitSupplyOps (withSlots releasePagingOps)
      () ((fun _ => 0), st.tables p) 0#usize (st.tables p).len
      ⦃ (_, (rels', tbl')) =>
        let st' : ConcreteState N := {
          tables := fun q => if q = p then tbl' else st.tables q
          phys := { st.phys with refCount := fun f => st.phys.refCount f - rels' f }
        }
        InductiveWF P st' ∧ interp st' = absExit (interp st) p ⦄ := by
  have hSpec := free_leaf_table_e64_spec unitSupplyOps releasePagingOps
    (fun s f => s f)
    (fun _ _ _ => rfl)
    (fun s q => ⟨_, rfl, fun _ => rfl⟩)
    (st.tables p) () (fun _ => 0)
  step with hSpec as ⟨rels', tbl', htlen, hcleared, hrels⟩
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
inductive ConcreteStep {N P : Nat} :
    Op PageBytes → ConcreteState N → ConcreteState N → Prop where
  | fork (st : ConcreteState N) (parent child : Nat)
      (n : Std.Usize) (hn512 : n.val ≤ 512) (hN : N = n.val)
      (hp : parent < P) (hc : child < P) (hne : parent ≠ child)
      (hEmpty : ∀ k, k < N → entry64Owns (st.tables child).val[k]! = false)
      (buf : PageBytes)
      (hBuf : ∀ k, k < n.val → decodeEntry64 buf k = (st.tables parent).val[k]!)
      (child' : Slice Entry64) (rc' : BitVec 64 → Nat) (buf' : PageBytes)
      (hRun : shareAndCopyLoops Entry64.Insts.Arch_x86_corePagingEntry refShareOps
        (st.tables child) st.phys.refCount n 8#usize buf =
        ok (child', rc', buf')) :
      ConcreteStep (Op.fork parent child) st
        { tables := fun q => if q = parent then sliceOfBuf buf' n else if q = child then child' else st.tables q
          phys := { st.phys with refCount := rc' } }
  | write (st : ConcreteState N) (p : Nat) (idx : Std.Usize) (val : PageBytes)
      (input : arch_abi.page_supply.PageInput)
      (hp : p < P) (hIdx : idx.val < N)
      (hOwned : entry64Owns (st.tables p).val[idx.val]! = true)
      (hBound : st.phys.nextFree + 1#64 < 0x100_0000_0000#64)
      (tbl' : Slice Entry64) (sup1 : BitVec 64) (input' : arch_abi.page_supply.PageInput)
      (ram1 : CowHw)
      (hRun : cow_leaf Entry64.Insts.Arch_x86_corePagingEntry supplyCowOps (withSlots cowPagingOps)
        st.phys.nextFree input (⟨st.phys.ram, st.phys.refCount⟩, st.tables p) idx =
        ok (sup1, input', (ram1, tbl'))) :
      ConcreteStep (Op.write p idx.val val) st
        { tables := fun q => if q = p then tbl' else st.tables q
          phys := {
            ram := fun f => if f = pteFrame tbl'.val[idx.val]! then val else ram1.ram f
            refCount := ram1.refCount
            nextFree := sup1
          } }
  | exit (st : ConcreteState N) (p : Nat) (hp : p < P)
      (tbl' : Slice Entry64) (rels' : BitVec 64 → Nat) (u : Unit)
      (hRun : free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry unitSupplyOps (withSlots releasePagingOps)
        () ((fun _ => 0), st.tables p) 0#usize (st.tables p).len =
        ok (u, (rels', tbl'))) :
      ConcreteStep (Op.exit p) st
        { tables := fun q => if q = p then tbl' else st.tables q
          phys := { st.phys with refCount := fun f => st.phys.refCount f - rels' f } }

/-- Multi-step concrete execution along an arbitrary trace `ops`. -/
inductive ConcreteTrace {N P : Nat} :
    List (Op PageBytes) → ConcreteState N → ConcreteState N → Prop where
  | nil (st : ConcreteState N) : ConcreteTrace [] st st
  | cons {op : Op PageBytes} {ops : List (Op PageBytes)} {st0 st1 st2 : ConcreteState N} :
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
theorem trace_refines_abstract {N P : Nat}
    {ops : List (Op PageBytes)} {st0 stN : ConcreteState N}
    (hWf0 : InductiveWF P st0)
    (hTrace : ConcreteTrace (P := P) ops st0 stN) :
    InductiveWF P stN ∧ interp stN = execAbstract ops (interp st0) := by
  induction hTrace with
  | nil st => exact ⟨hWf0, rfl⟩
  | @cons op ops st0 st1 st2 hStep _ ih =>
    have h1 : InductiveWF P st1 ∧ interp st1 = execAbstract [op] (interp st0) := by
      cases hStep with
      | fork _ parent child n hn512 hN hp hc hne hEmpty buf hBuf child' rc' buf' hRun =>
        have h := fork_step_refines st0 parent child n hn512 hN hWf0 hp hc hne hEmpty buf hBuf
        rw [hRun] at h; simpa [WP.spec_ok, execAbstract] using h
      | write _ p idx val input hp hIdx hOwned hBound tbl' sup1 input' ram1 hRun =>
        have h := write_step_refines st0 p idx val input hWf0 hp hIdx hOwned hBound
        rw [hRun] at h; simpa [WP.spec_ok, execAbstract] using h
      | exit _ p hp tbl' rels' u hRun =>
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
theorem no_use_after_free {N P : Nat}
    {ops : List (Op PageBytes)} {st0 stN : ConcreteState N}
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
    On ANY reachable state `stN`, running Rust `free_leaf_table` on process `p`
    NEVER releases any frame more times than its live `refCount` (`rels' f ≤ refCount f`). -/
theorem no_double_free_on_exit {N P : Nat}
    {ops : List (Op PageBytes)} {st0 stN : ConcreteState N}
    (hWf0 : InductiveWF P st0)
    (hTrace : ConcreteTrace (P := P) ops st0 stN)
    (p : Nat) (hp : p < P) :
    free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry unitSupplyOps (withSlots releasePagingOps)
      () ((fun _ => 0), stN.tables p) 0#usize (stN.tables p).len
      ⦃ (_, (rels', _)) => ∀ f, rels' f ≤ stN.phys.refCount f ⦄ := by
  have hWfN := (trace_refines_abstract hWf0 hTrace).1
  have hSpec := free_leaf_table_e64_spec unitSupplyOps releasePagingOps
    (fun s f => s f)
    (fun _ _ _ => rfl)
    (fun s q => ⟨_, rfl, fun _ => rfl⟩)
    (stN.tables p) () (fun _ => 0)
  step with hSpec as ⟨rels', tbl', _, _, hrels⟩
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
    On ANY reachable state `stN`, whenever `cow_leaf` runs on an owned slot
    `(p, idx)` and releases `old_phys` (the shared branch), `old_phys` had
    `refCount ≥ 1` before the release — so `cow_leaf` can NEVER double-free! -/
theorem no_double_free_on_cow {N P : Nat}
    {ops : List (Op PageBytes)} {st0 stN : ConcreteState N}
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
    any live process `[0..P)` holds only the supply's reference: `refCount f = 0`
    for every frame the supply already handed out (completely returned to the
    free pool — zero pages disappear, modulo hardware `PERMANENT_SHARED` saturation!),
    and exactly the supply's one reference on frames it has not handed out yet. -/
theorem no_page_leaks {N P : Nat}
    {ops : List (Op PageBytes)} {st0 stN : ConcreteState N}
    (hWf0 : InductiveWF P st0)
    (hTrace : ConcreteTrace (P := P) ops st0 stN)
    (f : BitVec 64)
    (hUnmapped : ∀ p k, p < P → k < N →
      entry64Owns (stN.tables p).val[k]! = true →
      pteFrame (stN.tables p).val[k]! ≠ f) :
    stN.phys.refCount f = supplyHeld stN.phys.nextFree f := by
  have hWfN := (trace_refines_abstract hWf0 hTrace).1
  rw [hWfN.refExact f, totalOwnedCount_zero_of_unmapped stN.tables P N f hUnmapped, Nat.zero_add]

/-- **Full Teardown Conservation (`all_exited_all_freed`)**:
    If after ANY trace `ops` every process `[0..P)` has exited (no live owned
    mappings remain), then EVERY physical frame `f` holds only the supply's
    reference: `refCount f = supplyHeld nextFree f` (zero for every frame ever
    handed out). -/
theorem all_exited_all_freed {N P : Nat}
    {ops : List (Op PageBytes)} {st0 stN : ConcreteState N}
    (hWf0 : InductiveWF P st0)
    (hTrace : ConcreteTrace (P := P) ops st0 stN)
    (hAllEmpty : ∀ p k, p < P → k < N → entry64Owns (stN.tables p).val[k]! = false) :
    ∀ f, stN.phys.refCount f = supplyHeld stN.phys.nextFree f := by
  intro f
  apply no_page_leaks hWf0 hTrace f
  intro p k hp hk ho
  have := hAllEmpty p k hp hk
  rw [ho] at this; cases this

end X86.Refinement
