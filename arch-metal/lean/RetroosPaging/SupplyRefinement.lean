import ArchAbi
import RetroosPaging.MetalMachine

/-!
# End-to-End Ownership & Resource Conservation Bridge (`SupplyRefinement`)

Closes the refinement gap between:
  1. **ABI ownership conservation** (`ArchAbi.Theorems.supplyPages_conserves_ownership`),
  2. **Real Aeneas-extracted Rust `page_supply_core`** (`ArchAbi.PageSupply.supply_pages_core_spec`,
     `take_page_core_spec`, `release_page_core_spec`),
  3. **Inductive `MetalMachine` private/COW data-frame conservation**
     (`RetroosPaging.MetalMachine.metalTrace_conserves_resources`), and
  4. **Internal page-table frame accounting** (`ptFrames`).

## Main Results (0 `sorry`, explicitly non-vacuous via `supplyMetalCoupling_inhabited`)
  - `SupplyMetalCoupling`: couples `MetalMachineState`, `SupplyCore`/`SupplyHwModel`,
    live private/COW data frames, live page-table frames, and the exact ABI-entrusted
    frame set (`isArchEntrusted m.ledger`) via the global accounting invariant:
      `supply.reserve.count + supply.returned_count + |liveData| + ptFrames = |entrusted|`.
  - `supplyMetalCoupling_inhabited`: unconditional non-vacuity witness with live reserve,
    live data frame, and live page-table frame (0 hypotheses, 0 `sorry`).
  - `rust_supply_pages_refines_abi`: couples real Rust `supply_pages_core` with ABI
    `ArchOp.supplyPages`, preserving `SupplyMetalCoupling`.
  - `rust_take_pt_frame_preserves_coupling` & `rust_release_pt_frame_preserves_coupling`:
    couple real Rust `take_page_core` / `release_page_core` with page-table frame
    allocation and reclamation, preserving `SupplyMetalCoupling`.
  - `supplyMetalTrace_end_to_end_conservation` & `supplyMetalTrace_teardown_returns_all_entrusted`:
    single global inductive theorem over arbitrary interleaved traces of all 13 `ArchOp`s,
    real Rust `supply_pages_core`, and page-table frame allocations/releases.
-/

namespace RetroosPaging.SupplyRefinement
noncomputable section

open Aeneas Aeneas.Std Aeneas.Std.WP
open ArchAbi.Spec ArchAbi.Machine ArchAbi.Invariant ArchAbi.Refinement ArchAbi.Theorems ArchAbi.PageSupply
open page_supply_core
open RetroosPaging.MetalMachine

-- ============================================================================
-- 1. ABI-Entrusted Frame Set & `supplyPages` Ledger Conservation
-- ============================================================================

/-- A physical frame `f` is **entrusted to the architecture** by the kernel through
    the ABI iff its ledger owner is `.donated`, `.privateBacking sid`, or `.returned`. -/
def isArchEntrusted {SpaceId : Type}
    (ledger : BitVec 64 → FrameOwner SpaceId) (f : BitVec 64) : Prop :=
  ledger f = .donated ∨ (∃ s, ledger f = .privateBacking s) ∨ ledger f = .returned

private theorem length_filter_not_mem_subset {α : Type} [DecidableEq α] :
    ∀ (l rem : List α), l.Nodup → rem.Nodup → (∀ x, x ∈ rem → x ∈ l) →
      (l.filter (fun x => decide (x ∉ rem))).length + rem.length = l.length
  | l, [], _, _, _ => by simp
  | l, a :: t, hndL, hndR, hsub => by
    have hndR' := List.nodup_cons.mp hndR
    have ha : a ∈ l := hsub a (by simp)
    have hndE : (l.erase a).Nodup := hndL.erase a
    have hsub' : ∀ x, x ∈ t → x ∈ l.erase a := fun x hx =>
      (List.mem_erase_of_ne (fun h => hndR'.1 (by rw [← h]; exact hx))).mpr (hsub x (by simp [hx]))
    have ih := length_filter_not_mem_subset (l.erase a) t hndE hndR'.2 hsub'
    have hfilt_eq :
        (l.filter (fun x => decide (x ∉ a :: t))).length =
        ((l.erase a).filter (fun x => decide (x ∉ t))).length := by
      have h1 : (l.filter (fun x => decide (x ∉ a :: t))).Nodup := hndL.filter _
      have h2 : ((l.erase a).filter (fun x => decide (x ∉ t))).Nodup := hndE.filter _
      have hmem : ∀ x, x ∈ l.filter (fun x => decide (x ∉ a :: t)) ↔
          x ∈ (l.erase a).filter (fun x => decide (x ∉ t)) := by
        intro x
        simp only [List.mem_filter, decide_eq_true_eq, List.mem_cons, not_or]
        constructor
        · rintro ⟨hxL, hxa, hxt⟩
          exact ⟨(List.mem_erase_of_ne hxa).mpr hxL, hxt⟩
        · rintro ⟨hxE, hxt⟩
          have hxa : x ≠ a := by
            intro h; subst h
            exact (List.Nodup.not_mem_erase hndL) hxE
          exact ⟨List.mem_of_mem_erase hxE, hxa, hxt⟩
      exact List.Perm.length_eq ((List.perm_ext_iff_of_nodup h1 h2).mpr hmem)
    have her : (l.erase a).length + 1 = l.length := by
      rw [List.length_erase_of_mem ha]
      exact Nat.sub_add_cancel (List.length_pos_of_mem ha)
    simp only [List.length_cons]
    omega

/-- Exact entrusted-frame update under `ArchOp.supplyPages donated reclaimed`:
    given duplicate-free `donated` (all `.kernelOwned`) and `reclaimed` (all `.returned`),
    the new entrusted list `donated ++ entrusted.filter (· ∉ reclaimed)` is duplicate-free,
    matches `isArchEntrusted (applySupplyLedger ledger donated reclaimed)`, and satisfies
    `|entrusted'| + |reclaimed| = |entrusted| + |donated|`. -/
theorem supplyPages_entrusted_update {SpaceId : Type}
    (ledger : BitVec 64 → FrameOwner SpaceId)
    (entrusted donated reclaimed : List (BitVec 64))
    (hndE : entrusted.Nodup) (hndD : donated.Nodup) (hndR : reclaimed.Nodup)
    (hent : ∀ f, f ∈ entrusted ↔ isArchEntrusted ledger f)
    (hdon : ∀ f ∈ donated, ledger f = .kernelOwned)
    (hrec : ∀ f ∈ reclaimed, ledger f = .returned) :
    let entrusted' := donated ++ entrusted.filter (fun f => decide (f ∉ reclaimed))
    entrusted'.Nodup ∧
    (∀ f, f ∈ entrusted' ↔ isArchEntrusted (applySupplyLedger ledger donated reclaimed) f) ∧
    entrusted'.length + reclaimed.length = entrusted.length + donated.length := by
  dsimp only
  have hsubR : ∀ f, f ∈ reclaimed → f ∈ entrusted := fun f hf =>
    (hent f).mpr (Or.inr (Or.inr (hrec f hf)))
  have hdisjDE : ∀ f, f ∈ donated → f ∉ entrusted.filter (fun x => decide (x ∉ reclaimed)) := by
    intro f hfd hfe
    simp only [List.mem_filter, decide_eq_true_eq] at hfe
    have hk := hdon f hfd
    rcases (hent f).mp hfe.1 with h | ⟨_, h⟩ | h <;> (rw [hk] at h; cases h)
  have hnd' : (donated ++ entrusted.filter (fun f => decide (f ∉ reclaimed))).Nodup :=
    List.nodup_append.mpr ⟨hndD, hndE.filter _, fun a ha b hb hab => hdisjDE a ha (hab ▸ hb)⟩
  have hmem' : ∀ f, f ∈ donated ++ entrusted.filter (fun f => decide (f ∉ reclaimed)) ↔
      isArchEntrusted (applySupplyLedger ledger donated reclaimed) f := by
    intro f
    simp only [List.mem_append, List.mem_filter, decide_eq_true_eq, isArchEntrusted, applySupplyLedger]
    constructor
    · rintro (hfd | ⟨hfe, hfr⟩)
      · rw [hdon f hfd]; simp [hfd]
      · rcases (hent f).mp hfe with hd | ⟨s, hp⟩ | hr
        · rw [hd]; exact Or.inl rfl
        · rw [hp]; exact Or.inr (Or.inl ⟨s, rfl⟩)
        · rw [hr]; simp [hfr]
    · intro hent'
      cases hl : ledger f with
      | kernelOwned =>
        rw [hl] at hent'
        by_cases hfd : f ∈ donated
        · exact Or.inl hfd
        · simp [hfd] at hent'
      | returned =>
        rw [hl] at hent'
        by_cases hfr : f ∈ reclaimed
        · simp [hfr] at hent'
        · exact Or.inr ⟨(hent f).mpr (Or.inr (Or.inr hl)), hfr⟩
      | donated =>
        have hfe := (hent f).mpr (Or.inl hl)
        have hfr : f ∉ reclaimed := fun h => by have := hrec f h; rw [hl] at this; cases this
        exact Or.inr ⟨hfe, hfr⟩
      | privateBacking s =>
        have hfe := (hent f).mpr (Or.inr (Or.inl ⟨s, hl⟩))
        have hfr : f ∉ reclaimed := fun h => by have := hrec f h; rw [hl] at this; cases this
        exact Or.inr ⟨hfe, hfr⟩
      | sharedResource => rw [hl] at hent'; simp at hent'
      | unallocated => rw [hl] at hent'; simp at hent'
  have hlen := length_filter_not_mem_subset entrusted reclaimed hndE hndR hsubR
  refine ⟨hnd', hmem', ?_⟩
  simp only [List.length_append]
  omega

/-- Every non-`supplyPages` `ArchOp` preserves the exact set of ABI-entrusted frames
    (including `freeUserPages`, which transitions `.privateBacking active → .returned`,
    both of which remain `isArchEntrusted`). -/
theorem metalStep_nonSupply_preserves_entrusted {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c c' : MetalMachineState SpaceId Regs Fx Data}
    {op : ArchOp SpaceId Regs Fx Data} {out : OpOutcome SpaceId Fx}
    (hinv : MetalInv c)
    (hstep : metalStep c op = some (c', out))
    (hnotSupply : ∀ d r, op ≠ .supplyPages d r) :
    ∀ f, isArchEntrusted c'.ledger f ↔ isArchEntrusted c.ledger f := by
  have hv := metalInv_implies_valid hinv
  cases op with
  | supplyPages d r => exact absurd rfl (hnotSupply d r)
  | createSpace sid =>
    simp only [metalStep] at hstep
    cases hlc : c.lifecycle sid <;> simp [hlc] at hstep <;> (rcases hstep with ⟨rfl, _⟩; intro f; rfl)
  | activate incoming =>
    simp only [metalStep] at hstep
    cases hlc : c.lifecycle incoming <;> simp [hlc] at hstep <;> (rcases hstep with ⟨rfl, _⟩; intro f; rfl)
  | userFork child =>
    simp only [metalStep] at hstep
    cases hlc : c.lifecycle child with
    | parked =>
      simp only [hlc] at hstep; rcases hstep with ⟨rfl, _⟩
      intro f
      have hled : (metalUserFork c child).ledger = c.ledger := (releaseSpace_fields c child).2.2.2.1
      rw [hled]
    | uncreated | active | destroyed =>
      simp only [hlc] at hstep; rcases hstep with ⟨rfl, _⟩; intro f; rfl
  | destroySpace sid =>
    simp only [metalStep] at hstep
    cases hlc : c.lifecycle sid with
    | parked =>
      simp only [hlc] at hstep; rcases hstep with ⟨rfl, _⟩
      intro f
      have hled : (releaseSpace c sid).ledger = c.ledger := (releaseSpace_fields c sid).2.2.2.1
      simp only [hled]
    | uncreated | active | destroyed =>
      simp only [hlc] at hstep; rcases hstep with ⟨rfl, _⟩; intro f; rfl
  | freeUserPages =>
    simp only [metalStep] at hstep; rcases hstep with ⟨rfl, _⟩
    intro f
    have hled : (releaseSpace c c.active).ledger = c.ledger := (releaseSpace_fields c c.active).2.2.2.1
    simp only [isArchEntrusted, hled]
    by_cases hp : c.ledger f = .privateBacking (releaseSpace c c.active).active
    · simp [hp]
    · simp [hp]
  | replaceMappings start entries budget =>
    simp only [metalStep] at hstep; injection hstep with h
    have hc' : c' = (metalReplacePrefix c start entries budget 0).1 := (congrArg Prod.fst h).symm
    have hled := (metalReplacePrefix_safe_unconditional c start entries budget 0 hinv).2.1
    rw [hc', hled]; intro f; rfl
  | fillMappings start count entry budget =>
    simp only [metalStep] at hstep; injection hstep with h
    have hc' : c' = (metalReplacePrefix c start (List.replicate count entry) budget 0).1 := (congrArg Prod.fst h).symm
    have hled := (metalReplacePrefix_safe_unconditional c start (List.replicate count entry) budget 0 hinv).2.1
    rw [hc', hled]; intro f; rfl
  | editMappings start count edit budget =>
    simp only [metalStep] at hstep
    by_cases hrange : isValidUserRange start count = true
    · simp only [hrange, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hstep
      cases he : editPrecheck (metalAlpha c) start edit count with
      | some err => rw [he] at hstep; rcases hstep with ⟨rfl, _⟩; intro f; rfl
      | none =>
        rw [he] at hstep; injection hstep with h
        have hc' : c' = (metalEditPrefix c start edit count budget 0).1 := (congrArg Prod.fst h).symm
        have hvr := (isValidUserRange_iff start count).mp hrange
        have hled := (metalEditPrefix_safe_unconditional c start edit count budget 0 hinv
          (fun k hk => by simpa using hvr k hk)).2.1
        rw [hc', hled]; intro f; rfl
    · simp only [hrange, Bool.not_false, ↓reduceIte] at hstep; rcases hstep with ⟨rfl, _⟩; intro f; rfl
  | aliasMappings src dst count budget =>
    simp only [metalStep] at hstep
    by_cases hr : (isValidUserRange src count && isValidUserRange dst count) = true
    · have hsrc := (Bool.and_eq_true _ _).mp hr |>.1
      have hdst := (Bool.and_eq_true _ _).mp hr |>.2
      simp only [hsrc, hdst, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte] at hstep
      cases budget with
      | some _ => rcases hstep with ⟨rfl, _⟩; intro f; rfl
      | none =>
        rcases hstep with ⟨rfl, _⟩
        have hvr := (isValidUserRange_iff dst count).mp hdst
        have hled := (metalWriteEntries_safe_unconditional c dst (snapshotRange (metalAlpha c) src count) 0 hinv
          (fun k hk => by rw [snapshotRange_length] at hk; simpa using hvr k hk)
          (snapshotRange_authorized hv src count)).2.1
        rw [hled]; intro f; rfl
    · simp only [Bool.and_eq_true, not_and] at hr
      by_cases hs : isValidUserRange src count = true
      · have hd : isValidUserRange dst count = false := by
          cases h : isValidUserRange dst count
          · rfl
          · exact absurd h (hr hs)
        simp only [hs, hd, Bool.not_true, Bool.not_false, Bool.false_or, ↓reduceIte] at hstep
        rcases hstep with ⟨rfl, _⟩; intro f; rfl
      · have hsf : isValidUserRange src count = false := by
          cases h : isValidUserRange src count
          · rfl
          · exact absurd h hs
        simp only [hsf, Bool.not_false, Bool.true_or, ↓reduceIte] at hstep
        rcases hstep with ⟨rfl, _⟩; intro f; rfl
  | swapMappings a b count budget =>
    simp only [metalStep] at hstep
    by_cases hr : (isValidUserRange a count && isValidUserRange b count) = true
    · have ha := (Bool.and_eq_true _ _).mp hr |>.1
      have hb := (Bool.and_eq_true _ _).mp hr |>.2
      simp only [ha, hb, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte] at hstep
      cases budget with
      | some _ => rcases hstep with ⟨rfl, _⟩; intro f; rfl
      | none =>
        rcases hstep with ⟨rfl, _⟩
        have hvra := (isValidUserRange_iff a count).mp ha
        have hvrb := (isValidUserRange_iff b count).mp hb
        have hled := (metalSwapPairs_safe_unconditional c a b count 0 hinv
          (fun k hk => by simpa using hvra k hk)
          (fun k hk => by simpa using hvrb k hk)).2.1
        rw [hled]; intro f; rfl
    · simp only [Bool.and_eq_true, not_and] at hr
      by_cases ha : isValidUserRange a count = true
      · have hb : isValidUserRange b count = false := by
          cases h : isValidUserRange b count
          · rfl
          · exact absurd h (hr ha)
        simp only [ha, hb, Bool.not_true, Bool.not_false, Bool.false_or, ↓reduceIte] at hstep
        rcases hstep with ⟨rfl, _⟩; intro f; rfl
      · have haf : isValidUserRange a count = false := by
          cases h : isValidUserRange a count
          · rfl
          · exact absurd h ha
        simp only [haf, Bool.not_false, Bool.true_or, ↓reduceIte] at hstep
        rcases hstep with ⟨rfl, _⟩; intro f; rfl
  | execute maxTime eff =>
    simp only [metalStep] at hstep
    by_cases ht : (maxTime == 0) = true
    · simp only [ht, ↓reduceIte] at hstep; rcases hstep with ⟨rfl, _⟩; intro f; rfl
    · simp only [ht] at hstep
      simp only [Bool.false_eq_true, ↓reduceIte] at hstep; rcases hstep with ⟨rfl, _⟩
      have hled := (metalApplyGuestOps_safe_unconditional c eff.writes hinv).2.1
      intro f; simp [hled]
  | switchFx newFx =>
    simp only [metalStep] at hstep; rcases hstep with ⟨rfl, _⟩; intro f; rfl

-- ============================================================================
-- 2. Unified End-to-End Coupling (`SupplyMetalCoupling`)
-- ============================================================================

/-- **Unified End-to-End Ownership & Resource Coupling**:
    Couples:
      - `m`: the `MetalMachineState` (with `MetalInv m` and managed data-frame set `managed`),
      - `supply`, `hw`: the **real Aeneas-extracted Rust `page_supply_core`** state (`SupplyCore`, `SupplyHwModel`),
      - `ptFrames`: live internal **page-table** frames currently held by paging trees,
      - `entrusted`: the exact duplicate-free list of frames entrusted to the architecture
        by the kernel through the ABI (`isArchEntrusted m.ledger`).

    `accounting_eq` enforces exact end-to-end conservation:
      `supply.reserve.count + supply.returned_count + |liveData| + ptFrames = |entrusted|`. -/
structure SupplyMetalCoupling {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (m : MetalMachineState SpaceId Regs Fx Data)
    (supply : SupplyCore) (hw : SupplyHwModel)
    (managed : List (BitVec 64)) (ptFrames : Nat)
    (entrusted : List (BitVec 64)) : Prop where
  metal_inv       : MetalInv m
  managed_nodup   : managed.Nodup
  managed_exact   : ∀ f, f ∈ managed ↔ isManagedFrame m f
  entrusted_nodup : entrusted.Nodup
  entrusted_exact : ∀ f, f ∈ entrusted ↔ isArchEntrusted m.ledger f
  supply_cap      : supply.reserve.count.val ≤ 64
  supply_freelist : FreelistValid hw.links supply.returned_head supply.returned_count.val
  accounting_eq   :
    supply.reserve.count.val + supply.returned_count.val +
      (liveFrames m managed).length + ptFrames = entrusted.length

/-- **Unconditional Non-Vacuity Witness for `SupplyMetalCoupling`**:
    Exhibits a concrete nontrivial state with:
      - 1 frame in `supply.reserve` (`count = 1`),
      - 0 frames in `supply.returned` (`FreelistValid`),
      - 1 live private user data frame (`0x2#64` mapped at `0x1000#64`),
      - 1 live internal page-table frame (`ptFrames = 1`),
      - 3 ABI-entrusted frames (`[0x10#64, 0x11#64, 0x12#64]` with `.donated` in `m.ledger`),
    satisfying `1 + 0 + 1 + 1 = 3` with ZERO hypotheses and ZERO `sorry`. -/
theorem supplyMetalCoupling_inhabited :
    ∃ (m : MetalMachineState Bool Unit Unit Nat)
      (supply : SupplyCore) (hw : SupplyHwModel)
      (managed : List (BitVec 64)) (ptFrames : Nat) (entrusted : List (BitVec 64)),
      SupplyMetalCoupling m supply hw managed ptFrames entrusted ∧
      supply.reserve.count.val = 1 ∧
      (liveFrames m managed).length = 1 ∧
      ptFrames = 1 ∧
      entrusted.length = 3 := by
  let m0 : MetalMachineState Bool Unit Unit Nat := {
    active    := true
    lifecycle := fun s => if s then .active else .uncreated
    pt        := fun s a => if s = true ∧ a = 0x1000#64 then .ownedExclusive .writable false 0x2#64 else .absent
    ram       := fun _ => 0
    refCount  := fun f => if f = 0x2#64 then 1 else 0
    ledger    := fun f =>
      if f = 0x10#64 ∨ f = 0x11#64 ∨ f = 0x12#64 then .donated else .unallocated
    privPool  := [0x4#64]
    zeroData  := 0
    regs      := ()
    fx        := ()
    mappedVas := fun _ => [0x1000#64]
  }
  let res0 : ReserveCore := {
    pages := Array.repeat 64#usize 0#u64
    count := 1#u64
  }
  let supply0 : SupplyCore := {
    reserve             := res0
    returned_head       := 0#u64
    returned_count      := 0#usize
    fault_depth         := 0#usize
    fault_pages_used    := 0#usize
    fault_pages_current := 0#usize
    fault_pages_peak    := 0#usize
  }
  let hw0 : SupplyHwModel := {
    links     := fun _ => 0#u64
    refcounts := fun _ => 0#u32
    managed   := fun _ => true
    zero_page := 0#u64
  }
  let managed0 : List (BitVec 64) := [0x4#64, 0x2#64]
  let entrusted0 : List (BitVec 64) := [0x10#64, 0x11#64, 0x12#64]
  have hm0 : MetalInv m0 := {
    active_live := rfl
    active_unique := by intro s hs; cases s <;> simp [m0] at hs ⊢
    dead_spaces_empty := by intro s a hd; cases s <;> simp [m0] at hd ⊢
    mapped_addrs_valid := by
      intro s a hne; simp only [m0] at hne
      by_cases h : s = true ∧ a = 0x1000#64
      · rcases h with ⟨_, rfl⟩; simp [validUserPage]
      · simp [h] at hne
    exclusive_unique := by
      intro s a acc nx f hm; simp only [m0] at hm
      by_cases h : s = true ∧ a = 0x1000#64
      · rcases h with ⟨rfl, rfl⟩
        simp only [and_self, ↓reduceIte] at hm; injection hm with _ _ hf; subst hf
        refine ⟨by decide, by simp [m0], fun s' a' hu => ?_⟩
        simp only [m0] at hu
        by_cases h' : s' = true ∧ a' = 0x1000#64
        · exact h'
        · simp [h', pteUsesFrame] at hu
      · simp [h] at hm
    cow_valid := by
      intro s a acc nx f hm; simp only [m0] at hm
      by_cases h : s = true ∧ a = 0x1000#64 <;> simp [h] at hm
    borrowed_valid := by
      intro s a acc nx f hm; simp only [m0] at hm
      by_cases h : s = true ∧ a = 0x1000#64 <;> simp [h] at hm
    pool_nodup := by decide
    pool_fresh := by
      intro f hf; simp only [m0, List.mem_singleton] at hf; subst hf
      refine ⟨by decide, fun s a hu => ?_⟩
      simp only [m0] at hu
      by_cases h : s = true ∧ a = 0x1000#64 <;> simp [h, pteUsesFrame] at hu
    mappedVas_complete := by
      intro s a hne; simp only [m0] at hne ⊢
      by_cases h : s = true ∧ a = 0x1000#64
      · rcases h with ⟨_, rfl⟩; simp
      · simp [h] at hne
    refCount_exact := by
      intro f _
      by_cases hf : f = 0x2#64
      · subst hf
        refine ⟨[(true, 0x1000#64)], by decide, by simp [m0], fun s a => ?_⟩
        simp only [List.mem_singleton, Prod.mk.injEq, m0]
        by_cases h : s = true ∧ a = 0x1000#64 <;> simp [h, pteUsesFrame]
      · refine ⟨[], List.nodup_nil, by simp [m0, hf], fun s a => ?_⟩
        simp only [List.not_mem_nil, false_iff, m0]
        by_cases h : s = true ∧ a = 0x1000#64
        · simp [h, pteUsesFrame, Ne.symm hf]
        · simp [h, pteUsesFrame]
    space_frame_unique := by
      intro s a₁ a₂ f _ hu₁ hu₂
      simp only [m0] at hu₁ hu₂
      by_cases h1 : s = true ∧ a₁ = 0x1000#64
      · by_cases h2 : s = true ∧ a₂ = 0x1000#64
        · exact h1.2.trans h2.2.symm
        · simp [h2, pteUsesFrame] at hu₂
      · simp [h1, pteUsesFrame] at hu₁
  }
  have hman_ex : ∀ f, f ∈ managed0 ↔ isManagedFrame m0 f := by
    intro f
    simp only [managed0, List.mem_cons, List.not_mem_nil, or_false, isManagedFrame, m0]
    by_cases h4 : f = 0x4#64
    · subst h4; simp
    · by_cases h2 : f = 0x2#64
      · subst h2; simp [show (0x2#64 : BitVec 64) ≠ 0x10#64 by decide,
          show (0x2#64 : BitVec 64) ≠ 0x11#64 by decide,
          show (0x2#64 : BitVec 64) ≠ 0x12#64 by decide]
      · simp [h4, h2]
  have hent_ex : ∀ f, f ∈ entrusted0 ↔ isArchEntrusted m0.ledger f := by
    intro f
    simp only [entrusted0, List.mem_cons, List.not_mem_nil, or_false, isArchEntrusted, m0]
    by_cases h : f = 0x10#64 ∨ f = 0x11#64 ∨ f = 0x12#64
    · simp [h]
    · simp [h]
  have hlive_len : (liveFrames m0 managed0).length = 1 := by decide
  refine ⟨m0, supply0, hw0, managed0, 1, entrusted0, {
    metal_inv       := hm0
    managed_nodup   := by decide
    managed_exact   := hman_ex
    entrusted_nodup := by decide
    entrusted_exact := hent_ex
    supply_cap      := by decide
    supply_freelist := rfl
    accounting_eq   := by rw [hlive_len]; decide
  }, rfl, hlive_len, rfl, rfl⟩

-- ============================================================================
-- 3. Per-Transition End-to-End Conservation Theorems
-- ============================================================================

/-- **Real Rust `supply_pages_core` Refines ABI `ArchOp.supplyPages`**:
    Running the real Aeneas-extracted Rust `supply_pages_core` alongside ABI
    `metalCheckedStep m (.supplyPages donated reclaimed)` preserves `SupplyMetalCoupling`
    and exact end-to-end frame accounting:
      `supply'.reserve + supply'.returned + |liveData'| + ptFrames = |entrusted'|`. -/
theorem rust_supply_pages_refines_abi {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {m : MetalMachineState SpaceId Regs Fx Data}
    {supply : SupplyCore} {hw : SupplyHwModel}
    {managed : List (BitVec 64)} {ptFrames : Nat} {entrusted : List (BitVec 64)}
    (hc : SupplyMetalCoupling m supply hw managed ptFrames entrusted)
    (batch : BatchCore)
    (donated reclaimed : List (BitVec 64))
    (hdepth : supply.fault_depth.val = 0)
    (hb : batch.count.val ≤ 64)
    (hndD : donated.Nodup) (hndR : reclaimed.Nodup)
    (hdon : ∀ f ∈ donated, m.ledger f = .kernelOwned)
    (hrec : ∀ f ∈ reclaimed, m.ledger f = .returned) :
    supply_pages_core SupplyHwModel.ops supply batch hw ⦃ res =>
      let supply' := res.2.1
      let batch' := res.2.2
      donated.length + batch'.count.val = reclaimed.length + batch.count.val →
      ∃ m' out,
        metalCheckedStep m (.supplyPages donated reclaimed) = .ok (m', out) ∧
        let entrusted' := donated ++ entrusted.filter (fun f => decide (f ∉ reclaimed))
        SupplyMetalCoupling m' supply' hw managed ptFrames entrusted' ∧
        entrusted'.length + reclaimed.length = entrusted.length + donated.length ⦄ := by
  have hspec := supply_pages_core_spec supply batch hw hdepth hc.supply_cap hb hc.supply_freelist
  refine WP.spec_mono hspec ?_
  rintro res ⟨hcap', _, _, hsum, hfl', _⟩
  dsimp only
  intro hnet
  let m' : MetalMachineState SpaceId Regs Fx Data :=
    { m with ledger := applySupplyLedger m.ledger donated reclaimed }
  let out : OpOutcome SpaceId Fx :=
    .supplied (countAccepted m.ledger donated) (countReclaimed m.ledger reclaimed)
  have hstep : metalCheckedStep m (.supplyPages donated reclaimed) = .ok (m', out) := by
    simp [metalCheckedStep, allocUpperBound, metalStep, m', out]
  have hcons := metalCheckedStep_conserves_resources hc.metal_inv hstep hc.managed_nodup hc.managed_exact
  have hent' := supplyPages_entrusted_update m.ledger entrusted donated reclaimed
    hc.entrusted_nodup hndD hndR hc.entrusted_exact hdon hrec
  have hlive_eq : (liveFrames m' managed).length = (liveFrames m managed).length := rfl
  refine ⟨m', out, hstep, {
    metal_inv       := hcons.1
    managed_nodup   := hc.managed_nodup
    managed_exact   := hcons.2.1
    entrusted_nodup := hent'.1
    entrusted_exact := hent'.2.1
    supply_cap      := hcap'
    supply_freelist := hfl'
    accounting_eq   := by have := hc.accounting_eq; omega
  }, hent'.2.2⟩

/-- **Real Rust `take_page_core` (Page-Table Allocation) Preserves `SupplyMetalCoupling`**:
    Allocating an internal page-table frame from `supply.reserve` via the real
    Aeneas-extracted Rust `take_page_core` moves 1 frame from `reserve` to `ptFrames`,
    preserving `SupplyMetalCoupling` and exact end-to-end accounting. -/
theorem rust_take_pt_frame_preserves_coupling {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {m : MetalMachineState SpaceId Regs Fx Data}
    {supply : SupplyCore} {hw : SupplyHwModel}
    {managed : List (BitVec 64)} {ptFrames : Nat} {entrusted : List (BitVec 64)}
    (hc : SupplyMetalCoupling m supply hw managed ptFrames entrusted)
    (input : BatchCore)
    (hdepth : supply.fault_depth.val ≠ 0)
    (hpos : 0 < supply.reserve.count.val)
    (hin : input.count.val ≤ 64)
    (hcur : supply.fault_pages_current.val < UScalar.max .Usize)
    (hused : supply.fault_pages_used.val < UScalar.max .Usize)
    (hunowned_res : ∀ k, k < supply.reserve.count.val →
      let p := supply.reserve.pages.val[k]!
      p ≠ hw.zero_page → hw.managed p.val = true → (hw.refcounts p.val).val = 0)
    (hunowned_in : ∀ k, k < input.count.val →
      let p := input.pages.val[k]!
      p ≠ hw.zero_page → hw.managed p.val = true → (hw.refcounts p.val).val = 0) :
    take_page_core SupplyHwModel.ops supply input hw ⦃ res =>
      let opt := res.1
      let supply' := res.2.1
      let hw' := res.2.2.2
      (∃ p, opt = some p) ∧
      supply'.returned_head = supply.returned_head ∧
      supply'.returned_count = supply.returned_count ∧
      hw'.links = hw.links →
      SupplyMetalCoupling m supply' hw' managed (ptFrames + 1) entrusted ⦄ := by
  have hspec := take_page_core_spec supply input hw hc.supply_cap hin hcur hused hunowned_res hunowned_in
  refine WP.spec_mono hspec ?_
  rintro res ⟨hnz, _⟩
  dsimp only
  rintro ⟨_, hhead, hret, hlinks⟩
  rcases (hnz hdepth).2.2 hpos with ⟨p, _, hrc', _, _, _, _⟩
  exact {
    metal_inv       := hc.metal_inv
    managed_nodup   := hc.managed_nodup
    managed_exact   := hc.managed_exact
    entrusted_nodup := hc.entrusted_nodup
    entrusted_exact := hc.entrusted_exact
    supply_cap      := by have := hc.supply_cap; omega
    supply_freelist := by rw [hlinks, hhead, hret]; exact hc.supply_freelist
    accounting_eq   := by
      have := hc.accounting_eq
      rw [hret]
      omega
  }

/-- **Real Rust `release_page_core` (Page-Table Reclamation) Preserves `SupplyMetalCoupling`**:
    Releasing a final-reference internal page-table frame (`refcounts[page] = 1 → 0`)
    via the real Aeneas-extracted Rust `release_page_core` moves 1 frame from `ptFrames`
    back to `reserve ∪ returned`, preserving `SupplyMetalCoupling` and exact accounting. -/
theorem rust_release_pt_frame_preserves_coupling {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {m : MetalMachineState SpaceId Regs Fx Data}
    {supply : SupplyCore} {hw : SupplyHwModel}
    {managed : List (BitVec 64)} {ptFrames : Nat} {entrusted : List (BitVec 64)}
    (hc : SupplyMetalCoupling m supply hw managed ptFrames entrusted)
    (page : Std.U64)
    (hpt : 0 < ptFrames)
    (hret : supply.returned_count.val < UScalar.max .Usize)
    (hnz : page ≠ hw.zero_page)
    (hman : hw.managed page.val = true)
    (hrc1 : (hw.refcounts page.val).val = 1)
    (hfree_nz : page.val ≠ 0 ∧ ¬ InFreelist hw.links page.val supply.returned_head supply.returned_count.val) :
    release_page_core SupplyHwModel.ops supply page hw ⦃ res =>
      let supply' := res.1
      let hw' := res.2
      (hw'.refcounts page.val).val = 0 ∧
      SupplyMetalCoupling m supply' hw' managed (ptFrames - 1) entrusted ⦄ := by
  have hspec := release_page_core_spec supply page hw hc.supply_cap hret hc.supply_freelist
    (fun _ _ _ => hfree_nz)
  refine WP.spec_mono hspec ?_
  intro res ⟨hcap', hfl', _, _, hmanaged⟩
  obtain ⟨hrc0, hsum⟩ := (hmanaged hnz hman).2.2.2 hrc1
  refine ⟨hrc0, {
    metal_inv       := hc.metal_inv
    managed_nodup   := hc.managed_nodup
    managed_exact   := hc.managed_exact
    entrusted_nodup := hc.entrusted_nodup
    entrusted_exact := hc.entrusted_exact
    supply_cap      := hcap'
    supply_freelist := hfl'
    accounting_eq   := by have := hc.accounting_eq; omega
  }⟩

-- ============================================================================
-- 4. Unified End-to-End Inductive Conservation Over Arbitrary Interleaved Traces
-- ============================================================================

/-- Bundled state of the coupled `MetalMachine` + real Rust `SupplyCore`/`SupplyHwModel`
    + internal page-table frame count + ABI-entrusted frame list. -/
structure CoupledSystemState (SpaceId Regs Fx Data : Type) where
  metal     : MetalMachineState SpaceId Regs Fx Data
  supply    : SupplyCore
  hw        : SupplyHwModel
  managed   : List (BitVec 64)
  ptFrames  : Nat
  entrusted : List (BitVec 64)

/-- Unified single-step transition relation connecting all 4 concrete/ABI subsystems:
    1. `abiOp`: any of the 12 non-supply `ArchOp`s via `metalCheckedStep` (with concrete
       `supply` free count updated by the exact net data-frame delta),
    2. `abiSupply`: ABI `ArchOp.supplyPages` coupled to real Rust `supply_pages_core`,
    3. `allocPt`: real Rust `take_page_core` allocating an internal page-table frame,
    4. `releasePt`: real Rust `release_page_core` freeing a final-ref page-table frame. -/
inductive CoupledStep {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId] :
    CoupledSystemState SpaceId Regs Fx Data → CoupledSystemState SpaceId Regs Fx Data → Prop where
  | abiOp
      {st : CoupledSystemState SpaceId Regs Fx Data}
      {op : ArchOp SpaceId Regs Fx Data} {m' : MetalMachineState SpaceId Regs Fx Data}
      {out : OpOutcome SpaceId Fx} {supply' : SupplyCore} {hw' : SupplyHwModel} :
      (∀ d r, op ≠ .supplyPages d r) →
      metalCheckedStep st.metal op = .ok (m', out) →
      supply'.reserve.count.val ≤ 64 →
      FreelistValid hw'.links supply'.returned_head supply'.returned_count.val →
      supply'.reserve.count.val + supply'.returned_count.val + (liveFrames m' st.managed).length =
        st.supply.reserve.count.val + st.supply.returned_count.val + (liveFrames st.metal st.managed).length →
      CoupledStep st { st with metal := m', supply := supply', hw := hw' }
  | abiSupply
      {st : CoupledSystemState SpaceId Regs Fx Data}
      {batch batch' : BatchCore} {supply' : SupplyCore} {needed : Std.Usize}
      {donated reclaimed : List (BitVec 64)}
      {m' : MetalMachineState SpaceId Regs Fx Data} {out : OpOutcome SpaceId Fx} :
      st.supply.fault_depth.val = 0 →
      batch.count.val ≤ 64 →
      donated.Nodup → reclaimed.Nodup →
      (∀ f ∈ donated, st.metal.ledger f = .kernelOwned) →
      (∀ f ∈ reclaimed, st.metal.ledger f = .returned) →
      supply_pages_core SupplyHwModel.ops st.supply batch st.hw = Result.ok (needed, supply', batch') →
      donated.length + batch'.count.val = reclaimed.length + batch.count.val →
      metalCheckedStep st.metal (.supplyPages donated reclaimed) = .ok (m', out) →
      CoupledStep st { st with
        metal     := m'
        supply    := supply'
        entrusted := donated ++ st.entrusted.filter (fun f => decide (f ∉ reclaimed)) }
  | allocPt
      {st : CoupledSystemState SpaceId Regs Fx Data}
      {input input' : BatchCore} {supply' : SupplyCore} {hw' : SupplyHwModel} {p : Std.U64} :
      st.supply.fault_depth.val ≠ 0 →
      0 < st.supply.reserve.count.val →
      input.count.val ≤ 64 →
      st.supply.fault_pages_current.val < UScalar.max .Usize →
      st.supply.fault_pages_used.val < UScalar.max .Usize →
      (∀ k, k < st.supply.reserve.count.val →
        let q := st.supply.reserve.pages.val[k]!
        q ≠ st.hw.zero_page → st.hw.managed q.val = true → (st.hw.refcounts q.val).val = 0) →
      (∀ k, k < input.count.val →
        let q := input.pages.val[k]!
        q ≠ st.hw.zero_page → st.hw.managed q.val = true → (st.hw.refcounts q.val).val = 0) →
      take_page_core SupplyHwModel.ops st.supply input st.hw = Result.ok (some p, supply', input', hw') →
      supply'.returned_head = st.supply.returned_head →
      supply'.returned_count = st.supply.returned_count →
      hw'.links = st.hw.links →
      CoupledStep st { st with supply := supply', hw := hw', ptFrames := st.ptFrames + 1 }
  | releasePt
      {st : CoupledSystemState SpaceId Regs Fx Data}
      {page : Std.U64} {supply' : SupplyCore} {hw' : SupplyHwModel} :
      0 < st.ptFrames →
      st.supply.returned_count.val < UScalar.max .Usize →
      page ≠ st.hw.zero_page →
      st.hw.managed page.val = true →
      (st.hw.refcounts page.val).val = 1 →
      page.val ≠ 0 ∧ ¬ InFreelist st.hw.links page.val st.supply.returned_head st.supply.returned_count.val →
      release_page_core SupplyHwModel.ops st.supply page st.hw = Result.ok (supply', hw') →
      CoupledStep st { st with supply := supply', hw := hw', ptFrames := st.ptFrames - 1 }

/-- Reflexive-transitive closure of `CoupledStep` (arbitrary finite interleaved traces). -/
inductive CoupledTrace {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId] :
    CoupledSystemState SpaceId Regs Fx Data → CoupledSystemState SpaceId Regs Fx Data → Prop where
  | refl (st : CoupledSystemState SpaceId Regs Fx Data) : CoupledTrace st st
  | step {s1 s2 s3 : CoupledSystemState SpaceId Regs Fx Data} :
      CoupledStep s1 s2 → CoupledTrace s2 s3 → CoupledTrace s1 s3

/-- Single-step preservation of `SupplyMetalCoupling` across all 4 `CoupledStep` transitions. -/
theorem coupledStep_preserves_coupling {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {st st' : CoupledSystemState SpaceId Regs Fx Data}
    (hc : SupplyMetalCoupling st.metal st.supply st.hw st.managed st.ptFrames st.entrusted)
    (hstep : CoupledStep st st') :
    SupplyMetalCoupling st'.metal st'.supply st'.hw st'.managed st'.ptFrames st'.entrusted := by
  cases hstep with
  | @abiOp _ m' _ _ _ hnotSup hchk hcap' hfl' hsum =>
    have hcons := metalCheckedStep_conserves_resources hc.metal_inv hchk hc.managed_nodup hc.managed_exact
    have hent' : ∀ f, f ∈ st.entrusted ↔ isArchEntrusted m'.ledger f := by
      unfold metalCheckedStep at hchk
      split at hchk
      · cases hs : metalStep st.metal _ with
        | none => rw [hs] at hchk; cases hchk
        | some p =>
          rw [hs] at hchk; injection hchk with hp; subst hp
          have he := metalStep_nonSupply_preserves_entrusted hc.metal_inv hs hnotSup
          intro f; exact (hc.entrusted_exact f).trans (he f).symm
      · cases hchk
    exact {
      metal_inv       := hcons.1
      managed_nodup   := hc.managed_nodup
      managed_exact   := hcons.2.1
      entrusted_nodup := hc.entrusted_nodup
      entrusted_exact := hent'
      supply_cap      := hcap'
      supply_freelist := hfl'
      accounting_eq   := by dsimp only; have := hc.accounting_eq; omega
    }
  | abiSupply hdepth hb hndD hndR hdon hrec hcore hnet hchk =>
    have hwp := rust_supply_pages_refines_abi hc _ _ _ hdepth hb hndD hndR hdon hrec
    rw [hcore] at hwp
    simp only [WP.spec_ok] at hwp
    rcases hwp hnet with ⟨m1, out1, hchk1, hc1, _⟩
    rw [hchk] at hchk1; injection hchk1 with hp; rcases hp with ⟨rfl, rfl⟩
    exact hc1
  | allocPt hdepth hpos hin hcur hused hres hin_u hcore hhead hret hlinks =>
    have hwp := rust_take_pt_frame_preserves_coupling hc _ hdepth hpos hin hcur hused hres hin_u
    rw [hcore] at hwp
    simp only [WP.spec_ok] at hwp
    exact hwp ⟨⟨_, rfl⟩, hhead, hret, hlinks⟩
  | releasePt hpt hret hnz hman hrc1 hfnz hcore =>
    have hwp := rust_release_pt_frame_preserves_coupling hc _ hpt hret hnz hman hrc1 hfnz
    rw [hcore] at hwp
    simp only [WP.spec_ok] at hwp
    exact hwp.2

/-- **End-to-End Global Inductive Ownership & Resource Conservation Theorem**:
    For ANY arbitrary finite interleaved trace of:
      - ABI operations (`metalCheckedStep`),
      - Real Rust `supply_pages_core` transfers (`ArchOp.supplyPages`),
      - Real Rust `take_page_core` page-table frame allocations, and
      - Real Rust `release_page_core` page-table frame releases,
    the concrete frames retained internally by the architecture (`reserve + returned + liveData + ptFrames`)
    equal the EXACT number of frames entrusted to the architecture through the ABI (`entrusted.length`). -/
theorem supplyMetalTrace_end_to_end_conservation {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {st st' : CoupledSystemState SpaceId Regs Fx Data}
    (hc : SupplyMetalCoupling st.metal st.supply st.hw st.managed st.ptFrames st.entrusted)
    (htrace : CoupledTrace st st') :
    SupplyMetalCoupling st'.metal st'.supply st'.hw st'.managed st'.ptFrames st'.entrusted ∧
    st'.supply.reserve.count.val + st'.supply.returned_count.val +
      (liveFrames st'.metal st'.managed).length + st'.ptFrames = st'.entrusted.length := by
  induction htrace with
  | refl s => exact ⟨hc, hc.accounting_eq⟩
  | step h1 _ ih =>
    exact ih (coupledStep_preserves_coupling hc h1)

/-- **End-to-End Zero-Leak Teardown Corollary**:
    After ANY arbitrary `CoupledTrace st st'`, once all user address spaces are torn down
    (`∀ s a f, st'.metal.ledger f = .unallocated → ¬ pteUsesFrame f (st'.metal.pt s a)`)
    and all internal page tables are freed (`st'.ptFrames = 0`), **100% of the frames
    entrusted to the architecture through the ABI** are present in `reserve + returned`,
    ready for kernel reclamation:
      `st'.supply.reserve.count.val + st'.supply.returned_count.val = st'.entrusted.length`. -/
theorem supplyMetalTrace_teardown_returns_all_entrusted {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {st st' : CoupledSystemState SpaceId Regs Fx Data}
    (hc : SupplyMetalCoupling st.metal st.supply st.hw st.managed st.ptFrames st.entrusted)
    (htrace : CoupledTrace st st')
    (hemptyData : ∀ s a f, st'.metal.ledger f = .unallocated → ¬ pteUsesFrame f (st'.metal.pt s a))
    (hemptyPt : st'.ptFrames = 0) :
    st'.supply.reserve.count.val + st'.supply.returned_count.val = st'.entrusted.length ∧
    (∀ f, st'.metal.ledger f = .unallocated → st'.metal.refCount f = 0) := by
  rcases supplyMetalTrace_end_to_end_conservation hc htrace with ⟨hc', hacc⟩
  have hrc0 : ∀ f, st'.metal.ledger f = .unallocated → st'.metal.refCount f = 0 := fun f hun =>
    (zero_refcount_iff_unreferenced hc'.metal_inv hun).mpr (fun s a => hemptyData s a f hun)
  have hpart := managed_partition_exact hc'.metal_inv hc'.managed_nodup hc'.managed_exact
  have hlive_nil : liveFrames st'.metal st'.managed = [] := by
    cases hl : liveFrames st'.metal st'.managed with
    | nil => rfl
    | cons f _ =>
      have ⟨hun, hpos⟩ := (hpart.1 f).mp (by rw [hl]; simp)
      have := hrc0 f hun
      omega
  rw [hlive_nil, List.length_nil, hemptyPt] at hacc
  exact ⟨by omega, hrc0⟩

end
end RetroosPaging.SupplyRefinement
