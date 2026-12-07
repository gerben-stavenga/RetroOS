import ArchAbi.Spec
import ArchAbi.Invariant
import ArchAbi.Theorems
import ArchAbi.Refinement

/-!
# Unified `arch-metal` Concrete Machine & Complete `MachineRefinement` (Level 5)

Composes `arch-metal`'s concrete paging, Copy-on-Write (`cowShared` + `refCount`),
physical RAM (`ram`), finite physical private frame pool (`privPool : List (BitVec 64)`),
and address-space lifecycle into:
  - **One** concrete state: `MetalMachineState`,
  - **One** abstraction function: `metalAlpha : MetalMachineState → ArchAbi.Machine.MachineState`,
  - **One** global inductive invariant: `MetalInv` (explicitly proved inhabited by
    `metalInv_inhabited` with zero hypotheses!).

All proofs below are complete with **0 `sorry`**:
  1. `metalInv_implies_valid`: `MetalInv c → ValidState (metalAlpha c)`.
  2. `metalInit_ok` & `metalInv_inhabited`: concrete initialization establishes
     `MetalInv` and `ValidState` on a finite `Nodup` list of `BitVec 64` frames.
  3. `metalCowSplitStutter`: exact `MachineStutterRefinement` — concrete COW split
     preserves `MetalInv` and leaves `metalAlpha c` bit-for-bit identical.
  4. `metalUserFork_refines`: concrete COW-based `user_fork` (converting
     `ownedExclusive → cowShared` in both parent and child with zero frame copies)
     precisely refines COW-free `ArchAbi.Machine.step (.userFork child)`.
  5. `metalMachineRefinement`: full `ArchAbi.Refinement.MachineRefinement` witness
     covering **all 13 `ArchOp`s** under the single `metalAlpha` and `MetalInv`,
     parameterized by the honest finite-RAM precondition `allocNeeded op ≤ c.privPool.length`.
  6. **Rust frame preservation**: the required concrete caller-memory observer
     is `ram`; `metalCheckedStep_safe` proves that caller-owned backing is
     unchanged. The abstraction deliberately erases that backing's contents.
-/

namespace RetroosPaging.MetalMachine
noncomputable section

open ArchAbi.Spec ArchAbi.Machine ArchAbi.Invariant ArchAbi.Refinement

-- ============================================================================
-- 1. Concrete `arch-metal` State Model (PTEs, COW, Refcounts, Finite RAM Pool)
-- ============================================================================

/-- Concrete x86-64 + RetroOS leaf PTE representation. -/
inductive MetalPte where
  | absent
  | intercepted
  | reserved       (acc : Access) (nx : Bool)
  | ownedExclusive (acc : Access) (nx : Bool) (frame : BitVec 64)
  | cowShared      (logicalAcc : Access) (nx : Bool) (frame : BitVec 64)
  | borrowed       (acc : Access) (nx : Bool) (frame : BitVec 64)
  deriving DecidableEq

/-- Unified concrete state of an `arch-metal` core.
    - `privPool : List (BitVec 64)` is a finite list of distinct unallocated physical
      frames available for private page allocations and COW splits.
    - `ram : BitVec 64 → Data` is the single flat physical RAM.
    - `refCount` is concrete backend bookkeeping erased by `metalAlpha`. -/
structure MetalMachineState (SpaceId Regs Fx Data : Type) where
  active    : SpaceId
  lifecycle : SpaceId → SpaceLifecycle
  pt        : SpaceId → BitVec 64 → MetalPte
  ram       : BitVec 64 → Data
  refCount  : BitVec 64 → Nat
  ledger    : BitVec 64 → FrameOwner SpaceId
  privPool  : List (BitVec 64)
  zeroData  : Data
  regs      : Regs
  fx        : Fx
  mappedVas : SpaceId → List (BitVec 64)

/-- Whether a concrete `MetalPte` references physical frame `f`. -/
def pteUsesFrame (f : BitVec 64) : MetalPte → Prop
  | .ownedExclusive _ _ f' => f' = f
  | .cowShared _ _ f'      => f' = f
  | .borrowed _ _ f'       => f' = f
  | _                      => False

-- ============================================================================
-- 2. Single Abstraction Function `metalAlpha` (Erases COW, Refcounts, Pool)
-- ============================================================================

/-- Abstract a single concrete PTE into `ArchAbi.Machine.Mapping`:
    both `ownedExclusive` and `cowShared` map to `.privatePage acc nx (ram f)`,
    making Copy-on-Write completely invisible at the ABI level. -/
def abstractPte {Data : Type} (ram : BitVec 64 → Data) : MetalPte → Mapping Data
  | .absent                   => .absent
  | .intercepted              => .intercepted
  | .reserved acc nx          => .reserved acc nx
  | .ownedExclusive acc nx f  => .privatePage acc nx (ram f)
  | .cowShared acc nx f       => .privatePage acc nx (ram f)
  | .borrowed acc nx f        => .shared acc nx f

/-- **THE single concrete-to-abstract interpretation** `α : MetalMachineState → MachineState`. -/
def metalAlpha {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) :
    MachineState SpaceId Regs Fx Data where
  active    := c.active
  lifecycle := c.lifecycle
  spaces    := fun sid va => abstractPte c.ram (c.pt sid va)
  sharedRam := fun f =>
    if c.ledger f = .sharedResource then c.ram f else c.zeroData
  ledger    := c.ledger
  zeroData  := c.zeroData
  regs      := c.regs
  fx        := c.fx

/-- Caller-owned, private, donated and returned backing contents are not part
    of the user-machine shared-resource view. Private data is observed only
    through its logical mappings. -/
theorem metalAlpha_hides_unshared {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (f : BitVec 64)
    (h : c.ledger f ≠ .sharedResource) :
    (metalAlpha c).sharedRam f = c.zeroData := by
  simp [metalAlpha, h]

-- ============================================================================
-- 3. Global Concrete Inductive Invariant (`MetalInv`) — Genuinely Inhabited!
-- ============================================================================

/-- **Global concrete invariant** unifying lifecycle, address validity, exclusive
    private backing, COW sharing, shared-resource authorization, and finite
    private frame pool disjointness (`privPool.Nodup`). -/
structure MetalInv {SpaceId Regs Fx Data : Type}
    (c : MetalMachineState SpaceId Regs Fx Data) : Prop where
  active_live :
    c.lifecycle c.active = .active
  active_unique :
    ∀ sid, c.lifecycle sid = .active → sid = c.active
  dead_spaces_empty :
    ∀ sid va, (c.lifecycle sid = .uncreated ∨ c.lifecycle sid = .destroyed) →
      c.pt sid va = .absent
  mapped_addrs_valid :
    ∀ sid va, c.pt sid va ≠ .absent → validUserPage va
  exclusive_unique :
    ∀ sid va acc nx f, c.pt sid va = .ownedExclusive acc nx f →
      c.ledger f = .unallocated ∧
      c.refCount f = 1 ∧
      ∀ sid' va', pteUsesFrame f (c.pt sid' va') → sid' = sid ∧ va' = va
  cow_valid :
    ∀ sid va acc nx f, c.pt sid va = .cowShared acc nx f →
      c.ledger f = .unallocated ∧
      1 ≤ c.refCount f
  borrowed_valid :
    ∀ sid va acc nx f, c.pt sid va = .borrowed acc nx f →
      c.ledger f = .sharedResource
  pool_nodup :
    c.privPool.Nodup
  pool_fresh :
    ∀ f ∈ c.privPool,
      c.ledger f = .unallocated ∧
      ∀ sid va, ¬ pteUsesFrame f (c.pt sid va)
  mappedVas_complete :
    ∀ sid va, c.pt sid va ≠ .absent → va ∈ c.mappedVas sid
  /-- **Exact Reference-Count Conservation**: for every unallocated (private/COW/pool)
      frame `f`, `c.refCount f` equals the exact cardinality of `{(s, a) | pteUsesFrame f (c.pt s a)}`. -/
  refCount_exact :
    ∀ f, c.ledger f = .unallocated →
      ∃ holders : List (SpaceId × BitVec 64),
        holders.Nodup ∧
        holders.length = c.refCount f ∧
        ∀ s a, (s, a) ∈ holders ↔ pteUsesFrame f (c.pt s a)
  /-- Within any single address space, an unallocated (private/COW) frame is mapped
      at most once (so forking a space adds at most 1 reference per frame). -/
  space_frame_unique :
    ∀ s a₁ a₂ f, c.ledger f = .unallocated →
      pteUsesFrame f (c.pt s a₁) → pteUsesFrame f (c.pt s a₂) → a₁ = a₂

/-- Corollary of `refCount_exact`: an unallocated frame has `refCount = 0` iff
    it is referenced by no PTE in any address space. -/
theorem zero_refcount_iff_unreferenced {SpaceId Regs Fx Data : Type}
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {f : BitVec 64} (hun : c.ledger f = .unallocated) :
    c.refCount f = 0 ↔ ∀ s a, ¬ pteUsesFrame f (c.pt s a) := by
  rcases hinv.refCount_exact f hun with ⟨holders, _, hlen, hmem⟩
  constructor
  · intro h0 s a hu
    have hin : (s, a) ∈ holders := (hmem s a).mpr hu
    have hnil : holders = [] := List.eq_nil_of_length_eq_zero (hlen.trans h0)
    rw [hnil] at hin; cases hin
  · intro hnone
    have hnil : holders = [] := by
      cases holders with
      | nil => rfl
      | cons p _ => exact absurd ((hmem p.1 p.2).mp (by simp)) (hnone p.1 p.2)
    rw [← hlen, hnil]; rfl

/-- Corollary of `refCount_exact`: every frame in `c.privPool` has `refCount = 0`. -/
theorem pool_frames_have_zero_refcount {SpaceId Regs Fx Data : Type}
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {f : BitVec 64} (hf : f ∈ c.privPool) :
    c.refCount f = 0 := by
  have hfr := hinv.pool_fresh f hf
  exact (zero_refcount_iff_unreferenced hinv hfr.1).mpr hfr.2

/-- `MetalInv c` immediately implies `ArchAbi.Invariant.ValidState (metalAlpha c)`. -/
theorem metalInv_implies_valid {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (h : MetalInv c) :
    ValidState (metalAlpha c) where
  active_live := h.active_live
  active_unique := h.active_unique
  dead_spaces_empty := by
    intro sid va hd
    simp only [metalAlpha, h.dead_spaces_empty sid va hd, abstractPte]
  mapped_addrs_valid := by
    intro sid va hne
    apply h.mapped_addrs_valid sid va
    intro habs
    apply hne
    simp [metalAlpha, habs, abstractPte]
  canonical_shared_data := metalAlpha_hides_unshared c
  shared_is_shared_resource := by
    intro sid va acc nx f hm
    simp only [metalAlpha] at hm
    cases hp : c.pt sid va with
    | borrowed acc' nx' f' =>
      rw [hp] at hm
      simp only [abstractPte] at hm
      injection hm with _ _ hf
      subst hf
      exact h.borrowed_valid sid va acc' nx' f' hp
    | absent | intercepted | reserved _ _ | ownedExclusive _ _ _ | cowShared _ _ _ =>
      rw [hp] at hm
      simp [abstractPte] at hm

/-- **Abstraction boundary:** the user-machine view is independent of the
    contents of caller-owned RAM. This is an observation theorem, not a
    preservation theorem; the latter must be proved over concrete RAM. -/
theorem metalAlpha_ignores_caller_memory {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (ram' : BitVec 64 → Data)
    (h : ∀ f, c.ledger f ≠ .callerOwned → ram' f = c.ram f) :
    metalAlpha {c with ram := ram'} = metalAlpha c := by
  simp only [metalAlpha]
  congr 1
  · funext sid va
    cases hp : c.pt sid va with
    | absent | intercepted | reserved _ _ | borrowed _ _ _ => rfl
    | ownedExclusive acc nx f =>
      have hown := (hinv.exclusive_unique sid va acc nx f hp).1
      have hn : c.ledger f ≠ .callerOwned := by rw [hown]; intro hc; cases hc
      simp [abstractPte, h f hn]
    | cowShared acc nx f =>
      have hown := (hinv.cow_valid sid va acc nx f hp).1
      have hn : c.ledger f ≠ .callerOwned := by rw [hown]; intro hc; cases hc
      simp [abstractPte, h f hn]
  · funext f
    by_cases hs : c.ledger f = .sharedResource
    · have hn : c.ledger f ≠ .callerOwned := by rw [hs]; intro hc; cases hc
      simp [hs, h f hn]
    · simp [hs]

-- ============================================================================
-- 4. Concrete Initialization & Unconditional Non-Vacuity Witness
-- ============================================================================

/-- Concrete initial `arch-metal` state with a finite `Nodup` private frame pool. -/
def initMetalState {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (initPool : List (BitVec 64)) :
    MetalMachineState SpaceId Regs Fx Data where
  active    := initActive
  lifecycle := fun sid => if sid = initActive then .active else .uncreated
  pt        := fun _ _ => .absent
  ram       := fun _ => zeroData
  refCount  := fun _ => 0
  ledger    := initLedger
  privPool  := initPool
  zeroData  := zeroData
  regs      := initRegs
  fx        := initFx
  mappedVas := fun _ => []

theorem metalInit_ok {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (initPool : List (BitVec 64))
    (hnodup : initPool.Nodup)
    (hpool : ∀ f ∈ initPool, initLedger f = .unallocated) :
    let c0 := initMetalState initActive zeroData initRegs initFx initLedger initPool
    MetalInv c0 ∧ ValidState (metalAlpha c0) := by
  have hinv : MetalInv (initMetalState initActive zeroData initRegs initFx initLedger initPool) := {
    active_live := by simp [initMetalState]
    active_unique := by
      intro sid h
      simp only [initMetalState] at h
      split at h
      · assumption
      · cases h
    dead_spaces_empty := by intro _ _ _; rfl
    mapped_addrs_valid := by intro _ _ h; exact absurd rfl h
    exclusive_unique := by intro _ _ _ _ _ h; cases h
    cow_valid := by intro _ _ _ _ _ h; cases h
    borrowed_valid := by intro _ _ _ _ _ h; cases h
    pool_nodup := hnodup
    pool_fresh := by
      intro f hf
      exact ⟨hpool f hf, fun _ _ hu => hu⟩
    mappedVas_complete := by intro _ _ h; exact absurd rfl h
    refCount_exact := by
      intro f _
      exact ⟨[], List.nodup_nil, rfl, fun _ _ => by simp [initMetalState, pteUsesFrame]⟩
    space_frame_unique := by
      intro s a₁ a₂ f _ h1; simp [initMetalState, pteUsesFrame] at h1
  }
  exact ⟨hinv, metalInv_implies_valid hinv⟩

/-- **Unconditional Non-Vacuity Witness**: `MetalInv` and `ValidState (metalAlpha c)`
    are inhabited on real finite `BitVec 64` frames with ZERO hypotheses. -/
theorem metalInv_inhabited :
    ∃ c : MetalMachineState Bool Unit Unit Nat,
      MetalInv c ∧ ValidState (metalAlpha c) ∧ c.privPool.length = 2 := by
  let pool : List (BitVec 64) := [0x1000#64, 0x2000#64]
  have h := metalInit_ok true 0 () () (fun _ => .unallocated) pool
    (by decide) (fun _ _ => rfl)
  exact ⟨initMetalState true 0 () () (fun _ => .unallocated) pool, h.1, h.2, rfl⟩

-- ============================================================================
-- 5. Core Concrete Primitive: Pop One Frame from `privPool`
-- ============================================================================

/-- **Refcount-Driven Frame Release (`releasePrivateAt`)**:
    Releases any `ownedExclusive` or `cowShared` private frame at `(sid, va)` using
    ONLY `c.refCount` (no global address-space scan!):
    - `ownedExclusive _ _ oldFrame`: zeroes `refCount oldFrame`, clears PTE to `.absent`,
      and returns `oldFrame` to `privPool`.
    - `cowShared _ _ oldFrame`: if `c.refCount oldFrame ≤ 1`, zeroes `refCount oldFrame`,
      clears PTE to `.absent`, and returns `oldFrame` to `privPool`; otherwise decrements
      `c.refCount oldFrame` by `1` and clears PTE to `.absent`.
    - All other PTEs: no-op. -/
def releasePrivateAt {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64) :
    MetalMachineState SpaceId Regs Fx Data :=
  match c.pt sid va with
  | .ownedExclusive _ _ oldFrame =>
    { c with
      pt       := fun s a => if s = sid ∧ a = va then .absent else c.pt s a
      refCount := fun f => if f = oldFrame then 0 else c.refCount f
      privPool := oldFrame :: c.privPool }
  | .cowShared _ _ oldFrame =>
    if c.refCount oldFrame ≤ 1 then
      { c with
        pt       := fun s a => if s = sid ∧ a = va then .absent else c.pt s a
        refCount := fun f => if f = oldFrame then 0 else c.refCount f
        privPool := oldFrame :: c.privPool }
    else
      { c with
        pt       := fun s a => if s = sid ∧ a = va then .absent else c.pt s a
        refCount := fun f => if f = oldFrame then c.refCount oldFrame - 1 else c.refCount f }
  | _ => c

theorem releasePrivateAt_active {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64) :
    (releasePrivateAt c sid va).active = c.active := by
  unfold releasePrivateAt; cases c.pt sid va with
  | cowShared _ _ _ => dsimp only; split <;> rfl
  | _ => rfl

theorem releasePrivateAt_ledger {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64) :
    (releasePrivateAt c sid va).ledger = c.ledger := by
  unfold releasePrivateAt; cases c.pt sid va with
  | cowShared _ _ _ => dsimp only; split <;> rfl
  | _ => rfl

theorem releasePrivateAt_ram {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64) :
    (releasePrivateAt c sid va).ram = c.ram := by
  unfold releasePrivateAt; cases c.pt sid va with
  | cowShared _ _ _ => dsimp only; split <;> rfl
  | _ => rfl

theorem releasePrivateAt_lifecycle {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64) :
    (releasePrivateAt c sid va).lifecycle = c.lifecycle := by
  unfold releasePrivateAt; cases c.pt sid va with
  | cowShared _ _ _ => dsimp only; split <;> rfl
  | _ => rfl

theorem releasePrivateAt_zeroData {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64) :
    (releasePrivateAt c sid va).zeroData = c.zeroData := by
  unfold releasePrivateAt; cases c.pt sid va with
  | cowShared _ _ _ => dsimp only; split <;> rfl
  | _ => rfl

theorem releasePrivateAt_regs {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64) :
    (releasePrivateAt c sid va).regs = c.regs := by
  unfold releasePrivateAt; cases c.pt sid va with
  | cowShared _ _ _ => dsimp only; split <;> rfl
  | _ => rfl

theorem releasePrivateAt_fx {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64) :
    (releasePrivateAt c sid va).fx = c.fx := by
  unfold releasePrivateAt; cases c.pt sid va with
  | cowShared _ _ _ => dsimp only; split <;> rfl
  | _ => rfl

theorem releasePrivateAt_pool_ge {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64) :
    c.privPool.length ≤ (releasePrivateAt c sid va).privPool.length := by
  unfold releasePrivateAt; cases c.pt sid va with
  | cowShared _ _ _ => dsimp only; split <;> simp
  | _ => simp

theorem releasePrivateAt_preserves_inv {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (sid : SpaceId) (va : BitVec 64) :
    MetalInv (releasePrivateAt c sid va) := by
  unfold releasePrivateAt
  cases hp : c.pt sid va with
  | absent | intercepted | reserved _ _ | borrowed _ _ _ => exact hinv
  | ownedExclusive acc nx oldFrame =>
    have hex := hinv.exclusive_unique sid va acc nx oldFrame hp
    have hnotin : oldFrame ∉ c.privPool := by
      intro hmem
      exact (hinv.pool_fresh oldFrame hmem).2 sid va (by rw [hp]; rfl)
    refine {
      active_live := hinv.active_live
      active_unique := hinv.active_unique
      dead_spaces_empty := by
        intro s a hd; dsimp only
        by_cases h : s = sid ∧ a = va
        · simp [h]
        · simp only [h, ↓reduceIte]; exact hinv.dead_spaces_empty s a hd
      mapped_addrs_valid := by
        intro s a hne; dsimp only at hne
        by_cases h : s = sid ∧ a = va
        · simp [h] at hne
        · simp only [h, ↓reduceIte] at hne; exact hinv.mapped_addrs_valid s a hne
      exclusive_unique := by
        intro s a acc' nx' f hm; dsimp only at hm
        by_cases h : s = sid ∧ a = va
        · simp [h] at hm
        · simp only [h, ↓reduceIte] at hm
          have hex' := hinv.exclusive_unique s a acc' nx' f hm
          have hne : f ≠ oldFrame := by
            intro heq; subst heq
            exact h (hex.2.2 s a (by rw [hm]; rfl))
          refine ⟨hex'.1, by simp [hne, hex'.2.1], ?_⟩
          intro s' a' hu; dsimp only at hu
          by_cases h' : s' = sid ∧ a' = va
          · simp [h', pteUsesFrame] at hu
          · simp only [h', ↓reduceIte] at hu; exact hex'.2.2 s' a' hu
      cow_valid := by
        intro s a acc' nx' f hm; dsimp only at hm
        by_cases h : s = sid ∧ a = va
        · simp [h] at hm
        · simp only [h, ↓reduceIte] at hm
          have hc := hinv.cow_valid s a acc' nx' f hm
          have hne : f ≠ oldFrame := by
            intro heq; subst heq
            exact h (hex.2.2 s a (by rw [hm]; rfl))
          exact ⟨hc.1, by simp [hne, hc.2]⟩
      borrowed_valid := by
        intro s a acc' nx' f hm; dsimp only at hm
        by_cases h : s = sid ∧ a = va
        · simp [h] at hm
        · simp only [h, ↓reduceIte] at hm; exact hinv.borrowed_valid s a acc' nx' f hm
      pool_nodup := List.nodup_cons.mpr ⟨hnotin, hinv.pool_nodup⟩
      pool_fresh := by
        intro f hf
        simp only [List.mem_cons] at hf
        rcases hf with rfl | hmem
        · refine ⟨hex.1, ?_⟩
          intro s a hu; dsimp only at hu
          by_cases h : s = sid ∧ a = va
          · simp [h, pteUsesFrame] at hu
          · simp only [h, ↓reduceIte] at hu
            exact h (hex.2.2 s a hu)
        · have hfr := hinv.pool_fresh f hmem
          refine ⟨hfr.1, ?_⟩
          intro s a hu; dsimp only at hu
          by_cases h : s = sid ∧ a = va
          · simp [h, pteUsesFrame] at hu
          · simp only [h, ↓reduceIte] at hu
            exact hfr.2 s a hu
      mappedVas_complete := by
        intro s a hne; dsimp only at hne
        by_cases h : s = sid ∧ a = va
        · simp [h] at hne
        · simp only [h, ↓reduceIte] at hne; exact hinv.mappedVas_complete s a hne
      refCount_exact := by
        intro f hun
        by_cases hfeq : f = oldFrame
        · subst hfeq
          refine ⟨[], List.nodup_nil, by simp, fun s a => ?_⟩
          simp only [List.not_mem_nil, false_iff]
          by_cases h : s = sid ∧ a = va
          · simp [h, pteUsesFrame]
          · simp only [h, ↓reduceIte]; intro hu; exact h (hex.2.2 s a hu)
        · rcases hinv.refCount_exact f hun with ⟨holders, hndH, hlenH, hmemH⟩
          refine ⟨holders, hndH, by simp [hfeq, hlenH], fun s a => ?_⟩
          rw [hmemH s a]
          by_cases h : s = sid ∧ a = va
          · rcases h with ⟨rfl, rfl⟩
            simp [hp, pteUsesFrame, Ne.symm hfeq]
          · simp [h]
      space_frame_unique := by
        intro s a₁ a₂ f hun h1 h2; dsimp only at h1 h2
        by_cases ha1 : s = sid ∧ a₁ = va
        · simp [ha1, pteUsesFrame] at h1
        · by_cases ha2 : s = sid ∧ a₂ = va
          · simp [ha2, pteUsesFrame] at h2
          · simp only [ha1, ↓reduceIte] at h1; simp only [ha2, ↓reduceIte] at h2
            exact hinv.space_frame_unique s a₁ a₂ f hun h1 h2
    }
  | cowShared acc nx oldFrame =>
    have hcow := hinv.cow_valid sid va acc nx oldFrame hp
    have hnotin : oldFrame ∉ c.privPool := by
      intro hmem
      exact (hinv.pool_fresh oldFrame hmem).2 sid va (by rw [hp]; rfl)
    rcases hinv.refCount_exact oldFrame hcow.1 with ⟨holders, hndH, hlenH, hmemH⟩
    have hinH : (sid, va) ∈ holders := (hmemH sid va).mpr (by rw [hp]; rfl)
    let holders' := holders.erase (sid, va)
    have hndH' : holders'.Nodup := hndH.erase _
    have hlenH' : holders'.length = c.refCount oldFrame - 1 := by
      simp [holders', List.length_erase_of_mem hinH, hlenH]
    have hmemH' : ∀ s a, (s, a) ∈ holders' ↔ ¬ (s = sid ∧ a = va) ∧ pteUsesFrame oldFrame (c.pt s a) := by
      intro s a
      simp only [holders', hndH.mem_erase_iff, hmemH, ne_eq, Prod.mk.injEq]
    dsimp only
    split
    · next hrc1 =>
      have hnilH' : holders' = [] := List.eq_nil_of_length_eq_zero (by omega)
      have hlast : ∀ s a, (s = sid ∧ a = va) ∨ ¬ pteUsesFrame oldFrame (c.pt s a) := by
        intro s a
        by_cases h : s = sid ∧ a = va
        · exact Or.inl h
        · right; intro hu
          have := (hmemH' s a).mpr ⟨h, hu⟩
          rw [hnilH'] at this; cases this
      refine {
        active_live := hinv.active_live
        active_unique := hinv.active_unique
        dead_spaces_empty := by
          intro s a hd; dsimp only
          by_cases h : s = sid ∧ a = va
          · simp [h]
          · simp only [h, ↓reduceIte]; exact hinv.dead_spaces_empty s a hd
        mapped_addrs_valid := by
          intro s a hne; dsimp only at hne
          by_cases h : s = sid ∧ a = va
          · simp [h] at hne
          · simp only [h, ↓reduceIte] at hne; exact hinv.mapped_addrs_valid s a hne
        exclusive_unique := by
          intro s a acc' nx' f hm; dsimp only at hm
          by_cases h : s = sid ∧ a = va
          · simp [h] at hm
          · simp only [h, ↓reduceIte] at hm
            have hex' := hinv.exclusive_unique s a acc' nx' f hm
            have hne : f ≠ oldFrame := by
              intro heq; subst heq
              rcases hlast s a with h1 | h1
              · exact h h1
              · exact h1 (by rw [hm]; rfl)
            refine ⟨hex'.1, by simp [hne, hex'.2.1], ?_⟩
            intro s' a' hu; dsimp only at hu
            by_cases h' : s' = sid ∧ a' = va
            · simp [h', pteUsesFrame] at hu
            · simp only [h', ↓reduceIte] at hu; exact hex'.2.2 s' a' hu
        cow_valid := by
          intro s a acc' nx' f hm; dsimp only at hm
          by_cases h : s = sid ∧ a = va
          · simp [h] at hm
          · simp only [h, ↓reduceIte] at hm
            have hc := hinv.cow_valid s a acc' nx' f hm
            have hne : f ≠ oldFrame := by
              intro heq; subst heq
              rcases hlast s a with h1 | h1
              · exact h h1
              · exact h1 (by rw [hm]; rfl)
            exact ⟨hc.1, by simp [hne, hc.2]⟩
        borrowed_valid := by
          intro s a acc' nx' f hm; dsimp only at hm
          by_cases h : s = sid ∧ a = va
          · simp [h] at hm
          · simp only [h, ↓reduceIte] at hm; exact hinv.borrowed_valid s a acc' nx' f hm
        pool_nodup := List.nodup_cons.mpr ⟨hnotin, hinv.pool_nodup⟩
        pool_fresh := by
          intro f hf
          simp only [List.mem_cons] at hf
          rcases hf with rfl | hmem
          · refine ⟨hcow.1, ?_⟩
            intro s a hu; dsimp only at hu
            by_cases h : s = sid ∧ a = va
            · simp [h, pteUsesFrame] at hu
            · simp only [h, ↓reduceIte] at hu
              rcases hlast s a with h1 | h1
              · exact h h1
              · exact h1 hu
          · have hfr := hinv.pool_fresh f hmem
            refine ⟨hfr.1, ?_⟩
            intro s a hu; dsimp only at hu
            by_cases h : s = sid ∧ a = va
            · simp [h, pteUsesFrame] at hu
            · simp only [h, ↓reduceIte] at hu
              exact hfr.2 s a hu
        mappedVas_complete := by
          intro s a hne; dsimp only at hne
          by_cases h : s = sid ∧ a = va
          · simp [h] at hne
          · simp only [h, ↓reduceIte] at hne; exact hinv.mappedVas_complete s a hne
        refCount_exact := by
          intro f hun
          by_cases hfeq : f = oldFrame
          · subst hfeq
            refine ⟨[], List.nodup_nil, by simp, fun s a => ?_⟩
            simp only [List.not_mem_nil, false_iff]
            by_cases h : s = sid ∧ a = va
            · simp [h, pteUsesFrame]
            · simp only [h, ↓reduceIte]
              rcases hlast s a with h1 | h1
              · exact absurd h1 h
              · exact h1
          · rcases hinv.refCount_exact f hun with ⟨hs, hndHs, hlenHs, hmemHs⟩
            refine ⟨hs, hndHs, by simp [hfeq, hlenHs], fun s a => ?_⟩
            rw [hmemHs s a]
            by_cases h : s = sid ∧ a = va
            · rcases h with ⟨rfl, rfl⟩
              simp [hp, pteUsesFrame, Ne.symm hfeq]
            · simp [h]
        space_frame_unique := by
          intro s a₁ a₂ f hun h1 h2; dsimp only at h1 h2
          by_cases ha1 : s = sid ∧ a₁ = va
          · simp [ha1, pteUsesFrame] at h1
          · by_cases ha2 : s = sid ∧ a₂ = va
            · simp [ha2, pteUsesFrame] at h2
            · simp only [ha1, ↓reduceIte] at h1; simp only [ha2, ↓reduceIte] at h2
              exact hinv.space_frame_unique s a₁ a₂ f hun h1 h2
      }
    · next hrc2 =>
      refine {
        active_live := hinv.active_live
        active_unique := hinv.active_unique
        dead_spaces_empty := by
          intro s a hd; dsimp only
          by_cases h : s = sid ∧ a = va
          · simp [h]
          · simp only [h, ↓reduceIte]; exact hinv.dead_spaces_empty s a hd
        mapped_addrs_valid := by
          intro s a hne; dsimp only at hne
          by_cases h : s = sid ∧ a = va
          · simp [h] at hne
          · simp only [h, ↓reduceIte] at hne; exact hinv.mapped_addrs_valid s a hne
        exclusive_unique := by
          intro s a acc' nx' f hm; dsimp only at hm
          by_cases h : s = sid ∧ a = va
          · simp [h] at hm
          · simp only [h, ↓reduceIte] at hm
            have hex' := hinv.exclusive_unique s a acc' nx' f hm
            have hne : f ≠ oldFrame := by
              intro heq; subst heq
              have ⟨h1, h2⟩ := hex'.2.2 sid va (by rw [hp]; rfl)
              exact h ⟨h1.symm, h2.symm⟩
            refine ⟨hex'.1, by simp [hne, hex'.2.1], ?_⟩
            intro s' a' hu; dsimp only at hu
            by_cases h' : s' = sid ∧ a' = va
            · simp [h', pteUsesFrame] at hu
            · simp only [h', ↓reduceIte] at hu; exact hex'.2.2 s' a' hu
        cow_valid := by
          intro s a acc' nx' f hm; dsimp only at hm
          by_cases h : s = sid ∧ a = va
          · simp [h] at hm
          · simp only [h, ↓reduceIte] at hm
            have hc := hinv.cow_valid s a acc' nx' f hm
            by_cases hfeq : f = oldFrame
            · subst hfeq; exact ⟨hc.1, by simp; omega⟩
            · exact ⟨hc.1, by simp [hfeq, hc.2]⟩
        borrowed_valid := by
          intro s a acc' nx' f hm; dsimp only at hm
          by_cases h : s = sid ∧ a = va
          · simp [h] at hm
          · simp only [h, ↓reduceIte] at hm; exact hinv.borrowed_valid s a acc' nx' f hm
        pool_nodup := hinv.pool_nodup
        pool_fresh := by
          intro f hf
          have hfr := hinv.pool_fresh f hf
          refine ⟨hfr.1, ?_⟩
          intro s a hu; dsimp only at hu
          by_cases h : s = sid ∧ a = va
          · simp [h, pteUsesFrame] at hu
          · simp only [h, ↓reduceIte] at hu
            exact hfr.2 s a hu
        mappedVas_complete := by
          intro s a hne; dsimp only at hne
          by_cases h : s = sid ∧ a = va
          · simp [h] at hne
          · simp only [h, ↓reduceIte] at hne; exact hinv.mappedVas_complete s a hne
        refCount_exact := by
          intro f hun
          by_cases hfeq : f = oldFrame
          · subst hfeq
            refine ⟨holders', hndH', by simp [hlenH'], fun s a => ?_⟩
            rw [hmemH' s a]
            by_cases h : s = sid ∧ a = va
            · simp [h, pteUsesFrame]
            · simp [h]
          · rcases hinv.refCount_exact f hun with ⟨hs, hndHs, hlenHs, hmemHs⟩
            refine ⟨hs, hndHs, by simp [hfeq, hlenHs], fun s a => ?_⟩
            rw [hmemHs s a]
            by_cases h : s = sid ∧ a = va
            · rcases h with ⟨rfl, rfl⟩
              simp [hp, pteUsesFrame, Ne.symm hfeq]
            · simp [h]
        space_frame_unique := by
          intro s a₁ a₂ f hun h1 h2; dsimp only at h1 h2
          by_cases ha1 : s = sid ∧ a₁ = va
          · simp [ha1, pteUsesFrame] at h1
          · by_cases ha2 : s = sid ∧ a₂ = va
            · simp [ha2, pteUsesFrame] at h2
            · simp only [ha1, ↓reduceIte] at h1; simp only [ha2, ↓reduceIte] at h2
              exact hinv.space_frame_unique s a₁ a₂ f hun h1 h2
      }

theorem releasePrivateAt_alpha_other {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64)
    {s : SpaceId} {a : BitVec 64} (hne : ¬ (s = sid ∧ a = va)) :
    (metalAlpha (releasePrivateAt c sid va)).spaces s a = (metalAlpha c).spaces s a := by
  unfold releasePrivateAt
  cases hp : c.pt sid va with
  | cowShared _ _ _ => dsimp only; split <;> simp [metalAlpha, hne]
  | _ => simp [metalAlpha, hne]

/-- After `releasePrivateAt c sid va`, no unallocated (private/COW) frame is referenced
    at `(sid, va)` (either the PTE was cleared to `.absent`, or it was non-private/borrowed). -/
theorem releasePrivateAt_pt_not_unalloc {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (sid : SpaceId) (va : BitVec 64) {f : BitVec 64} (hun : c.ledger f = .unallocated) :
    ¬ pteUsesFrame f ((releasePrivateAt c sid va).pt sid va) := by
  unfold releasePrivateAt
  cases hp : c.pt sid va with
  | absent | intercepted | reserved _ _ => simp [hp, pteUsesFrame]
  | ownedExclusive _ _ _ => simp [pteUsesFrame]
  | cowShared _ _ _ => dsimp only; split <;> simp [pteUsesFrame]
  | borrowed acc nx f' =>
    have hsr := hinv.borrowed_valid sid va acc nx f' hp
    simp only [hp, pteUsesFrame]
    intro h; subst h; rw [hun] at hsr; cases hsr

/-- Clear `(sid, va)` to `.absent`, releasing any `ownedExclusive` or `cowShared`
    private frame back to `privPool` (when its final reference disappears). -/
def clearPteAt {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64) :
    MetalMachineState SpaceId Regs Fx Data :=
  let c0 := releasePrivateAt c sid va
  { c0 with pt := fun s a => if s = sid ∧ a = va then .absent else c0.pt s a }

theorem clearPteAt_preserves_inv {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (sid : SpaceId) (va : BitVec 64) :
    MetalInv (clearPteAt c sid va) := by
  have hinv0 := releasePrivateAt_preserves_inv hinv sid va
  unfold clearPteAt; dsimp only
  set c0 := releasePrivateAt c sid va
  exact {
    active_live := hinv0.active_live
    active_unique := hinv0.active_unique
    dead_spaces_empty := by
      intro s a hd; dsimp only
      by_cases h : s = sid ∧ a = va
      · simp [h]
      · simp only [h, ↓reduceIte]; exact hinv0.dead_spaces_empty s a hd
    mapped_addrs_valid := by
      intro s a hne; dsimp only at hne
      by_cases h : s = sid ∧ a = va
      · simp [h] at hne
      · simp only [h, ↓reduceIte] at hne; exact hinv0.mapped_addrs_valid s a hne
    exclusive_unique := by
      intro s a acc' nx' f hm; dsimp only at hm
      by_cases h : s = sid ∧ a = va
      · simp [h] at hm
      · simp only [h, ↓reduceIte] at hm
        have hex := hinv0.exclusive_unique s a acc' nx' f hm
        refine ⟨hex.1, hex.2.1, ?_⟩
        intro s' a' hu; dsimp only at hu
        by_cases h' : s' = sid ∧ a' = va
        · simp [h', pteUsesFrame] at hu
        · simp only [h', ↓reduceIte] at hu; exact hex.2.2 s' a' hu
    cow_valid := by
      intro s a acc' nx' f hm; dsimp only at hm
      by_cases h : s = sid ∧ a = va
      · simp [h] at hm
      · simp only [h, ↓reduceIte] at hm; exact hinv0.cow_valid s a acc' nx' f hm
    borrowed_valid := by
      intro s a acc' nx' f hm; dsimp only at hm
      by_cases h : s = sid ∧ a = va
      · simp [h] at hm
      · simp only [h, ↓reduceIte] at hm; exact hinv0.borrowed_valid s a acc' nx' f hm
    pool_nodup := hinv0.pool_nodup
    pool_fresh := by
      intro f hf; have hfr := hinv0.pool_fresh f hf
      refine ⟨hfr.1, ?_⟩
      intro s a hu; dsimp only at hu
      by_cases h : s = sid ∧ a = va
      · simp [h, pteUsesFrame] at hu
      · simp only [h, ↓reduceIte] at hu; exact hfr.2 s a hu
    mappedVas_complete := by
      intro s a hne; dsimp only at hne
      by_cases h : s = sid ∧ a = va
      · simp [h] at hne
      · simp only [h, ↓reduceIte] at hne; exact hinv0.mappedVas_complete s a hne
    refCount_exact := by
      intro f hun
      rcases hinv0.refCount_exact f hun with ⟨holders, hndH, hlenH, hmemH⟩
      refine ⟨holders, hndH, hlenH, fun s a => ?_⟩
      rw [hmemH s a]
      by_cases h : s = sid ∧ a = va
      · rcases h with ⟨rfl, rfl⟩
        have hnot : ¬ pteUsesFrame f (c0.pt s a) :=
          releasePrivateAt_pt_not_unalloc hinv s a (by rwa [← releasePrivateAt_ledger c s a])
        simp only [and_self, ↓reduceIte]
        exact ⟨fun hu => absurd hu hnot, fun hu => by simp [pteUsesFrame] at hu⟩
      · simp [h]
    space_frame_unique := by
      intro s a₁ a₂ f hun h1 h2; dsimp only at h1 h2
      by_cases ha1 : s = sid ∧ a₁ = va
      · simp [ha1, pteUsesFrame] at h1
      · by_cases ha2 : s = sid ∧ a₂ = va
        · simp [ha2, pteUsesFrame] at h2
        · simp only [ha1, ↓reduceIte] at h1; simp only [ha2, ↓reduceIte] at h2
          exact hinv0.space_frame_unique s a₁ a₂ f hun h1 h2
  }

/-- Fold `clearPteAt` over a finite list of virtual addresses in space `sid`. -/
def releaseVaList {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) :
    List (BitVec 64) → MetalMachineState SpaceId Regs Fx Data
  | []         => c
  | va :: rest => releaseVaList (clearPteAt c sid va) sid rest

theorem releaseVaList_preserves_inv {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (vas : List (BitVec 64))
    (hinv : MetalInv c) :
    MetalInv (releaseVaList c sid vas) := by
  induction vas generalizing c with
  | nil => exact hinv
  | cons va rest ih => exact ih (clearPteAt c sid va) (clearPteAt_preserves_inv hinv sid va)

theorem releaseVaList_fields {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (vas : List (BitVec 64)) :
    (releaseVaList c sid vas).active = c.active ∧
    (releaseVaList c sid vas).lifecycle = c.lifecycle ∧
    (releaseVaList c sid vas).ram = c.ram ∧
    (releaseVaList c sid vas).ledger = c.ledger ∧
    (releaseVaList c sid vas).zeroData = c.zeroData ∧
    (releaseVaList c sid vas).regs = c.regs ∧
    (releaseVaList c sid vas).fx = c.fx := by
  induction vas generalizing c with
  | nil => exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  | cons va rest ih =>
    have h1 : (clearPteAt c sid va).active = c.active := releasePrivateAt_active c sid va
    have h2 : (clearPteAt c sid va).lifecycle = c.lifecycle := releasePrivateAt_lifecycle c sid va
    have h3 : (clearPteAt c sid va).ram = c.ram := releasePrivateAt_ram c sid va
    have h4 : (clearPteAt c sid va).ledger = c.ledger := releasePrivateAt_ledger c sid va
    have h5 : (clearPteAt c sid va).zeroData = c.zeroData := releasePrivateAt_zeroData c sid va
    have h6 : (clearPteAt c sid va).regs = c.regs := releasePrivateAt_regs c sid va
    have h7 : (clearPteAt c sid va).fx = c.fx := releasePrivateAt_fx c sid va
    rcases ih (clearPteAt c sid va) with ⟨a, b, r, l, z, rg, fx⟩
    exact ⟨a.trans h1, b.trans h2, r.trans h3, l.trans h4, z.trans h5, rg.trans h6, fx.trans h7⟩

theorem releaseVaList_pt {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (vas : List (BitVec 64))
    (s : SpaceId) (a : BitVec 64) :
    (releaseVaList c sid vas).pt s a =
      if s = sid ∧ a ∈ vas then .absent else c.pt s a := by
  induction vas generalizing c with
  | nil => simp [releaseVaList]
  | cons va rest ih =>
    simp only [releaseVaList, ih]
    by_cases hsr : s = sid ∧ a ∈ rest
    · rcases hsr with ⟨rfl, hmem⟩
      simp [hmem]
    · simp only [hsr, ↓reduceIte]
      by_cases hsa : s = sid ∧ a = va
      · rcases hsa with ⟨rfl, rfl⟩
        simp [clearPteAt]
      · have hnot : ¬ (s = sid ∧ a ∈ va :: rest) := by
          intro ⟨hs, hmem⟩
          simp only [List.mem_cons] at hmem
          rcases hmem with rfl | hmem
          · exact hsa ⟨hs, rfl⟩
          · exact hsr ⟨hs, hmem⟩
        simp only [hnot, ↓reduceIte, clearPteAt, hsa]
        unfold releasePrivateAt
        cases c.pt sid va with
        | ownedExclusive _ _ _ => simp [hsa]
        | cowShared _ _ _ => dsimp only; split <;> simp [hsa]
        | _ => rfl

/-- **Whole-Space Teardown (`releaseSpace`)**:
    Clears EVERY mapped page in space `sid` by folding `clearPteAt` over `c.mappedVas sid`,
    decrementing COW refcounts and returning every freed private/COW frame to `c.privPool`,
    then resets `mappedVas sid := []`. -/
def releaseSpace {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) :
    MetalMachineState SpaceId Regs Fx Data :=
  let c1 := releaseVaList c sid (c.mappedVas sid)
  { c1 with mappedVas := fun s => if s = sid then [] else c1.mappedVas s }

theorem releaseSpace_pt {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (sid s : SpaceId) (a : BitVec 64) :
    (releaseSpace c sid).pt s a = if s = sid then .absent else c.pt s a := by
  simp only [releaseSpace, releaseVaList_pt]
  by_cases hs : s = sid
  · subst hs
    simp only [true_and, ↓reduceIte]
    by_cases hm : a ∈ c.mappedVas s
    · simp [hm]
    · simp only [hm, ↓reduceIte]
      cases hp : c.pt s a with
      | absent => rfl
      | _ => exact absurd (hinv.mappedVas_complete s a (by rw [hp]; intro h; cases h)) hm
  · simp [hs]

theorem releaseSpace_preserves_inv {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c) (sid : SpaceId) :
    MetalInv (releaseSpace c sid) := by
  have hinv1 := releaseVaList_preserves_inv c sid (c.mappedVas sid) hinv
  refine {
    active_live := hinv1.active_live
    active_unique := hinv1.active_unique
    dead_spaces_empty := hinv1.dead_spaces_empty
    mapped_addrs_valid := hinv1.mapped_addrs_valid
    exclusive_unique := hinv1.exclusive_unique
    cow_valid := hinv1.cow_valid
    borrowed_valid := hinv1.borrowed_valid
    pool_nodup := hinv1.pool_nodup
    pool_fresh := hinv1.pool_fresh
    mappedVas_complete := by
      intro s a hne
      by_cases hs : s = sid
      · subst hs
        have habs : (releaseSpace c s).pt s a = .absent := by
          rw [releaseSpace_pt hinv s s a]; simp
        exact absurd habs hne
      · simp only [releaseSpace, hs, ↓reduceIte]
        exact hinv1.mappedVas_complete s a hne
    refCount_exact := hinv1.refCount_exact
    space_frame_unique := hinv1.space_frame_unique
  }

theorem releaseSpace_fields {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) :
    (releaseSpace c sid).active = c.active ∧
    (releaseSpace c sid).lifecycle = c.lifecycle ∧
    (releaseSpace c sid).ram = c.ram ∧
    (releaseSpace c sid).ledger = c.ledger ∧
    (releaseSpace c sid).zeroData = c.zeroData ∧
    (releaseSpace c sid).regs = c.regs ∧
    (releaseSpace c sid).fx = c.fx :=
  releaseVaList_fields c sid (c.mappedVas sid)

/-- Pop one frame from `privPool` (after first returning any existing `ownedExclusive`
    frame at `(sid, va)` to `privPool`) to install a fresh `ownedExclusive` private
    page at `(sid, va)` with contents `val`. Overwriting an existing `ownedExclusive`
    page reuses its frame at zero net pool cost. No-op if the pool is empty. -/
def allocPrivateAt {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data)
    (sid : SpaceId) (va : BitVec 64) (acc : Access) (nx : Bool) (val : Data) :
    MetalMachineState SpaceId Regs Fx Data :=
  let c0 := releasePrivateAt c sid va
  match c0.privPool with
  | nf :: rest =>
    { c0 with
      pt        := fun s a => if s = sid ∧ a = va then .ownedExclusive acc nx nf else c0.pt s a
      ram       := fun f => if f = nf then val else c0.ram f
      refCount  := fun f => if f = nf then 1 else c0.refCount f
      privPool  := rest
      mappedVas := fun s => if s = sid then va :: c0.mappedVas sid else c0.mappedVas s }
  | [] => c0

theorem allocPrivateAt_active {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data)
    (sid : SpaceId) (va : BitVec 64) (acc : Access) (nx : Bool) (val : Data) :
    (allocPrivateAt c sid va acc nx val).active = c.active := by
  unfold allocPrivateAt; dsimp only
  cases (releasePrivateAt c sid va).privPool <;> simp [releasePrivateAt_active]

theorem allocPrivateAt_ledger {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data)
    (sid : SpaceId) (va : BitVec 64) (acc : Access) (nx : Bool) (val : Data) :
    (allocPrivateAt c sid va acc nx val).ledger = c.ledger := by
  unfold allocPrivateAt; dsimp only
  cases (releasePrivateAt c sid va).privPool <;> simp [releasePrivateAt_ledger]

theorem allocPrivateAt_pool_ge {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data)
    (sid : SpaceId) (va : BitVec 64) (acc : Access) (nx : Bool) (val : Data) :
    c.privPool.length - 1 ≤ (allocPrivateAt c sid va acc nx val).privPool.length := by
  have hge := releasePrivateAt_pool_ge c sid va
  unfold allocPrivateAt; dsimp only
  cases h : (releasePrivateAt c sid va).privPool with
  | nil => rw [h] at hge; simp only [List.length_nil] at hge; simp [h]; omega
  | cons nf rest => rw [h] at hge; simp at hge ⊢; omega

/-- Overwriting an already-`ownedExclusive` page with `allocPrivateAt` consumes 0
    pool frames (reusing its old frame even when `c.privPool = []`). -/
theorem allocPrivateAt_overwrite_exclusive_pool {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data)
    {sid : SpaceId} {va : BitVec 64} {acc0 acc : Access} {nx0 nx : Bool} {oldFrame : BitVec 64}
    (hp : c.pt sid va = .ownedExclusive acc0 nx0 oldFrame) (val : Data) :
    (allocPrivateAt c sid va acc nx val).privPool = c.privPool := by
  simp [allocPrivateAt, releasePrivateAt, hp]

theorem allocPrivateAt_preserves_inv {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {sid : SpaceId} {va : BitVec 64}
    (hlive : c.lifecycle sid ≠ .uncreated ∧ c.lifecycle sid ≠ .destroyed)
    (hva : validUserPage va) (acc : Access) (nx : Bool) (val : Data) :
    MetalInv (allocPrivateAt c sid va acc nx val) := by
  have hinv0 : MetalInv (releasePrivateAt c sid va) := releasePrivateAt_preserves_inv hinv sid va
  have hlive0 : (releasePrivateAt c sid va).lifecycle sid ≠ .uncreated ∧
                (releasePrivateAt c sid va).lifecycle sid ≠ .destroyed := by
    rw [releasePrivateAt_lifecycle]; exact hlive
  unfold allocPrivateAt; dsimp only
  set c0 := releasePrivateAt c sid va
  cases hpool : c0.privPool with
  | nil => exact hinv0
  | cons nf rest =>
    have hnd := hinv0.pool_nodup
    rw [hpool, List.nodup_cons] at hnd
    have hfr := hinv0.pool_fresh nf (by rw [hpool]; simp)
    refine {
      active_live := hinv0.active_live
      active_unique := hinv0.active_unique
      dead_spaces_empty := by
        intro s a hd
        dsimp only
        by_cases h : s = sid ∧ a = va
        · rcases h with ⟨rfl, _⟩
          rcases hd with h1 | h1
          · exact absurd h1 hlive0.1
          · exact absurd h1 hlive0.2
        · simp only [h, ↓reduceIte]; exact hinv0.dead_spaces_empty s a hd
      mapped_addrs_valid := by
        intro s a hne
        dsimp only at hne
        by_cases h : s = sid ∧ a = va
        · rcases h with ⟨_, rfl⟩; exact hva
        · simp only [h, ↓reduceIte] at hne; exact hinv0.mapped_addrs_valid s a hne
      exclusive_unique := by
        intro s a acc' nx' f hm
        dsimp only at hm
        by_cases h : s = sid ∧ a = va
        · rcases h with ⟨rfl, rfl⟩
          simp only [and_self, ↓reduceIte] at hm
          injection hm with _ _ hf; subst hf
          refine ⟨hfr.1, by simp, ?_⟩
          intro s' a' hu
          dsimp only at hu
          by_cases h' : s' = s ∧ a' = a
          · exact h'
          · simp only [h', ↓reduceIte] at hu; exact absurd hu (hfr.2 s' a')
        · simp only [h, ↓reduceIte] at hm
          have hex := hinv0.exclusive_unique s a acc' nx' f hm
          have hne : f ≠ nf := by
            intro heq; subst heq; exact hfr.2 s a (by rw [hm]; rfl)
          refine ⟨hex.1, by simp [hex.2.1], ?_⟩
          intro s' a' hu
          dsimp only at hu
          by_cases h' : s' = sid ∧ a' = va
          · simp only [h', pteUsesFrame] at hu; exact absurd hu.symm hne
          · simp only [h', ↓reduceIte] at hu; exact hex.2.2 s' a' hu
      cow_valid := by
        intro s a acc' nx' f hm
        dsimp only at hm
        by_cases h : s = sid ∧ a = va
        · simp only [h] at hm; cases hm
        · simp only [h, ↓reduceIte] at hm
          have hc := hinv0.cow_valid s a acc' nx' f hm
          have hne : f ≠ nf := by
            intro heq; subst heq; exact hfr.2 s a (by rw [hm]; rfl)
          exact ⟨hc.1, by simp [hne, hc.2]⟩
      borrowed_valid := by
        intro s a acc' nx' f hm
        dsimp only at hm
        by_cases h : s = sid ∧ a = va
        · simp only [h] at hm; cases hm
        · simp only [h, ↓reduceIte] at hm; exact hinv0.borrowed_valid s a acc' nx' f hm
      pool_nodup := hnd.2
      pool_fresh := by
        intro f hf
        have hff := hinv0.pool_fresh f (by rw [hpool]; simp [hf])
        have hne : f ≠ nf := by intro heq; subst heq; exact hnd.1 hf
        refine ⟨hff.1, ?_⟩
        intro s a hu
        dsimp only at hu
        by_cases h : s = sid ∧ a = va
        · simp only [h, pteUsesFrame] at hu; exact absurd hu.symm hne
        · simp only [h, ↓reduceIte] at hu; exact hff.2 s a hu
      mappedVas_complete := by
        intro s a hne; dsimp only at hne ⊢
        by_cases h : s = sid ∧ a = va
        · rcases h with ⟨rfl, rfl⟩; simp
        · simp only [h, ↓reduceIte] at hne
          by_cases hs : s = sid
          · subst hs; simp [hinv0.mappedVas_complete s a hne]
          · simp only [hs, ↓reduceIte]; exact hinv0.mappedVas_complete s a hne
      refCount_exact := by
        intro f hun
        by_cases hfeq : f = nf
        · subst hfeq
          refine ⟨[(sid, va)], List.nodup_singleton _, by simp, fun s a => ?_⟩
          by_cases h : s = sid ∧ a = va
          · rcases h with ⟨rfl, rfl⟩; simp [pteUsesFrame]
          · simp only [List.mem_singleton, Prod.mk.injEq, h, ↓reduceIte, false_iff]
            exact hfr.2 s a
        · rcases hinv0.refCount_exact f hun with ⟨holders, hndH, hlenH, hmemH⟩
          refine ⟨holders, hndH, by simp [hfeq, hlenH], fun s a => ?_⟩
          rw [hmemH s a]
          by_cases h : s = sid ∧ a = va
          · rcases h with ⟨rfl, rfl⟩
            have hnot : ¬ pteUsesFrame f (c0.pt s a) :=
              releasePrivateAt_pt_not_unalloc hinv s a (by rwa [← releasePrivateAt_ledger c s a])
            simp only [and_self, ↓reduceIte]
            exact ⟨fun hu => absurd hu hnot, fun hu => by simp [pteUsesFrame, Ne.symm hfeq] at hu⟩
          · simp [h]
      space_frame_unique := by
        intro s a₁ a₂ f hun h1 h2; dsimp only at h1 h2
        by_cases ha1 : s = sid ∧ a₁ = va
        · rcases ha1 with ⟨rfl, rfl⟩
          simp only [and_self, ↓reduceIte, pteUsesFrame] at h1; subst h1
          by_cases ha2 : a₂ = a₁
          · exact ha2.symm
          · simp only [ha2, and_false, ↓reduceIte] at h2; exact absurd h2 (hfr.2 s a₂)
        · by_cases ha2 : s = sid ∧ a₂ = va
          · rcases ha2 with ⟨rfl, rfl⟩
            simp only [and_self, ↓reduceIte, pteUsesFrame] at h2; subst h2
            have ha1' : a₁ ≠ a₂ := fun h => ha1 ⟨rfl, h⟩
            simp only [ha1', and_false, ↓reduceIte] at h1; exact absurd h1 (hfr.2 s a₁)
          · simp only [ha1, ↓reduceIte] at h1; simp only [ha2, ↓reduceIte] at h2
            exact hinv0.space_frame_unique s a₁ a₂ f hun h1 h2
    }

theorem allocPrivateAt_alpha {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {sid : SpaceId} {va : BitVec 64}
    (hnonempty : 1 ≤ (releasePrivateAt c sid va).privPool.length)
    (acc : Access) (nx : Bool) (val : Data) :
    metalAlpha (allocPrivateAt c sid va acc nx val) =
      { metalAlpha c with
        spaces := fun s a =>
          if s = sid ∧ a = va then .privatePage acc nx val else (metalAlpha c).spaces s a } := by
  have hinv0 := releasePrivateAt_preserves_inv hinv sid va
  unfold allocPrivateAt; dsimp only
  set c0 := releasePrivateAt c sid va
  cases hpool : c0.privPool with
  | nil => rw [hpool] at hnonempty; simp at hnonempty
  | cons nf rest =>
    have hfr := hinv0.pool_fresh nf (by rw [hpool]; simp)
    have hact0 : c0.active = c.active := releasePrivateAt_active c sid va
    have hled0 : c0.ledger = c.ledger := releasePrivateAt_ledger c sid va
    have hram0 : c0.ram = c.ram := releasePrivateAt_ram c sid va
    have hlc0 : c0.lifecycle = c.lifecycle := releasePrivateAt_lifecycle c sid va
    have hzd0 : c0.zeroData = c.zeroData := releasePrivateAt_zeroData c sid va
    have hreg0 : c0.regs = c.regs := releasePrivateAt_regs c sid va
    have hfx0 : c0.fx = c.fx := releasePrivateAt_fx c sid va
    simp only [metalAlpha, hact0, hled0, hlc0, hzd0, hreg0, hfx0]
    congr 1
    · funext s a
      by_cases hsa : s = sid ∧ a = va
      · simp [hsa, abstractPte]
      · simp only [hsa, ↓reduceIte]
        have hother := releasePrivateAt_alpha_other c sid va hsa
        simp only [metalAlpha] at hother
        rw [← hother]
        cases hp : c0.pt s a with
        | absent | intercepted | reserved _ _ | borrowed _ _ _ => rfl
        | ownedExclusive a' nx' f' =>
          have hne : f' ≠ nf := by intro heq; subst heq; exact hfr.2 s a (by rw [hp]; rfl)
          simp [abstractPte, hne, c0]
        | cowShared a' nx' f' =>
          have hne : f' ≠ nf := by intro heq; subst heq; exact hfr.2 s a (by rw [hp]; rfl)
          simp [abstractPte, hne, c0]
    · funext f
      by_cases hshared : c.ledger f = .sharedResource
      · have hne : f ≠ nf := by
          intro heq; subst heq
          have h1 := hfr.1; rw [hled0, hshared] at h1; cases h1
        simp [hshared, hne, hram0]
      · simp [hshared]

-- ============================================================================
-- 6. Concrete Internal COW Split (`MachineStutterRefinement`)
-- ============================================================================

/-- Concrete COW split of `(sid, va)`: pops one fresh frame from `privPool`,
    copies `c.ram oldFrame` into it, and promotes `cowShared → ownedExclusive`.
    No-op if `(sid, va)` is not `cowShared` or `privPool` is empty. -/
def metalCowSplit {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (sid : SpaceId) (va : BitVec 64)
    (c : MetalMachineState SpaceId Regs Fx Data) :
    Option (MetalMachineState SpaceId Regs Fx Data) :=
  match c.pt sid va, c.privPool with
  | .cowShared acc nx oldFrame, _ :: _ =>
    some (allocPrivateAt c sid va acc nx (c.ram oldFrame))
  | _, _ => some c

/-- **Exact COW Split `MachineStutterRefinement`** (genuinely inhabited!). -/
def metalCowSplitStutter {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (sid : SpaceId) (va : BitVec 64) :
    MachineStutterRefinement (MetalMachineState SpaceId Regs Fx Data) SpaceId Regs Fx Data where
  α := metalAlpha
  Inv := MetalInv
  internalOp := metalCowSplit sid va
  stutters := by
    intro c hinv
    simp only [metalCowSplit]
    cases hp : c.pt sid va with
    | cowShared acc nx oldFrame =>
      cases hpool : c.privPool with
      | nil => exact ⟨c, rfl, hinv, rfl⟩
      | cons nf rest =>
        have hlive : c.lifecycle sid ≠ .uncreated ∧ c.lifecycle sid ≠ .destroyed := by
          constructor <;> intro hd
          · have := hinv.dead_spaces_empty sid va (Or.inl hd); rw [hp] at this; cases this
          · have := hinv.dead_spaces_empty sid va (Or.inr hd); rw [hp] at this; cases this
        have hva : validUserPage va := hinv.mapped_addrs_valid sid va (by rw [hp]; intro h; cases h)
        have hge := releasePrivateAt_pool_ge c sid va
        have hne : 1 ≤ (releasePrivateAt c sid va).privPool.length := by
          rw [hpool] at hge; simp at hge; omega
        refine ⟨allocPrivateAt c sid va acc nx (c.ram oldFrame), rfl,
          allocPrivateAt_preserves_inv hinv hlive hva acc nx (c.ram oldFrame), ?_⟩
        rw [allocPrivateAt_alpha hinv hne acc nx (c.ram oldFrame)]
        have hsp : (fun s a => if s = sid ∧ a = va then Mapping.privatePage acc nx (c.ram oldFrame) else (metalAlpha c).spaces s a) = (metalAlpha c).spaces := by
          funext s a
          by_cases hsa : s = sid ∧ a = va
          · rcases hsa with ⟨rfl, rfl⟩
            simp [metalAlpha, hp, abstractPte]
          · simp [hsa]
        rw [hsp]
    | absent | intercepted | reserved _ _ | ownedExclusive _ _ _ | borrowed _ _ _ =>
      exact ⟨c, rfl, hinv, rfl⟩

/-- **Fallible COW Split** (distinguishes genuine split from OOM):
    - Returns `some c'` with `(sid, va)` promoted to `ownedExclusive` when `c.privPool`
      is non-empty (or when `(sid, va)` is not `cowShared`, no-op).
    - Returns `none` (explicit OOM) when `(sid, va)` is `cowShared` and `c.privPool = []`. -/
def metalTryCowSplit {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (sid : SpaceId) (va : BitVec 64)
    (c : MetalMachineState SpaceId Regs Fx Data) :
    Option (MetalMachineState SpaceId Regs Fx Data) :=
  match c.pt sid va, c.privPool with
  | .cowShared acc nx oldFrame, _ :: _ =>
    some (allocPrivateAt c sid va acc nx (c.ram oldFrame))
  | .cowShared _ _ _, [] =>
    none
  | _, _ =>
    some c

/-- On an empty pool, `metalTryCowSplit` explicitly reports OOM (`none`) instead
    of silently returning an unsplit state. -/
theorem metalTryCowSplit_oom {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} {sid : SpaceId} {va : BitVec 64}
    {acc : Access} {nx : Bool} {oldFrame : BitVec 64}
    (hp : c.pt sid va = .cowShared acc nx oldFrame)
    (hempty : c.privPool = []) :
    metalTryCowSplit sid va c = none := by
  simp [metalTryCowSplit, hp, hempty]

/-- **COW Split Progress + Stuttering Refinement**:
    Whenever `(sid, va)` is `cowShared` and at least 1 frame is available in `privPool`,
    `metalTryCowSplit` succeeds (`some c'`) and establishes:
      1. `MetalInv c'` holds,
      2. `metalAlpha c' = metalAlpha c` (abstractly invisible stutter),
      3. **Progress**: `(sid, va)` is now genuinely `.ownedExclusive acc nx nf` with
         copied contents `c'.ram nf = c.ram oldFrame`,
      4. **Refcount & pool accounting**: if another reference to `oldFrame` exists,
         `nf` is popped (`c'.privPool.length + 1 = c.privPool.length`) and `oldFrame`'s
         `refCount` is decremented; if `(sid, va)` was the last reference, `oldFrame`
         is upgraded in-place at 0 net pool cost (`c'.privPool = c.privPool`). -/
theorem metalTryCowSplit_progress {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {sid : SpaceId} {va : BitVec 64} {acc : Access} {nx : Bool} {oldFrame : BitVec 64}
    (hp : c.pt sid va = .cowShared acc nx oldFrame)
    (havail : 1 ≤ c.privPool.length) :
    ∃ c' nf,
      metalTryCowSplit sid va c = some c' ∧
      MetalInv c' ∧
      metalAlpha c' = metalAlpha c ∧
      c'.pt sid va = .ownedExclusive acc nx nf ∧
      c'.ram nf = c.ram oldFrame ∧
      c.privPool.length - 1 ≤ c'.privPool.length ∧
      c'.privPool.length ≤ c.privPool.length := by
  cases hpool : c.privPool with
  | nil => rw [hpool] at havail; simp at havail
  | cons nf0 rest =>
    have hlive : c.lifecycle sid ≠ .uncreated ∧ c.lifecycle sid ≠ .destroyed := by
      constructor <;> intro hd
      · have := hinv.dead_spaces_empty sid va (Or.inl hd); rw [hp] at this; cases this
      · have := hinv.dead_spaces_empty sid va (Or.inr hd); rw [hp] at this; cases this
    have hva : validUserPage va := hinv.mapped_addrs_valid sid va (by rw [hp]; intro h; cases h)
    have hge := releasePrivateAt_pool_ge c sid va
    have hne : 1 ≤ (releasePrivateAt c sid va).privPool.length := by
      rw [hpool] at hge; simp at hge; omega
    have hα_eq : metalAlpha (allocPrivateAt c sid va acc nx (c.ram oldFrame)) = metalAlpha c := by
      rw [allocPrivateAt_alpha hinv hne acc nx (c.ram oldFrame)]
      have hsp : (fun s a => if s = sid ∧ a = va then Mapping.privatePage acc nx (c.ram oldFrame) else (metalAlpha c).spaces s a) = (metalAlpha c).spaces := by
        funext s a
        by_cases hsa : s = sid ∧ a = va
        · rcases hsa with ⟨rfl, rfl⟩
          simp [metalAlpha, hp, abstractPte]
        · simp [hsa]
      rw [hsp]
    have hinv' := allocPrivateAt_preserves_inv hinv hlive hva acc nx (c.ram oldFrame)
    by_cases hrc1 : c.refCount oldFrame ≤ 1
    · refine ⟨allocPrivateAt c sid va acc nx (c.ram oldFrame), oldFrame, ?_, hinv', hα_eq, ?_, ?_, ?_, ?_⟩
      · simp [metalTryCowSplit, hp, hpool]
      · simp [allocPrivateAt, releasePrivateAt, hp, hrc1]
      · simp [allocPrivateAt, releasePrivateAt, hp, hrc1]
      · simp [allocPrivateAt, releasePrivateAt, hp, hrc1, hpool]
      · simp [allocPrivateAt, releasePrivateAt, hp, hrc1, hpool]
    · refine ⟨allocPrivateAt c sid va acc nx (c.ram oldFrame), nf0, ?_, hinv', hα_eq, ?_, ?_, ?_, ?_⟩
      · simp [metalTryCowSplit, hp, hpool]
      · simp [allocPrivateAt, releasePrivateAt, hp, hrc1, hpool]
      · simp [allocPrivateAt, releasePrivateAt, hp, hrc1, hpool]
      · simp [allocPrivateAt, releasePrivateAt, hp, hrc1, hpool]
      · simp [allocPrivateAt, releasePrivateAt, hp, hrc1, hpool]

-- ============================================================================
-- 7. Concrete COW-Based `user_fork` Refines COW-Free Abstract `userFork`
--    + Exact Global Alloc → Fork → COW-Split / Unmap → Teardown Conservation
-- ============================================================================

def cowForkPte : MetalPte → MetalPte
  | .ownedExclusive acc nx f => .cowShared acc nx f
  | other                    => other

/-- Whether frame `f` is backed by a private or COW PTE in space `sid`. -/
def spaceHasPrivateOrCow {SpaceId Regs Fx Data : Type}
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId) (f : BitVec 64) : Prop :=
  ∃ va acc nx, c.pt sid va = .ownedExclusive acc nx f ∨ c.pt sid va = .cowShared acc nx f

/-- Internal fork step on an already-released `child` space:
    promotes every `ownedExclusive` PTE in `c.active` to `cowShared` in both `c.active`
    and `child`, and increments `refCount f` by 1 for every private/COW frame in `c.active`. -/
def metalUserForkCore {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (child : SpaceId) :
    MetalMachineState SpaceId Regs Fx Data :=
  open Classical in
  { c with
    pt := fun sid va =>
      if sid = child ∨ sid = c.active then cowForkPte (c.pt c.active va)
      else c.pt sid va
    refCount := fun f =>
      if spaceHasPrivateOrCow c c.active f then c.refCount f + 1 else c.refCount f
    mappedVas := fun sid =>
      if sid = child then c.mappedVas c.active else c.mappedVas sid }

/-- Concrete COW-based `user_fork`:
    1. First releases all existing mappings in `child` via `releaseSpace c child`
       (returning any frames solely owned by `child` back to `privPool` and decrementing
       shared COW refcounts — preventing frame leaks when overwriting a non-empty child!),
    2. Then promotes every `ownedExclusive` PTE in `c.active` to `cowShared` in both
       `c.active` and `child` and increments `refCount f` for every forked private/COW frame. -/
def metalUserFork {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (child : SpaceId) :
    MetalMachineState SpaceId Regs Fx Data :=
  metalUserForkCore (releaseSpace c child) child

theorem abstractPte_cowForkPte {Data : Type} (ram : BitVec 64 → Data) (p : MetalPte) :
    abstractPte ram (cowForkPte p) = abstractPte ram p := by
  cases p <;> rfl

theorem metalUserForkCore_preserves_inv {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (child : SpaceId)
    (hinv : MetalInv c) (hparked : c.lifecycle child = .parked)
    (hchild_empty : ∀ va, c.pt child va = .absent) :
    MetalInv (metalUserForkCore c child) where
  active_live := hinv.active_live
  active_unique := hinv.active_unique
  dead_spaces_empty := by
    intro sid va hd
    simp only [metalUserForkCore] at hd ⊢
    split
    · next hca =>
      rcases hca with rfl | rfl
      · rcases hd with h1 | h1 <;> (rw [hparked] at h1; cases h1)
      · rcases hd with h1 | h1 <;> (rw [hinv.active_live] at h1; cases h1)
    · exact hinv.dead_spaces_empty sid va hd
  mapped_addrs_valid := by
    intro sid va hne
    simp only [metalUserForkCore] at hne
    split at hne
    · apply hinv.mapped_addrs_valid c.active va
      intro habs; rw [habs] at hne; exact hne rfl
    · exact hinv.mapped_addrs_valid sid va hne
  exclusive_unique := by
    intro sid va acc nx f hm
    simp only [metalUserForkCore] at hm
    split at hm
    · cases hp : c.pt c.active va <;> rw [hp] at hm <;> simp [cowForkPte] at hm
    · next hnot =>
      have hex := hinv.exclusive_unique sid va acc nx f hm
      have hnotInAct : ¬ spaceHasPrivateOrCow c c.active f := by
        rintro ⟨va', a', nx', hp' | hp'⟩
        · have heq := hex.2.2 c.active va' (by rw [hp']; rfl)
          exact hnot (Or.inr heq.1.symm)
        · have heq := hex.2.2 c.active va' (by rw [hp']; rfl)
          exact hnot (Or.inr heq.1.symm)
      refine ⟨hex.1, by simp [metalUserForkCore, hnotInAct, hex.2.1], ?_⟩
      intro sid' va' hu
      simp only [metalUserForkCore] at hu
      split at hu
      · have huseAct : pteUsesFrame f (c.pt c.active va') := by
          cases hp : c.pt c.active va' <;> rw [hp] at hu <;> simp [cowForkPte, pteUsesFrame] at hu ⊢ <;> exact hu
        have heq := hex.2.2 c.active va' huseAct
        exact absurd (Or.inr heq.1.symm) hnot
      · exact hex.2.2 sid' va' hu
  cow_valid := by
    intro sid va acc nx f hm
    simp only [metalUserForkCore] at hm
    split at hm
    · cases hp : c.pt c.active va with
      | ownedExclusive a' nx' f' =>
        rw [hp] at hm; simp only [cowForkPte] at hm
        injection hm with _ _ hf; subst hf
        have hex := hinv.exclusive_unique c.active va a' nx' f' hp
        have hin : spaceHasPrivateOrCow c c.active f' := ⟨va, a', nx', Or.inl hp⟩
        exact ⟨hex.1, by simp [metalUserForkCore, hin]⟩
      | cowShared a' nx' f' =>
        rw [hp] at hm; simp only [cowForkPte] at hm
        injection hm with _ _ hf; subst hf
        have hc := hinv.cow_valid c.active va a' nx' f' hp
        have hin : spaceHasPrivateOrCow c c.active f' := ⟨va, a', nx', Or.inr hp⟩
        exact ⟨hc.1, by simp [metalUserForkCore, hin]⟩
      | absent | intercepted | reserved _ _ | borrowed _ _ _ =>
        rw [hp] at hm; simp [cowForkPte] at hm
    · have hc := hinv.cow_valid sid va acc nx f hm
      refine ⟨hc.1, ?_⟩
      simp only [metalUserForkCore]
      split
      · omega
      · exact hc.2
  borrowed_valid := by
    intro sid va acc nx f hm
    simp only [metalUserForkCore] at hm
    split at hm
    · cases hp : c.pt c.active va with
      | borrowed a' nx' f' =>
        rw [hp] at hm; simp only [cowForkPte] at hm
        injection hm with _ _ hf; subst hf
        exact hinv.borrowed_valid c.active va a' nx' f' hp
      | absent | intercepted | reserved _ _ | ownedExclusive _ _ _ | cowShared _ _ _ =>
        rw [hp] at hm; simp [cowForkPte] at hm
    · exact hinv.borrowed_valid sid va acc nx f hm
  pool_nodup := hinv.pool_nodup
  pool_fresh := by
    intro f hf
    have hfr := hinv.pool_fresh f hf
    refine ⟨hfr.1, ?_⟩
    intro sid va hu
    simp only [metalUserForkCore] at hu
    split at hu
    · apply hfr.2 c.active va
      cases hp : c.pt c.active va <;> rw [hp] at hu <;> simp [cowForkPte, pteUsesFrame] at hu ⊢ <;> exact hu
    · exact hfr.2 sid va hu
  mappedVas_complete := by
    intro sid va hne
    simp only [metalUserForkCore] at hne ⊢
    split at hne
    · next hca =>
      have hneAct : c.pt c.active va ≠ .absent := by
        intro habs; rw [habs] at hne; exact hne rfl
      rcases hca with rfl | rfl
      · simp [hinv.mappedVas_complete c.active va hneAct]
      · split
        · exact hinv.mappedVas_complete c.active va hneAct
        · exact hinv.mappedVas_complete c.active va hneAct
    · next hnot =>
      have hne_c : sid ≠ child := fun h => hnot (Or.inl h)
      simp only [hne_c, ↓reduceIte]
      exact hinv.mappedVas_complete sid va hne
  refCount_exact := by
    intro f hun
    rcases hinv.refCount_exact f hun with ⟨holders, hndH, hlenH, hmemH⟩
    have hne_ca : child ≠ c.active := by
      intro h; rw [h, hinv.active_live] at hparked; cases hparked
    by_cases hhas : spaceHasPrivateOrCow c c.active f
    · rcases hhas with ⟨va0, a0, nx0, hp0 | hp0⟩
      · have hu0 : pteUsesFrame f (c.pt c.active va0) := by rw [hp0]; rfl
        have hnotin : (child, va0) ∉ holders := by
          intro hin
          have := (hmemH child va0).mp hin
          rw [hchild_empty va0] at this; exact this
        refine ⟨(child, va0) :: holders, List.nodup_cons.mpr ⟨hnotin, hndH⟩, ?_, fun s a => ?_⟩
        · simp only [List.length_cons, hlenH, metalUserForkCore]
          have hhas' : spaceHasPrivateOrCow c c.active f := ⟨va0, a0, nx0, Or.inl hp0⟩
          simp [hhas']
        · simp only [List.mem_cons, Prod.mk.injEq, hmemH, metalUserForkCore]
          by_cases hsc : s = child
          · subst hsc
            simp only [true_or, ↓reduceIte, true_and]
            constructor
            · rintro (rfl | h)
              · rw [hp0]; rfl
              · rw [hchild_empty a] at h; exact False.elim h
            · intro hu
              have huAct : pteUsesFrame f (c.pt c.active a) := by
                cases hp : c.pt c.active a <;> rw [hp] at hu <;> simp [cowForkPte, pteUsesFrame] at hu ⊢ <;> exact hu
              exact Or.inl (hinv.space_frame_unique c.active a va0 f hun huAct hu0)
          · simp only [hsc, false_and, false_or]
            by_cases hsa : s = c.active
            · subst hsa
              simp only [↓reduceIte]
              cases c.pt c.active a <;> simp [cowForkPte, pteUsesFrame]
            · simp [hsa]
      · have hu0 : pteUsesFrame f (c.pt c.active va0) := by rw [hp0]; rfl
        have hnotin : (child, va0) ∉ holders := by
          intro hin
          have := (hmemH child va0).mp hin
          rw [hchild_empty va0] at this; exact this
        refine ⟨(child, va0) :: holders, List.nodup_cons.mpr ⟨hnotin, hndH⟩, ?_, fun s a => ?_⟩
        · simp only [List.length_cons, hlenH, metalUserForkCore]
          have hhas' : spaceHasPrivateOrCow c c.active f := ⟨va0, a0, nx0, Or.inr hp0⟩
          simp [hhas']
        · simp only [List.mem_cons, Prod.mk.injEq, hmemH, metalUserForkCore]
          by_cases hsc : s = child
          · subst hsc
            simp only [true_or, ↓reduceIte, true_and]
            constructor
            · rintro (rfl | h)
              · rw [hp0]; rfl
              · rw [hchild_empty a] at h; exact False.elim h
            · intro hu
              have huAct : pteUsesFrame f (c.pt c.active a) := by
                cases hp : c.pt c.active a <;> rw [hp] at hu <;> simp [cowForkPte, pteUsesFrame] at hu ⊢ <;> exact hu
              exact Or.inl (hinv.space_frame_unique c.active a va0 f hun huAct hu0)
          · simp only [hsc, false_and, false_or]
            by_cases hsa : s = c.active
            · subst hsa
              simp only [↓reduceIte]
              cases c.pt c.active a <;> simp [cowForkPte, pteUsesFrame]
            · simp [hsa]
    · refine ⟨holders, hndH, by simp [metalUserForkCore, hhas, hlenH], fun s a => ?_⟩
      rw [hmemH s a]
      simp only [metalUserForkCore]
      by_cases hsc : s = child
      · subst hsc
        simp only [true_or, ↓reduceIte, hchild_empty a, pteUsesFrame, false_iff]
        intro hu
        cases hp : c.pt c.active a with
        | ownedExclusive a' nx' f' =>
          rw [hp] at hu; simp only [cowForkPte] at hu; subst hu
          exact hhas ⟨a, a', nx', Or.inl hp⟩
        | cowShared a' nx' f' =>
          rw [hp] at hu; simp only [cowForkPte] at hu; subst hu
          exact hhas ⟨a, a', nx', Or.inr hp⟩
        | borrowed a' nx' f' =>
          rw [hp] at hu; simp only [cowForkPte] at hu
          simp only [metalUserForkCore] at hun
          have := hinv.borrowed_valid c.active a a' nx' f' hp; rw [hu, hun] at this; cases this
        | absent | intercepted | reserved _ _ => rw [hp] at hu; simp [cowForkPte] at hu
      · by_cases hsa : s = c.active
        · subst hsa
          simp only [or_true, ↓reduceIte]
          cases c.pt c.active a <;> simp [cowForkPte, pteUsesFrame]
        · simp [hsc, hsa]
  space_frame_unique := by
    intro s a₁ a₂ f hun h1 h2
    simp only [metalUserForkCore] at h1 h2
    by_cases hca : s = child ∨ s = c.active
    · simp only [hca, ↓reduceIte] at h1 h2
      have hu1 : pteUsesFrame f (c.pt c.active a₁) := by
        cases hp : c.pt c.active a₁ <;> rw [hp] at h1 <;> simp [cowForkPte, pteUsesFrame] at h1 ⊢ <;> exact h1
      have hu2 : pteUsesFrame f (c.pt c.active a₂) := by
        cases hp : c.pt c.active a₂ <;> rw [hp] at h2 <;> simp [cowForkPte, pteUsesFrame] at h2 ⊢ <;> exact h2
      exact hinv.space_frame_unique c.active a₁ a₂ f hun hu1 hu2
    · simp only [hca, ↓reduceIte] at h1 h2
      exact hinv.space_frame_unique s a₁ a₂ f hun h1 h2

theorem metalUserFork_preserves_inv {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (child : SpaceId)
    (hinv : MetalInv c) (hparked : c.lifecycle child = .parked) :
    MetalInv (metalUserFork c child) :=
  metalUserForkCore_preserves_inv (releaseSpace c child) child
    (releaseSpace_preserves_inv hinv child)
    (by rw [(releaseSpace_fields c child).2.1]; exact hparked)
    (fun va => by rw [releaseSpace_pt hinv child child va]; simp)

/-- When `c.mappedVas child = []`, `releaseSpace c child = c` (up to `mappedVas`),
    so `metalUserFork c child` reduces directly to `metalUserForkCore c child`. -/
theorem releaseSpace_of_empty {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (sid : SpaceId)
    (hempty : c.mappedVas sid = []) :
    releaseSpace c sid = c := by
  cases c; simp only [releaseSpace] at hempty ⊢; rw [hempty]; simp only [releaseVaList]
  congr 1; funext s; by_cases h : s = sid <;> simp [h, hempty]

/-- **Global Multi-Space Frame Conservation (Alloc → Fork → Teardown Parent & Child)**:
    Starting from any `MetalInv c` with a fresh frame `f1 :: rest = c.privPool` and a
    parked `child`:
      1. Allocate private page `(c.active, va)` (`f1` popped, `refCount f1 = 1`),
      2. Fork `c.active` into `child` (`refCount f1 = 2`, both map `cowShared f1`),
      3. Release `(c.active, va)` (`refCount f1 = 1`, `f1` still held by `child`),
      4. Release `(child, va)` (`refCount f1 = 0`, `f1` returned to `privPool`).
    Result: `privPool` is restored to the **exact original list `c.privPool`** (0 frames leaked). -/
theorem fork_unmap_conserves_pool {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {child : SpaceId} (hparked : c.lifecycle child = .parked)
    (hchild_empty : c.mappedVas child = [])
    {va : BitVec 64} (hnotex : ∀ acc nx f, c.pt c.active va ≠ .ownedExclusive acc nx f)
    (hnotcow : ∀ acc nx f, c.pt c.active va ≠ .cowShared acc nx f)
    {f1 : BitVec 64} {rest : List (BitVec 64)} (hpool : c.privPool = f1 :: rest)
    (acc : Access) (nx : Bool) (val : Data) :
    let c1 := allocPrivateAt c c.active va acc nx val
    let c2 := metalUserFork c1 child
    let c3 := releasePrivateAt c2 c.active va
    let c4 := releasePrivateAt c3 child va
    c2.refCount f1 = 2 ∧
    c3.refCount f1 = 1 ∧
    c4.refCount f1 = 0 ∧
    c4.privPool = c.privPool := by
  dsimp only
  set c1 := allocPrivateAt c c.active va acc nx val
  set c2 := metalUserFork c1 child
  set c3 := releasePrivateAt c2 c.active va
  have hne_ca : child ≠ c.active := by
    intro h; rw [h, hinv.active_live] at hparked; cases hparked
  have hfr1 := hinv.pool_fresh f1 (by rw [hpool]; simp)
  have hrel0 : releasePrivateAt c c.active va = c := by
    unfold releasePrivateAt
    cases hp : c.pt c.active va with
    | ownedExclusive a0 nx0 f0 => exact absurd hp (hnotex a0 nx0 f0)
    | cowShared a0 nx0 f0 => exact absurd hp (hnotcow a0 nx0 f0)
    | _ => rfl
  have hc1_mv_child : c1.mappedVas child = [] := by
    simp [c1, allocPrivateAt, hrel0, hpool, hne_ca, hchild_empty]
  have hc2_core : c2 = metalUserForkCore c1 child := by
    show metalUserForkCore (releaseSpace c1 child) child = metalUserForkCore c1 child
    rw [releaseSpace_of_empty c1 child hc1_mv_child]
  have hc1_pt : ∀ s a, c1.pt s a =
      if s = c.active ∧ a = va then .ownedExclusive acc nx f1 else c.pt s a := by
    intro s a; simp [c1, allocPrivateAt, hrel0, hpool]
  have hc1_rc : c1.refCount f1 = 1 := by simp [c1, allocPrivateAt, hrel0, hpool]
  have hc1_pool : c1.privPool = rest := by simp [c1, allocPrivateAt, hrel0, hpool]
  have hc1_act : c1.active = c.active := allocPrivateAt_active c c.active va acc nx val
  have hhas1 : spaceHasPrivateOrCow c1 c1.active f1 := by
    refine ⟨va, acc, nx, Or.inl ?_⟩
    rw [hc1_act, hc1_pt]; simp
  have hc2_rc : c2.refCount f1 = 2 := by rw [hc2_core]; simp [metalUserForkCore, hhas1, hc1_rc]
  have hc2_pool : c2.privPool = rest := by rw [hc2_core]; exact hc1_pool
  have hc2_pt_p : c2.pt c.active va = .cowShared acc nx f1 := by
    rw [hc2_core]; simp [metalUserForkCore, hc1_act, hc1_pt, cowForkPte]
  have hc2_pt_c : c2.pt child va = .cowShared acc nx f1 := by
    rw [hc2_core]; simp [metalUserForkCore, hc1_act, hc1_pt, cowForkPte]
  have hc3_eq : c3 = { c2 with
      pt := fun s a => if s = c.active ∧ a = va then .absent else c2.pt s a
      refCount := fun f => if f = f1 then c2.refCount f1 - 1 else c2.refCount f } := by
    show releasePrivateAt c2 c.active va = _
    unfold releasePrivateAt
    rw [hc2_pt_p]; dsimp only
    simp [hc2_rc]
  have hc3_rc : c3.refCount f1 = 1 := by rw [hc3_eq]; simp [hc2_rc]
  have hc3_pool : c3.privPool = rest := by rw [hc3_eq]; exact hc2_pool
  have hc3_pt_c : c3.pt child va = .cowShared acc nx f1 := by
    rw [hc3_eq]; simp [hne_ca, hc2_pt_c]
  have hc4_eq : releasePrivateAt c3 child va = { c3 with
      pt := fun s a => if s = child ∧ a = va then .absent else c3.pt s a
      refCount := fun f => if f = f1 then 0 else c3.refCount f
      privPool := f1 :: c3.privPool } := by
    unfold releasePrivateAt; rw [hc3_pt_c]; dsimp only; simp [hc3_rc]
  refine ⟨hc2_rc, hc3_rc, ?_, ?_⟩
  · rw [hc4_eq]; simp
  · rw [hc4_eq]; simp [hc3_pool, hpool]

/-- **Global Multi-Space Frame Conservation with COW Split (Alloc → Fork → COW Split → Teardown)**:
    Starting from any `MetalInv c` with two fresh frames `f1 :: f2 :: rest = c.privPool`
    and a parked `child`:
      1. Allocate private page `(c.active, va)` (`f1` popped, `refCount f1 = 1`),
      2. Fork `c.active` into `child` (`refCount f1 = 2`),
      3. COW-split `(child, va)` (`f2` popped, `refCount f1 = 1`, `refCount f2 = 1`),
      4. Release `(c.active, va)` (`refCount f1 = 0`, `f1` returned to `privPool`),
      5. Release `(child, va)` (`refCount f2 = 0`, `f2` returned to `privPool`).
    Result: BOTH `f1` and `f2` are returned to `privPool`, restoring exact pool size
    `c5.privPool.length = c.privPool.length` with `c5.refCount f1 = 0 ∧ c5.refCount f2 = 0`. -/
theorem fork_cowSplit_unmap_conserves_pool {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {child : SpaceId} (hparked : c.lifecycle child = .parked)
    (hchild_empty : c.mappedVas child = [])
    {va : BitVec 64} (hnotex : ∀ acc nx f, c.pt c.active va ≠ .ownedExclusive acc nx f)
    (hnotcow : ∀ acc nx f, c.pt c.active va ≠ .cowShared acc nx f)
    {f1 f2 : BitVec 64} {rest : List (BitVec 64)} (hpool : c.privPool = f1 :: f2 :: rest)
    (acc : Access) (nx : Bool) (val : Data) :
    let c1 := allocPrivateAt c c.active va acc nx val
    let c2 := metalUserFork c1 child
    let c3 := allocPrivateAt c2 child va acc nx (c2.ram f1)
    let c4 := releasePrivateAt c3 c.active va
    let c5 := releasePrivateAt c4 child va
    c2.refCount f1 = 2 ∧
    c3.refCount f1 = 1 ∧
    c3.refCount f2 = 1 ∧
    c4.refCount f1 = 0 ∧
    c5.refCount f2 = 0 ∧
    c5.privPool = f2 :: f1 :: rest ∧
    c5.privPool.length = c.privPool.length := by
  dsimp only
  set c1 := allocPrivateAt c c.active va acc nx val
  set c2 := metalUserFork c1 child
  set c3 := allocPrivateAt c2 child va acc nx (c2.ram f1)
  set c4 := releasePrivateAt c3 c.active va
  have hne_ca : child ≠ c.active := by
    intro h; rw [h, hinv.active_live] at hparked; cases hparked
  have hnd := hinv.pool_nodup; rw [hpool, List.nodup_cons] at hnd
  have hf12 : f1 ≠ f2 := by intro h; subst h; exact hnd.1 (by simp)
  have hfr1 := hinv.pool_fresh f1 (by rw [hpool]; simp)
  have hrel0 : releasePrivateAt c c.active va = c := by
    unfold releasePrivateAt
    cases hp : c.pt c.active va with
    | ownedExclusive a0 nx0 f0 => exact absurd hp (hnotex a0 nx0 f0)
    | cowShared a0 nx0 f0 => exact absurd hp (hnotcow a0 nx0 f0)
    | _ => rfl
  have hc1_mv_child : c1.mappedVas child = [] := by
    simp [c1, allocPrivateAt, hrel0, hpool, hne_ca, hchild_empty]
  have hc2_core : c2 = metalUserForkCore c1 child := by
    show metalUserForkCore (releaseSpace c1 child) child = metalUserForkCore c1 child
    rw [releaseSpace_of_empty c1 child hc1_mv_child]
  have hc1_pt : ∀ s a, c1.pt s a =
      if s = c.active ∧ a = va then .ownedExclusive acc nx f1 else c.pt s a := by
    intro s a; simp [c1, allocPrivateAt, hrel0, hpool]
  have hc1_rc : c1.refCount f1 = 1 := by simp [c1, allocPrivateAt, hrel0, hpool]
  have hc1_pool : c1.privPool = f2 :: rest := by simp [c1, allocPrivateAt, hrel0, hpool]
  have hc1_act : c1.active = c.active := allocPrivateAt_active c c.active va acc nx val
  have hhas1 : spaceHasPrivateOrCow c1 c1.active f1 := by
    refine ⟨va, acc, nx, Or.inl ?_⟩
    rw [hc1_act, hc1_pt]; simp
  have hc2_rc : c2.refCount f1 = 2 := by rw [hc2_core]; simp [metalUserForkCore, hhas1, hc1_rc]
  have hc2_pool : c2.privPool = f2 :: rest := by rw [hc2_core]; exact hc1_pool
  have hc2_pt_p : c2.pt c.active va = .cowShared acc nx f1 := by
    rw [hc2_core]; simp [metalUserForkCore, hc1_act, hc1_pt, cowForkPte]
  have hc2_pt_c : c2.pt child va = .cowShared acc nx f1 := by
    rw [hc2_core]; simp [metalUserForkCore, hc1_act, hc1_pt, cowForkPte]
  have hrel_c2 : releasePrivateAt c2 child va = { c2 with
      pt := fun s a => if s = child ∧ a = va then .absent else c2.pt s a
      refCount := fun f => if f = f1 then c2.refCount f1 - 1 else c2.refCount f } := by
    unfold releasePrivateAt; rw [hc2_pt_c]; dsimp only; simp [hc2_rc]
  have hc3_eq : c3 = { releasePrivateAt c2 child va with
      pt := fun s a => if s = child ∧ a = va then .ownedExclusive acc nx f2 else (releasePrivateAt c2 child va).pt s a
      ram := fun f => if f = f2 then c2.ram f1 else (releasePrivateAt c2 child va).ram f
      refCount := fun f => if f = f2 then 1 else (releasePrivateAt c2 child va).refCount f
      privPool := rest
      mappedVas := fun s => if s = child then va :: (releasePrivateAt c2 child va).mappedVas child else (releasePrivateAt c2 child va).mappedVas s } := by
    show allocPrivateAt c2 child va acc nx (c2.ram f1) = _
    unfold allocPrivateAt; dsimp only
    have hpool_r : (releasePrivateAt c2 child va).privPool = f2 :: rest := by
      rw [hrel_c2]; exact hc2_pool
    rw [hpool_r]
  have hc3_rc1 : c3.refCount f1 = 1 := by
    rw [hc3_eq]; dsimp only; simp only [hf12, ↓reduceIte]; rw [hrel_c2]; simp [hc2_rc]
  have hc3_rc2 : c3.refCount f2 = 1 := by rw [hc3_eq]; simp
  have hc3_pool : c3.privPool = rest := by rw [hc3_eq]
  have hc3_pt_p : c3.pt c.active va = .cowShared acc nx f1 := by
    rw [hc3_eq]; dsimp only; simp only [hne_ca.symm, false_and, ↓reduceIte]
    rw [hrel_c2]; simp [hne_ca.symm, hc2_pt_p]
  have hc3_pt_c : c3.pt child va = .ownedExclusive acc nx f2 := by
    rw [hc3_eq]; simp
  have hc4_eq : c4 = { c3 with
      pt := fun s a => if s = c.active ∧ a = va then .absent else c3.pt s a
      refCount := fun f => if f = f1 then 0 else c3.refCount f
      privPool := f1 :: c3.privPool } := by
    show releasePrivateAt c3 c.active va = _
    unfold releasePrivateAt; rw [hc3_pt_p]; dsimp only; simp [hc3_rc1]
  have hc4_rc1 : c4.refCount f1 = 0 := by rw [hc4_eq]; simp
  have hc4_pool : c4.privPool = f1 :: rest := by rw [hc4_eq]; simp [hc3_pool]
  have hc4_pt_c : c4.pt child va = .ownedExclusive acc nx f2 := by
    rw [hc4_eq]; simp [hne_ca, hc3_pt_c]
  have hc5_eq : releasePrivateAt c4 child va = { c4 with
      pt := fun s a => if s = child ∧ a = va then .absent else c4.pt s a
      refCount := fun f => if f = f2 then 0 else c4.refCount f
      privPool := f2 :: c4.privPool } := by
    unfold releasePrivateAt; rw [hc4_pt_c]
  refine ⟨hc2_rc, hc3_rc1, hc3_rc2, hc4_rc1, ?_, ?_, ?_⟩
  · rw [hc5_eq]; simp
  · rw [hc5_eq]; simp [hc4_pool]
  · rw [hc5_eq]; simp [hc4_pool, hpool]

theorem metalUserFork_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (child : SpaceId)
    (hparked : c.lifecycle child = .parked) (hne : c.active ≠ child) :
    metalAlpha (metalUserFork c child) = (ArchAbi.Machine.step (metalAlpha c) (.userFork child)).1 := by
  have hf := releaseSpace_fields c child
  simp only [metalAlpha, metalUserFork, metalUserForkCore, ArchAbi.Machine.step, hparked,
    hf.1, hf.2.1, hf.2.2.1, hf.2.2.2.1, hf.2.2.2.2.1, hf.2.2.2.2.2.1, hf.2.2.2.2.2.2]
  congr 1
  funext sid va
  have hpt_act : (releaseSpace c child).pt c.active va = c.pt c.active va := by
    simp [releaseSpace, releaseVaList_pt, hne]
  by_cases hchild : sid = child
  · simp [hchild, hpt_act, abstractPte_cowForkPte]
  · have hpt_s : (releaseSpace c child).pt sid va = c.pt sid va := by
      simp [releaseSpace, releaseVaList_pt, hchild]
    by_cases hact : sid = c.active
    · subst hact
      simp [hchild, hpt_act, abstractPte_cowForkPte]
    · simp [hchild, hact, hpt_s]

-- ============================================================================
-- 8. Complete Concrete Transitions for All 13 `ArchOp`s + Finite Pool Bound
-- ============================================================================

/-- Number of fresh private frames needed to install a single `Mapping`:
    only `.privatePage` needs a frame; `.absent`, `.intercepted`, `.reserved`,
    and `.shared` need **0** frames. -/
def mappingNeedsFrame {Data : Type} : Mapping Data → Nat
  | .privatePage _ _ _ => 1
  | _                  => 0

/-- Exact number of private-page entries in a `replaceMappings` / `fillMappings` list. -/
def entriesAllocNeeded {Data : Type} : List (Mapping Data) → Nat
  | []        => 0
  | e :: rest => mappingNeedsFrame e + entriesAllocNeeded rest

/-- Exact number of pool frames needed for an `EditKind` over `count` pages:
    `.discard` and `.reserveZero` never allocate private frames (0 needed). -/
def editAllocNeeded (edit : EditKind) (count : Nat) : Nat :=
  match edit with
  | .discard           => 0
  | .reserveZero _ _ _ => 0
  | _                  => count

/-- Set a non-exclusive PTE at `(c.active, va)`, first returning any previously
    `ownedExclusive` or final-reference `cowShared` private frame at `(c.active, va)`
    back to `c.privPool`, and recording `va` in `mappedVas` when installing a non-absent PTE. -/
def setActivePte {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (va : BitVec 64) (p : MetalPte) :
    MetalMachineState SpaceId Regs Fx Data :=
  let c0 := releasePrivateAt c c.active va
  { c0 with
    pt        := fun sid a => if sid = c0.active ∧ a = va then p else c0.pt sid a
    mappedVas := fun sid => if sid = c0.active then va :: c0.mappedVas c0.active else c0.mappedVas sid }

theorem setActivePte_pool_ge {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (va : BitVec 64) (p : MetalPte) :
    c.privPool.length ≤ (setActivePte c va p).privPool.length :=
  releasePrivateAt_pool_ge c c.active va

def installActiveMapping {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (va : BitVec 64) :
    Mapping Data → MetalMachineState SpaceId Regs Fx Data
  | .absent                   => setActivePte c va .absent
  | .intercepted              => setActivePte c va .intercepted
  | .reserved acc nx          => setActivePte c va (.reserved acc nx)
  | .privatePage acc nx data  => allocPrivateAt c c.active va acc nx data
  | .shared acc nx frame      => setActivePte c va (.borrowed acc nx frame)

theorem installActiveMapping_pool_le {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (va : BitVec 64) (m : Mapping Data) :
    c.privPool.length - mappingNeedsFrame m ≤ (installActiveMapping c va m).privPool.length := by
  cases m with
  | privatePage acc nx data =>
    simpa [installActiveMapping, mappingNeedsFrame] using allocPrivateAt_pool_ge c c.active va acc nx data
  | absent | intercepted | reserved _ _ | shared _ _ _ =>
    simpa [installActiveMapping, mappingNeedsFrame] using setActivePte_pool_ge c va _

/-- **Pool Replenishment**: Unmapping (or overwriting with a non-private mapping)
    an `ownedExclusive` page returns its frame to `privPool`, increasing pool length by 1. -/
theorem installActiveMapping_unmap_replenishes {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) {va : BitVec 64}
    {acc : Access} {nx : Bool} {oldFrame : BitVec 64}
    (hp : c.pt c.active va = .ownedExclusive acc nx oldFrame) :
    (installActiveMapping c va .absent).privPool = oldFrame :: c.privPool ∧
    (installActiveMapping c va .absent).privPool.length = c.privPool.length + 1 := by
  simp [installActiveMapping, setActivePte, releasePrivateAt, hp]

/-- **Exact Round-Trip Private Frame Conservation**:
    Allocating a `.privatePage` at a vacant (or non-exclusive) `va` and then unmapping `va`
    restores `privPool` to the **exact same list** (so repeated alloc/unmap cycles never
    exhaust the pool). -/
theorem alloc_then_unmap_conserves_pool {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) {va : BitVec 64}
    (hnotex : ∀ acc nx f, c.pt c.active va ≠ .ownedExclusive acc nx f)
    (hnotcow : ∀ acc nx f, c.pt c.active va ≠ .cowShared acc nx f)
    (havail : 1 ≤ c.privPool.length) (acc : Access) (nx : Bool) (val : Data) :
    (installActiveMapping (installActiveMapping c va (.privatePage acc nx val)) va .absent).privPool =
      c.privPool := by
  cases hpool : c.privPool with
  | nil => rw [hpool] at havail; simp at havail
  | cons nf rest =>
    cases hp : c.pt c.active va with
    | ownedExclusive a0 nx0 f0 => exact absurd hp (hnotex a0 nx0 f0)
    | cowShared a0 nx0 f0 => exact absurd hp (hnotcow a0 nx0 f0)
    | absent | intercepted | reserved _ _ | borrowed _ _ _ =>
      simp [installActiveMapping, allocPrivateAt, setActivePte, releasePrivateAt, hp, hpool]

theorem installActiveMapping_preserves_inv {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {va : BitVec 64} {m : Mapping Data}
    (hva : m ≠ .absent → validUserPage va)
    (hauth : authorizedMapping (metalAlpha c) m) :
    MetalInv (installActiveMapping c va m) := by
  have hlive : c.lifecycle c.active ≠ .uncreated ∧ c.lifecycle c.active ≠ .destroyed := by
    rw [hinv.active_live]; exact ⟨by decide, by decide⟩
  have hinv0 : MetalInv (releasePrivateAt c c.active va) := releasePrivateAt_preserves_inv hinv c.active va
  have hact0 : (releasePrivateAt c c.active va).active = c.active := releasePrivateAt_active c c.active va
  have hled0 : (releasePrivateAt c c.active va).ledger = c.ledger := releasePrivateAt_ledger c c.active va
  cases m with
  | privatePage acc nx data =>
    exact allocPrivateAt_preserves_inv hinv hlive (hva (by intro h; cases h)) acc nx data
  | absent =>
    simp only [installActiveMapping, setActivePte]
    set c0 := releasePrivateAt c c.active va
    refine {
      active_live := hinv0.active_live
      active_unique := hinv0.active_unique
      dead_spaces_empty := by
        intro s a hd; dsimp only
        split
        · rfl
        · exact hinv0.dead_spaces_empty s a hd
      mapped_addrs_valid := by
        intro s a hne; dsimp only at hne
        split at hne
        · exact absurd rfl hne
        · exact hinv0.mapped_addrs_valid s a hne
      exclusive_unique := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · cases hm
        · have hex := hinv0.exclusive_unique s a acc' nx' f hm
          refine ⟨hex.1, hex.2.1, ?_⟩
          intro s' a' hu; dsimp only at hu
          split at hu
          · exact False.elim hu
          · exact hex.2.2 s' a' hu
      cow_valid := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · cases hm
        · exact hinv0.cow_valid s a acc' nx' f hm
      borrowed_valid := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · cases hm
        · exact hinv0.borrowed_valid s a acc' nx' f hm
      pool_nodup := hinv0.pool_nodup
      pool_fresh := by
        intro f hf; have hfr := hinv0.pool_fresh f hf
        refine ⟨hfr.1, ?_⟩
        intro s a hu; dsimp only at hu
        split at hu
        · exact False.elim hu
        · exact hfr.2 s a hu
      mappedVas_complete := by
        intro s a hne; dsimp only at hne ⊢
        by_cases h : s = c0.active ∧ a = va
        · rcases h with ⟨rfl, rfl⟩; simp
        · simp only [h, ↓reduceIte] at hne
          by_cases hs : s = c0.active
          · subst hs; simp [hinv0.mappedVas_complete c0.active a hne]
          · simp only [hs, ↓reduceIte]; exact hinv0.mappedVas_complete s a hne
      refCount_exact := by
        intro f hun
        rcases hinv0.refCount_exact f hun with ⟨holders, hndH, hlenH, hmemH⟩
        refine ⟨holders, hndH, hlenH, fun s a => ?_⟩
        rw [hmemH s a]
        by_cases h : s = c0.active ∧ a = va
        · rcases h with ⟨rfl, rfl⟩
          have hnot : ¬ pteUsesFrame f (c0.pt c0.active a) := by
            rw [hact0]; exact releasePrivateAt_pt_not_unalloc hinv c.active a (by rwa [← hled0])
          simp only [and_self, ↓reduceIte]
          exact ⟨fun hu => absurd hu hnot, fun hu => by simp [pteUsesFrame] at hu⟩
        · simp [h]
      space_frame_unique := by
        intro s a₁ a₂ f hun h1 h2; dsimp only at h1 h2
        by_cases ha1 : s = c0.active ∧ a₁ = va
        · simp [ha1, pteUsesFrame] at h1
        · by_cases ha2 : s = c0.active ∧ a₂ = va
          · simp [ha2, pteUsesFrame] at h2
          · simp only [ha1, ↓reduceIte] at h1; simp only [ha2, ↓reduceIte] at h2
            exact hinv0.space_frame_unique s a₁ a₂ f hun h1 h2
    }
  | intercepted =>
    simp only [installActiveMapping, setActivePte]
    set c0 := releasePrivateAt c c.active va
    refine {
      active_live := hinv0.active_live
      active_unique := hinv0.active_unique
      dead_spaces_empty := by
        intro s a hd; dsimp only at hd ⊢
        split
        · next h => rcases h with ⟨rfl, _⟩; rcases hd with h1 | h1 <;> (rw [hinv0.active_live] at h1; cases h1)
        · exact hinv0.dead_spaces_empty s a hd
      mapped_addrs_valid := by
        intro s a hne; dsimp only at hne
        split at hne
        · next h => rcases h with ⟨_, rfl⟩; exact hva (by intro h; cases h)
        · exact hinv0.mapped_addrs_valid s a hne
      exclusive_unique := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · cases hm
        · have hex := hinv0.exclusive_unique s a acc' nx' f hm
          refine ⟨hex.1, hex.2.1, ?_⟩
          intro s' a' hu; dsimp only at hu
          split at hu
          · exact False.elim hu
          · exact hex.2.2 s' a' hu
      cow_valid := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · cases hm
        · exact hinv0.cow_valid s a acc' nx' f hm
      borrowed_valid := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · cases hm
        · exact hinv0.borrowed_valid s a acc' nx' f hm
      pool_nodup := hinv0.pool_nodup
      pool_fresh := by
        intro f hf; have hfr := hinv0.pool_fresh f hf
        refine ⟨hfr.1, ?_⟩
        intro s a hu; dsimp only at hu
        split at hu
        · exact False.elim hu
        · exact hfr.2 s a hu
      mappedVas_complete := by
        intro s a hne; dsimp only at hne ⊢
        by_cases h : s = c0.active ∧ a = va
        · rcases h with ⟨rfl, rfl⟩; simp
        · simp only [h, ↓reduceIte] at hne
          by_cases hs : s = c0.active
          · subst hs; simp [hinv0.mappedVas_complete c0.active a hne]
          · simp only [hs, ↓reduceIte]; exact hinv0.mappedVas_complete s a hne
      refCount_exact := by
        intro f hun
        rcases hinv0.refCount_exact f hun with ⟨holders, hndH, hlenH, hmemH⟩
        refine ⟨holders, hndH, hlenH, fun s a => ?_⟩
        rw [hmemH s a]
        by_cases h : s = c0.active ∧ a = va
        · rcases h with ⟨rfl, rfl⟩
          have hnot : ¬ pteUsesFrame f (c0.pt c0.active a) := by
            rw [hact0]; exact releasePrivateAt_pt_not_unalloc hinv c.active a (by rwa [← hled0])
          simp only [and_self, ↓reduceIte]
          exact ⟨fun hu => absurd hu hnot, fun hu => by simp [pteUsesFrame] at hu⟩
        · simp [h]
      space_frame_unique := by
        intro s a₁ a₂ f hun h1 h2; dsimp only at h1 h2
        by_cases ha1 : s = c0.active ∧ a₁ = va
        · simp [ha1, pteUsesFrame] at h1
        · by_cases ha2 : s = c0.active ∧ a₂ = va
          · simp [ha2, pteUsesFrame] at h2
          · simp only [ha1, ↓reduceIte] at h1; simp only [ha2, ↓reduceIte] at h2
            exact hinv0.space_frame_unique s a₁ a₂ f hun h1 h2
    }
  | reserved acc nx =>
    simp only [installActiveMapping, setActivePte]
    set c0 := releasePrivateAt c c.active va
    refine {
      active_live := hinv0.active_live
      active_unique := hinv0.active_unique
      dead_spaces_empty := by
        intro s a hd; dsimp only at hd ⊢
        split
        · next h => rcases h with ⟨rfl, _⟩; rcases hd with h1 | h1 <;> (rw [hinv0.active_live] at h1; cases h1)
        · exact hinv0.dead_spaces_empty s a hd
      mapped_addrs_valid := by
        intro s a hne; dsimp only at hne
        split at hne
        · next h => rcases h with ⟨_, rfl⟩; exact hva (by intro h; cases h)
        · exact hinv0.mapped_addrs_valid s a hne
      exclusive_unique := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · cases hm
        · have hex := hinv0.exclusive_unique s a acc' nx' f hm
          refine ⟨hex.1, hex.2.1, ?_⟩
          intro s' a' hu; dsimp only at hu
          split at hu
          · exact False.elim hu
          · exact hex.2.2 s' a' hu
      cow_valid := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · cases hm
        · exact hinv0.cow_valid s a acc' nx' f hm
      borrowed_valid := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · cases hm
        · exact hinv0.borrowed_valid s a acc' nx' f hm
      pool_nodup := hinv0.pool_nodup
      pool_fresh := by
        intro f hf; have hfr := hinv0.pool_fresh f hf
        refine ⟨hfr.1, ?_⟩
        intro s a hu; dsimp only at hu
        split at hu
        · exact False.elim hu
        · exact hfr.2 s a hu
      mappedVas_complete := by
        intro s a hne; dsimp only at hne ⊢
        by_cases h : s = c0.active ∧ a = va
        · rcases h with ⟨rfl, rfl⟩; simp
        · simp only [h, ↓reduceIte] at hne
          by_cases hs : s = c0.active
          · subst hs; simp [hinv0.mappedVas_complete c0.active a hne]
          · simp only [hs, ↓reduceIte]; exact hinv0.mappedVas_complete s a hne
      refCount_exact := by
        intro f hun
        rcases hinv0.refCount_exact f hun with ⟨holders, hndH, hlenH, hmemH⟩
        refine ⟨holders, hndH, hlenH, fun s a => ?_⟩
        rw [hmemH s a]
        by_cases h : s = c0.active ∧ a = va
        · rcases h with ⟨rfl, rfl⟩
          have hnot : ¬ pteUsesFrame f (c0.pt c0.active a) := by
            rw [hact0]; exact releasePrivateAt_pt_not_unalloc hinv c.active a (by rwa [← hled0])
          simp only [and_self, ↓reduceIte]
          exact ⟨fun hu => absurd hu hnot, fun hu => by simp [pteUsesFrame] at hu⟩
        · simp [h]
      space_frame_unique := by
        intro s a₁ a₂ f hun h1 h2; dsimp only at h1 h2
        by_cases ha1 : s = c0.active ∧ a₁ = va
        · simp [ha1, pteUsesFrame] at h1
        · by_cases ha2 : s = c0.active ∧ a₂ = va
          · simp [ha2, pteUsesFrame] at h2
          · simp only [ha1, ↓reduceIte] at h1; simp only [ha2, ↓reduceIte] at h2
            exact hinv0.space_frame_unique s a₁ a₂ f hun h1 h2
    }
  | shared acc nx frame =>
    have hsr : (releasePrivateAt c c.active va).ledger frame = .sharedResource := by
      rw [hled0]; exact hauth
    simp only [installActiveMapping, setActivePte]
    set c0 := releasePrivateAt c c.active va
    refine {
      active_live := hinv0.active_live
      active_unique := hinv0.active_unique
      dead_spaces_empty := by
        intro s a hd; dsimp only at hd ⊢
        split
        · next h => rcases h with ⟨rfl, _⟩; rcases hd with h1 | h1 <;> (rw [hinv0.active_live] at h1; cases h1)
        · exact hinv0.dead_spaces_empty s a hd
      mapped_addrs_valid := by
        intro s a hne; dsimp only at hne
        split at hne
        · next h => rcases h with ⟨_, rfl⟩; exact hva (by intro h; cases h)
        · exact hinv0.mapped_addrs_valid s a hne
      exclusive_unique := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · cases hm
        · have hex := hinv0.exclusive_unique s a acc' nx' f hm
          refine ⟨hex.1, hex.2.1, ?_⟩
          intro s' a' hu; dsimp only at hu
          split at hu
          · simp [pteUsesFrame] at hu; subst hu; rw [hex.1] at hsr; cases hsr
          · exact hex.2.2 s' a' hu
      cow_valid := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · cases hm
        · exact hinv0.cow_valid s a acc' nx' f hm
      borrowed_valid := by
        intro s a acc' nx' f hm; dsimp only at hm
        split at hm
        · injection hm with _ _ hf; subst hf; exact hsr
        · exact hinv0.borrowed_valid s a acc' nx' f hm
      pool_nodup := hinv0.pool_nodup
      pool_fresh := by
        intro f hf; have hfr := hinv0.pool_fresh f hf
        refine ⟨hfr.1, ?_⟩
        intro s a hu; dsimp only at hu
        split at hu
        · simp [pteUsesFrame] at hu; subst hu; rw [hfr.1] at hsr; cases hsr
        · exact hfr.2 s a hu
      mappedVas_complete := by
        intro s a hne; dsimp only at hne ⊢
        by_cases h : s = c0.active ∧ a = va
        · rcases h with ⟨rfl, rfl⟩; simp
        · simp only [h, ↓reduceIte] at hne
          by_cases hs : s = c0.active
          · subst hs; simp [hinv0.mappedVas_complete c0.active a hne]
          · simp only [hs, ↓reduceIte]; exact hinv0.mappedVas_complete s a hne
      refCount_exact := by
        intro f hun
        have hne_fr : frame ≠ f := by intro h; subst h; rw [hun] at hsr; cases hsr
        rcases hinv0.refCount_exact f hun with ⟨holders, hndH, hlenH, hmemH⟩
        refine ⟨holders, hndH, hlenH, fun s a => ?_⟩
        rw [hmemH s a]
        by_cases h : s = c0.active ∧ a = va
        · rcases h with ⟨rfl, rfl⟩
          have hnot : ¬ pteUsesFrame f (c0.pt c0.active a) := by
            rw [hact0]; exact releasePrivateAt_pt_not_unalloc hinv c.active a (by rwa [← hled0])
          simp only [and_self, ↓reduceIte]
          exact ⟨fun hu => absurd hu hnot, fun hu => by simp [pteUsesFrame, hne_fr] at hu⟩
        · simp [h]
      space_frame_unique := by
        intro s a₁ a₂ f hun h1 h2; dsimp only at h1 h2
        have hne_fr : frame ≠ f := by intro h; subst h; rw [hun] at hsr; cases hsr
        by_cases ha1 : s = c0.active ∧ a₁ = va
        · simp [ha1, pteUsesFrame, hne_fr] at h1
        · by_cases ha2 : s = c0.active ∧ a₂ = va
          · simp [ha2, pteUsesFrame, hne_fr] at h2
          · simp only [ha1, ↓reduceIte] at h1; simp only [ha2, ↓reduceIte] at h2
            exact hinv0.space_frame_unique s a₁ a₂ f hun h1 h2
    }

theorem installActiveMapping_alpha {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (va : BitVec 64) (m : Mapping Data)
    (hpool : mappingNeedsFrame m ≤ c.privPool.length) :
    metalAlpha (installActiveMapping c va m) = setActivePage (metalAlpha c) va m := by
  have hact0 : (releasePrivateAt c c.active va).active = c.active := releasePrivateAt_active c c.active va
  have hled0 : (releasePrivateAt c c.active va).ledger = c.ledger := releasePrivateAt_ledger c c.active va
  have hram0 : (releasePrivateAt c c.active va).ram = c.ram := releasePrivateAt_ram c c.active va
  have hlc0 : (releasePrivateAt c c.active va).lifecycle = c.lifecycle := releasePrivateAt_lifecycle c c.active va
  have hzd0 : (releasePrivateAt c c.active va).zeroData = c.zeroData := releasePrivateAt_zeroData c c.active va
  have hreg0 : (releasePrivateAt c c.active va).regs = c.regs := releasePrivateAt_regs c c.active va
  have hfx0 : (releasePrivateAt c c.active va).fx = c.fx := releasePrivateAt_fx c c.active va
  cases hm : m with
  | privatePage acc nx data =>
    have hge := releasePrivateAt_pool_ge c c.active va
    rw [hm] at hpool
    have h1 : 1 ≤ (releasePrivateAt c c.active va).privPool.length := by
      simp only [mappingNeedsFrame] at hpool; omega
    exact allocPrivateAt_alpha hinv h1 acc nx data
  | absent =>
    simp only [installActiveMapping, setActivePte, metalAlpha, setActivePage,
      hact0, hled0, hram0, hlc0, hzd0, hreg0, hfx0]
    congr 1; funext s a
    by_cases h : s = c.active ∧ a = va
    · simp [h, abstractPte]
    · simp only [h, ↓reduceIte]
      have ho := releasePrivateAt_alpha_other c c.active va h
      simpa [metalAlpha, hram0] using ho
  | intercepted =>
    simp only [installActiveMapping, setActivePte, metalAlpha, setActivePage,
      hact0, hled0, hram0, hlc0, hzd0, hreg0, hfx0]
    congr 1; funext s a
    by_cases h : s = c.active ∧ a = va
    · simp [h, abstractPte]
    · simp only [h, ↓reduceIte]
      have ho := releasePrivateAt_alpha_other c c.active va h
      simpa [metalAlpha, hram0] using ho
  | reserved acc nx =>
    simp only [installActiveMapping, setActivePte, metalAlpha, setActivePage,
      hact0, hled0, hram0, hlc0, hzd0, hreg0, hfx0]
    congr 1; funext s a
    by_cases h : s = c.active ∧ a = va
    · simp [h, abstractPte]
    · simp only [h, ↓reduceIte]
      have ho := releasePrivateAt_alpha_other c c.active va h
      simpa [metalAlpha, hram0] using ho
  | shared acc nx frame =>
    simp only [installActiveMapping, setActivePte, metalAlpha, setActivePage,
      hact0, hled0, hram0, hlc0, hzd0, hreg0, hfx0]
    congr 1; funext s a
    by_cases h : s = c.active ∧ a = va
    · simp [h, abstractPte]
    · simp only [h, ↓reduceIte]
      have ho := releasePrivateAt_alpha_other c c.active va h
      simpa [metalAlpha, hram0] using ho

def metalApplyGuestOp {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) :
    GuestOp Data → MetalMachineState SpaceId Regs Fx Data
  | .nop  => c
  | .trap => c
  | .write va val =>
    match c.pt c.active va with
    | .ownedExclusive .writable _ f =>
      { c with ram := fun f' => if f' = f then val else c.ram f' }
    | .cowShared .writable nx _ =>
      allocPrivateAt c c.active va .writable nx val
    | .reserved .writable nx =>
      allocPrivateAt c c.active va .writable nx val
    | .borrowed .writable _ f =>
      { c with ram := fun f' => if f' = f then val else c.ram f' }
    | _ => c

/-- Exact number of pool frames needed by a single `GuestOp` in state `c`:
    1 iff writing to a `.reserved .writable` or `.cowShared .writable` page;
    **0** for writes to already-`.ownedExclusive` or `.borrowed` pages, non-writable
    pages, `.nop`, and `.trap`. -/
def guestOpNeedsFrame {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) : GuestOp Data → Nat
  | .write va _ =>
    match c.pt c.active va with
    | .reserved .writable _    => 1
    | .cowShared .writable _ _ => 1
    | _                        => 0
  | _ => 0

/-- Exact state-dependent number of pool frames needed by a sequence of `GuestOp`s
    starting from `c`. Writing 100 times to already-owned pages needs **0** frames. -/
def guestOpsAllocNeeded {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) : List (GuestOp Data) → Nat
  | []         => 0
  | op :: rest => guestOpNeedsFrame c op + guestOpsAllocNeeded (metalApplyGuestOp c op) rest

theorem metalApplyGuestOp_pool_le {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (op : GuestOp Data) :
    c.privPool.length - guestOpNeedsFrame c op ≤ (metalApplyGuestOp c op).privPool.length := by
  cases op with
  | nop | trap => simp [metalApplyGuestOp, guestOpNeedsFrame]
  | write va val =>
    simp only [metalApplyGuestOp, guestOpNeedsFrame]
    cases c.pt c.active va with
    | absent | intercepted => simp
    | reserved acc _ =>
      cases acc with
      | noAccess | readOnly => simp
      | writable => exact allocPrivateAt_pool_ge c c.active va .writable _ val
    | ownedExclusive acc _ _ => cases acc <;> simp
    | cowShared acc _ _ =>
      cases acc with
      | noAccess | readOnly => simp
      | writable => exact allocPrivateAt_pool_ge c c.active va .writable _ val
    | borrowed acc _ _ => cases acc <;> simp

theorem allocPrivateAt_preserves_kernel_ram {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (sid : SpaceId) (va : BitVec 64) (acc : Access) (nx : Bool) (val : Data)
    {f : BitVec 64} (hf : c.ledger f = .callerOwned) :
    (allocPrivateAt c sid va acc nx val).ram f = c.ram f := by
  have hinv0 := releasePrivateAt_preserves_inv hinv sid va
  have hled0 := releasePrivateAt_ledger c sid va
  have hram0 := releasePrivateAt_ram c sid va
  unfold allocPrivateAt; dsimp only
  set c0 := releasePrivateAt c sid va
  cases hpool : c0.privPool with
  | nil => exact hram0 ▸ rfl
  | cons nf rest =>
    have hfr := hinv0.pool_fresh nf (by rw [hpool]; simp)
    have hne : f ≠ nf := by
      intro heq; subst heq
      have h1 := hfr.1; rw [hled0, hf] at h1; cases h1
    simp [hne, hram0]

theorem installActiveMapping_preserves_kernel_ram {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (va : BitVec 64) (m : Mapping Data)
    {f : BitVec 64} (hf : c.ledger f = .callerOwned) :
    (installActiveMapping c va m).ram f = c.ram f := by
  cases m with
  | privatePage acc nx data =>
    exact allocPrivateAt_preserves_kernel_ram hinv c.active va acc nx data hf
  | absent | intercepted | reserved _ _ | shared _ _ _ =>
    simp only [installActiveMapping, setActivePte]
    exact congrFun (releasePrivateAt_ram c c.active va) f

theorem installActiveMapping_ledger {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (va : BitVec 64) (m : Mapping Data) :
    (installActiveMapping c va m).ledger = c.ledger := by
  cases m with
  | privatePage acc nx data => exact allocPrivateAt_ledger c c.active va acc nx data
  | absent | intercepted | reserved _ _ | shared _ _ _ =>
    exact releasePrivateAt_ledger c c.active va

def metalApplyGuestOps {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId] :
    MetalMachineState SpaceId Regs Fx Data → List (GuestOp Data) →
    MetalMachineState SpaceId Regs Fx Data
  | c, [] => c
  | c, op :: rest => metalApplyGuestOps (metalApplyGuestOp c op) rest

/-- **Unconditional safety of `metalApplyGuestOp`**: holds regardless of `c.privPool`. -/
theorem metalApplyGuestOp_safe_unconditional {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c) (op : GuestOp Data) :
    MetalInv (metalApplyGuestOp c op) ∧
    (metalApplyGuestOp c op).ledger = c.ledger ∧
    (∀ f, c.ledger f = .callerOwned → (metalApplyGuestOp c op).ram f = c.ram f) := by
  have hlive : c.lifecycle c.active ≠ .uncreated ∧ c.lifecycle c.active ≠ .destroyed := by
    rw [hinv.active_live]; exact ⟨by decide, by decide⟩
  cases op with
  | nop | trap => exact ⟨hinv, rfl, fun _ _ => rfl⟩
  | write va val =>
    cases hp : c.pt c.active va with
    | absent | intercepted => exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, hp], fun _ _ => by simp [metalApplyGuestOp, hp]⟩
    | reserved acc nx =>
      cases acc with
      | noAccess | readOnly =>
        exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, hp], fun _ _ => by simp [metalApplyGuestOp, hp]⟩
      | writable =>
        have hva := hinv.mapped_addrs_valid c.active va (by rw [hp]; intro h; cases h)
        refine ⟨by simpa [metalApplyGuestOp, hp] using allocPrivateAt_preserves_inv hinv hlive hva .writable nx val,
                by simpa [metalApplyGuestOp, hp] using allocPrivateAt_ledger c c.active va .writable nx val,
                fun f hf => by simpa [metalApplyGuestOp, hp] using allocPrivateAt_preserves_kernel_ram hinv c.active va .writable nx val hf⟩
    | cowShared acc nx oldFrame =>
      cases acc with
      | noAccess | readOnly =>
        exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, hp], fun _ _ => by simp [metalApplyGuestOp, hp]⟩
      | writable =>
        have hva := hinv.mapped_addrs_valid c.active va (by rw [hp]; intro h; cases h)
        refine ⟨by simpa [metalApplyGuestOp, hp] using allocPrivateAt_preserves_inv hinv hlive hva .writable nx val,
                by simpa [metalApplyGuestOp, hp] using allocPrivateAt_ledger c c.active va .writable nx val,
                fun f hf => by simpa [metalApplyGuestOp, hp] using allocPrivateAt_preserves_kernel_ram hinv c.active va .writable nx val hf⟩
    | ownedExclusive acc nx f0 =>
      cases acc with
      | noAccess | readOnly =>
        exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, hp], fun _ _ => by simp [metalApplyGuestOp, hp]⟩
      | writable =>
        have hex := hinv.exclusive_unique c.active va .writable nx f0 hp
        simp only [metalApplyGuestOp, hp]
        refine ⟨{
          active_live := hinv.active_live, active_unique := hinv.active_unique,
          dead_spaces_empty := hinv.dead_spaces_empty, mapped_addrs_valid := hinv.mapped_addrs_valid,
          exclusive_unique := hinv.exclusive_unique, cow_valid := hinv.cow_valid,
          borrowed_valid := hinv.borrowed_valid, pool_nodup := hinv.pool_nodup,
          pool_fresh := hinv.pool_fresh, mappedVas_complete := hinv.mappedVas_complete,
          refCount_exact := hinv.refCount_exact, space_frame_unique := hinv.space_frame_unique
        }, trivial, fun f hf => by
          have hne : f ≠ f0 := by intro heq; subst heq; rw [hex.1] at hf; cases hf
          simp [hne]⟩
    | borrowed acc nx f0 =>
      cases acc with
      | noAccess | readOnly =>
        exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, hp], fun _ _ => by simp [metalApplyGuestOp, hp]⟩
      | writable =>
        have hsr := hinv.borrowed_valid c.active va .writable nx f0 hp
        simp only [metalApplyGuestOp, hp]
        refine ⟨{
          active_live := hinv.active_live, active_unique := hinv.active_unique,
          dead_spaces_empty := hinv.dead_spaces_empty, mapped_addrs_valid := hinv.mapped_addrs_valid,
          exclusive_unique := hinv.exclusive_unique, cow_valid := hinv.cow_valid,
          borrowed_valid := hinv.borrowed_valid, pool_nodup := hinv.pool_nodup,
          pool_fresh := hinv.pool_fresh, mappedVas_complete := hinv.mappedVas_complete,
          refCount_exact := hinv.refCount_exact, space_frame_unique := hinv.space_frame_unique
        }, trivial, fun f hf => by
          have hne : f ≠ f0 := by intro heq; subst heq; rw [hsr] at hf; cases hf
          simp [hne]⟩

/-- **Unconditional safety of `metalApplyGuestOps`**: holds regardless of `c.privPool`. -/
theorem metalApplyGuestOps_safe_unconditional {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (ops : List (GuestOp Data))
    (hinv : MetalInv c) :
    MetalInv (metalApplyGuestOps c ops) ∧
    (metalApplyGuestOps c ops).ledger = c.ledger ∧
    (∀ f, c.ledger f = .callerOwned → (metalApplyGuestOps c ops).ram f = c.ram f) := by
  induction ops generalizing c with
  | nil => exact ⟨hinv, rfl, fun _ _ => rfl⟩
  | cons op rest ih =>
    rcases metalApplyGuestOp_safe_unconditional hinv op with ⟨hinv1, hled1, hram1⟩
    rcases ih (metalApplyGuestOp c op) hinv1 with ⟨hinv', hled', hram'⟩
    exact ⟨hinv', hled'.trans hled1, fun f hf => (hram' f (hled1.symm ▸ hf)).trans (hram1 f hf)⟩

theorem metalApplyGuestOp_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (op : GuestOp Data)
    (hpool : (∀ va val, op = .write va val →
      ((∃ nx, c.pt c.active va = .reserved .writable nx) ∨
       (∃ nx f, c.pt c.active va = .cowShared .writable nx f)) →
      1 ≤ c.privPool.length)) :
    MetalInv (metalApplyGuestOp c op) ∧
    metalAlpha (metalApplyGuestOp c op) = applyGuestOp (metalAlpha c) op := by
  have hlive : c.lifecycle c.active ≠ .uncreated ∧ c.lifecycle c.active ≠ .destroyed := by
    rw [hinv.active_live]; exact ⟨by decide, by decide⟩
  cases op with
  | nop => exact ⟨hinv, rfl⟩
  | trap => exact ⟨hinv, rfl⟩
  | write va val =>
    cases hp : c.pt c.active va with
    | absent =>
      exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, applyGuestOp, metalAlpha, hp, abstractPte]⟩
    | intercepted =>
      exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, applyGuestOp, metalAlpha, hp, abstractPte]⟩
    | reserved acc nx =>
      cases acc with
      | noAccess | readOnly =>
        exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, applyGuestOp, metalAlpha, hp, abstractPte]⟩
      | writable =>
        have hva := hinv.mapped_addrs_valid c.active va (by rw [hp]; intro h; cases h)
        have hne : 1 ≤ (releasePrivateAt c c.active va).privPool.length := by
          simpa [releasePrivateAt, hp] using hpool va val rfl (Or.inl ⟨nx, hp⟩)
        refine ⟨by simpa [metalApplyGuestOp, hp] using allocPrivateAt_preserves_inv hinv hlive hva .writable nx val, ?_⟩
        simp only [metalApplyGuestOp, applyGuestOp, hp]
        have hsp : (metalAlpha c).spaces (metalAlpha c).active va = .reserved .writable nx := by
          simp [metalAlpha, hp, abstractPte]
        rw [hsp]
        exact allocPrivateAt_alpha hinv hne .writable nx val
    | cowShared acc nx oldFrame =>
      cases acc with
      | noAccess | readOnly =>
        exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, applyGuestOp, metalAlpha, hp, abstractPte]⟩
      | writable =>
        have hva := hinv.mapped_addrs_valid c.active va (by rw [hp]; intro h; cases h)
        have hge := releasePrivateAt_pool_ge c c.active va
        have hpool1 := hpool va val rfl (Or.inr ⟨nx, oldFrame, hp⟩)
        have hne : 1 ≤ (releasePrivateAt c c.active va).privPool.length := by omega
        refine ⟨by simpa [metalApplyGuestOp, hp] using allocPrivateAt_preserves_inv hinv hlive hva .writable nx val, ?_⟩
        simp only [metalApplyGuestOp, applyGuestOp, hp]
        have hsp : (metalAlpha c).spaces (metalAlpha c).active va = .privatePage .writable nx (c.ram oldFrame) := by
          simp [metalAlpha, hp, abstractPte]
        rw [hsp]
        exact allocPrivateAt_alpha hinv hne .writable nx val
    | ownedExclusive acc nx f =>
      cases acc with
      | noAccess | readOnly =>
        exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, applyGuestOp, metalAlpha, hp, abstractPte]⟩
      | writable =>
        have hex := hinv.exclusive_unique c.active va .writable nx f hp
        simp only [metalApplyGuestOp, applyGuestOp, metalAlpha, hp, abstractPte, setActivePage]
        refine ⟨{
          active_live := hinv.active_live
          active_unique := hinv.active_unique
          dead_spaces_empty := hinv.dead_spaces_empty
          mapped_addrs_valid := hinv.mapped_addrs_valid
          exclusive_unique := hinv.exclusive_unique
          cow_valid := hinv.cow_valid
          borrowed_valid := hinv.borrowed_valid
          pool_nodup := hinv.pool_nodup
          pool_fresh := hinv.pool_fresh
          mappedVas_complete := hinv.mappedVas_complete
          refCount_exact := hinv.refCount_exact
          space_frame_unique := hinv.space_frame_unique
        }, ?_⟩
        congr 1
        · funext s a
          by_cases hsa : s = c.active ∧ a = va
          · rcases hsa with ⟨rfl, rfl⟩
            simp [hp]
          · simp only [hsa, ↓reduceIte]
            cases hpt : c.pt s a with
            | absent | intercepted | reserved _ _ | borrowed _ _ _ => rfl
            | ownedExclusive a' nx' f' =>
              have hne : f' ≠ f := by
                intro heq; subst heq
                exact hsa (hex.2.2 s a (by rw [hpt]; rfl))
              simp [hne]
            | cowShared a' nx' f' =>
              have hne : f' ≠ f := by
                intro heq; subst heq
                exact hsa (hex.2.2 s a (by rw [hpt]; rfl))
              simp [hne]
        · funext f'
          by_cases hshared : c.ledger f' = .sharedResource
          · have hne : f' ≠ f := by intro heq; subst heq; have h := hex.1; rw [hshared] at h; cases h
            simp [hshared, hne]
          · simp [hshared]
    | borrowed acc nx f =>
      cases acc with
      | noAccess | readOnly =>
        exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, applyGuestOp, metalAlpha, hp, abstractPte]⟩
      | writable =>
        have hsr := hinv.borrowed_valid c.active va .writable nx f hp
        simp only [metalApplyGuestOp, applyGuestOp, metalAlpha, hp, abstractPte]
        refine ⟨{
          active_live := hinv.active_live
          active_unique := hinv.active_unique
          dead_spaces_empty := hinv.dead_spaces_empty
          mapped_addrs_valid := hinv.mapped_addrs_valid
          exclusive_unique := hinv.exclusive_unique
          cow_valid := hinv.cow_valid
          borrowed_valid := hinv.borrowed_valid
          pool_nodup := hinv.pool_nodup
          pool_fresh := hinv.pool_fresh
          mappedVas_complete := hinv.mappedVas_complete
          refCount_exact := hinv.refCount_exact
          space_frame_unique := hinv.space_frame_unique
        }, ?_⟩
        congr 1
        · funext s a
          cases hpt : c.pt s a with
          | absent | intercepted | reserved _ _ | borrowed _ _ _ => rfl
          | ownedExclusive a' nx' f' =>
            have hne : f' ≠ f := by
              intro heq; subst heq
              have := (hinv.exclusive_unique s a a' nx' f' hpt).1
              rw [hsr] at this; cases this
            simp [hne]
          | cowShared a' nx' f' =>
            have hne : f' ≠ f := by
              intro heq; subst heq
              have := (hinv.cow_valid s a a' nx' f' hpt).1
              rw [hsr] at this; cases this
            simp [hne]
        · funext f'
          by_cases hfeq : f' = f
          · subst hfeq; simp [hsr]
          · simp [hfeq]

theorem metalApplyGuestOps_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (ops : List (GuestOp Data))
    (hinv : MetalInv c) (hpool : guestOpsAllocNeeded c ops ≤ c.privPool.length) :
    MetalInv (metalApplyGuestOps c ops) ∧
    metalAlpha (metalApplyGuestOps c ops) = applyGuestOps (metalAlpha c) ops := by
  induction ops generalizing c with
  | nil => exact ⟨hinv, rfl⟩
  | cons op rest ih =>
    simp only [guestOpsAllocNeeded] at hpool
    have h1pool : ∀ va val, op = .write va val →
        ((∃ nx, c.pt c.active va = .reserved .writable nx) ∨
         (∃ nx f, c.pt c.active va = .cowShared .writable nx f)) →
        1 ≤ c.privPool.length := by
      intro va val hop hcases
      subst hop
      rcases hcases with ⟨nx, hp⟩ | ⟨nx, f, hp⟩ <;>
        (simp only [guestOpNeedsFrame, hp] at hpool; omega)
    rcases metalApplyGuestOp_refines hinv op h1pool with ⟨hinv1, hα1⟩
    have hle1 := metalApplyGuestOp_pool_le c op
    have hrestPool : guestOpsAllocNeeded (metalApplyGuestOp c op) rest ≤ (metalApplyGuestOp c op).privPool.length := by
      omega
    rcases ih (metalApplyGuestOp c op) hinv1 hrestPool with ⟨hinv', hα'⟩
    refine ⟨hinv', ?_⟩
    simp only [metalApplyGuestOps, applyGuestOps]
    rw [← hα1]
    exact hα'

def metalReplacePrefix {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (entries : List (Mapping Data)) (limit : Option Nat) (idx : Nat) :
    MetalMachineState SpaceId Regs Fx Data × OpOutcome SpaceId Fx :=
  match entries with
  | [] => (c, .ok)
  | e :: rest =>
    match limit with
    | some 0 => (c, .partialFailure idx .needPages)
    | _ =>
      let va := pageAddr start idx
      if !isValidUserPage va then
        (c, .partialFailure idx .invalidAddress)
      else if !isAuthorized (metalAlpha c) e then
        (c, .partialFailure idx .invalidFrame)
      else
        metalReplacePrefix (installActiveMapping c va e) start rest (limit.map (· - 1)) (idx + 1)

theorem metalReplacePrefix_safe_unconditional {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (entries : List (Mapping Data)) (limit : Option Nat) (idx : Nat)
    (hinv : MetalInv c) :
    let (c', _) := metalReplacePrefix c start entries limit idx
    MetalInv c' ∧ c'.ledger = c.ledger ∧
    (∀ f, c.ledger f = .callerOwned → c'.ram f = c.ram f) := by
  induction entries generalizing c limit idx with
  | nil => exact ⟨hinv, rfl, fun _ _ => rfl⟩
  | cons e rest ih =>
    simp only [metalReplacePrefix]
    cases limit with
    | some k =>
      cases k with
      | zero => exact ⟨hinv, rfl, fun _ _ => rfl⟩
      | succ k' =>
        by_cases hva : isValidUserPage (pageAddr start idx) = true
        · simp only [hva, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          by_cases hauth : isAuthorized (metalAlpha c) e = true
          · simp only [hauth, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            have hvalidva : validUserPage (pageAddr start idx) := (isValidUserPage_iff _).mp hva
            have hauthP : authorizedMapping (metalAlpha c) e := by
              cases e with
              | shared _ _ f => simp [isAuthorized, authorizedMapping] at hauth ⊢; exact hauth
              | _ => trivial
            have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hvalidva) hauthP
            have hled1 := installActiveMapping_ledger c (pageAddr start idx) e
            have hrec := ih (installActiveMapping c (pageAddr start idx) e) (Option.map (· - 1) (some (k' + 1))) (idx + 1) hinv1
            refine ⟨hrec.1, hrec.2.1.trans hled1, fun f hf => ?_⟩
            exact (hrec.2.2 f (hled1.symm ▸ hf)).trans (installActiveMapping_preserves_kernel_ram hinv (pageAddr start idx) e hf)
          · simp [hauth, hinv]
        · simp [hva, hinv]
    | none =>
      by_cases hva : isValidUserPage (pageAddr start idx) = true
      · simp only [hva, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        by_cases hauth : isAuthorized (metalAlpha c) e = true
        · simp only [hauth, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          have hvalidva : validUserPage (pageAddr start idx) := (isValidUserPage_iff _).mp hva
          have hauthP : authorizedMapping (metalAlpha c) e := by
            cases e with
            | shared _ _ f => simp [isAuthorized, authorizedMapping] at hauth ⊢; exact hauth
            | _ => trivial
          have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hvalidva) hauthP
          have hled1 := installActiveMapping_ledger c (pageAddr start idx) e
          have hrec := ih (installActiveMapping c (pageAddr start idx) e) none (idx + 1) hinv1
          refine ⟨hrec.1, hrec.2.1.trans hled1, fun f hf => ?_⟩
          exact (hrec.2.2 f (hled1.symm ▸ hf)).trans (installActiveMapping_preserves_kernel_ram hinv (pageAddr start idx) e hf)
        · simp [hauth, hinv]
      · simp [hva, hinv]

theorem metalReplacePrefix_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (entries : List (Mapping Data)) (limit : Option Nat) (idx : Nat)
    (hinv : MetalInv c) (hpool : entriesAllocNeeded entries ≤ c.privPool.length) :
    let (c', out) := metalReplacePrefix c start entries limit idx
    let (s', sout) := replacePrefix (metalAlpha c) start entries limit idx
    MetalInv c' ∧ metalAlpha c' = s' ∧ out = sout := by
  induction entries generalizing c limit idx with
  | nil => exact ⟨hinv, rfl, rfl⟩
  | cons e rest ih =>
    simp only [metalReplacePrefix, replacePrefix]
    simp only [entriesAllocNeeded] at hpool
    have h1 : mappingNeedsFrame e ≤ c.privPool.length := by omega
    cases limit with
    | some k =>
      cases k with
      | zero => exact ⟨hinv, rfl, rfl⟩
      | succ k' =>
        by_cases hva : isValidUserPage (pageAddr start idx) = true
        · simp only [hva, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          by_cases hauth : isAuthorized (metalAlpha c) e = true
          · simp only [hauth, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            have hvalidva : validUserPage (pageAddr start idx) := (isValidUserPage_iff _).mp hva
            have hauthP : authorizedMapping (metalAlpha c) e := by
              cases e with
              | shared _ _ f => simp [isAuthorized, authorizedMapping] at hauth ⊢; exact hauth
              | _ => trivial
            have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hvalidva) hauthP
            have hα1 := installActiveMapping_alpha hinv (pageAddr start idx) e h1
            have hle1 := installActiveMapping_pool_le c (pageAddr start idx) e
            have hrec := ih (installActiveMapping c (pageAddr start idx) e) (Option.map (· - 1) (some (k' + 1))) (idx + 1) hinv1 (by omega)
            rw [hα1] at hrec
            exact hrec
          · simp [hauth, hinv]
        · simp [hva, hinv]
    | none =>
      by_cases hva : isValidUserPage (pageAddr start idx) = true
      · simp only [hva, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        by_cases hauth : isAuthorized (metalAlpha c) e = true
        · simp only [hauth, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          have hvalidva : validUserPage (pageAddr start idx) := (isValidUserPage_iff _).mp hva
          have hauthP : authorizedMapping (metalAlpha c) e := by
            cases e with
            | shared _ _ f => simp [isAuthorized, authorizedMapping] at hauth ⊢; exact hauth
            | _ => trivial
          have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hvalidva) hauthP
          have hα1 := installActiveMapping_alpha hinv (pageAddr start idx) e h1
          have hle1 := installActiveMapping_pool_le c (pageAddr start idx) e
          have hrec := ih (installActiveMapping c (pageAddr start idx) e) none (idx + 1) hinv1 (by omega)
          rw [hα1] at hrec
          exact hrec
        · simp [hauth, hinv]
      · simp [hva, hinv]

def metalEditPrefix {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64) (edit : EditKind)
    (rem : Nat) (limit : Option Nat) (idx : Nat) :
    MetalMachineState SpaceId Regs Fx Data × OpOutcome SpaceId Fx :=
  match rem with
  | 0 => (c, .ok)
  | r + 1 =>
    match limit with
    | some 0 => (c, .partialFailure idx .needPages)
    | _ =>
      let va := pageAddr start idx
      let cur := (metalAlpha c).spaces c.active va
      let next := editOnePage c.zeroData (metalAlpha c).sharedRam edit cur
      metalEditPrefix (installActiveMapping c va next) start edit r (limit.map (· - 1)) (idx + 1)

theorem editOnePage_needsFrame_le {Data : Type} (zd : Data) (sram : BitVec 64 → Data)
    (edit : EditKind) (cur : Mapping Data) :
    mappingNeedsFrame (editOnePage zd sram edit cur) ≤ editAllocNeeded edit 1 := by
  cases edit <;> simp [editOnePage, editAllocNeeded, mappingNeedsFrame]
  all_goals (cases cur <;> simp)

theorem metalEditPrefix_safe_unconditional {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64) (edit : EditKind)
    (rem : Nat) (limit : Option Nat) (idx : Nat)
    (hinv : MetalInv c)
    (hrange : ∀ k, k < rem → validUserPage (pageAddr start (idx + k))) :
    let (c', _) := metalEditPrefix c start edit rem limit idx
    MetalInv c' ∧ c'.ledger = c.ledger ∧
    (∀ f, c.ledger f = .callerOwned → c'.ram f = c.ram f) := by
  induction rem generalizing c limit idx with
  | zero => exact ⟨hinv, rfl, fun _ _ => rfl⟩
  | succ r ih =>
    simp only [metalEditPrefix]
    have hva : validUserPage (pageAddr start idx) := by simpa using hrange 0 (Nat.zero_lt_succ r)
    have hnextRange : ∀ k, k < r → validUserPage (pageAddr start (idx + 1 + k)) := by
      intro k hk
      have h := hrange (k + 1) (by omega)
      have heq : idx + (k + 1) = idx + 1 + k := by omega
      rwa [heq] at h
    have hv := metalInv_implies_valid hinv
    have hauth := editOnePage_authorized hv (pageAddr start idx) edit
    cases limit with
    | some k =>
      cases k with
      | zero => exact ⟨hinv, rfl, fun _ _ => rfl⟩
      | succ k' =>
        let next := editOnePage c.zeroData (metalAlpha c).sharedRam edit ((metalAlpha c).spaces c.active (pageAddr start idx))
        have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauth
        have hled1 := installActiveMapping_ledger c (pageAddr start idx) next
        have hrec := ih (installActiveMapping c (pageAddr start idx) next) (Option.map (· - 1) (some (k' + 1))) (idx + 1) hinv1 hnextRange
        refine ⟨hrec.1, hrec.2.1.trans hled1, fun f hf => ?_⟩
        exact (hrec.2.2 f (hled1.symm ▸ hf)).trans (installActiveMapping_preserves_kernel_ram hinv (pageAddr start idx) next hf)
    | none =>
      let next := editOnePage c.zeroData (metalAlpha c).sharedRam edit ((metalAlpha c).spaces c.active (pageAddr start idx))
      have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauth
      have hled1 := installActiveMapping_ledger c (pageAddr start idx) next
      have hrec := ih (installActiveMapping c (pageAddr start idx) next) none (idx + 1) hinv1 hnextRange
      refine ⟨hrec.1, hrec.2.1.trans hled1, fun f hf => ?_⟩
      exact (hrec.2.2 f (hled1.symm ▸ hf)).trans (installActiveMapping_preserves_kernel_ram hinv (pageAddr start idx) next hf)

theorem metalEditPrefix_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64) (edit : EditKind)
    (rem : Nat) (limit : Option Nat) (idx : Nat)
    (hinv : MetalInv c) (hpool : editAllocNeeded edit rem ≤ c.privPool.length)
    (hrange : ∀ k, k < rem → validUserPage (pageAddr start (idx + k))) :
    let (c', out) := metalEditPrefix c start edit rem limit idx
    let (s', sout) := editPrefix (metalAlpha c) start edit rem limit idx
    MetalInv c' ∧ metalAlpha c' = s' ∧ out = sout := by
  induction rem generalizing c limit idx with
  | zero => exact ⟨hinv, rfl, rfl⟩
  | succ r ih =>
    simp only [metalEditPrefix, editPrefix]
    have hva : validUserPage (pageAddr start idx) := by simpa using hrange 0 (Nat.zero_lt_succ r)
    have hnextRange : ∀ k, k < r → validUserPage (pageAddr start (idx + 1 + k)) := by
      intro k hk
      have h := hrange (k + 1) (by omega)
      have heq : idx + (k + 1) = idx + 1 + k := by omega
      rwa [heq] at h
    have hv := metalInv_implies_valid hinv
    have hauth := editOnePage_authorized hv (pageAddr start idx) edit
    have hsplit : editAllocNeeded edit (r + 1) = editAllocNeeded edit 1 + editAllocNeeded edit r := by
      cases edit <;> simp [editAllocNeeded] <;> omega
    cases limit with
    | some k =>
      cases k with
      | zero => exact ⟨hinv, rfl, rfl⟩
      | succ k' =>
        set next := editOnePage c.zeroData (metalAlpha c).sharedRam edit ((metalAlpha c).spaces c.active (pageAddr start idx))
        have hnf : mappingNeedsFrame next ≤ editAllocNeeded edit 1 :=
          editOnePage_needsFrame_le c.zeroData (metalAlpha c).sharedRam edit ((metalAlpha c).spaces c.active (pageAddr start idx))
        have h1 : mappingNeedsFrame next ≤ c.privPool.length := by omega
        have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauth
        have hα1 := installActiveMapping_alpha hinv (pageAddr start idx) next h1
        have hle1 := installActiveMapping_pool_le c (pageAddr start idx) next
        have hrec := ih (installActiveMapping c (pageAddr start idx) next) (Option.map (· - 1) (some (k' + 1))) (idx + 1) hinv1 (by omega) hnextRange
        rw [hα1] at hrec
        exact hrec
    | none =>
      set next := editOnePage c.zeroData (metalAlpha c).sharedRam edit ((metalAlpha c).spaces c.active (pageAddr start idx))
      have hnf : mappingNeedsFrame next ≤ editAllocNeeded edit 1 :=
        editOnePage_needsFrame_le c.zeroData (metalAlpha c).sharedRam edit ((metalAlpha c).spaces c.active (pageAddr start idx))
      have h1 : mappingNeedsFrame next ≤ c.privPool.length := by omega
      have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauth
      have hα1 := installActiveMapping_alpha hinv (pageAddr start idx) next h1
      have hle1 := installActiveMapping_pool_le c (pageAddr start idx) next
      have hrec := ih (installActiveMapping c (pageAddr start idx) next) none (idx + 1) hinv1 (by omega) hnextRange
      rw [hα1] at hrec
      exact hrec

def metalWriteEntries {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (dst : BitVec 64)
    (entries : List (Mapping Data)) (idx : Nat) : MetalMachineState SpaceId Regs Fx Data :=
  match entries with
  | []        => c
  | e :: rest => metalWriteEntries (installActiveMapping c (pageAddr dst idx) e) dst rest (idx + 1)

theorem metalWriteEntries_safe_unconditional {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (dst : BitVec 64)
    (entries : List (Mapping Data)) (idx : Nat)
    (hinv : MetalInv c)
    (hrange : ∀ k, k < entries.length → validUserPage (pageAddr dst (idx + k)))
    (hauth : ∀ e ∈ entries, authorizedMapping (metalAlpha c) e) :
    MetalInv (metalWriteEntries c dst entries idx) ∧
    (metalWriteEntries c dst entries idx).ledger = c.ledger ∧
    (∀ f, c.ledger f = .callerOwned → (metalWriteEntries c dst entries idx).ram f = c.ram f) := by
  induction entries generalizing c idx with
  | nil => exact ⟨hinv, rfl, fun _ _ => rfl⟩
  | cons e rest ih =>
    simp only [metalWriteEntries]
    have hva : validUserPage (pageAddr dst idx) := by simpa using hrange 0 (by simp)
    have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) (hauth e (by simp))
    have hled1 := installActiveMapping_ledger c (pageAddr dst idx) e
    have hrec := ih (installActiveMapping c (pageAddr dst idx) e) (idx + 1) hinv1
      (fun k hk => by
        have h := hrange (k + 1) (by simp; omega)
        have heq : idx + (k + 1) = idx + 1 + k := by omega
        rwa [heq] at h)
      (fun e' he' => by
        have h := hauth e' (by simp [he'])
        cases e' with
        | shared acc nx f => simpa [authorizedMapping, metalAlpha, hled1] using h
        | _ => trivial)
    refine ⟨hrec.1, hrec.2.1.trans hled1, fun f hf => ?_⟩
    exact (hrec.2.2 f (hled1.symm ▸ hf)).trans (installActiveMapping_preserves_kernel_ram hinv (pageAddr dst idx) e hf)

theorem metalWriteEntries_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (dst : BitVec 64)
    (entries : List (Mapping Data)) (idx : Nat)
    (hinv : MetalInv c) (hpool : entriesAllocNeeded entries ≤ c.privPool.length)
    (hrange : ∀ k, k < entries.length → validUserPage (pageAddr dst (idx + k)))
    (hauth : ∀ e ∈ entries, authorizedMapping (metalAlpha c) e) :
    MetalInv (metalWriteEntries c dst entries idx) ∧
    metalAlpha (metalWriteEntries c dst entries idx) = writeEntries (metalAlpha c) dst entries idx := by
  induction entries generalizing c idx with
  | nil => exact ⟨hinv, rfl⟩
  | cons e rest ih =>
    simp only [metalWriteEntries, writeEntries]
    simp only [entriesAllocNeeded] at hpool
    have h1 : mappingNeedsFrame e ≤ c.privPool.length := by omega
    have hva : validUserPage (pageAddr dst idx) := by simpa using hrange 0 (by simp)
    have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) (hauth e (by simp))
    have hα1 := installActiveMapping_alpha hinv (pageAddr dst idx) e h1
    have hle1 := installActiveMapping_pool_le c (pageAddr dst idx) e
    have hrec := ih (installActiveMapping c (pageAddr dst idx) e) (idx + 1) hinv1 (by omega)
      (fun k hk => by
        have h := hrange (k + 1) (by simp; omega)
        have heq : idx + (k + 1) = idx + 1 + k := by omega
        rwa [heq] at h)
      (fun e' he' => by rw [hα1]; exact hauth e' (by simp [he']))
    rw [hα1] at hrec
    exact hrec

def metalSwapPairs {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (a b : BitVec 64) :
    Nat → Nat → MetalMachineState SpaceId Regs Fx Data
  | 0, _       => c
  | n + 1, idx =>
    let va := pageAddr a idx
    let vb := pageAddr b idx
    let ma := (metalAlpha c).spaces c.active va
    let mb := (metalAlpha c).spaces c.active vb
    let c1 := installActiveMapping c va mb
    let c2 := installActiveMapping c1 vb ma
    metalSwapPairs c2 a b n (idx + 1)

theorem metalSwapPairs_safe_unconditional {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (a b : BitVec 64)
    (rem idx : Nat) (hinv : MetalInv c)
    (ha : ∀ k, k < rem → validUserPage (pageAddr a (idx + k)))
    (hb : ∀ k, k < rem → validUserPage (pageAddr b (idx + k))) :
    MetalInv (metalSwapPairs c a b rem idx) ∧
    (metalSwapPairs c a b rem idx).ledger = c.ledger ∧
    (∀ f, c.ledger f = .callerOwned → (metalSwapPairs c a b rem idx).ram f = c.ram f) := by
  induction rem generalizing c idx with
  | zero => exact ⟨hinv, rfl, fun _ _ => rfl⟩
  | succ r ih =>
    simp only [metalSwapPairs]
    have hva : validUserPage (pageAddr a idx) := by simpa using ha 0 (Nat.zero_lt_succ r)
    have hvb : validUserPage (pageAddr b idx) := by simpa using hb 0 (Nat.zero_lt_succ r)
    have hv := metalInv_implies_valid hinv
    have hauthA : authorizedMapping (metalAlpha c) ((metalAlpha c).spaces c.active (pageAddr a idx)) := by
      cases hm : (metalAlpha c).spaces c.active (pageAddr a idx) with
      | shared acc nx f => exact hv.shared_is_shared_resource _ _ _ _ _ hm
      | _ => trivial
    have hauthB : authorizedMapping (metalAlpha c) ((metalAlpha c).spaces c.active (pageAddr b idx)) := by
      cases hm : (metalAlpha c).spaces c.active (pageAddr b idx) with
      | shared acc nx f => exact hv.shared_is_shared_resource _ _ _ _ _ hm
      | _ => trivial
    let c1 := installActiveMapping c (pageAddr a idx) ((metalAlpha c).spaces c.active (pageAddr b idx))
    have hinv1 : MetalInv c1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauthB
    have hled1 : c1.ledger = c.ledger := installActiveMapping_ledger c (pageAddr a idx) _
    have hauthA1 : authorizedMapping (metalAlpha c1) ((metalAlpha c).spaces c.active (pageAddr a idx)) := by
      cases hm : (metalAlpha c).spaces c.active (pageAddr a idx) with
      | shared acc nx f =>
        have h := hv.shared_is_shared_resource _ _ _ _ _ hm
        simpa [authorizedMapping, metalAlpha, hled1] using h
      | _ => trivial
    let c2 := installActiveMapping c1 (pageAddr b idx) ((metalAlpha c).spaces c.active (pageAddr a idx))
    have hinv2 : MetalInv c2 := installActiveMapping_preserves_inv hinv1 (fun _ => hvb) hauthA1
    have hled2 : c2.ledger = c1.ledger := installActiveMapping_ledger c1 (pageAddr b idx) _
    have hrec := ih c2 (idx + 1) hinv2
      (fun k hk => by
        have h := ha (k + 1) (by omega)
        have heq : idx + (k + 1) = idx + 1 + k := by omega
        rwa [heq] at h)
      (fun k hk => by
        have h := hb (k + 1) (by omega)
        have heq : idx + (k + 1) = idx + 1 + k := by omega
        rwa [heq] at h)
    refine ⟨hrec.1, hrec.2.1.trans (hled2.trans hled1), fun f hf => ?_⟩
    have hf1 : c1.ledger f = .callerOwned := hled1.symm ▸ hf
    have hf2 : c2.ledger f = .callerOwned := hled2.symm ▸ hf1
    exact (hrec.2.2 f hf2).trans
      ((installActiveMapping_preserves_kernel_ram hinv1 (pageAddr b idx) _ hf1).trans
        (installActiveMapping_preserves_kernel_ram hinv (pageAddr a idx) _ hf))

theorem metalSwapPairs_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (a b : BitVec 64)
    (rem idx : Nat) (hinv : MetalInv c) (hpool : 2 * rem ≤ c.privPool.length)
    (ha : ∀ k, k < rem → validUserPage (pageAddr a (idx + k)))
    (hb : ∀ k, k < rem → validUserPage (pageAddr b (idx + k))) :
    MetalInv (metalSwapPairs c a b rem idx) ∧
    metalAlpha (metalSwapPairs c a b rem idx) = swapPairs (metalAlpha c) a b rem idx := by
  induction rem generalizing c idx with
  | zero => exact ⟨hinv, rfl⟩
  | succ r ih =>
    simp only [metalSwapPairs, swapPairs]
    have hmnB0 : mappingNeedsFrame ((metalAlpha c).spaces c.active (pageAddr b idx)) ≤ 1 := by
      cases (metalAlpha c).spaces c.active (pageAddr b idx) <;> simp [mappingNeedsFrame]
    have h1 : mappingNeedsFrame ((metalAlpha c).spaces c.active (pageAddr b idx)) ≤ c.privPool.length := by omega
    have hva : validUserPage (pageAddr a idx) := by simpa using ha 0 (Nat.zero_lt_succ r)
    have hvb : validUserPage (pageAddr b idx) := by simpa using hb 0 (Nat.zero_lt_succ r)
    have hv := metalInv_implies_valid hinv
    have hauthA : authorizedMapping (metalAlpha c) ((metalAlpha c).spaces c.active (pageAddr a idx)) := by
      cases hm : (metalAlpha c).spaces c.active (pageAddr a idx) with
      | shared acc nx f => exact hv.shared_is_shared_resource _ _ _ _ _ hm
      | _ => trivial
    have hauthB : authorizedMapping (metalAlpha c) ((metalAlpha c).spaces c.active (pageAddr b idx)) := by
      cases hm : (metalAlpha c).spaces c.active (pageAddr b idx) with
      | shared acc nx f => exact hv.shared_is_shared_resource _ _ _ _ _ hm
      | _ => trivial
    have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauthB
    have hα1 := installActiveMapping_alpha hinv (pageAddr a idx) ((metalAlpha c).spaces c.active (pageAddr b idx)) h1
    have hle1 := installActiveMapping_pool_le c (pageAddr a idx) ((metalAlpha c).spaces c.active (pageAddr b idx))
    have hmnB : mappingNeedsFrame ((metalAlpha c).spaces c.active (pageAddr b idx)) ≤ 1 := by
      cases (metalAlpha c).spaces c.active (pageAddr b idx) <;> simp [mappingNeedsFrame]
    have hmnA : mappingNeedsFrame ((metalAlpha c).spaces c.active (pageAddr a idx)) ≤ 1 := by
      cases (metalAlpha c).spaces c.active (pageAddr a idx) <;> simp [mappingNeedsFrame]
    have h1' : mappingNeedsFrame ((metalAlpha c).spaces c.active (pageAddr a idx)) ≤
        (installActiveMapping c (pageAddr a idx) ((metalAlpha c).spaces c.active (pageAddr b idx))).privPool.length := by omega
    have hauthA1 : authorizedMapping (metalAlpha (installActiveMapping c (pageAddr a idx) ((metalAlpha c).spaces c.active (pageAddr b idx))))
        ((metalAlpha c).spaces c.active (pageAddr a idx)) := by rw [hα1]; exact hauthA
    have hinv2 := installActiveMapping_preserves_inv hinv1 (fun _ => hvb) hauthA1
    have hα2 := installActiveMapping_alpha hinv1 (pageAddr b idx) ((metalAlpha c).spaces c.active (pageAddr a idx)) h1'
    have hle2 := installActiveMapping_pool_le (installActiveMapping c (pageAddr a idx) ((metalAlpha c).spaces c.active (pageAddr b idx))) (pageAddr b idx) ((metalAlpha c).spaces c.active (pageAddr a idx))
    rw [hα1] at hα2
    have hrec := ih _ (idx + 1) hinv2 (by omega)
      (fun k hk => by
        have h := ha (k + 1) (by omega)
        have heq : idx + (k + 1) = idx + 1 + k := by omega
        rwa [heq] at h)
      (fun k hk => by
        have h := hb (k + 1) (by omega)
        have heq : idx + (k + 1) = idx + 1 + k := by omega
        rwa [heq] at h)
    rw [hα2] at hrec
    exact hrec

/-- **Unified Concrete Transition Function for all 13 `ArchOp`s in `arch-metal`**. -/
def metalStep {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) :
    ArchOp SpaceId Regs Fx Data →
    Option (MetalMachineState SpaceId Regs Fx Data × OpOutcome SpaceId Fx)
  | .createSpace sid =>
    match c.lifecycle sid with
    | .uncreated =>
      some ({ c with
                lifecycle := fun x => if x = sid then .parked else c.lifecycle x
                pt        := fun x a => if x = sid then .absent else c.pt x a },
            .ok)
    | _ => some (c, .failed .unsupported)

  | .activate incoming =>
    match c.lifecycle incoming with
    | .parked =>
      let displaced := c.active
      some ({ c with
                active    := incoming
                lifecycle := fun x =>
                  if x = incoming then .active
                  else if x = displaced then .parked
                  else c.lifecycle x },
            .swappedActive displaced)
    | _ => some (c, .failed .unsupported)

  | .userFork child =>
    match c.lifecycle child with
    | .parked => some (metalUserFork c child, .ok)
    | _       => some (c, .failed .unsupported)

  | .destroySpace sid =>
    match c.lifecycle sid with
    | .parked =>
      let c1 := releaseSpace c sid
      some ({ c1 with lifecycle := fun x => if x = sid then .destroyed else c1.lifecycle x }, .ok)
    | _ => some (c, .failed .unsupported)

  | .freeUserPages =>
    let c1 := releaseSpace c c.active
    some ({ c1 with
              ledger := fun f =>
                if c1.ledger f = .privateBacking c1.active then .returned else c1.ledger f },
          .ok)

  | .replaceMappings start entries budget =>
    some (metalReplacePrefix c start entries budget 0)

  | .fillMappings start count entry budget =>
    some (metalReplacePrefix c start (List.replicate count entry) budget 0)

  | .editMappings start count edit budget =>
    if !isValidUserRange start count then
      some (c, .partialFailure 0 .invalidAddress)
    else
      match editPrecheck (metalAlpha c) start edit count with
      | some err => some (c, .partialFailure 0 err)
      | none     => some (metalEditPrefix c start edit count budget 0)

  | .aliasMappings src dst count budget =>
    if !isValidUserRange src count || !isValidUserRange dst count then
      some (c, .failed .invalidAddress)
    else
      match budget with
      | some _ => some (c, .failed .needPages)
      | none   =>
        let snap := snapshotRange (metalAlpha c) src count
        some (metalWriteEntries c dst snap 0, .ok)

  | .swapMappings a b count budget =>
    if !isValidUserRange a count || !isValidUserRange b count then
      some (c, .failed .invalidAddress)
    else
      match budget with
      | some _ => some (c, .failed .needPages)
      | none   => some (metalSwapPairs c a b count 0, .ok)

  | .supplyPages donated reclaimed =>
    let acc := countAccepted c.ledger donated
    let recl := countReclaimed c.ledger reclaimed
    some ({ c with ledger := applySupplyLedger c.ledger donated reclaimed },
          .supplied acc recl)

  | .execute maxTime eff =>
    if maxTime == 0 then
      some (c, .executed .irq)
    else
      let c1 := metalApplyGuestOps c eff.writes
      some ({ c1 with regs := eff.postRegs, fx := eff.postFx }, .executed eff.event)

  | .switchFx newFx =>
    some ({ c with fx := newFx }, .swappedFx c.fx)

-- ============================================================================
-- 9. Complete, Genuinely Inhabited `MachineRefinement` Witness for `arch-metal`
-- ============================================================================

/-- Conservative state-dependent upper bound on the number of fresh private frames
    an `ArchOp` may consume from `c.privPool`:
    - Unmapping (`fillMappings` with `.absent`, `editMappings` with `.discard`,
      `replaceMappings` with non-private entries) has bound **0**.
    - Guest execution (`execute`) counts **only** writes that actually hit
      `.reserved .writable` or `.cowShared .writable` (writing 100 times to an
      already-`.ownedExclusive` or `.borrowed` page has bound **0**).
    - Note: overwriting an existing `.ownedExclusive` page or swapping ranges can
      reuse frames, so this is a sound upper bound (not claimed minimal). -/
def allocUpperBound {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) : ArchOp SpaceId Regs Fx Data → Nat
  | .replaceMappings _ entries _ => entriesAllocNeeded entries
  | .fillMappings _ count e _    => count * mappingNeedsFrame e
  | .editMappings _ count edit _ => editAllocNeeded edit count
  | .aliasMappings src _ count _ => entriesAllocNeeded (snapshotRange (metalAlpha c) src count)
  | .swapMappings _ _ count _    => 2 * count
  | .execute maxTime eff         => if maxTime == 0 then 0 else guestOpsAllocNeeded c eff.writes
  | _                            => 0

theorem entriesAllocNeeded_replicate {Data : Type} (n : Nat) (e : Mapping Data) :
    entriesAllocNeeded (List.replicate n e) = n * mappingNeedsFrame e := by
  induction n with
  | zero => simp [entriesAllocNeeded]
  | succ k ih => simp [List.replicate_succ, entriesAllocNeeded, ih, Nat.succ_mul, Nat.add_comm]

/-- **Authoritative Fallible Concrete Transition for `arch-metal`**:
    Explicitly distinguishes successful completion (`.ok (c', out)`) from resource
    exhaustion (`.error .outOfMemory`, leaving state `c` unchanged). -/
def metalCheckedStep {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data)
    (op : ArchOp SpaceId Regs Fx Data) :
    Except StepError (MetalMachineState SpaceId Regs Fx Data × OpOutcome SpaceId Fx) :=
  if allocUpperBound c op ≤ c.privPool.length then
    match metalStep c op with
    | some res => .ok res
    | none     => .error .outOfMemory
  else
    .error .outOfMemory

/-- Per-operation refinement of the underlying total step `metalStep` whenever
    `allocUpperBound c op ≤ c.privPool.length`. -/
theorem metalStep_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (op : ArchOp SpaceId Regs Fx Data)
    (hinv : MetalInv c) (hv : ValidState (metalAlpha c))
    (hcan : allocUpperBound c op ≤ c.privPool.length) :
    ∃ c' out, metalStep c op = some (c', out) ∧
      MetalInv c' ∧
      metalAlpha c' = (ArchAbi.Machine.step (metalAlpha c) op).1 ∧
      out = (ArchAbi.Machine.step (metalAlpha c) op).2 := by
    cases op with
    | createSpace sid =>
      simp only [metalStep, ArchAbi.Machine.step, metalAlpha]
      cases hlc : c.lifecycle sid with
      | uncreated =>
        have hne : c.active ≠ sid := by
          intro heq; have h1 := hinv.active_live; rw [heq, hlc] at h1; cases h1
        refine ⟨_, .ok, rfl, ?_, ?_, rfl⟩
        · exact {
            active_live := by simp [hne, hinv.active_live]
            active_unique := by
              intro x hx; by_cases hxs : x = sid
              · subst hxs; simp at hx
              · simp only [hxs, ↓reduceIte] at hx; exact hinv.active_unique x hx
            dead_spaces_empty := by
              intro x a hd; by_cases hxs : x = sid
              · subst hxs; simp at hd
              · simp only [hxs, ↓reduceIte] at hd ⊢; exact hinv.dead_spaces_empty x a hd
            mapped_addrs_valid := by
              intro x a hne'; by_cases hxs : x = sid
              · subst hxs; simp at hne'
              · simp only [hxs, ↓reduceIte] at hne'; exact hinv.mapped_addrs_valid x a hne'
            exclusive_unique := by
              intro x a acc nx f hm; by_cases hxs : x = sid
              · subst hxs; simp at hm
              · simp only [hxs, ↓reduceIte] at hm
                have hex := hinv.exclusive_unique x a acc nx f hm
                refine ⟨hex.1, hex.2.1, ?_⟩
                intro x' a' hu
                by_cases hxs' : x' = sid
                · simp [hxs', pteUsesFrame] at hu
                · simp only [hxs', ↓reduceIte] at hu; exact hex.2.2 x' a' hu
            cow_valid := by
              intro x a acc nx f hm; by_cases hxs : x = sid
              · subst hxs; simp at hm
              · simp only [hxs, ↓reduceIte] at hm; exact hinv.cow_valid x a acc nx f hm
            borrowed_valid := by
              intro x a acc nx f hm; by_cases hxs : x = sid
              · subst hxs; simp at hm
              · simp only [hxs, ↓reduceIte] at hm; exact hinv.borrowed_valid x a acc nx f hm
            pool_nodup := hinv.pool_nodup
            pool_fresh := by
              intro f hf; have hfr := hinv.pool_fresh f hf
              refine ⟨hfr.1, ?_⟩
              intro x a hu
              by_cases hxs : x = sid
              · simp [hxs, pteUsesFrame] at hu
              · simp only [hxs, ↓reduceIte] at hu; exact hfr.2 x a hu
            mappedVas_complete := by
              intro x a hne; by_cases hxs : x = sid
              · simp [hxs] at hne
              · simp only [hxs, ↓reduceIte] at hne; exact hinv.mappedVas_complete x a hne
            refCount_exact := by
              intro f hun
              rcases hinv.refCount_exact f hun with ⟨holders, hndH, hlenH, hmemH⟩
              refine ⟨holders, hndH, hlenH, fun x a => ?_⟩
              rw [hmemH x a]
              by_cases hxs : x = sid
              · subst hxs; simp [hinv.dead_spaces_empty x a (Or.inl hlc), pteUsesFrame]
              · simp [hxs]
            space_frame_unique := by
              intro x a₁ a₂ f hun h1 h2
              by_cases hxs : x = sid
              · simp [hxs, pteUsesFrame] at h1
              · simp only [hxs, ↓reduceIte] at h1 h2; exact hinv.space_frame_unique x a₁ a₂ f hun h1 h2
          }
        · congr 1; funext x a; by_cases hxs : x = sid <;> simp [hxs, abstractPte]
      | active | parked | destroyed =>
        exact ⟨c, .failed .unsupported, rfl, hinv, rfl, rfl⟩

    | activate incoming =>
      simp only [metalStep, ArchAbi.Machine.step, metalAlpha]
      cases hlc : c.lifecycle incoming with
      | parked =>
        refine ⟨_, .swappedActive c.active, rfl, ?_, rfl, rfl⟩
        exact {
          active_live := by simp
          active_unique := by
            intro x hx; by_cases hxi : x = incoming
            · exact hxi
            · simp only [hxi, ↓reduceIte] at hx
              by_cases hxa : x = c.active
              · simp only [hxa, ↓reduceIte] at hx; cases hx
              · simp only [hxa, ↓reduceIte] at hx; exact absurd (hinv.active_unique x hx) hxa
          dead_spaces_empty := by
            intro x a hd; by_cases hxi : x = incoming
            · subst hxi; simp at hd
            · simp only [hxi, ↓reduceIte] at hd
              by_cases hxa : x = c.active
              · subst hxa; simp at hd
              · simp only [hxa, ↓reduceIte] at hd; exact hinv.dead_spaces_empty x a hd
          mapped_addrs_valid := hinv.mapped_addrs_valid
          exclusive_unique := hinv.exclusive_unique
          cow_valid := hinv.cow_valid
          borrowed_valid := hinv.borrowed_valid
          pool_nodup := hinv.pool_nodup
          pool_fresh := hinv.pool_fresh
          mappedVas_complete := hinv.mappedVas_complete
          refCount_exact := hinv.refCount_exact
          space_frame_unique := hinv.space_frame_unique
        }
      | uncreated | active | destroyed =>
        exact ⟨c, .failed .unsupported, rfl, hinv, rfl, rfl⟩

    | userFork child =>
      simp only [metalStep]
      cases hlc : c.lifecycle child with
      | parked =>
        have hne : c.active ≠ child := by
          intro h; have := hinv.active_live; rw [h, hlc] at this; cases this
        refine ⟨metalUserFork c child, .ok, rfl,
          metalUserFork_preserves_inv c child hinv hlc,
          metalUserFork_refines c child hlc hne, by simp [ArchAbi.Machine.step, metalAlpha, hlc]⟩
      | uncreated | active | destroyed =>
        exact ⟨c, .failed .unsupported, rfl, hinv,
          by simp [ArchAbi.Machine.step, metalAlpha, hlc],
          by simp [ArchAbi.Machine.step, metalAlpha, hlc]⟩

    | destroySpace sid =>
      simp only [metalStep, ArchAbi.Machine.step, metalAlpha]
      cases hlc : c.lifecycle sid with
      | parked =>
        have hne : c.active ≠ sid := by
          intro heq; subst heq; rw [hinv.active_live] at hlc; cases hlc
        have hinv1 := releaseSpace_preserves_inv hinv sid
        have hf1 := releaseSpace_fields c sid
        refine ⟨_, .ok, rfl, ?_, ?_, rfl⟩
        · exact {
            active_live := by simp [hf1.1, hne, hf1.2.1, hinv.active_live]
            active_unique := by
              intro x hx; by_cases hxs : x = sid
              · subst hxs; simp at hx
              · simp only [hxs, ↓reduceIte, hf1.2.1] at hx
                rw [hf1.1]; exact hinv.active_unique x hx
            dead_spaces_empty := by
              intro x a hd; by_cases hxs : x = sid
              · subst hxs; rw [releaseSpace_pt hinv x x a]; simp
              · simp only [hxs, ↓reduceIte, hf1.2.1] at hd
                rw [releaseSpace_pt hinv sid x a]; simp only [hxs, ↓reduceIte]
                exact hinv.dead_spaces_empty x a hd
            mapped_addrs_valid := hinv1.mapped_addrs_valid
            exclusive_unique := hinv1.exclusive_unique
            cow_valid := hinv1.cow_valid
            borrowed_valid := hinv1.borrowed_valid
            pool_nodup := hinv1.pool_nodup
            pool_fresh := hinv1.pool_fresh
            mappedVas_complete := hinv1.mappedVas_complete
            refCount_exact := hinv1.refCount_exact
            space_frame_unique := hinv1.space_frame_unique
          }
        · simp only [hf1.1, hf1.2.1, hf1.2.2.1, hf1.2.2.2.1, hf1.2.2.2.2.1, hf1.2.2.2.2.2.1, hf1.2.2.2.2.2.2]
          congr 1; funext x a
          rw [releaseSpace_pt hinv sid x a]
          by_cases hxs : x = sid <;> simp [hxs, abstractPte]
      | uncreated | active | destroyed =>
        exact ⟨c, .failed .unsupported, rfl, hinv, rfl, rfl⟩

    | freeUserPages =>
      simp only [metalStep, ArchAbi.Machine.step, metalAlpha]
      have hinv1 := releaseSpace_preserves_inv hinv c.active
      have hf1 := releaseSpace_fields c c.active
      refine ⟨_, .ok, rfl, ?_, ?_, rfl⟩
      · exact {
          active_live := hinv1.active_live
          active_unique := hinv1.active_unique
          dead_spaces_empty := hinv1.dead_spaces_empty
          mapped_addrs_valid := hinv1.mapped_addrs_valid
          exclusive_unique := by
            intro x a acc nx f hm
            have hex := hinv1.exclusive_unique x a acc nx f hm
            exact ⟨by simp [hex.1], hex.2.1, hex.2.2⟩
          cow_valid := by
            intro x a acc nx f hm
            have hc := hinv1.cow_valid x a acc nx f hm
            exact ⟨by simp [hc.1], hc.2⟩
          borrowed_valid := by
            intro x a acc nx f hm
            have hsr := hinv1.borrowed_valid x a acc nx f hm
            simp [hsr]
          pool_nodup := hinv1.pool_nodup
          pool_fresh := by
            intro f hf; have hfr := hinv1.pool_fresh f hf
            exact ⟨by simp [hfr.1], hfr.2⟩
          mappedVas_complete := hinv1.mappedVas_complete
          refCount_exact := by
            intro f hun
            have hun1 : (releaseSpace c c.active).ledger f = .unallocated := by
              by_cases hp : (releaseSpace c c.active).ledger f = .privateBacking (releaseSpace c c.active).active
              · simp [hp] at hun
              · simpa [hp] using hun
            exact hinv1.refCount_exact f hun1
          space_frame_unique := by
            intro x a₁ a₂ f hun h1 h2
            have hun1 : (releaseSpace c c.active).ledger f = .unallocated := by
              by_cases hp : (releaseSpace c c.active).ledger f = .privateBacking (releaseSpace c c.active).active
              · simp [hp] at hun
              · simpa [hp] using hun
            exact hinv1.space_frame_unique x a₁ a₂ f hun1 h1 h2
        }
      · simp only [hf1.1, hf1.2.1, hf1.2.2.1, hf1.2.2.2.1, hf1.2.2.2.2.1, hf1.2.2.2.2.2.1, hf1.2.2.2.2.2.2]
        congr 1
        · funext x a
          rw [releaseSpace_pt hinv c.active x a]
          by_cases hxa : x = c.active <;> simp [hxa, abstractPte]
        · funext f
          by_cases hp : c.ledger f = .privateBacking c.active <;> simp [hp]

    | replaceMappings start entries budget =>
      have hr := metalReplacePrefix_refines c start entries budget 0 hinv hcan
      exact ⟨(metalReplacePrefix c start entries budget 0).1,
             (metalReplacePrefix c start entries budget 0).2, rfl,
             hr.1, hr.2.1, hr.2.2⟩

    | fillMappings start count entry budget =>
      have hcan' : entriesAllocNeeded (List.replicate count entry) ≤ c.privPool.length := by
        rw [entriesAllocNeeded_replicate]; exact hcan
      have hr := metalReplacePrefix_refines c start (List.replicate count entry) budget 0 hinv hcan'
      exact ⟨(metalReplacePrefix c start (List.replicate count entry) budget 0).1,
             (metalReplacePrefix c start (List.replicate count entry) budget 0).2, rfl,
             hr.1, hr.2.1, hr.2.2⟩

    | editMappings start count edit budget =>
      simp only [metalStep, ArchAbi.Machine.step]
      by_cases hrange : isValidUserRange start count = true
      · simp only [hrange, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        cases hpre : editPrecheck (metalAlpha c) start edit count with
        | some err => exact ⟨c, .partialFailure 0 err, rfl, hinv, rfl, rfl⟩
        | none =>
          have hvr := (isValidUserRange_iff start count).mp hrange
          have hr := metalEditPrefix_refines c start edit count budget 0 hinv hcan
            (fun k hk => by simpa using hvr k hk)
          exact ⟨(metalEditPrefix c start edit count budget 0).1,
                 (metalEditPrefix c start edit count budget 0).2, rfl,
                 hr.1, hr.2.1, hr.2.2⟩
      · simp only [hrange, Bool.not_false, ↓reduceIte]
        exact ⟨c, .partialFailure 0 .invalidAddress, rfl, hinv, rfl, rfl⟩

    | aliasMappings src dst count budget =>
      simp only [metalStep, ArchAbi.Machine.step]
      by_cases hr : (isValidUserRange src count && isValidUserRange dst count) = true
      · have hsrc := (Bool.and_eq_true _ _).mp hr |>.1
        have hdst := (Bool.and_eq_true _ _).mp hr |>.2
        simp only [hsrc, hdst, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
        cases budget with
        | some _ => exact ⟨c, .failed .needPages, rfl, hinv, rfl, rfl⟩
        | none =>
          have hvr := (isValidUserRange_iff dst count).mp hdst
          have hw := metalWriteEntries_refines c dst (snapshotRange (metalAlpha c) src count) 0 hinv hcan
            (fun k hk => by rw [snapshotRange_length] at hk; simpa using hvr k hk)
            (snapshotRange_authorized hv src count)
          exact ⟨metalWriteEntries c dst (snapshotRange (metalAlpha c) src count) 0, .ok, rfl,
                 hw.1, hw.2, rfl⟩
      · simp only [Bool.and_eq_true, not_and] at hr
        by_cases hs : isValidUserRange src count = true
        · have hd : isValidUserRange dst count = false := by
            cases h : isValidUserRange dst count
            · rfl
            · exact absurd h (hr hs)
          simp only [hs, hd, Bool.not_true, Bool.not_false, Bool.false_or, ↓reduceIte]
          exact ⟨c, .failed .invalidAddress, rfl, hinv, rfl, rfl⟩
        · have hsf : isValidUserRange src count = false := by
            cases h : isValidUserRange src count <;> simp_all
          simp only [hsf, Bool.not_false, Bool.true_or, ↓reduceIte]
          exact ⟨c, .failed .invalidAddress, rfl, hinv, rfl, rfl⟩

    | swapMappings a b count budget =>
      simp only [metalStep, ArchAbi.Machine.step]
      by_cases hr : (isValidUserRange a count && isValidUserRange b count) = true
      · have ha := (Bool.and_eq_true _ _).mp hr |>.1
        have hb := (Bool.and_eq_true _ _).mp hr |>.2
        simp only [ha, hb, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
        cases budget with
        | some _ => exact ⟨c, .failed .needPages, rfl, hinv, rfl, rfl⟩
        | none =>
          have hvra := (isValidUserRange_iff a count).mp ha
          have hvrb := (isValidUserRange_iff b count).mp hb
          have hw := metalSwapPairs_refines c a b count 0 hinv hcan
            (fun k hk => by simpa using hvra k hk)
            (fun k hk => by simpa using hvrb k hk)
          exact ⟨metalSwapPairs c a b count 0, .ok, rfl, hw.1, hw.2, rfl⟩
      · simp only [Bool.and_eq_true, not_and] at hr
        by_cases ha : isValidUserRange a count = true
        · have hbf : isValidUserRange b count = false := by
            cases h : isValidUserRange b count
            · rfl
            · exact absurd h (hr ha)
          simp only [ha, hbf, Bool.not_true, Bool.not_false, Bool.false_or, ↓reduceIte]
          exact ⟨c, .failed .invalidAddress, rfl, hinv, rfl, rfl⟩
        · have haf : isValidUserRange a count = false := by
            cases h : isValidUserRange a count <;> simp_all
          simp only [haf, Bool.not_false, Bool.true_or, ↓reduceIte]
          exact ⟨c, .failed .invalidAddress, rfl, hinv, rfl, rfl⟩

    | supplyPages donated reclaimed =>
      simp only [metalStep, ArchAbi.Machine.step, metalAlpha]
      refine ⟨_, .supplied (countAccepted c.ledger donated) (countReclaimed c.ledger reclaimed),
        rfl, ?_, ?_, rfl⟩
      · exact {
          active_live := hinv.active_live
          active_unique := hinv.active_unique
          dead_spaces_empty := hinv.dead_spaces_empty
          mapped_addrs_valid := hinv.mapped_addrs_valid
          exclusive_unique := by
            intro x a acc nx f hm
            have hex := hinv.exclusive_unique x a acc nx f hm
            exact ⟨by simp [applySupplyLedger, hex.1], hex.2.1, hex.2.2⟩
          cow_valid := by
            intro x a acc nx f hm
            have hc := hinv.cow_valid x a acc nx f hm
            exact ⟨by simp [applySupplyLedger, hc.1], hc.2⟩
          borrowed_valid := by
            intro x a acc nx f hm
            have hsr := hinv.borrowed_valid x a acc nx f hm
            simp [applySupplyLedger, hsr]
          pool_nodup := hinv.pool_nodup
          pool_fresh := by
            intro f hf
            have hfr := hinv.pool_fresh f hf
            exact ⟨by simp [applySupplyLedger, hfr.1], hfr.2⟩
          mappedVas_complete := hinv.mappedVas_complete
          refCount_exact := by
            intro f hun
            have hun0 : c.ledger f = .unallocated := by
              cases hl : c.ledger f <;> simp [applySupplyLedger, hl] at hun
              · rfl
              · split at hun <;> cases hun
              · split at hun <;> cases hun
            exact hinv.refCount_exact f hun0
          space_frame_unique := by
            intro x a₁ a₂ f hun h1 h2
            have hun0 : c.ledger f = .unallocated := by
              cases hl : c.ledger f <;> simp [applySupplyLedger, hl] at hun
              · rfl
              · split at hun <;> cases hun
              · split at hun <;> cases hun
            exact hinv.space_frame_unique x a₁ a₂ f hun0 h1 h2
        }
      · congr 1
        funext f
        cases hl : c.ledger f <;> simp [applySupplyLedger, hl]
        · split <;> simp
        · split <;> simp

    | execute maxTime eff =>
      simp only [metalStep, ArchAbi.Machine.step]
      by_cases h0 : maxTime == 0
      · simp only [h0, ↓reduceIte]
        exact ⟨c, .executed .irq, rfl, hinv, rfl, rfl⟩
      · simp only [h0, Bool.false_eq_true, ↓reduceIte]
        have hcan' : guestOpsAllocNeeded c eff.writes ≤ c.privPool.length := by
          simpa [allocUpperBound, h0] using hcan
        have hr := metalApplyGuestOps_refines c eff.writes hinv hcan'
        refine ⟨_, .executed eff.event, rfl, {
          active_live := hr.1.active_live
          active_unique := hr.1.active_unique
          dead_spaces_empty := hr.1.dead_spaces_empty
          mapped_addrs_valid := hr.1.mapped_addrs_valid
          exclusive_unique := hr.1.exclusive_unique
          cow_valid := hr.1.cow_valid
          borrowed_valid := hr.1.borrowed_valid
          pool_nodup := hr.1.pool_nodup
          pool_fresh := hr.1.pool_fresh
          mappedVas_complete := hr.1.mappedVas_complete
          refCount_exact := hr.1.refCount_exact
          space_frame_unique := hr.1.space_frame_unique
        }, ?_, rfl⟩
        exact congrArg (fun m => { m with regs := eff.postRegs, fx := eff.postFx }) hr.2

    | switchFx newFx =>
      exact ⟨{ c with fx := newFx }, .swappedFx c.fx, rfl, {
        active_live := hinv.active_live
        active_unique := hinv.active_unique
        dead_spaces_empty := hinv.dead_spaces_empty
        mapped_addrs_valid := hinv.mapped_addrs_valid
        exclusive_unique := hinv.exclusive_unique
        cow_valid := hinv.cow_valid
        borrowed_valid := hinv.borrowed_valid
        pool_nodup := hinv.pool_nodup
        pool_fresh := hinv.pool_fresh
        mappedVas_complete := hinv.mappedVas_complete
        refCount_exact := hinv.refCount_exact
        space_frame_unique := hinv.space_frame_unique
      }, rfl, rfl⟩

-- ============================================================================
-- 10. Unconditional Safety & Explicit Fallible Step (Safety vs. Completion vs. OOM)
-- ============================================================================

/-- **Unconditional Safety of `metalStep` (ZERO `canRun` / `privPool` assumptions!)**:
    For **every** `MetalInv c` (even when `c.privPool = []`) and **every** `ArchOp`,
    `metalStep c op` ALWAYS preserves:
      1. `MetalInv c'` (structural invariant, no dangling frames, pool Nodup/fresh),
      2. Rust frame condition (modeled RAM): every `callerOwned` frame's contents are untouched. -/
theorem metalStep_safe_unconditional {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (op : ArchOp SpaceId Regs Fx Data) :
    ∃ c' out,
      metalStep c op = some (c', out) ∧
      MetalInv c' ∧
      (∀ f, c.ledger f = .callerOwned → c'.ram f = c.ram f) := by
  have hv := metalInv_implies_valid hinv
  cases op with
  | createSpace sid =>
    rcases metalStep_refines c (.createSpace sid) hinv hv (Nat.zero_le _) with ⟨c', out, hst, hinv', _, _⟩
    refine ⟨c', out, hst, hinv', fun f _ => ?_⟩
    simp only [metalStep] at hst
    cases hlc : c.lifecycle sid <;> simp [hlc] at hst <;> (rcases hst with ⟨rfl, _⟩; rfl)
  | activate incoming =>
    rcases metalStep_refines c (.activate incoming) hinv hv (Nat.zero_le _) with ⟨c', out, hst, hinv', _, _⟩
    refine ⟨c', out, hst, hinv', fun f _ => ?_⟩
    simp only [metalStep] at hst
    cases hlc : c.lifecycle incoming <;> simp [hlc] at hst <;> (rcases hst with ⟨rfl, _⟩; rfl)
  | userFork child =>
    rcases metalStep_refines c (.userFork child) hinv hv (Nat.zero_le _) with ⟨c', out, hst, hinv', _, _⟩
    refine ⟨c', out, hst, hinv', fun f _ => ?_⟩
    simp only [metalStep] at hst
    cases hlc : c.lifecycle child with
    | parked =>
      simp only [hlc] at hst; rcases hst with ⟨rfl, _⟩
      exact congrFun (releaseSpace_fields c child).2.2.1 f
    | uncreated | active | destroyed =>
      simp only [hlc] at hst; rcases hst with ⟨rfl, _⟩; rfl
  | destroySpace sid =>
    rcases metalStep_refines c (.destroySpace sid) hinv hv (Nat.zero_le _) with ⟨c', out, hst, hinv', _, _⟩
    refine ⟨c', out, hst, hinv', fun f _ => ?_⟩
    simp only [metalStep] at hst
    cases hlc : c.lifecycle sid with
    | parked =>
      simp only [hlc] at hst; rcases hst with ⟨rfl, _⟩
      exact congrFun (releaseSpace_fields c sid).2.2.1 f
    | uncreated | active | destroyed =>
      simp only [hlc] at hst; rcases hst with ⟨rfl, _⟩; rfl
  | freeUserPages =>
    rcases metalStep_refines c .freeUserPages hinv hv (Nat.zero_le _) with ⟨c', out, hst, hinv', _, _⟩
    refine ⟨c', out, hst, hinv', fun f _ => ?_⟩
    simp only [metalStep] at hst
    rcases hst with ⟨rfl, _⟩
    exact congrFun (releaseSpace_fields c c.active).2.2.1 f
  | replaceMappings start entries budget =>
    have hs := metalReplacePrefix_safe_unconditional c start entries budget 0 hinv
    exact ⟨(metalReplacePrefix c start entries budget 0).1,
           (metalReplacePrefix c start entries budget 0).2, rfl, hs.1, hs.2.2⟩
  | fillMappings start count entry budget =>
    have hs := metalReplacePrefix_safe_unconditional c start (List.replicate count entry) budget 0 hinv
    exact ⟨(metalReplacePrefix c start (List.replicate count entry) budget 0).1,
           (metalReplacePrefix c start (List.replicate count entry) budget 0).2, rfl, hs.1, hs.2.2⟩
  | editMappings start count edit budget =>
    simp only [metalStep]
    by_cases hrange : isValidUserRange start count = true
    · simp only [hrange, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      cases editPrecheck (metalAlpha c) start edit count with
      | some err => exact ⟨c, .partialFailure 0 err, rfl, hinv, fun _ _ => rfl⟩
      | none =>
        have hvr := (isValidUserRange_iff start count).mp hrange
        have hs := metalEditPrefix_safe_unconditional c start edit count budget 0 hinv
          (fun k hk => by simpa using hvr k hk)
        exact ⟨(metalEditPrefix c start edit count budget 0).1,
               (metalEditPrefix c start edit count budget 0).2, rfl, hs.1, hs.2.2⟩
    · simp only [hrange, Bool.not_false, ↓reduceIte]
      exact ⟨c, .partialFailure 0 .invalidAddress, rfl, hinv, fun _ _ => rfl⟩
  | aliasMappings src dst count budget =>
    simp only [metalStep]
    by_cases hr : (isValidUserRange src count && isValidUserRange dst count) = true
    · have hsrc := (Bool.and_eq_true _ _).mp hr |>.1
      have hdst := (Bool.and_eq_true _ _).mp hr |>.2
      simp only [hsrc, hdst, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
      cases budget with
      | some _ => exact ⟨c, .failed .needPages, rfl, hinv, fun _ _ => rfl⟩
      | none =>
        have hvr := (isValidUserRange_iff dst count).mp hdst
        have hs := metalWriteEntries_safe_unconditional c dst (snapshotRange (metalAlpha c) src count) 0 hinv
          (fun k hk => by rw [snapshotRange_length] at hk; simpa using hvr k hk)
          (snapshotRange_authorized hv src count)
        exact ⟨metalWriteEntries c dst (snapshotRange (metalAlpha c) src count) 0, .ok, rfl,
               hs.1, hs.2.2⟩
    · simp only [Bool.and_eq_true, not_and] at hr
      by_cases hs : isValidUserRange src count = true
      · have hd : isValidUserRange dst count = false := by
          cases h : isValidUserRange dst count
          · rfl
          · exact absurd h (hr hs)
        simp only [hs, hd, Bool.not_true, Bool.not_false, Bool.false_or, ↓reduceIte]
        exact ⟨c, .failed .invalidAddress, rfl, hinv, fun _ _ => rfl⟩
      · have hsf : isValidUserRange src count = false := by
          cases h : isValidUserRange src count <;> simp_all
        simp only [hsf, Bool.not_false, Bool.true_or, ↓reduceIte]
        exact ⟨c, .failed .invalidAddress, rfl, hinv, fun _ _ => rfl⟩
  | swapMappings a b count budget =>
    simp only [metalStep]
    by_cases hr : (isValidUserRange a count && isValidUserRange b count) = true
    · have ha := (Bool.and_eq_true _ _).mp hr |>.1
      have hb := (Bool.and_eq_true _ _).mp hr |>.2
      simp only [ha, hb, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
      cases budget with
      | some _ => exact ⟨c, .failed .needPages, rfl, hinv, fun _ _ => rfl⟩
      | none =>
        have hvra := (isValidUserRange_iff a count).mp ha
        have hvrb := (isValidUserRange_iff b count).mp hb
        have hs := metalSwapPairs_safe_unconditional c a b count 0 hinv
          (fun k hk => by simpa using hvra k hk)
          (fun k hk => by simpa using hvrb k hk)
        exact ⟨metalSwapPairs c a b count 0, .ok, rfl, hs.1, hs.2.2⟩
    · simp only [Bool.and_eq_true, not_and] at hr
      by_cases ha : isValidUserRange a count = true
      · have hbf : isValidUserRange b count = false := by
          cases h : isValidUserRange b count
          · rfl
          · exact absurd h (hr ha)
        simp only [ha, hbf, Bool.not_true, Bool.not_false, Bool.false_or, ↓reduceIte]
        exact ⟨c, .failed .invalidAddress, rfl, hinv, fun _ _ => rfl⟩
      · have haf : isValidUserRange a count = false := by
          cases h : isValidUserRange a count <;> simp_all
        simp only [haf, Bool.not_false, Bool.true_or, ↓reduceIte]
        exact ⟨c, .failed .invalidAddress, rfl, hinv, fun _ _ => rfl⟩
  | supplyPages donated reclaimed =>
    rcases metalStep_refines c (.supplyPages donated reclaimed) hinv hv (Nat.zero_le _) with ⟨c', out, hst, hinv', _, _⟩
    refine ⟨c', out, hst, hinv', fun f _ => ?_⟩
    simp only [metalStep] at hst; rcases hst with ⟨rfl, _⟩; rfl
  | execute maxTime eff =>
    simp only [metalStep]
    by_cases h0 : maxTime == 0
    · simp only [h0, ↓reduceIte]
      exact ⟨c, .executed .irq, rfl, hinv, fun _ _ => rfl⟩
    · simp only [h0, Bool.false_eq_true, ↓reduceIte]
      have hs := metalApplyGuestOps_safe_unconditional c eff.writes hinv
      refine ⟨_, .executed eff.event, rfl, {
        active_live := hs.1.active_live, active_unique := hs.1.active_unique,
        dead_spaces_empty := hs.1.dead_spaces_empty, mapped_addrs_valid := hs.1.mapped_addrs_valid,
        exclusive_unique := hs.1.exclusive_unique, cow_valid := hs.1.cow_valid,
        borrowed_valid := hs.1.borrowed_valid, pool_nodup := hs.1.pool_nodup,
        pool_fresh := hs.1.pool_fresh, mappedVas_complete := hs.1.mappedVas_complete,
        refCount_exact := hs.1.refCount_exact, space_frame_unique := hs.1.space_frame_unique
      }, hs.2.2⟩
  | switchFx newFx =>
    rcases metalStep_refines c (.switchFx newFx) hinv hv (Nat.zero_le _) with ⟨c', out, hst, hinv', _, _⟩
    refine ⟨c', out, hst, hinv', fun f _ => ?_⟩
    simp only [metalStep] at hst; rcases hst with ⟨rfl, _⟩; rfl

/-- **(1) Unconditional Safety of `metalCheckedStep`**:
    Holds for ALL `c` with `MetalInv c` and ALL `op`, regardless of `c.privPool`. -/
theorem metalCheckedStep_safe {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (op : ArchOp SpaceId Regs Fx Data) :
    match metalCheckedStep c op with
    | .ok (c', _) => MetalInv c' ∧ (∀ f, c.ledger f = .callerOwned → c'.ram f = c.ram f)
    | .error .outOfMemory => MetalInv c := by
  by_cases hcan : allocUpperBound c op ≤ c.privPool.length
  · rcases metalStep_safe_unconditional hinv op with ⟨c', out, hst, hinv', hk⟩
    simp [metalCheckedStep, hcan, hst]
    exact ⟨hinv', hk⟩
  · simp [metalCheckedStep, hcan, hinv]

/-- **(2) Successful Completion + Exact Refinement of `metalCheckedStep`**:
    Whenever `allocUpperBound c op ≤ c.privPool.length`, `metalCheckedStep` succeeds
    with `.ok (c', out)` and refines `ArchAbi.Machine.step` exactly. -/
theorem metalCheckedStep_ok {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (op : ArchOp SpaceId Regs Fx Data)
    (hcan : allocUpperBound c op ≤ c.privPool.length) :
    ∃ c' out,
      metalCheckedStep c op = .ok (c', out) ∧
      MetalInv c' ∧
      metalAlpha c' = (ArchAbi.Machine.step (metalAlpha c) op).1 ∧
      out = (ArchAbi.Machine.step (metalAlpha c) op).2 := by
  have hv := metalInv_implies_valid hinv
  rcases metalStep_refines c op hinv hv hcan with ⟨c', out, hst, hinv', hα, hout⟩
  refine ⟨c', out, ?_, hinv', hα, hout⟩
  simp [metalCheckedStep, hcan, hst]

/-- **(3) Explicit OOM Failure of `metalCheckedStep`**:
    Whenever `c.privPool.length < allocUpperBound c op`, `metalCheckedStep` returns
    `.error .outOfMemory` (preserving `c` unchanged). -/
theorem metalCheckedStep_oom {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data)
    (op : ArchOp SpaceId Regs Fx Data)
    (hoom : c.privPool.length < allocUpperBound c op) :
    metalCheckedStep c op = .error .outOfMemory := by
  have hnot : ¬ (allocUpperBound c op ≤ c.privPool.length) := by omega
  simp [metalCheckedStep, hnot]

/-- **Complete Authoritative `arch-metal` Conformance Proof (`MachineRefinement`)**:
    Uses the fallible `metalCheckedStep` as its authoritative `stepConcrete`,
    establishing concrete caller-memory preservation, unconditional safety (`step_safe`), exact forward simulation
    (`step_refines`), and explicit OOM failure (`step_oom`) across all 13 `ArchOp`s. -/
def metalMachineRefinement {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (initPool : List (BitVec 64))
    (hnodup : initPool.Nodup)
    (hpool : ∀ f ∈ initPool, initLedger f = .unallocated) :
    MachineRefinement (MetalMachineState SpaceId Regs Fx Data) SpaceId Regs Fx Data where
  α := metalAlpha
  Inv := MetalInv
  initState := initMetalState initActive zeroData initRegs initFx initLedger initPool
  init_ok := metalInit_ok initActive zeroData initRegs initFx initLedger initPool hnodup hpool
  canRun c op := allocUpperBound c op ≤ c.privPool.length
  stepConcrete := metalCheckedStep
  step_safe := by
    intro c op hinv
    have hs := metalCheckedStep_safe hinv op
    cases hst : metalCheckedStep c op with
    | error e => cases e; trivial
    | ok res => rw [hst] at hs; exact hs.1
  step_refines := fun c op hinv _ hcan => metalCheckedStep_ok hinv op hcan
  step_oom := fun c op _ hnot => metalCheckedStep_oom c op (Nat.lt_of_not_ge hnot)
  callerMemory c := c.ram
  callerMemory_preserved := by
    intro c op c' out hinv hstep f hf
    have hs := metalCheckedStep_safe hinv op
    rw [hstep] at hs
    exact hs.2 f hf


-- ============================================================================
-- 11. Whole-Address-Space Teardown Frame Conservation (Zero Leaks!)
-- ============================================================================

/-- **Whole-Space `freeUserPages` Frame Conservation**:
    Allocating a private page from an initial state with 1-frame pool `[f1]` and then
    executing `metalCheckedStep _ .freeUserPages` leaves:
      - empty mapping (`c2.pt active va = .absent`),
      - **zeroed refcount** (`c2.refCount f1 = 0`),
      - **replenished free pool** (`c2.privPool = [f1]`). -/
theorem alloc_freeUserPages_conserves_pool
    (f1 : BitVec 64) (va : BitVec 64) (hva : isValidUserPage va = true) :
    let c0 : MetalMachineState Bool Unit Unit Nat :=
      initMetalState true 0 () () (fun _ => .unallocated) [f1]
    ∃ c1 c2,
      metalCheckedStep c0 (.replaceMappings va [.privatePage .writable false 42] none) = .ok (c1, .ok) ∧
      c1.privPool = [] ∧
      c1.refCount f1 = 1 ∧
      metalCheckedStep c1 .freeUserPages = .ok (c2, .ok) ∧
      c2.pt true va = .absent ∧
      c2.refCount f1 = 0 ∧
      c2.privPool = [f1] := by
  dsimp only
  set c0 : MetalMachineState Bool Unit Unit Nat :=
    initMetalState true 0 () () (fun _ => .unallocated) [f1]
  have hpa : pageAddr va 0 = va := by simp [pageAddr]
  set c1 := installActiveMapping c0 va (.privatePage .writable false 42)
  have hc1_step : metalCheckedStep c0 (.replaceMappings va [.privatePage .writable false 42] none) = .ok (c1, .ok) := by
    simp [metalCheckedStep, allocUpperBound, entriesAllocNeeded, mappingNeedsFrame,
      metalStep, metalReplacePrefix, hpa, hva, isAuthorized, c0, initMetalState, c1]
  have hc1_eq : c1 = { c0 with
      pt := fun s a => if s = true ∧ a = va then .ownedExclusive .writable false f1 else .absent
      ram := fun f => if f = f1 then 42 else 0
      refCount := fun f => if f = f1 then 1 else 0
      privPool := []
      mappedVas := fun s => if s = true then [va] else [] } := by
    simp [c1, installActiveMapping, allocPrivateAt, releasePrivateAt, c0, initMetalState]
  set c2 : MetalMachineState Bool Unit Unit Nat := { releaseSpace c1 true with
      ledger := fun f => if (releaseSpace c1 true).ledger f = FrameOwner.privateBacking (releaseSpace c1 true).active then .returned else (releaseSpace c1 true).ledger f }
  have hrel1 : releaseSpace c1 true = { c1 with
      pt := fun s a => if s = true ∧ a = va then .absent else c1.pt s a
      refCount := fun f => if f = f1 then 0 else c1.refCount f
      privPool := [f1]
      mappedVas := fun s => if s = true then [] else c1.mappedVas s } := by
    have hmv1 : c1.mappedVas true = [va] := by rw [hc1_eq]; simp
    have hpt1 : c1.pt true va = .ownedExclusive .writable false f1 := by rw [hc1_eq]; simp
    have hpool1 : c1.privPool = [] := by rw [hc1_eq]
    unfold releaseSpace; rw [hmv1]
    simp only [releaseVaList, clearPteAt]
    have hrel_one : releasePrivateAt c1 true va = { c1 with
        pt := fun s a => if s = true ∧ a = va then .absent else c1.pt s a
        refCount := fun f => if f = f1 then 0 else c1.refCount f
        privPool := [f1] } := by
      unfold releasePrivateAt; rw [hpt1, hpool1]
    rw [hrel_one]
    congr 1; funext s a; by_cases h : s = true ∧ a = va <;> simp [h]
  have hc2_step : metalCheckedStep c1 .freeUserPages = .ok (c2, .ok) := by
    have hact1 : c1.active = true := by rw [hc1_eq]; rfl
    simp [metalCheckedStep, allocUpperBound, metalStep, hact1, c2]
  refine ⟨c1, c2, hc1_step, ?_, ?_, hc2_step, ?_, ?_, ?_⟩
  · rw [hc1_eq]
  · rw [hc1_eq]; simp
  · simp [c2, hrel1]
  · simp [c2, hrel1]
  · simp [c2, hrel1]

/-- **End-to-End Alloc → Fork → `destroySpace` Child → `freeUserPages` Parent Conservation**:
    Using the authoritative `metalCheckedStep` throughout:
      1. `createSpace false` (creates parked child),
      2. `replaceMappings va [.privatePage ...]` (pops `f1`, `refCount f1 = 1`),
      3. `userFork false` (forks parent into child, `refCount f1 = 2`),
      4. `destroySpace false` (destroys child via `releaseSpace`, `refCount f1 = 1`, pool still `rest`),
      5. `freeUserPages` (frees parent via `releaseSpace`, `refCount f1 = 0`, **`f1` returned to `privPool`**!).
    Result: `privPool` is restored to the **exact original list `f1 :: rest`** with 0 leaked frames. -/
theorem alloc_fork_destroy_freeUserPages_conserves_all_frames
    (f1 : BitVec 64) (rest : List (BitVec 64)) (va : BitVec 64)
    (hva : isValidUserPage va = true) :
    let c0 : MetalMachineState Bool Unit Unit Nat :=
      initMetalState true 0 () () (fun _ => .unallocated) (f1 :: rest)
    ∃ c1 c2 c3 c4 c5,
      metalCheckedStep c0 (.createSpace false) = .ok (c1, .ok) ∧
      metalCheckedStep c1 (.replaceMappings va [.privatePage .writable false 42] none) = .ok (c2, .ok) ∧
      metalCheckedStep c2 (.userFork false) = .ok (c3, .ok) ∧
      c3.refCount f1 = 2 ∧
      metalCheckedStep c3 (.destroySpace false) = .ok (c4, .ok) ∧
      c4.refCount f1 = 1 ∧
      metalCheckedStep c4 .freeUserPages = .ok (c5, .ok) ∧
      c5.refCount f1 = 0 ∧
      c5.privPool = f1 :: rest := by
  dsimp only
  set c0 : MetalMachineState Bool Unit Unit Nat :=
    initMetalState true 0 () () (fun _ => .unallocated) (f1 :: rest)
  have hpa : pageAddr va 0 = va := by simp [pageAddr]
  set c1 : MetalMachineState Bool Unit Unit Nat := { c0 with
      lifecycle := fun x => if x = false then .parked else c0.lifecycle x
      pt := fun x a => if x = false then .absent else c0.pt x a }
  have hc1_step : metalCheckedStep c0 (.createSpace false) = .ok (c1, .ok) := by
    simp [metalCheckedStep, allocUpperBound, metalStep, c0, initMetalState, c1]
  set c2 := installActiveMapping c1 va (.privatePage .writable false 42)
  have hc2_step : metalCheckedStep c1 (.replaceMappings va [.privatePage .writable false 42] none) = .ok (c2, .ok) := by
    simp [metalCheckedStep, allocUpperBound, entriesAllocNeeded, mappingNeedsFrame,
      metalStep, metalReplacePrefix, hpa, hva, isAuthorized, c1, c0, initMetalState, c2]
  have hc2_eq : c2 = { c1 with
      pt := fun s a => if s = true ∧ a = va then .ownedExclusive .writable false f1 else .absent
      ram := fun f => if f = f1 then 42 else 0
      refCount := fun f => if f = f1 then 1 else 0
      privPool := rest
      mappedVas := fun s => if s = true then [va] else [] } := by
    simp [c2, installActiveMapping, allocPrivateAt, releasePrivateAt, c1, c0, initMetalState]
  set c3 := metalUserFork c2 false
  have hc3_step : metalCheckedStep c2 (.userFork false) = .ok (c3, .ok) := by
    have hlc2 : c2.lifecycle false = .parked := by rw [hc2_eq]; simp [c1]
    simp [metalCheckedStep, allocUpperBound, metalStep, hlc2, c3]
  have hhas2 : spaceHasPrivateOrCow c2 c2.active f1 := by
    refine ⟨va, .writable, false, Or.inl ?_⟩
    rw [hc2_eq]; simp [c1, c0, initMetalState]
  have hc2_mv_f : c2.mappedVas false = [] := by rw [hc2_eq]; simp
  have hc3_core : c3 = metalUserForkCore c2 false := by
    show metalUserForkCore (releaseSpace c2 false) false = metalUserForkCore c2 false
    rw [releaseSpace_of_empty c2 false hc2_mv_f]
  have hc3_rc : c3.refCount f1 = 2 := by
    rw [hc3_core]; simp only [metalUserForkCore, hhas2, ↓reduceIte]
    rw [hc2_eq]; simp
  have hc3_pt : ∀ s a, c3.pt s a = if a = va then .cowShared .writable false f1 else .absent := by
    intro s a
    rw [hc3_core]; simp only [metalUserForkCore]
    have hact2 : c2.active = true := by rw [hc2_eq]; rfl
    rw [hact2, hc2_eq]
    cases s <;> by_cases ha : a = va <;> simp [ha, cowForkPte]
  have hc3_mv : c3.mappedVas false = [va] ∧ c3.mappedVas true = [va] := by
    rw [hc3_core]; simp [metalUserForkCore, hc2_eq, c1, c0, initMetalState]
  have hrel_c3 : releaseSpace c3 false = { c3 with
      pt := fun s a => if s = false ∧ a = va then .absent else c3.pt s a
      refCount := fun f => if f = f1 then c3.refCount f1 - 1 else c3.refCount f
      mappedVas := fun s => if s = false then [] else c3.mappedVas s } := by
    unfold releaseSpace
    rw [hc3_mv.1]
    simp only [releaseVaList, clearPteAt]
    have hrel_one : releasePrivateAt c3 false va = { c3 with
        pt := fun s a => if s = false ∧ a = va then .absent else c3.pt s a
        refCount := fun f => if f = f1 then c3.refCount f1 - 1 else c3.refCount f } := by
      unfold releasePrivateAt
      rw [hc3_pt false va]; simp only [↓reduceIte, hc3_rc]; rfl
    rw [hrel_one]
    congr 1; funext s a; by_cases h : s = false ∧ a = va <;> simp [h]
  set c4 : MetalMachineState Bool Unit Unit Nat := { releaseSpace c3 false with
      lifecycle := fun x => if x = false then .destroyed else (releaseSpace c3 false).lifecycle x }
  have hc4_step : metalCheckedStep c3 (.destroySpace false) = .ok (c4, .ok) := by
    have hlc3 : c3.lifecycle false = .parked := by
      show c2.lifecycle false = .parked; rw [hc2_eq]; simp [c1]
    simp [metalCheckedStep, allocUpperBound, metalStep, hlc3, c4]
  have hc4_rc : c4.refCount f1 = 1 := by
    simp [c4, hrel_c3, hc3_rc]
  have hc4_pt : ∀ s a, c4.pt s a = if s = true ∧ a = va then .cowShared .writable false f1 else .absent := by
    intro s a
    simp only [c4, hrel_c3]
    cases s <;> by_cases ha : a = va <;> simp [ha, hc3_pt]
  have hrel_c4 : releaseSpace c4 true = { c4 with
      pt := fun s a => if s = true ∧ a = va then .absent else c4.pt s a
      refCount := fun f => if f = f1 then 0 else c4.refCount f
      privPool := f1 :: c4.privPool
      mappedVas := fun s => if s = true then [] else c4.mappedVas s } := by
    have hmv4 : c4.mappedVas true = [va] := by simp [c4, hrel_c3, hc3_mv.2]
    unfold releaseSpace
    rw [hmv4]
    simp only [releaseVaList, clearPteAt]
    have hrel_one : releasePrivateAt c4 true va = { c4 with
        pt := fun s a => if s = true ∧ a = va then .absent else c4.pt s a
        refCount := fun f => if f = f1 then 0 else c4.refCount f
        privPool := f1 :: c4.privPool } := by
      unfold releasePrivateAt
      rw [hc4_pt true va]; simp only [and_self, ↓reduceIte, hc4_rc]; rfl
    rw [hrel_one]
    congr 1; funext s a; by_cases h : s = true ∧ a = va <;> simp [h]
  set c5 : MetalMachineState Bool Unit Unit Nat := { releaseSpace c4 true with
      ledger := fun f => if (releaseSpace c4 true).ledger f = .privateBacking (releaseSpace c4 true).active then .returned else (releaseSpace c4 true).ledger f }
  have hc5_step : metalCheckedStep c4 .freeUserPages = .ok (c5, .ok) := by
    have hact4 : c4.active = true := by
      show (releaseSpace c3 false).active = true
      rw [hrel_c3]; show c2.active = true; rw [hc2_eq]; rfl
    simp [metalCheckedStep, allocUpperBound, metalStep, hact4, c5]
  refine ⟨c1, c2, c3, c4, c5, hc1_step, hc2_step, hc3_step, hc3_rc, hc4_step, hc4_rc, hc5_step, ?_, ?_⟩
  · simp [c5, hrel_c4]
  · show (releaseSpace c4 true).privPool = f1 :: rest
    rw [hrel_c4]; dsimp only
    show f1 :: (releaseSpace c3 false).privPool = f1 :: rest
    rw [hrel_c3]; rw [hc3_core]; simp [metalUserForkCore, hc2_eq]

/-- **Fork Overwriting a Non-Empty Parked Child Reclaims the Child's Frame (Zero Leaks!)**:
    Directly covers the two-frame non-empty-child fork scenario via `metalCheckedStep`:
      1. Start with `privPool = [f_child, f_parent]`,
      2. Create `false`, activate `false`, allocate `f_child` in `false` (`refCount f_child = 1`),
      3. Activate `true`, allocate `f_parent` in `true` (`refCount f_parent = 1`, `privPool = []`),
      4. Fork `true` into the **non-empty** parked `false`:
         - `f_child` is immediately reclaimed (`refCount f_child = 0`, `privPool = [f_child]`),
         - `f_parent` becomes COW-shared (`refCount f_parent = 2`),
      5. Destroy `false` (`refCount f_parent = 1`) and `freeUserPages` on `true`
         (`refCount f_parent = 0`, `privPool = [f_parent, f_child]`).
    Both frames are returned; zero frames leaked. -/
theorem fork_overwriting_nonempty_child_conserves_all_frames
    (f_child f_parent : BitVec 64) (hne : f_child ≠ f_parent)
    (va : BitVec 64) (hva : isValidUserPage va = true) :
    let c0 : MetalMachineState Bool Unit Unit Nat :=
      initMetalState true 0 () () (fun _ => .unallocated) [f_child, f_parent]
    ∃ c1 c2 c3 c4 c5 c6 c7 c8,
      metalCheckedStep c0 (.createSpace false) = .ok (c1, .ok) ∧
      metalCheckedStep c1 (.activate false) = .ok (c2, .swappedActive true) ∧
      metalCheckedStep c2 (.replaceMappings va [.privatePage .writable false 11] none) = .ok (c3, .ok) ∧
      metalCheckedStep c3 (.activate true) = .ok (c4, .swappedActive false) ∧
      metalCheckedStep c4 (.replaceMappings va [.privatePage .writable false 22] none) = .ok (c5, .ok) ∧
      c5.privPool = [] ∧
      c5.refCount f_child = 1 ∧
      c5.refCount f_parent = 1 ∧
      metalCheckedStep c5 (.userFork false) = .ok (c6, .ok) ∧
      c6.refCount f_child = 0 ∧
      c6.refCount f_parent = 2 ∧
      c6.privPool = [f_child] ∧
      metalCheckedStep c6 (.destroySpace false) = .ok (c7, .ok) ∧
      c7.refCount f_parent = 1 ∧
      metalCheckedStep c7 .freeUserPages = .ok (c8, .ok) ∧
      c8.refCount f_child = 0 ∧
      c8.refCount f_parent = 0 ∧
      c8.privPool = [f_parent, f_child] := by
  dsimp only
  set c0 : MetalMachineState Bool Unit Unit Nat :=
    initMetalState true 0 () () (fun _ => .unallocated) [f_child, f_parent]
  have hpa : pageAddr va 0 = va := by simp [pageAddr]
  set c1 : MetalMachineState Bool Unit Unit Nat := { c0 with
      lifecycle := fun x => if x = false then .parked else c0.lifecycle x
      pt := fun x a => if x = false then .absent else c0.pt x a }
  have hc1_step : metalCheckedStep c0 (.createSpace false) = .ok (c1, .ok) := by
    simp [metalCheckedStep, allocUpperBound, metalStep, c0, initMetalState, c1]
  set c2 : MetalMachineState Bool Unit Unit Nat := { c1 with
      active := false
      lifecycle := fun x => if x = false then .active else if x = true then .parked else c1.lifecycle x }
  have hc2_step : metalCheckedStep c1 (.activate false) = .ok (c2, .swappedActive true) := by
    simp [metalCheckedStep, allocUpperBound, metalStep, c1, c0, initMetalState, c2]
  set c3 := installActiveMapping c2 va (.privatePage .writable false 11)
  have hc3_step : metalCheckedStep c2 (.replaceMappings va [.privatePage .writable false 11] none) = .ok (c3, .ok) := by
    simp [metalCheckedStep, allocUpperBound, entriesAllocNeeded, mappingNeedsFrame,
      metalStep, metalReplacePrefix, hpa, hva, isAuthorized, c2, c1, c0, initMetalState, c3]
  have hc3_eq : c3 = { c2 with
      pt := fun s a => if s = false ∧ a = va then .ownedExclusive .writable false f_child else .absent
      ram := fun f => if f = f_child then 11 else 0
      refCount := fun f => if f = f_child then 1 else 0
      privPool := [f_parent]
      mappedVas := fun s => if s = false then [va] else [] } := by
    simp [c3, installActiveMapping, allocPrivateAt, releasePrivateAt, c2, c1, c0, initMetalState]
  set c4 : MetalMachineState Bool Unit Unit Nat := { c3 with
      active := true
      lifecycle := fun x => if x = true then .active else if x = false then .parked else c3.lifecycle x }
  have hc4_step : metalCheckedStep c3 (.activate true) = .ok (c4, .swappedActive false) := by
    have hlc3 : c3.lifecycle true = .parked := by rw [hc3_eq]; simp [c2]
    have hact3 : c3.active = false := by rw [hc3_eq]
    simp [metalCheckedStep, allocUpperBound, metalStep, hlc3, hact3, c4]
  set c5 := installActiveMapping c4 va (.privatePage .writable false 22)
  have hc5_step : metalCheckedStep c4 (.replaceMappings va [.privatePage .writable false 22] none) = .ok (c5, .ok) := by
    have hpool4 : c4.privPool = [f_parent] := by show c3.privPool = [f_parent]; rw [hc3_eq]
    simp [metalCheckedStep, allocUpperBound, entriesAllocNeeded, mappingNeedsFrame,
      metalStep, metalReplacePrefix, hpa, hva, isAuthorized, hpool4, c5]
  have hc5_eq : c5 = { c4 with
      pt := fun s a => if s = true ∧ a = va then .ownedExclusive .writable false f_parent
                       else if s = false ∧ a = va then .ownedExclusive .writable false f_child
                       else .absent
      ram := fun f => if f = f_parent then 22 else if f = f_child then 11 else 0
      refCount := fun f => if f = f_parent then 1 else if f = f_child then 1 else 0
      privPool := []
      mappedVas := fun s => if s = true then [va] else if s = false then [va] else [] } := by
    simp [c5, installActiveMapping, allocPrivateAt, releasePrivateAt, c4, hc3_eq]
  have hc5_pool : c5.privPool = [] := by rw [hc5_eq]
  have hc5_rc_c : c5.refCount f_child = 1 := by rw [hc5_eq]; simp [hne]
  have hc5_rc_p : c5.refCount f_parent = 1 := by rw [hc5_eq]; simp
  set c6 := metalUserFork c5 false
  have hc6_step : metalCheckedStep c5 (.userFork false) = .ok (c6, .ok) := by
    have hlc5 : c5.lifecycle false = .parked := by rw [hc5_eq]; simp [c4]
    simp [metalCheckedStep, allocUpperBound, metalStep, hlc5, c6]
  have hrel5 : releaseSpace c5 false = { c5 with
      pt := fun s a => if s = false ∧ a = va then .absent else c5.pt s a
      refCount := fun f => if f = f_child then 0 else c5.refCount f
      privPool := [f_child]
      mappedVas := fun s => if s = false then [] else c5.mappedVas s } := by
    have hmv5 : c5.mappedVas false = [va] := by rw [hc5_eq]; simp
    have hpt5 : c5.pt false va = .ownedExclusive .writable false f_child := by rw [hc5_eq]; simp
    unfold releaseSpace; rw [hmv5]
    simp only [releaseVaList, clearPteAt]
    have hrel_one : releasePrivateAt c5 false va = { c5 with
        pt := fun s a => if s = false ∧ a = va then .absent else c5.pt s a
        refCount := fun f => if f = f_child then 0 else c5.refCount f
        privPool := [f_child] } := by
      unfold releasePrivateAt; rw [hpt5, hc5_pool]
    rw [hrel_one]
    congr 1; funext s a; by_cases h : s = false ∧ a = va <;> simp [h]
  have hhas5 : spaceHasPrivateOrCow (releaseSpace c5 false) (releaseSpace c5 false).active f_parent := by
    refine ⟨va, .writable, false, Or.inl ?_⟩
    rw [hrel5]; simp [hc5_eq, c4]
  have hnohas5 : ¬ spaceHasPrivateOrCow (releaseSpace c5 false) (releaseSpace c5 false).active f_child := by
    rintro ⟨va', a', nx', hp | hp⟩ <;>
    · rw [hrel5] at hp; simp only [hc5_eq, c4, Bool.true_eq_false, false_and, ↓reduceIte] at hp
      by_cases hva' : va' = va
      · simp [hva', hne.symm] at hp
      · simp [hva'] at hp
  have hc6_rc_c : c6.refCount f_child = 0 := by
    show (metalUserForkCore (releaseSpace c5 false) false).refCount f_child = 0
    simp only [metalUserForkCore, hnohas5, ↓reduceIte]
    rw [hrel5]; simp
  have hc6_rc_p : c6.refCount f_parent = 2 := by
    show (metalUserForkCore (releaseSpace c5 false) false).refCount f_parent = 2
    simp only [metalUserForkCore, hhas5, ↓reduceIte]
    rw [hrel5]; simp [hne.symm, hc5_rc_p]
  have hc6_pool : c6.privPool = [f_child] := by
    show (releaseSpace c5 false).privPool = [f_child]
    rw [hrel5]
  have hc6_pt : ∀ s a, c6.pt s a = if a = va then .cowShared .writable false f_parent else .absent := by
    intro s a
    show (metalUserForkCore (releaseSpace c5 false) false).pt s a = _
    simp only [metalUserForkCore]
    rw [hrel5]
    have hact5 : c5.active = true := by rw [hc5_eq]
    rw [hact5, hc5_eq]
    cases s <;> by_cases ha : a = va <;> simp [ha, cowForkPte]
  have hc6_mv : c6.mappedVas false = [va] ∧ c6.mappedVas true = [va] := by
    show (metalUserForkCore (releaseSpace c5 false) false).mappedVas false = [va] ∧
         (metalUserForkCore (releaseSpace c5 false) false).mappedVas true = [va]
    simp only [metalUserForkCore]; rw [hrel5]; simp [hc5_eq, c4]
  have hrel6 : releaseSpace c6 false = { c6 with
      pt := fun s a => if s = false ∧ a = va then .absent else c6.pt s a
      refCount := fun f => if f = f_parent then c6.refCount f_parent - 1 else c6.refCount f
      mappedVas := fun s => if s = false then [] else c6.mappedVas s } := by
    unfold releaseSpace; rw [hc6_mv.1]
    simp only [releaseVaList, clearPteAt]
    have hrel_one : releasePrivateAt c6 false va = { c6 with
        pt := fun s a => if s = false ∧ a = va then .absent else c6.pt s a
        refCount := fun f => if f = f_parent then c6.refCount f_parent - 1 else c6.refCount f } := by
      unfold releasePrivateAt; rw [hc6_pt false va]; simp only [↓reduceIte, hc6_rc_p]; rfl
    rw [hrel_one]
    congr 1; funext s a; by_cases h : s = false ∧ a = va <;> simp [h]
  set c7 : MetalMachineState Bool Unit Unit Nat := { releaseSpace c6 false with
      lifecycle := fun x => if x = false then .destroyed else (releaseSpace c6 false).lifecycle x }
  have hc7_step : metalCheckedStep c6 (.destroySpace false) = .ok (c7, .ok) := by
    have hlc6 : c6.lifecycle false = .parked := by
      show (releaseSpace c5 false).lifecycle false = .parked
      rw [hrel5, hc5_eq]; simp [c4]
    simp [metalCheckedStep, allocUpperBound, metalStep, hlc6, c7]
  have hc7_rc_p : c7.refCount f_parent = 1 := by simp [c7, hrel6, hc6_rc_p]
  have hc7_pt : ∀ s a, c7.pt s a = if s = true ∧ a = va then .cowShared .writable false f_parent else .absent := by
    intro s a; simp only [c7, hrel6]
    cases s <;> by_cases ha : a = va <;> simp [ha, hc6_pt]
  have hrel7 : releaseSpace c7 true = { c7 with
      pt := fun s a => if s = true ∧ a = va then .absent else c7.pt s a
      refCount := fun f => if f = f_parent then 0 else c7.refCount f
      privPool := f_parent :: c7.privPool
      mappedVas := fun s => if s = true then [] else c7.mappedVas s } := by
    have hmv7 : c7.mappedVas true = [va] := by simp [c7, hrel6, hc6_mv.2]
    unfold releaseSpace; rw [hmv7]
    simp only [releaseVaList, clearPteAt]
    have hrel_one : releasePrivateAt c7 true va = { c7 with
        pt := fun s a => if s = true ∧ a = va then .absent else c7.pt s a
        refCount := fun f => if f = f_parent then 0 else c7.refCount f
        privPool := f_parent :: c7.privPool } := by
      unfold releasePrivateAt; rw [hc7_pt true va]; simp only [and_self, ↓reduceIte, hc7_rc_p]; rfl
    rw [hrel_one]
    congr 1; funext s a; by_cases h : s = true ∧ a = va <;> simp [h]
  set c8 : MetalMachineState Bool Unit Unit Nat := { releaseSpace c7 true with
      ledger := fun f => if (releaseSpace c7 true).ledger f = FrameOwner.privateBacking (releaseSpace c7 true).active then .returned else (releaseSpace c7 true).ledger f }
  have hc8_step : metalCheckedStep c7 .freeUserPages = .ok (c8, .ok) := by
    have hact7 : c7.active = true := by
      show (releaseSpace c6 false).active = true
      rw [hrel6]; show (releaseSpace c5 false).active = true
      rw [hrel5, hc5_eq]
    simp [metalCheckedStep, allocUpperBound, metalStep, hact7, c8]
  refine ⟨c1, c2, c3, c4, c5, c6, c7, c8, hc1_step, hc2_step, hc3_step, hc4_step, hc5_step,
    hc5_pool, hc5_rc_c, hc5_rc_p, hc6_step, hc6_rc_c, hc6_rc_p, hc6_pool, hc7_step, hc7_rc_p,
    hc8_step, ?_, ?_, ?_⟩
  · show (releaseSpace c7 true).refCount f_child = 0
    rw [hrel7]; dsimp only; simp only [hne, ↓reduceIte]
    show (releaseSpace c6 false).refCount f_child = 0
    rw [hrel6]; dsimp only; simp only [hne, ↓reduceIte]; exact hc6_rc_c
  · show (releaseSpace c7 true).refCount f_parent = 0
    rw [hrel7]; simp
  · show (releaseSpace c7 true).privPool = [f_parent, f_child]
    rw [hrel7]; dsimp only
    show f_parent :: (releaseSpace c6 false).privPool = [f_parent, f_child]
    rw [hrel6]; exact congrArg (f_parent :: ·) hc6_pool

-- ============================================================================
-- 12. Global Inductive Resource-Conservation Theorem (All 13 ArchOps & Traces)
-- ============================================================================

/-- A physical frame `f` is **managed** by the private-frame allocator in state `c`
    iff it is either currently free in `c.privPool` or currently live (unallocated
    in the external ledger with positive reference count). -/
def isManagedFrame {SpaceId Regs Fx Data : Type}
    (c : MetalMachineState SpaceId Regs Fx Data) (f : BitVec 64) : Prop :=
  f ∈ c.privPool ∨ (c.ledger f = .unallocated ∧ 0 < c.refCount f)

/-- Given a finite duplicate-free list `managed` of all managed frames, the currently
    **live** (allocated private/COW) frames are those not currently in `c.privPool`. -/
def liveFrames {SpaceId Regs Fx Data : Type}
    (c : MetalMachineState SpaceId Regs Fx Data) (managed : List (BitVec 64)) : List (BitVec 64) :=
  managed.filter (fun f => decide (f ∉ c.privPool))

private theorem nodup_length_le_of_subset {α : Type} [DecidableEq α] :
    ∀ (l1 l2 : List α), l1.Nodup → (∀ x, x ∈ l1 → x ∈ l2) → l1.length ≤ l2.length
  | [], _, _, _ => Nat.zero_le _
  | a :: t, l2, hnd, hsub => by
    have hnd' := List.nodup_cons.mp hnd
    have ha : a ∈ l2 := hsub a (by simp)
    have hsub' : ∀ x, x ∈ t → x ∈ l2.erase a := fun x hx =>
      (List.mem_erase_of_ne (fun h => hnd'.1 (by rw [← h]; exact hx))).mpr (hsub x (by simp [hx]))
    have hle := nodup_length_le_of_subset t (l2.erase a) hnd'.2 hsub'
    have her : (l2.erase a).length + 1 = l2.length := by
      rw [List.length_erase_of_mem ha]
      exact Nat.sub_add_cancel (List.length_pos_of_mem ha)
    simp only [List.length_cons]
    omega

private theorem nodup_length_eq_of_mem_iff {α : Type} [DecidableEq α]
    {l1 l2 : List α} (h1 : l1.Nodup) (h2 : l2.Nodup)
    (hiff : ∀ x, x ∈ l1 ↔ x ∈ l2) : l1.length = l2.length :=
  Nat.le_antisymm
    (nodup_length_le_of_subset l1 l2 h1 (fun x hx => (hiff x).mp hx))
    (nodup_length_le_of_subset l2 l1 h2 (fun x hx => (hiff x).mpr hx))

private theorem filter_length_add_not {α : Type} (p : α → Bool) :
    ∀ (l : List α), (l.filter p).length + (l.filter (fun x => !p x)).length = l.length
  | [] => rfl
  | a :: t => by
    have ih := filter_length_add_not p t
    cases hp : p a <;> simp [hp] <;> omega

/-- Under `MetalInv c`, the free pool `c.privPool` and the live frames `liveFrames c managed`
    form an exact disjoint partition of `managed`, so `|privPool| + |liveFrames| = |managed|`. -/
theorem managed_partition_exact {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {managed : List (BitVec 64)} (hnd : managed.Nodup)
    (hm : ∀ f, f ∈ managed ↔ isManagedFrame c f) :
    (∀ f, f ∈ liveFrames c managed ↔ c.ledger f = .unallocated ∧ 0 < c.refCount f) ∧
    (∀ f, ¬ (f ∈ c.privPool ∧ f ∈ liveFrames c managed)) ∧
    c.privPool.length + (liveFrames c managed).length = managed.length := by
  have hlive_iff : ∀ f, f ∈ liveFrames c managed ↔ c.ledger f = .unallocated ∧ 0 < c.refCount f := by
    intro f
    simp only [liveFrames, List.mem_filter, decide_eq_true_eq]
    constructor
    · rintro ⟨hmem, hnotin⟩
      rcases (hm f).mp hmem with hin | hlive
      · exact absurd hin hnotin
      · exact hlive
    · intro hlive
      refine ⟨(hm f).mpr (Or.inr hlive), fun hin => ?_⟩
      have hrc0 := pool_frames_have_zero_refcount hinv hin
      omega
  have hdisj : ∀ f, ¬ (f ∈ c.privPool ∧ f ∈ liveFrames c managed) := by
    intro f ⟨hin, hlv⟩
    simp only [liveFrames, List.mem_filter, decide_eq_true_eq] at hlv
    exact hlv.2 hin
  have hpool_eq : c.privPool.length = (managed.filter (fun f => decide (f ∈ c.privPool))).length := by
    apply nodup_length_eq_of_mem_iff hinv.pool_nodup (hnd.filter _)
    intro f
    simp only [List.mem_filter, decide_eq_true_eq]
    exact ⟨fun hin => ⟨(hm f).mpr (Or.inl hin), hin⟩, fun h => h.2⟩
  have hlive_eq : liveFrames c managed = managed.filter (fun f => !decide (f ∈ c.privPool)) := by
    unfold liveFrames
    apply List.filter_congr
    intro f _
    by_cases h : f ∈ c.privPool <;> simp [h]
  refine ⟨hlive_iff, hdisj, ?_⟩
  rw [hpool_eq, hlive_eq]
  exact filter_length_add_not (fun f => decide (f ∈ c.privPool)) managed

theorem releasePrivateAt_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (sid : SpaceId) (va : BitVec 64) :
    ∀ f, isManagedFrame (releasePrivateAt c sid va) f ↔ isManagedFrame c f := by
  intro f
  unfold releasePrivateAt
  cases hp : c.pt sid va with
  | absent | intercepted | reserved _ _ | borrowed _ _ _ => rfl
  | ownedExclusive acc nx oldFrame =>
    have hex := hinv.exclusive_unique sid va acc nx oldFrame hp
    simp only [isManagedFrame, List.mem_cons]
    by_cases hfeq : f = oldFrame
    · subst hfeq
      simp only [true_or, true_iff]
      exact Or.inr ⟨hex.1, by omega⟩
    · simp [hfeq]
  | cowShared acc nx oldFrame =>
    have hcow := hinv.cow_valid sid va acc nx oldFrame hp
    dsimp only
    by_cases hrc1 : c.refCount oldFrame ≤ 1
    · simp only [hrc1, ↓reduceIte, isManagedFrame, List.mem_cons]
      by_cases hfeq : f = oldFrame
      · subst hfeq
        simp only [true_or, true_iff]
        exact Or.inr ⟨hcow.1, by omega⟩
      · simp [hfeq]
    · simp only [hrc1, ↓reduceIte, isManagedFrame]
      by_cases hfeq : f = oldFrame
      · subst hfeq
        simp only [↓reduceIte]
        have hpos1 : 0 < c.refCount f - 1 := by omega
        have hpos0 : 0 < c.refCount f := by omega
        simp [hpos1, hpos0]
      · simp [hfeq]

theorem clearPteAt_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (sid : SpaceId) (va : BitVec 64) :
    ∀ f, isManagedFrame (clearPteAt c sid va) f ↔ isManagedFrame c f :=
  releasePrivateAt_conserves_managed hinv sid va

theorem releaseVaList_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (sid : SpaceId) (vas : List (BitVec 64)) :
    ∀ f, isManagedFrame (releaseVaList c sid vas) f ↔ isManagedFrame c f := by
  induction vas generalizing c with
  | nil => intro f; rfl
  | cons va rest ih =>
    intro f
    have hinv1 := clearPteAt_preserves_inv hinv sid va
    exact (ih hinv1 f).trans (clearPteAt_conserves_managed hinv sid va f)

theorem releaseSpace_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (sid : SpaceId) :
    ∀ f, isManagedFrame (releaseSpace c sid) f ↔ isManagedFrame c f :=
  releaseVaList_conserves_managed hinv sid (c.mappedVas sid)

theorem allocPrivateAt_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (sid : SpaceId) (va : BitVec 64) (acc : Access) (nx : Bool) (val : Data) :
    ∀ f, isManagedFrame (allocPrivateAt c sid va acc nx val) f ↔ isManagedFrame c f := by
  intro f
  have hrel := releasePrivateAt_conserves_managed hinv sid va f
  have hinv0 := releasePrivateAt_preserves_inv hinv sid va
  unfold allocPrivateAt; dsimp only
  set c0 := releasePrivateAt c sid va
  cases hpool : c0.privPool with
  | nil => exact hrel
  | cons nf rest =>
    dsimp only
    have hfr := hinv0.pool_fresh nf (by rw [hpool]; simp)
    have hstep : isManagedFrame
        { c0 with
          pt := fun s a => if s = sid ∧ a = va then .ownedExclusive acc nx nf else c0.pt s a
          ram := fun f => if f = nf then val else c0.ram f
          refCount := fun f => if f = nf then 1 else c0.refCount f
          privPool := rest
          mappedVas := fun s => if s = sid then va :: c0.mappedVas sid else c0.mappedVas s } f ↔
        isManagedFrame c0 f := by
      simp only [isManagedFrame]
      rw [hpool]
      simp only [List.mem_cons]
      by_cases hfeq : f = nf
      · subst hfeq
        simp [hfr.1]
      · simp [hfeq]
    exact hstep.trans hrel

theorem metalTryCowSplit_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c c' : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {sid : SpaceId} {va : BitVec 64}
    (htry : metalTryCowSplit sid va c = some c') :
    ∀ f, isManagedFrame c' f ↔ isManagedFrame c f := by
  unfold metalTryCowSplit at htry
  cases hp : c.pt sid va with
  | cowShared acc nx oldFrame =>
    rw [hp] at htry
    cases hpool : c.privPool with
    | nil => rw [hpool] at htry; cases htry
    | cons nf rest =>
      rw [hpool] at htry; injection htry with h; subst h
      exact allocPrivateAt_conserves_managed hinv sid va acc nx (c.ram oldFrame)
  | absent | intercepted | reserved _ _ | ownedExclusive _ _ _ | borrowed _ _ _ =>
    rw [hp] at htry; dsimp only at htry
    injection htry with h; subst h; intro f; rfl

theorem metalUserForkCore_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (child : SpaceId) :
    ∀ f, isManagedFrame (metalUserForkCore c child) f ↔ isManagedFrame c f := by
  intro f
  simp only [isManagedFrame, metalUserForkCore]
  by_cases hhas : spaceHasPrivateOrCow c c.active f
  · rcases hhas with ⟨va0, a0, nx0, hp0 | hp0⟩
    · have hex := hinv.exclusive_unique c.active va0 a0 nx0 f hp0
      have hpos : 0 < c.refCount f := by omega
      simp [show spaceHasPrivateOrCow c c.active f from ⟨va0, a0, nx0, Or.inl hp0⟩, hpos]
    · have hcow := hinv.cow_valid c.active va0 a0 nx0 f hp0
      have hpos : 0 < c.refCount f := by omega
      simp [show spaceHasPrivateOrCow c c.active f from ⟨va0, a0, nx0, Or.inr hp0⟩, hpos]
  · simp [hhas]

theorem metalUserFork_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (child : SpaceId) :
    ∀ f, isManagedFrame (metalUserFork c child) f ↔ isManagedFrame c f := by
  intro f
  have hinv1 := releaseSpace_preserves_inv hinv child
  exact (metalUserForkCore_conserves_managed hinv1 child f).trans
    (releaseSpace_conserves_managed hinv child f)

theorem installActiveMapping_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (va : BitVec 64) (m : Mapping Data) :
    ∀ f, isManagedFrame (installActiveMapping c va m) f ↔ isManagedFrame c f := by
  cases m with
  | absent | intercepted | reserved _ _ | shared _ _ _ =>
    exact releasePrivateAt_conserves_managed hinv c.active va
  | privatePage acc nx val =>
    exact allocPrivateAt_conserves_managed hinv c.active va acc nx val

theorem metalApplyGuestOp_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (op : GuestOp Data) :
    ∀ f, isManagedFrame (metalApplyGuestOp c op) f ↔ isManagedFrame c f := by
  cases op with
  | nop | trap => intro f; rfl
  | write va val =>
    simp only [metalApplyGuestOp]
    cases hp : c.pt c.active va with
    | absent | intercepted => intro f; rfl
    | reserved acc nx =>
      cases acc with
      | noAccess | readOnly => intro f; rfl
      | writable => exact allocPrivateAt_conserves_managed hinv c.active va .writable nx val
    | ownedExclusive acc nx frame =>
      cases acc <;> (intro f; rfl)
    | cowShared acc nx oldFrame =>
      cases acc with
      | noAccess | readOnly => intro f; rfl
      | writable => exact allocPrivateAt_conserves_managed hinv c.active va .writable nx val
    | borrowed acc nx frame =>
      cases acc <;> (intro f; rfl)

theorem metalApplyGuestOps_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (ops : List (GuestOp Data)) :
    ∀ f, isManagedFrame (metalApplyGuestOps c ops) f ↔ isManagedFrame c f := by
  induction ops generalizing c with
  | nil => intro f; rfl
  | cons op rest ih =>
    intro f
    have hinv1 := (metalApplyGuestOp_safe_unconditional hinv op).1
    exact (ih hinv1 f).trans (metalApplyGuestOp_conserves_managed hinv op f)

theorem metalReplacePrefix_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (entries : List (Mapping Data)) (limit : Option Nat) (idx : Nat)
    (hinv : MetalInv c) :
    ∀ f, isManagedFrame (metalReplacePrefix c start entries limit idx).1 f ↔ isManagedFrame c f := by
  induction entries generalizing c limit idx with
  | nil => intro f; rfl
  | cons e rest ih =>
    simp only [metalReplacePrefix]
    cases limit with
    | none =>
      by_cases hva : isValidUserPage (pageAddr start idx) = true
      · simp only [hva, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        by_cases hauth : isAuthorized (metalAlpha c) e = true
        · simp only [hauth, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          have hva' : validUserPage (pageAddr start idx) := (isValidUserPage_iff _).mp hva
          have hauth' : authorizedMapping (metalAlpha c) e := by
            cases e <;> simp [isAuthorized, authorizedMapping] at hauth ⊢; exact hauth
          have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva') hauth'
          intro f
          exact (ih _ none (idx + 1) hinv1 f).trans (installActiveMapping_conserves_managed hinv (pageAddr start idx) e f)
        · intro f; simp [hauth]
      · intro f; simp [hva]
    | some b =>
      cases b with
      | zero => intro f; rfl
      | succ b' =>
        by_cases hva : isValidUserPage (pageAddr start idx) = true
        · simp only [hva, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          by_cases hauth : isAuthorized (metalAlpha c) e = true
          · simp only [hauth, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            have hva' : validUserPage (pageAddr start idx) := (isValidUserPage_iff _).mp hva
            have hauth' : authorizedMapping (metalAlpha c) e := by
              cases e <;> simp [isAuthorized, authorizedMapping] at hauth ⊢; exact hauth
            have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva') hauth'
            intro f
            exact (ih _ (Option.map (· - 1) (some (b' + 1))) (idx + 1) hinv1 f).trans
              (installActiveMapping_conserves_managed hinv (pageAddr start idx) e f)
          · intro f; simp [hauth]
        · intro f; simp [hva]

theorem metalEditPrefix_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64) (edit : EditKind)
    (rem : Nat) (limit : Option Nat) (idx : Nat)
    (hinv : MetalInv c)
    (hrange : ∀ k, k < rem → validUserPage (pageAddr start (idx + k))) :
    ∀ f, isManagedFrame (metalEditPrefix c start edit rem limit idx).1 f ↔ isManagedFrame c f := by
  induction rem generalizing c limit idx with
  | zero => intro f; rfl
  | succ r ih =>
    simp only [metalEditPrefix]
    have hva : validUserPage (pageAddr start idx) := by simpa using hrange 0 (Nat.zero_lt_succ r)
    have hnextRange : ∀ k, k < r → validUserPage (pageAddr start (idx + 1 + k)) := by
      intro k hk
      have h := hrange (k + 1) (by omega)
      have heq : idx + (k + 1) = idx + 1 + k := by omega
      rwa [heq] at h
    have hv := metalInv_implies_valid hinv
    have hauth := editOnePage_authorized hv (pageAddr start idx) edit
    cases limit with
    | none =>
      have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauth
      intro f
      exact (ih _ none (idx + 1) hinv1 hnextRange f).trans
        (installActiveMapping_conserves_managed hinv (pageAddr start idx) _ f)
    | some b =>
      cases b with
      | zero => intro f; rfl
      | succ b' =>
        have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauth
        intro f
        exact (ih _ (Option.map (· - 1) (some (b' + 1))) (idx + 1) hinv1 hnextRange f).trans
          (installActiveMapping_conserves_managed hinv (pageAddr start idx) _ f)

theorem metalWriteEntries_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (dst : BitVec 64)
    (entries : List (Mapping Data)) (idx : Nat)
    (hinv : MetalInv c)
    (hrange : ∀ k, k < entries.length → validUserPage (pageAddr dst (idx + k)))
    (hauth : ∀ e ∈ entries, authorizedMapping (metalAlpha c) e) :
    ∀ f, isManagedFrame (metalWriteEntries c dst entries idx) f ↔ isManagedFrame c f := by
  induction entries generalizing c idx with
  | nil => intro f; rfl
  | cons e rest ih =>
    simp only [metalWriteEntries]
    have hva : validUserPage (pageAddr dst idx) := by simpa using hrange 0 (Nat.zero_lt_succ _)
    have hauth_e : authorizedMapping (metalAlpha c) e := hauth e (by simp)
    have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauth_e
    have hled1 : (installActiveMapping c (pageAddr dst idx) e).ledger = c.ledger :=
      installActiveMapping_ledger c (pageAddr dst idx) e
    have hauth_rest : ∀ e' ∈ rest, authorizedMapping (metalAlpha (installActiveMapping c (pageAddr dst idx) e)) e' := by
      intro e' he'
      have h := hauth e' (by simp [he'])
      cases e' with
      | shared _ _ f => simp only [authorizedMapping, metalAlpha, hled1] at h ⊢; exact h
      | _ => trivial
    have hnextRange : ∀ k, k < rest.length → validUserPage (pageAddr dst (idx + 1 + k)) := by
      intro k hk
      have h := hrange (k + 1) (by simp; omega)
      have heq : idx + (k + 1) = idx + 1 + k := by omega
      rwa [heq] at h
    intro f
    exact (ih _ (idx + 1) hinv1 hnextRange hauth_rest f).trans
      (installActiveMapping_conserves_managed hinv (pageAddr dst idx) e f)

theorem metalSwapPairs_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (a b : BitVec 64) (rem idx : Nat)
    (hinv : MetalInv c)
    (hrangeA : ∀ k, k < rem → validUserPage (pageAddr a (idx + k)))
    (hrangeB : ∀ k, k < rem → validUserPage (pageAddr b (idx + k))) :
    ∀ f, isManagedFrame (metalSwapPairs c a b rem idx) f ↔ isManagedFrame c f := by
  induction rem generalizing c idx with
  | zero => intro f; rfl
  | succ r ih =>
    simp only [metalSwapPairs]
    have hva : validUserPage (pageAddr a idx) := by simpa using hrangeA 0 (Nat.zero_lt_succ r)
    have hvb : validUserPage (pageAddr b idx) := by simpa using hrangeB 0 (Nat.zero_lt_succ r)
    have hv := metalInv_implies_valid hinv
    have hauthA : authorizedMapping (metalAlpha c) ((metalAlpha c).spaces c.active (pageAddr a idx)) := by
      cases hm : (metalAlpha c).spaces c.active (pageAddr a idx) with
      | shared _ _ _ => exact hv.shared_is_shared_resource _ _ _ _ _ hm
      | _ => trivial
    have hauthB : authorizedMapping (metalAlpha c) ((metalAlpha c).spaces c.active (pageAddr b idx)) := by
      cases hm : (metalAlpha c).spaces c.active (pageAddr b idx) with
      | shared _ _ _ => exact hv.shared_is_shared_resource _ _ _ _ _ hm
      | _ => trivial
    set c1 := installActiveMapping c (pageAddr a idx) ((metalAlpha c).spaces c.active (pageAddr b idx))
    have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauthB
    have hled1 : c1.ledger = c.ledger := installActiveMapping_ledger c (pageAddr a idx) _
    have hauthA1 : authorizedMapping (metalAlpha c1) ((metalAlpha c).spaces c.active (pageAddr a idx)) := by
      cases hm : (metalAlpha c).spaces c.active (pageAddr a idx) with
      | shared _ _ f =>
        rw [hm] at hauthA
        simp only [authorizedMapping, metalAlpha, hled1] at hauthA ⊢
        exact hauthA
      | _ => trivial
    have hinv2 := installActiveMapping_preserves_inv hinv1 (fun _ => hvb) hauthA1
    have hnextA : ∀ k, k < r → validUserPage (pageAddr a (idx + 1 + k)) := by
      intro k hk
      have h := hrangeA (k + 1) (by omega)
      have heq : idx + (k + 1) = idx + 1 + k := by omega
      rwa [heq] at h
    have hnextB : ∀ k, k < r → validUserPage (pageAddr b (idx + 1 + k)) := by
      intro k hk
      have h := hrangeB (k + 1) (by omega)
      have heq : idx + (k + 1) = idx + 1 + k := by omega
      rwa [heq] at h
    intro f
    exact (ih _ (idx + 1) hinv2 hnextA hnextB f).trans
      ((installActiveMapping_conserves_managed hinv1 (pageAddr b idx) _ f).trans
        (installActiveMapping_conserves_managed hinv (pageAddr a idx) _ f))

/-- **Single-Step Global Resource Conservation (All 13 `ArchOp`s, Unconditional)**:
    Every transition of `metalStep` — across all 13 `ArchOp`s — preserves the exact
    set of managed private frames (`isManagedFrame c' f ↔ isManagedFrame c f`). -/
theorem metalStep_conserves_managed {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c c' : MetalMachineState SpaceId Regs Fx Data}
    {op : ArchOp SpaceId Regs Fx Data} {out : OpOutcome SpaceId Fx}
    (hinv : MetalInv c)
    (hstep : metalStep c op = some (c', out)) :
    ∀ f, isManagedFrame c' f ↔ isManagedFrame c f := by
  have hv := metalInv_implies_valid hinv
  cases op with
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
      exact metalUserFork_conserves_managed hinv child
    | uncreated | active | destroyed =>
      simp only [hlc] at hstep; rcases hstep with ⟨rfl, _⟩; intro f; rfl
  | destroySpace sid =>
    simp only [metalStep] at hstep
    cases hlc : c.lifecycle sid with
    | parked =>
      simp only [hlc] at hstep; rcases hstep with ⟨rfl, _⟩
      exact releaseSpace_conserves_managed hinv sid
    | uncreated | active | destroyed =>
      simp only [hlc] at hstep; rcases hstep with ⟨rfl, _⟩; intro f; rfl
  | freeUserPages =>
    simp only [metalStep] at hstep; rcases hstep with ⟨rfl, _⟩
    intro f
    have hrel := releaseSpace_conserves_managed hinv c.active f
    have hled : (if (releaseSpace c c.active).ledger f = .privateBacking (releaseSpace c c.active).active
        then .returned else (releaseSpace c c.active).ledger f) = .unallocated ↔
        (releaseSpace c c.active).ledger f = .unallocated := by
      by_cases h : (releaseSpace c c.active).ledger f = .privateBacking (releaseSpace c c.active).active
      · simp [h]
      · simp [h]
    simp only [isManagedFrame, hled]
    exact hrel
  | replaceMappings start entries budget =>
    simp only [metalStep] at hstep; injection hstep with h
    have hc' : c' = (metalReplacePrefix c start entries budget 0).1 := (congrArg Prod.fst h).symm
    rw [hc']
    exact metalReplacePrefix_conserves_managed c start entries budget 0 hinv
  | fillMappings start count entry budget =>
    simp only [metalStep] at hstep; injection hstep with h
    have hc' : c' = (metalReplacePrefix c start (List.replicate count entry) budget 0).1 := (congrArg Prod.fst h).symm
    rw [hc']
    exact metalReplacePrefix_conserves_managed c start (List.replicate count entry) budget 0 hinv
  | editMappings start count edit budget =>
    simp only [metalStep] at hstep
    by_cases hrange : isValidUserRange start count = true
    · simp only [hrange, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hstep
      cases he : editPrecheck (metalAlpha c) start edit count with
      | some err => rw [he] at hstep; rcases hstep with ⟨rfl, _⟩; intro f; rfl
      | none =>
        rw [he] at hstep; injection hstep with h
        have hc' : c' = (metalEditPrefix c start edit count budget 0).1 := (congrArg Prod.fst h).symm
        rw [hc']
        have hvr := (isValidUserRange_iff start count).mp hrange
        exact metalEditPrefix_conserves_managed c start edit count budget 0 hinv
          (fun k hk => by simpa using hvr k hk)
    · simp only [hrange, Bool.not_false, ↓reduceIte] at hstep
      rcases hstep with ⟨rfl, _⟩; intro f; rfl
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
        exact metalWriteEntries_conserves_managed c dst (snapshotRange (metalAlpha c) src count) 0 hinv
          (fun k hk => by rw [snapshotRange_length] at hk; simpa using hvr k hk)
          (snapshotRange_authorized hv src count)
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
        exact metalSwapPairs_conserves_managed c a b count 0 hinv
          (fun k hk => by simpa using hvra k hk)
          (fun k hk => by simpa using hvrb k hk)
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
  | supplyPages donated reclaimed =>
    simp only [metalStep] at hstep; rcases hstep with ⟨rfl, _⟩
    intro f
    have hled : applySupplyLedger c.ledger donated reclaimed f = .unallocated ↔
        c.ledger f = .unallocated := by
      simp only [applySupplyLedger]
      cases c.ledger f <;> simp <;> split <;> simp
    simp only [isManagedFrame, hled]
  | execute maxTime eff =>
    simp only [metalStep] at hstep
    by_cases ht : (maxTime == 0) = true
    · simp only [ht, ↓reduceIte] at hstep; rcases hstep with ⟨rfl, _⟩; intro f; rfl
    · simp only [ht] at hstep
      simp only [Bool.false_eq_true, ↓reduceIte] at hstep; rcases hstep with ⟨rfl, _⟩
      exact metalApplyGuestOps_conserves_managed hinv eff.writes
  | switchFx newFx =>
    simp only [metalStep] at hstep; rcases hstep with ⟨rfl, _⟩; intro f; rfl

/-- **Authoritative Fallible Single-Step Resource Conservation**:
    For every `ArchOp`, if `metalCheckedStep c op = .ok (c', out)`, then `c'` preserves
    `MetalInv`, preserves the exact set of managed frames, and maintains the exact
    partition cardinality `|privPool| + |liveFrames| = |managed|`. -/
theorem metalCheckedStep_conserves_resources {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c c' : MetalMachineState SpaceId Regs Fx Data}
    {op : ArchOp SpaceId Regs Fx Data} {out : OpOutcome SpaceId Fx}
    (hinv : MetalInv c)
    (hstep : metalCheckedStep c op = .ok (c', out))
    {managed : List (BitVec 64)} (hnd : managed.Nodup)
    (hm : ∀ f, f ∈ managed ↔ isManagedFrame c f) :
    MetalInv c' ∧
    (∀ f, f ∈ managed ↔ isManagedFrame c' f) ∧
    (∀ f, f ∈ liveFrames c' managed ↔ c'.ledger f = .unallocated ∧ 0 < c'.refCount f) ∧
    c'.privPool.length + (liveFrames c' managed).length = managed.length := by
  unfold metalCheckedStep at hstep
  split at hstep
  · cases hs : metalStep c op with
    | none => rw [hs] at hstep; cases hstep
    | some p =>
      rw [hs] at hstep; injection hstep with hp; subst hp
      rcases metalStep_safe_unconditional hinv op with ⟨c1, out1, hs1, hinv1, _⟩
      rw [hs] at hs1; injection hs1 with hp1; rcases hp1 with ⟨rfl, rfl⟩
      have hcons := metalStep_conserves_managed hinv hs
      have hm' : ∀ f, f ∈ managed ↔ isManagedFrame c' f := fun f => (hm f).trans (hcons f).symm
      have hpart := managed_partition_exact hinv1 hnd hm'
      exact ⟨hinv1, hm', hpart.1, hpart.2.2⟩
  · cases hstep

/-- **Global Inductive Resource-Conservation Theorem (Arbitrary Traces)**:
    For ANY finite trace `ops : List (ArchOp SpaceId Regs Fx Data)` executed through
    the authoritative fallible transition `runConcreteOps metalCheckedStep`:
      1. `MetalInv c'` holds,
      2. No private frame is ever lost or fabricated: `∀ f, f ∈ managed ↔ isManagedFrame c' f`,
      3. `liveFrames c' managed` characterizes exactly the unallocated frames with `refCount > 0`,
      4. Exact global cardinality conservation holds: `c'.privPool.length + (liveFrames c' managed).length = managed.length`.

    This single inductive theorem subsumes every individual allocation/fork/COW/unmap/teardown
    conservation scenario across all 13 architecture operations. -/
theorem metalTrace_conserves_resources {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c c' : MetalMachineState SpaceId Regs Fx Data}
    {ops : List (ArchOp SpaceId Regs Fx Data)} {outs : List (OpOutcome SpaceId Fx)}
    (hinv : MetalInv c)
    (htrace : runConcreteOps metalCheckedStep c ops = .ok (c', outs))
    {managed : List (BitVec 64)} (hnd : managed.Nodup)
    (hm : ∀ f, f ∈ managed ↔ isManagedFrame c f) :
    MetalInv c' ∧
    (∀ f, f ∈ managed ↔ isManagedFrame c' f) ∧
    (∀ f, f ∈ liveFrames c' managed ↔ c'.ledger f = .unallocated ∧ 0 < c'.refCount f) ∧
    c'.privPool.length + (liveFrames c' managed).length = managed.length := by
  induction ops generalizing c outs with
  | nil =>
    simp only [runConcreteOps] at htrace
    injection htrace with h; rcases h with ⟨rfl, rfl⟩
    have hpart := managed_partition_exact hinv hnd hm
    exact ⟨hinv, hm, hpart.1, hpart.2.2⟩
  | cons op rest ih =>
    simp only [runConcreteOps] at htrace
    cases h1 : metalCheckedStep c op with
    | error e => rw [h1] at htrace; cases htrace
    | ok p1 =>
      rcases p1 with ⟨c1, out1⟩
      rw [h1] at htrace; dsimp only at htrace
      cases h2 : runConcreteOps metalCheckedStep c1 rest with
      | error e => rw [h2] at htrace; cases htrace
      | ok p2 =>
        rcases p2 with ⟨c2, outs2⟩
        rw [h2] at htrace; dsimp only at htrace
        injection htrace with hp; rcases hp with ⟨rfl, rfl⟩
        have hcons1 := metalCheckedStep_conserves_resources hinv h1 hnd hm
        exact ih hcons1.1 h2 hcons1.2.1

/-- **Global Zero-Leak Teardown Corollary**:
    After ANY arbitrary trace `ops` starting from ANY `MetalInv c` with managed frame set
    `managed`, if all private/COW mappings in the final state `c'` have been torn down
    (`∀ s a f, c'.ledger f = .unallocated → ¬ pteUsesFrame f (c'.pt s a)`), then:
      1. Every unallocated frame has `c'.refCount f = 0`,
      2. Every single frame in `managed` has been returned to `c'.privPool`,
      3. `c'.privPool.length = managed.length`. -/
theorem metalTrace_teardown_recovers_all_frames {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c c' : MetalMachineState SpaceId Regs Fx Data}
    {ops : List (ArchOp SpaceId Regs Fx Data)} {outs : List (OpOutcome SpaceId Fx)}
    (hinv : MetalInv c)
    (htrace : runConcreteOps metalCheckedStep c ops = .ok (c', outs))
    {managed : List (BitVec 64)} (hnd : managed.Nodup)
    (hm : ∀ f, f ∈ managed ↔ isManagedFrame c f)
    (hempty : ∀ s a f, c'.ledger f = .unallocated → ¬ pteUsesFrame f (c'.pt s a)) :
    (∀ f, c'.ledger f = .unallocated → c'.refCount f = 0) ∧
    (∀ f, f ∈ c'.privPool ↔ f ∈ managed) ∧
    c'.privPool.length = managed.length := by
  rcases metalTrace_conserves_resources hinv htrace hnd hm with ⟨hinv', hm', hlive', hcard'⟩
  have hrc0 : ∀ f, c'.ledger f = .unallocated → c'.refCount f = 0 := fun f hun =>
    (zero_refcount_iff_unreferenced hinv' hun).mpr (fun s a => hempty s a f hun)
  have hlive_nil : liveFrames c' managed = [] := by
    cases hl : liveFrames c' managed with
    | nil => rfl
    | cons f _ =>
      have ⟨hun, hpos⟩ := (hlive' f).mp (by rw [hl]; simp)
      have := hrc0 f hun
      omega
  have hmem_iff : ∀ f, f ∈ c'.privPool ↔ f ∈ managed := by
    intro f
    constructor
    · intro hin; exact (hm' f).mpr (Or.inl hin)
    · intro hmem
      rcases (hm' f).mp hmem with hin | ⟨hun, hpos⟩
      · exact hin
      · have := hrc0 f hun; omega
  refine ⟨hrc0, hmem_iff, ?_⟩
  rw [hlive_nil, List.length_nil, Nat.add_zero] at hcard'
  exact hcard'

/-- **Specialization to `initMetalState`**:
    Starting from `initMetalState` with any duplicate-free `initPool` (disjoint from the
    initial ledger), EVERY arbitrary trace `ops` preserves `|privPool| + |liveFrames| = initPool.length`,
    and whenever all spaces are torn down, the exact initial frame pool is recovered in full. -/
theorem metalInit_trace_teardown_recovers_all_frames {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (initPool : List (BitVec 64)) (hnd : initPool.Nodup)
    (hdisj : ∀ f ∈ initPool, initLedger f = .unallocated)
    {c' : MetalMachineState SpaceId Regs Fx Data}
    {ops : List (ArchOp SpaceId Regs Fx Data)} {outs : List (OpOutcome SpaceId Fx)}
    (htrace : runConcreteOps metalCheckedStep
      (initMetalState initActive zeroData initRegs initFx initLedger initPool) ops = .ok (c', outs))
    (hempty : ∀ s a f, c'.ledger f = .unallocated → ¬ pteUsesFrame f (c'.pt s a)) :
    (∀ f, c'.ledger f = .unallocated → c'.refCount f = 0) ∧
    (∀ f, f ∈ c'.privPool ↔ f ∈ initPool) ∧
    c'.privPool.length = initPool.length := by
  have hinv0 := (metalInit_ok initActive zeroData initRegs initFx initLedger initPool hnd hdisj).1
  have hm0 : ∀ f, f ∈ initPool ↔
      isManagedFrame (initMetalState initActive zeroData initRegs initFx initLedger initPool) f := by
    intro f; simp [isManagedFrame, initMetalState]
  exact metalTrace_teardown_recovers_all_frames hinv0 htrace hnd hm0 hempty

end
end RetroosPaging.MetalMachine
