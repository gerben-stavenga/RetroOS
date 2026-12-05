import ArchAbi.Spec
import ArchAbi.Invariant
import ArchAbi.Theorems
import ArchAbi.Refinement

/-!
# Unified `arch-metal` Concrete Machine & Complete `MachineRefinement` (Level 5)

Composes `arch-metal`'s concrete paging, Copy-on-Write (`cowShared` + `refCount`),
physical RAM (`ram`), private frame allocator (`privFrame`/`nextPriv`), and
address-space lifecycle into:
  - **One** concrete state: `MetalMachineState`,
  - **One** abstraction function: `metalAlpha : MetalMachineState → ArchAbi.Machine.MachineState`,
  - **One** global inductive invariant: `MetalInv`.

All proofs below are complete with **0 `sorry`**:
  1. `metalInv_implies_valid`: `MetalInv c → ValidState (metalAlpha c)`.
  2. `metalInit_ok`: concrete initialization establishes `MetalInv` and `ValidState`.
  3. `metalCowSplitStutter`: exact `MachineStutterRefinement` — concrete COW split
     preserves `MetalInv` and leaves `metalAlpha c` bit-for-bit identical.
  4. `metalUserFork_refines`: concrete COW-based `user_fork` (converting
     `ownedExclusive → cowShared` in both parent and child with zero frame copies)
     precisely refines COW-free `ArchAbi.Machine.step (.userFork child)`.
  5. `metalMachineRefinement`: full `ArchAbi.Refinement.MachineRefinement` witness
     covering **all 13 `ArchOp`s** under the single `metalAlpha` and `MetalInv`,
     automatically inheriting `machine_refines_trace`, `machine_refines_from_init`,
     `machine_refines_kernel_isolation`, and `backend_equivalence`.
-/

namespace RetroosPaging.MetalMachine

open ArchAbi.Spec ArchAbi.Machine ArchAbi.Invariant ArchAbi.Refinement

-- ============================================================================
-- 1. Concrete `arch-metal` State Model (PTEs, COW, Refcounts, Physical RAM)
-- ============================================================================

/-- Concrete x86-64 + RetroOS leaf PTE representation:
    - `absent`: non-present, empty
    - `intercepted`: non-present MMIO/intercept marker
    - `reserved`: non-present demand-zero marker awaiting lazy `#PF` allocation
    - `ownedExclusive`: sole-owned private frame (`refCount = 1`, exclusive to one `(sid, va)`)
    - `cowShared`: hardware read-only + `COPY_ON_WRITE` bit, shared across forked spaces
      (`refCount ≥ 1`), logically representing a private page with `logicalAcc`
    - `borrowed`: explicitly shared physical frame (`ledger = .sharedResource`) -/
inductive MetalPte where
  | absent
  | intercepted
  | reserved       (acc : Access) (nx : Bool)
  | ownedExclusive (acc : Access) (nx : Bool) (frame : BitVec 64)
  | cowShared      (logicalAcc : Access) (nx : Bool) (frame : BitVec 64)
  | borrowed       (acc : Access) (nx : Bool) (frame : BitVec 64)
  deriving DecidableEq

/-- Unified concrete state of an `arch-metal` core.
    - `privFrame : Nat → BitVec 64` + `nextPriv : Nat` models the monotonic stream
      of fresh private physical frames allocated for private pages / COW splits.
    - `ram : BitVec 64 → Data` is the single flat physical RAM backing kernel
      frames, shared frames, exclusive private frames, and COW-shared frames.
    - `refCount` is concrete backend bookkeeping completely erased by `metalAlpha`. -/
structure MetalMachineState (SpaceId Regs Fx Data : Type) where
  active    : SpaceId
  lifecycle : SpaceId → SpaceLifecycle
  pt        : SpaceId → BitVec 64 → MetalPte
  ram       : BitVec 64 → Data
  refCount  : BitVec 64 → Nat
  ledger    : BitVec 64 → FrameOwner SpaceId
  privFrame : Nat → BitVec 64
  nextPriv  : Nat
  zeroData  : Data
  regs      : Regs
  fx        : Fx

/-- Whether a concrete `MetalPte` references physical frame `f`. -/
def pteUsesFrame (f : BitVec 64) : MetalPte → Prop
  | .ownedExclusive _ _ f' => f' = f
  | .cowShared _ _ f'      => f' = f
  | .borrowed _ _ f'       => f' = f
  | _                      => False

-- ============================================================================
-- 2. Single Abstraction Function `metalAlpha` (Erases COW & Refcounts)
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

/-- **THE single concrete-to-abstract interpretation** `α : MetalMachineState → MachineState`.
    - Private backing frames (`ownedExclusive` / `cowShared`) are observed by value
      in `spaces sid va`, never through `sharedRam`.
    - Kernel frames (`kernelOwned`) and explicitly shared frames (`sharedResource`)
      are observed directly in `sharedRam f = c.ram f`.
    - `refCount`, `privFrame`, and `nextPriv` are completely erased. -/
def metalAlpha {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) :
    MachineState SpaceId Regs Fx Data where
  active    := c.active
  lifecycle := c.lifecycle
  spaces    := fun sid va => abstractPte c.ram (c.pt sid va)
  sharedRam := fun f =>
    if c.ledger f = .unallocated then c.zeroData else c.ram f
  ledger    := c.ledger
  zeroData  := c.zeroData
  regs      := c.regs
  fx        := c.fx

-- ============================================================================
-- 3. Global Concrete Inductive Invariant (`MetalInv`)
-- ============================================================================

/-- **Global concrete invariant** unifying lifecycle, address validity, exclusive
    private backing, COW sharing, shared-resource authorization, and fresh private
    frame pool disjointness. -/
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
  /-- Exclusive private frames are backend-internal (`.unallocated` in the external
      ABI ledger — never `kernelOwned`, `sharedResource`, or `returned`), have
      `refCount = 1`, and are referenced by NO other `(sid', va')` in the machine. -/
  exclusive_unique :
    ∀ sid va acc nx f, c.pt sid va = .ownedExclusive acc nx f →
      c.ledger f = .unallocated ∧
      c.refCount f = 1 ∧
      ∀ sid' va', pteUsesFrame f (c.pt sid' va') → sid' = sid ∧ va' = va
  /-- COW-shared frames are backend-internal (`.unallocated`) and have `refCount ≥ 1`. -/
  cow_valid :
    ∀ sid va acc nx f, c.pt sid va = .cowShared acc nx f →
      c.ledger f = .unallocated ∧
      1 ≤ c.refCount f
  /-- Borrowed/shared PTEs always point to `.sharedResource` frames. -/
  borrowed_valid :
    ∀ sid va acc nx f, c.pt sid va = .borrowed acc nx f →
      c.ledger f = .sharedResource
  /-- Every unallocated private pool frame (`n ≥ nextPriv`) is distinct from all
      other pool frames, unreferenced by any PTE, and `.unallocated` in `ledger`. -/
  pool_injective :
    ∀ i j, c.privFrame i = c.privFrame j → i = j
  pool_fresh :
    ∀ n, c.nextPriv ≤ n →
      c.ledger (c.privFrame n) = .unallocated ∧
      ∀ sid va, ¬ pteUsesFrame (c.privFrame n) (c.pt sid va)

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

-- ============================================================================
-- 4. Concrete Initialization (`initMetalState` + `metalInit_ok`)
-- ============================================================================

/-- Concrete initial `arch-metal` state (empty active space, fresh private pool). -/
def initMetalState {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (privFrame : Nat → BitVec 64) :
    MetalMachineState SpaceId Regs Fx Data where
  active    := initActive
  lifecycle := fun sid => if sid = initActive then .active else .uncreated
  pt        := fun _ _ => .absent
  ram       := fun _ => zeroData
  refCount  := fun _ => 0
  ledger    := initLedger
  privFrame := privFrame
  nextPriv  := 0
  zeroData  := zeroData
  regs      := initRegs
  fx        := initFx

theorem metalInit_ok {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (privFrame : Nat → BitVec 64)
    (hinj : ∀ i j, privFrame i = privFrame j → i = j)
    (hpool : ∀ n, initLedger (privFrame n) = .unallocated) :
    let c0 := initMetalState initActive zeroData initRegs initFx initLedger privFrame
    MetalInv c0 ∧ ValidState (metalAlpha c0) := by
  have hinv : MetalInv (initMetalState initActive zeroData initRegs initFx initLedger privFrame) := {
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
    pool_injective := hinj
    pool_fresh := by
      intro n _
      exact ⟨hpool n, fun _ _ hu => hu⟩
  }
  exact ⟨hinv, metalInv_implies_valid hinv⟩

-- ============================================================================
-- 5. Core Concrete Primitives: Allocate Fresh Private Page & Update Active PTE
-- ============================================================================

/-- Install a fresh `ownedExclusive` private page at `(sid, va)` with contents `val`,
    allocating `newFrame = c.privFrame c.nextPriv`. -/
def allocPrivateAt {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data)
    (sid : SpaceId) (va : BitVec 64) (acc : Access) (nx : Bool) (val : Data) :
    MetalMachineState SpaceId Regs Fx Data :=
  let nf := c.privFrame c.nextPriv
  { c with
    pt       := fun s a => if s = sid ∧ a = va then .ownedExclusive acc nx nf else c.pt s a
    ram      := fun f => if f = nf then val else c.ram f
    refCount := fun f => if f = nf then 1 else c.refCount f
    nextPriv := c.nextPriv + 1 }

theorem allocPrivateAt_preserves_inv {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {sid : SpaceId} {va : BitVec 64} (hlive : c.lifecycle sid ≠ .uncreated ∧ c.lifecycle sid ≠ .destroyed)
    (hva : validUserPage va) (acc : Access) (nx : Bool) (val : Data) :
    MetalInv (allocPrivateAt c sid va acc nx val) := by
  have hfr := hinv.pool_fresh c.nextPriv (Nat.le_refl _)
  set nf := c.privFrame c.nextPriv
  refine {
    active_live := hinv.active_live
    active_unique := hinv.active_unique
    dead_spaces_empty := by
      intro s a hd
      simp only [allocPrivateAt]
      split
      · next h =>
        rcases h with ⟨rfl, _⟩
        rcases hd with h1 | h1
        · exact absurd h1 hlive.1
        · exact absurd h1 hlive.2
      · exact hinv.dead_spaces_empty s a hd
    mapped_addrs_valid := by
      intro s a hne
      simp only [allocPrivateAt] at hne
      split at hne
      · next h => rcases h with ⟨_, rfl⟩; exact hva
      · exact hinv.mapped_addrs_valid s a hne
    exclusive_unique := by
      intro s a acc' nx' f hm
      simp only [allocPrivateAt] at hm
      split at hm
      · next h =>
        rcases h with ⟨rfl, rfl⟩
        injection hm with _ _ hf; subst hf
        refine ⟨hfr.1, by simp [allocPrivateAt], ?_⟩
        intro s' a' hu
        simp only [allocPrivateAt] at hu
        split at hu
        · assumption
        · exact absurd hu (hfr.2 s' a')
      · next hnot =>
        have hex := hinv.exclusive_unique s a acc' nx' f hm
        have hne : f ≠ nf := by
          intro heq; subst heq; exact hfr.2 s a (by rw [hm]; rfl)
        refine ⟨hex.1, by simp [allocPrivateAt, hex.2.1], ?_⟩
        intro s' a' hu
        simp only [allocPrivateAt] at hu
        split at hu
        · simp [pteUsesFrame] at hu; exact absurd hu.symm hne
        · exact hex.2.2 s' a' hu
    cow_valid := by
      intro s a acc' nx' f hm
      simp only [allocPrivateAt] at hm
      split at hm
      · cases hm
      · have hc := hinv.cow_valid s a acc' nx' f hm
        have hne : f ≠ c.privFrame c.nextPriv := by
          intro heq; subst heq; exact hfr.2 s a (by rw [hm]; rfl)
        exact ⟨hc.1, by simp [allocPrivateAt, hne, hc.2]⟩
    borrowed_valid := by
      intro s a acc' nx' f hm
      simp only [allocPrivateAt] at hm
      split at hm
      · cases hm
      · exact hinv.borrowed_valid s a acc' nx' f hm
    pool_injective := hinv.pool_injective
    pool_fresh := by
      intro n hn
      simp only [allocPrivateAt] at hn
      have hfn := hinv.pool_fresh n (by omega)
      have hne : c.privFrame n ≠ nf := by
        intro heq
        have := hinv.pool_injective n c.nextPriv heq
        omega
      refine ⟨hfn.1, ?_⟩
      intro s a hu
      simp only [allocPrivateAt] at hu
      split at hu
      · simp [pteUsesFrame] at hu; exact absurd hu.symm hne
      · exact hfn.2 s a hu
  }

theorem allocPrivateAt_alpha {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (sid : SpaceId) (va : BitVec 64) (acc : Access) (nx : Bool) (val : Data) :
    metalAlpha (allocPrivateAt c sid va acc nx val) =
      { metalAlpha c with
        spaces := fun s a =>
          if s = sid ∧ a = va then .privatePage acc nx val else (metalAlpha c).spaces s a } := by
  have hfr := hinv.pool_fresh c.nextPriv (Nat.le_refl _)
  simp only [metalAlpha, allocPrivateAt]
  congr 1
  · funext s a
    by_cases hsa : s = sid ∧ a = va
    · simp [hsa, abstractPte]
    · simp only [hsa, ↓reduceIte]
      cases hp : c.pt s a with
      | absent | intercepted | reserved _ _ | borrowed _ _ _ => rfl
      | ownedExclusive a' nx' f' =>
        have hne : f' ≠ c.privFrame c.nextPriv := by intro heq; subst heq; exact hfr.2 s a (by rw [hp]; rfl)
        simp [abstractPte, hne]
      | cowShared a' nx' f' =>
        have hne : f' ≠ c.privFrame c.nextPriv := by intro heq; subst heq; exact hfr.2 s a (by rw [hp]; rfl)
        simp [abstractPte, hne]
  · funext f
    by_cases hun : c.ledger f = .unallocated
    · simp [hun]
    · have hne : f ≠ c.privFrame c.nextPriv := by
        intro heq; subst heq; exact hun hfr.1
      simp [hun, hne]

-- ============================================================================
-- 6. Concrete Internal COW Split (`MachineStutterRefinement`)
-- ============================================================================

/-- Concrete COW split of `(sid, va)`: allocates a fresh frame from `privFrame`,
    copies `c.ram oldFrame` into it, and promotes `cowShared → ownedExclusive`.
    No-op if `(sid, va)` is not `cowShared`. -/
def metalCowSplit {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (sid : SpaceId) (va : BitVec 64)
    (c : MetalMachineState SpaceId Regs Fx Data) :
    Option (MetalMachineState SpaceId Regs Fx Data) :=
  match c.pt sid va with
  | .cowShared acc nx oldFrame =>
    some (allocPrivateAt c sid va acc nx (c.ram oldFrame))
  | _ => some c

/-- **Exact COW Split `MachineStutterRefinement`**:
    Splitting a `cowShared` page into a fresh `ownedExclusive` copy preserves
    `MetalInv` and leaves `metalAlpha c` **bit-for-bit identical**! -/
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
      have hlive : c.lifecycle sid ≠ .uncreated ∧ c.lifecycle sid ≠ .destroyed := by
        constructor <;> intro hd
        · have := hinv.dead_spaces_empty sid va (Or.inl hd); rw [hp] at this; cases this
        · have := hinv.dead_spaces_empty sid va (Or.inr hd); rw [hp] at this; cases this
      have hva : validUserPage va := hinv.mapped_addrs_valid sid va (by rw [hp]; intro h; cases h)
      refine ⟨allocPrivateAt c sid va acc nx (c.ram oldFrame), rfl,
        allocPrivateAt_preserves_inv hinv hlive hva acc nx (c.ram oldFrame), ?_⟩
      rw [allocPrivateAt_alpha hinv sid va acc nx (c.ram oldFrame)]
      have hsp : (fun s a => if s = sid ∧ a = va then Mapping.privatePage acc nx (c.ram oldFrame) else (metalAlpha c).spaces s a) = (metalAlpha c).spaces := by
        funext s a
        by_cases hsa : s = sid ∧ a = va
        · rcases hsa with ⟨rfl, rfl⟩
          simp [metalAlpha, hp, abstractPte]
        · simp [hsa]
      rw [hsp]
    | absent | intercepted | reserved _ _ | ownedExclusive _ _ _ | borrowed _ _ _ =>
      exact ⟨c, rfl, hinv, rfl⟩

-- ============================================================================
-- 7. Concrete COW-Based `user_fork` Refines COW-Free Abstract `userFork`
-- ============================================================================

/-- Convert a single PTE to its COW-forked form: `ownedExclusive` becomes
    `cowShared` (hardware RO + COW bit, zero data copies!); all other PTEs
    are shared verbatim. -/
def cowForkPte : MetalPte → MetalPte
  | .ownedExclusive acc nx f => .cowShared acc nx f
  | other                    => other

/-- Concrete `arch-metal` `user_fork`: converts `active`'s exclusive pages to
    `cowShared` in both `active` and `child` with zero physical frame copies. -/
def metalUserFork {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (child : SpaceId) :
    MetalMachineState SpaceId Regs Fx Data :=
  { c with
    pt := fun sid va =>
      if sid = child ∨ sid = c.active then cowForkPte (c.pt c.active va)
      else c.pt sid va }

theorem abstractPte_cowForkPte {Data : Type} (ram : BitVec 64 → Data) (p : MetalPte) :
    abstractPte ram (cowForkPte p) = abstractPte ram p := by
  cases p <;> rfl

theorem metalUserFork_preserves_inv {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (child : SpaceId)
    (hinv : MetalInv c) (hparked : c.lifecycle child = .parked) :
    MetalInv (metalUserFork c child) where
  active_live := hinv.active_live
  active_unique := hinv.active_unique
  dead_spaces_empty := by
    intro sid va hd
    simp only [metalUserFork] at hd ⊢
    split
    · next hca =>
      rcases hca with rfl | rfl
      · rcases hd with h1 | h1 <;> (rw [hparked] at h1; cases h1)
      · rcases hd with h1 | h1 <;> (rw [hinv.active_live] at h1; cases h1)
    · exact hinv.dead_spaces_empty sid va hd
  mapped_addrs_valid := by
    intro sid va hne
    simp only [metalUserFork] at hne
    split at hne
    · apply hinv.mapped_addrs_valid c.active va
      intro habs; rw [habs] at hne; exact hne rfl
    · exact hinv.mapped_addrs_valid sid va hne
  exclusive_unique := by
    intro sid va acc nx f hm
    simp only [metalUserFork] at hm
    split at hm
    · cases hp : c.pt c.active va <;> rw [hp] at hm <;> simp [cowForkPte] at hm
    · next hnot =>
      have hex := hinv.exclusive_unique sid va acc nx f hm
      refine ⟨hex.1, hex.2.1, ?_⟩
      intro sid' va' hu
      simp only [metalUserFork] at hu
      split at hu
      · have huseAct : pteUsesFrame f (c.pt c.active va') := by
          cases hp : c.pt c.active va' <;> rw [hp] at hu <;> simp [cowForkPte, pteUsesFrame] at hu ⊢ <;> exact hu
        have heq := hex.2.2 c.active va' huseAct
        exact absurd (Or.inr heq.1.symm) hnot
      · exact hex.2.2 sid' va' hu
  cow_valid := by
    intro sid va acc nx f hm
    simp only [metalUserFork] at hm
    split at hm
    · cases hp : c.pt c.active va with
      | ownedExclusive a' nx' f' =>
        rw [hp] at hm; simp only [cowForkPte] at hm
        injection hm with _ _ hf; subst hf
        have hex := hinv.exclusive_unique c.active va a' nx' f' hp
        exact ⟨hex.1, by simp only [metalUserFork]; rw [hex.2.1]⟩
      | cowShared a' nx' f' =>
        rw [hp] at hm; simp only [cowForkPte] at hm
        injection hm with _ _ hf; subst hf
        exact hinv.cow_valid c.active va a' nx' f' hp
      | absent | intercepted | reserved _ _ | borrowed _ _ _ =>
        rw [hp] at hm; simp [cowForkPte] at hm
    · exact hinv.cow_valid sid va acc nx f hm
  borrowed_valid := by
    intro sid va acc nx f hm
    simp only [metalUserFork] at hm
    split at hm
    · cases hp : c.pt c.active va with
      | borrowed a' nx' f' =>
        rw [hp] at hm; simp only [cowForkPte] at hm
        injection hm with _ _ hf; subst hf
        exact hinv.borrowed_valid c.active va a' nx' f' hp
      | absent | intercepted | reserved _ _ | ownedExclusive _ _ _ | cowShared _ _ _ =>
        rw [hp] at hm; simp [cowForkPte] at hm
    · exact hinv.borrowed_valid sid va acc nx f hm
  pool_injective := hinv.pool_injective
  pool_fresh := by
    intro n hn
    have hfr := hinv.pool_fresh n hn
    refine ⟨hfr.1, ?_⟩
    intro sid va hu
    simp only [metalUserFork] at hu
    split at hu
    · apply hfr.2 c.active va
      cases hp : c.pt c.active va <;> rw [hp] at hu <;> simp [cowForkPte, pteUsesFrame] at hu ⊢ <;> exact hu
    · exact hfr.2 sid va hu

theorem metalUserFork_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (child : SpaceId)
    (hparked : c.lifecycle child = .parked) :
    metalAlpha (metalUserFork c child) = (ArchAbi.Machine.step (metalAlpha c) (.userFork child)).1 := by
  simp only [metalAlpha, metalUserFork, ArchAbi.Machine.step, hparked]
  congr 1
  funext sid va
  by_cases hchild : sid = child
  · simp [hchild, abstractPte_cowForkPte]
  · by_cases hact : sid = c.active
    · subst hact
      simp [hchild, abstractPte_cowForkPte]
    · simp [hchild, hact]

-- ============================================================================
-- 8. Complete Concrete Transitions for All 13 `ArchOp`s
-- ============================================================================

/-- Set an active-space PTE to a non-private entry (`absent`, `intercepted`, `reserved`, `borrowed`). -/
def setActivePte {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (va : BitVec 64) (p : MetalPte) :
    MetalMachineState SpaceId Regs Fx Data :=
  { c with pt := fun sid a => if sid = c.active ∧ a = va then p else c.pt sid a }

/-- Install an abstract `Mapping` into `c.active` at `va`, allocating a fresh
    `ownedExclusive` frame when installing a `.privatePage`. -/
def installActiveMapping {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (va : BitVec 64) :
    Mapping Data → MetalMachineState SpaceId Regs Fx Data
  | .absent                   => setActivePte c va .absent
  | .intercepted              => setActivePte c va .intercepted
  | .reserved acc nx          => setActivePte c va (.reserved acc nx)
  | .privatePage acc nx data  => allocPrivateAt c c.active va acc nx data
  | .shared acc nx frame      => setActivePte c va (.borrowed acc nx frame)

theorem installActiveMapping_preserves_inv {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    {va : BitVec 64} {m : Mapping Data}
    (hva : m ≠ .absent → validUserPage va)
    (hauth : authorizedMapping (metalAlpha c) m) :
    MetalInv (installActiveMapping c va m) := by
  have hlive : c.lifecycle c.active ≠ .uncreated ∧ c.lifecycle c.active ≠ .destroyed := by
    rw [hinv.active_live]; exact ⟨by decide, by decide⟩
  cases m with
  | privatePage acc nx data =>
    exact allocPrivateAt_preserves_inv hinv hlive (hva (by intro h; cases h)) acc nx data
  | absent =>
    refine {
      active_live := hinv.active_live
      active_unique := hinv.active_unique
      dead_spaces_empty := by
        intro s a hd; simp only [installActiveMapping, setActivePte]
        split
        · rfl
        · exact hinv.dead_spaces_empty s a hd
      mapped_addrs_valid := by
        intro s a hne; simp only [installActiveMapping, setActivePte] at hne
        split at hne
        · exact absurd rfl hne
        · exact hinv.mapped_addrs_valid s a hne
      exclusive_unique := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · cases hm
        · have hex := hinv.exclusive_unique s a acc' nx' f hm
          refine ⟨hex.1, hex.2.1, ?_⟩
          intro s' a' hu; simp only [installActiveMapping, setActivePte] at hu
          split at hu
          · exact False.elim hu
          · exact hex.2.2 s' a' hu
      cow_valid := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · cases hm
        · exact hinv.cow_valid s a acc' nx' f hm
      borrowed_valid := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · cases hm
        · exact hinv.borrowed_valid s a acc' nx' f hm
      pool_injective := hinv.pool_injective
      pool_fresh := by
        intro n hn; have hfr := hinv.pool_fresh n hn
        refine ⟨hfr.1, ?_⟩
        intro s a hu; simp only [installActiveMapping, setActivePte] at hu
        split at hu
        · exact False.elim hu
        · exact hfr.2 s a hu
    }
  | intercepted =>
    refine {
      active_live := hinv.active_live
      active_unique := hinv.active_unique
      dead_spaces_empty := by
        intro s a hd; simp only [installActiveMapping, setActivePte] at hd ⊢
        split
        · next h => rcases h with ⟨rfl, _⟩; rcases hd with h1 | h1 <;> (rw [hinv.active_live] at h1; cases h1)
        · exact hinv.dead_spaces_empty s a hd
      mapped_addrs_valid := by
        intro s a hne; simp only [installActiveMapping, setActivePte] at hne
        split at hne
        · next h => rcases h with ⟨_, rfl⟩; exact hva (by intro h; cases h)
        · exact hinv.mapped_addrs_valid s a hne
      exclusive_unique := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · cases hm
        · have hex := hinv.exclusive_unique s a acc' nx' f hm
          refine ⟨hex.1, hex.2.1, ?_⟩
          intro s' a' hu; simp only [installActiveMapping, setActivePte] at hu
          split at hu
          · exact False.elim hu
          · exact hex.2.2 s' a' hu
      cow_valid := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · cases hm
        · exact hinv.cow_valid s a acc' nx' f hm
      borrowed_valid := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · cases hm
        · exact hinv.borrowed_valid s a acc' nx' f hm
      pool_injective := hinv.pool_injective
      pool_fresh := by
        intro n hn; have hfr := hinv.pool_fresh n hn
        refine ⟨hfr.1, ?_⟩
        intro s a hu; simp only [installActiveMapping, setActivePte] at hu
        split at hu
        · exact False.elim hu
        · exact hfr.2 s a hu
    }
  | reserved acc nx =>
    refine {
      active_live := hinv.active_live
      active_unique := hinv.active_unique
      dead_spaces_empty := by
        intro s a hd; simp only [installActiveMapping, setActivePte] at hd ⊢
        split
        · next h => rcases h with ⟨rfl, _⟩; rcases hd with h1 | h1 <;> (rw [hinv.active_live] at h1; cases h1)
        · exact hinv.dead_spaces_empty s a hd
      mapped_addrs_valid := by
        intro s a hne; simp only [installActiveMapping, setActivePte] at hne
        split at hne
        · next h => rcases h with ⟨_, rfl⟩; exact hva (by intro h; cases h)
        · exact hinv.mapped_addrs_valid s a hne
      exclusive_unique := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · cases hm
        · have hex := hinv.exclusive_unique s a acc' nx' f hm
          refine ⟨hex.1, hex.2.1, ?_⟩
          intro s' a' hu; simp only [installActiveMapping, setActivePte] at hu
          split at hu
          · exact False.elim hu
          · exact hex.2.2 s' a' hu
      cow_valid := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · cases hm
        · exact hinv.cow_valid s a acc' nx' f hm
      borrowed_valid := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · cases hm
        · exact hinv.borrowed_valid s a acc' nx' f hm
      pool_injective := hinv.pool_injective
      pool_fresh := by
        intro n hn; have hfr := hinv.pool_fresh n hn
        refine ⟨hfr.1, ?_⟩
        intro s a hu; simp only [installActiveMapping, setActivePte] at hu
        split at hu
        · exact False.elim hu
        · exact hfr.2 s a hu
    }
  | shared acc nx frame =>
    have hsr : c.ledger frame = .sharedResource := hauth
    refine {
      active_live := hinv.active_live
      active_unique := hinv.active_unique
      dead_spaces_empty := by
        intro s a hd; simp only [installActiveMapping, setActivePte] at hd ⊢
        split
        · next h => rcases h with ⟨rfl, _⟩; rcases hd with h1 | h1 <;> (rw [hinv.active_live] at h1; cases h1)
        · exact hinv.dead_spaces_empty s a hd
      mapped_addrs_valid := by
        intro s a hne; simp only [installActiveMapping, setActivePte] at hne
        split at hne
        · next h => rcases h with ⟨_, rfl⟩; exact hva (by intro h; cases h)
        · exact hinv.mapped_addrs_valid s a hne
      exclusive_unique := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · cases hm
        · have hex := hinv.exclusive_unique s a acc' nx' f hm
          refine ⟨hex.1, hex.2.1, ?_⟩
          intro s' a' hu; simp only [installActiveMapping, setActivePte] at hu
          split at hu
          · simp [pteUsesFrame] at hu; subst hu; rw [hex.1] at hsr; cases hsr
          · exact hex.2.2 s' a' hu
      cow_valid := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · cases hm
        · exact hinv.cow_valid s a acc' nx' f hm
      borrowed_valid := by
        intro s a acc' nx' f hm; simp only [installActiveMapping, setActivePte] at hm
        split at hm
        · injection hm with _ _ hf; subst hf; exact hsr
        · exact hinv.borrowed_valid s a acc' nx' f hm
      pool_injective := hinv.pool_injective
      pool_fresh := by
        intro n hn; have hfr := hinv.pool_fresh n hn
        refine ⟨hfr.1, ?_⟩
        intro s a hu; simp only [installActiveMapping, setActivePte] at hu
        split at hu
        · simp [pteUsesFrame] at hu; subst hu; rw [hfr.1] at hsr; cases hsr
        · exact hfr.2 s a hu
    }

theorem installActiveMapping_alpha {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c)
    (va : BitVec 64) (m : Mapping Data) :
    metalAlpha (installActiveMapping c va m) = setActivePage (metalAlpha c) va m := by
  cases m with
  | privatePage acc nx data =>
    exact allocPrivateAt_alpha hinv c.active va acc nx data
  | absent =>
    simp only [installActiveMapping, setActivePte, metalAlpha, setActivePage]
    congr 1; funext s a; by_cases h : s = c.active ∧ a = va <;> simp [h, abstractPte]
  | intercepted =>
    simp only [installActiveMapping, setActivePte, metalAlpha, setActivePage]
    congr 1; funext s a; by_cases h : s = c.active ∧ a = va <;> simp [h, abstractPte]
  | reserved acc nx =>
    simp only [installActiveMapping, setActivePte, metalAlpha, setActivePage]
    congr 1; funext s a; by_cases h : s = c.active ∧ a = va <;> simp [h, abstractPte]
  | shared acc nx frame =>
    simp only [installActiveMapping, setActivePte, metalAlpha, setActivePage]
    congr 1; funext s a; by_cases h : s = c.active ∧ a = va <;> simp [h, abstractPte]

/-- Concrete single guest memory operation in `c.active`:
    - Writable `ownedExclusive`: writes in-place to `c.ram f` (fast path, 0 allocations!).
    - Writable `cowShared`: COW-splits into a fresh private frame and writes `val`!
    - Writable `reserved`: demand-zero materializes into a fresh private frame and writes `val`!
    - Writable `borrowed`: writes directly to `c.ram frame` (shared memory). -/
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

def metalApplyGuestOps {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId] :
    MetalMachineState SpaceId Regs Fx Data → List (GuestOp Data) →
    MetalMachineState SpaceId Regs Fx Data
  | c, [] => c
  | c, op :: rest => metalApplyGuestOps (metalApplyGuestOp c op) rest

theorem metalApplyGuestOp_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c : MetalMachineState SpaceId Regs Fx Data} (hinv : MetalInv c) (op : GuestOp Data) :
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
        refine ⟨by simpa [metalApplyGuestOp, hp] using allocPrivateAt_preserves_inv hinv hlive hva .writable nx val, ?_⟩
        simp only [metalApplyGuestOp, applyGuestOp, hp]
        have hsp : (metalAlpha c).spaces (metalAlpha c).active va = .reserved .writable nx := by
          simp [metalAlpha, hp, abstractPte]
        rw [hsp]
        exact allocPrivateAt_alpha hinv c.active va .writable nx val
    | cowShared acc nx oldFrame =>
      cases acc with
      | noAccess | readOnly =>
        exact ⟨by simp [metalApplyGuestOp, hp, hinv], by simp [metalApplyGuestOp, applyGuestOp, metalAlpha, hp, abstractPte]⟩
      | writable =>
        have hva := hinv.mapped_addrs_valid c.active va (by rw [hp]; intro h; cases h)
        refine ⟨by simpa [metalApplyGuestOp, hp] using allocPrivateAt_preserves_inv hinv hlive hva .writable nx val, ?_⟩
        simp only [metalApplyGuestOp, applyGuestOp, hp]
        have hsp : (metalAlpha c).spaces (metalAlpha c).active va = .privatePage .writable nx (c.ram oldFrame) := by
          simp [metalAlpha, hp, abstractPte]
        rw [hsp]
        exact allocPrivateAt_alpha hinv c.active va .writable nx val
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
          pool_injective := hinv.pool_injective
          pool_fresh := hinv.pool_fresh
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
          by_cases hun : c.ledger f' = .unallocated
          · simp [hun]
          · have hne : f' ≠ f := by
              intro heq; subst heq; exact hun hex.1
            simp [hun, hne]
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
          pool_injective := hinv.pool_injective
          pool_fresh := hinv.pool_fresh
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
    (c : MetalMachineState SpaceId Regs Fx Data) (ops : List (GuestOp Data)) (hinv : MetalInv c) :
    MetalInv (metalApplyGuestOps c ops) ∧
    metalAlpha (metalApplyGuestOps c ops) = applyGuestOps (metalAlpha c) ops := by
  induction ops generalizing c with
  | nil => exact ⟨hinv, rfl⟩
  | cons op rest ih =>
    rcases metalApplyGuestOp_refines hinv op with ⟨hinv1, hα1⟩
    rcases ih (metalApplyGuestOp c op) hinv1 with ⟨hinv', hα'⟩
    refine ⟨hinv', ?_⟩
    simp only [metalApplyGuestOps, applyGuestOps]
    rw [← hα1]
    exact hα'

/-- Concrete `replacePrefix` mirroring `ArchAbi.Machine.replacePrefix`. -/
def metalReplacePrefix {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (entries : List (Mapping Data)) (limit : Option Nat) (idx : Nat) :
    MetalMachineState SpaceId Regs Fx Data × OpOutcome SpaceId :=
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

theorem metalReplacePrefix_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (entries : List (Mapping Data)) (limit : Option Nat) (idx : Nat) (hinv : MetalInv c) :
    let (c', out) := metalReplacePrefix c start entries limit idx
    let (s', sout) := replacePrefix (metalAlpha c) start entries limit idx
    MetalInv c' ∧ metalAlpha c' = s' ∧ out = sout := by
  induction entries generalizing c limit idx with
  | nil => exact ⟨hinv, rfl, rfl⟩
  | cons e rest ih =>
    simp only [metalReplacePrefix, replacePrefix]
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
            have hα1 := installActiveMapping_alpha hinv (pageAddr start idx) e
            have hrec := ih (installActiveMapping c (pageAddr start idx) e) (Option.map (· - 1) (some (k' + 1))) (idx + 1) hinv1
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
          have hα1 := installActiveMapping_alpha hinv (pageAddr start idx) e
          have hrec := ih (installActiveMapping c (pageAddr start idx) e) none (idx + 1) hinv1
          rw [hα1] at hrec
          exact hrec
        · simp [hauth, hinv]
      · simp [hva, hinv]

/-- Concrete `editPrefix` mirroring `ArchAbi.Machine.editPrefix`. -/
def metalEditPrefix {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64) (edit : EditKind)
    (rem : Nat) (limit : Option Nat) (idx : Nat) :
    MetalMachineState SpaceId Regs Fx Data × OpOutcome SpaceId :=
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

theorem metalEditPrefix_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64) (edit : EditKind)
    (rem : Nat) (limit : Option Nat) (idx : Nat) (hinv : MetalInv c)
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
    cases limit with
    | some k =>
      cases k with
      | zero => exact ⟨hinv, rfl, rfl⟩
      | succ k' =>
        let next := editOnePage c.zeroData (metalAlpha c).sharedRam edit ((metalAlpha c).spaces c.active (pageAddr start idx))
        have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauth
        have hα1 := installActiveMapping_alpha hinv (pageAddr start idx) next
        have hrec := ih (installActiveMapping c (pageAddr start idx) next) (Option.map (· - 1) (some (k' + 1))) (idx + 1) hinv1 hnextRange
        rw [hα1] at hrec
        exact hrec
    | none =>
      let next := editOnePage c.zeroData (metalAlpha c).sharedRam edit ((metalAlpha c).spaces c.active (pageAddr start idx))
      have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) hauth
      have hα1 := installActiveMapping_alpha hinv (pageAddr start idx) next
      have hrec := ih (installActiveMapping c (pageAddr start idx) next) none (idx + 1) hinv1 hnextRange
      rw [hα1] at hrec
      exact hrec

/-- Concrete `writeEntries` for `aliasMappings`. -/
def metalWriteEntries {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (dst : BitVec 64)
    (entries : List (Mapping Data)) (idx : Nat) : MetalMachineState SpaceId Regs Fx Data :=
  match entries with
  | []        => c
  | e :: rest => metalWriteEntries (installActiveMapping c (pageAddr dst idx) e) dst rest (idx + 1)

theorem metalWriteEntries_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (dst : BitVec 64)
    (entries : List (Mapping Data)) (idx : Nat) (hinv : MetalInv c)
    (hrange : ∀ k, k < entries.length → validUserPage (pageAddr dst (idx + k)))
    (hauth : ∀ e ∈ entries, authorizedMapping (metalAlpha c) e) :
    MetalInv (metalWriteEntries c dst entries idx) ∧
    metalAlpha (metalWriteEntries c dst entries idx) = writeEntries (metalAlpha c) dst entries idx := by
  induction entries generalizing c idx with
  | nil => exact ⟨hinv, rfl⟩
  | cons e rest ih =>
    simp only [metalWriteEntries, writeEntries]
    have hva : validUserPage (pageAddr dst idx) := by simpa using hrange 0 (by simp)
    have hinv1 := installActiveMapping_preserves_inv hinv (fun _ => hva) (hauth e (by simp))
    have hα1 := installActiveMapping_alpha hinv (pageAddr dst idx) e
    have hrec := ih (installActiveMapping c (pageAddr dst idx) e) (idx + 1) hinv1
      (fun k hk => by
        have h := hrange (k + 1) (by simp; omega)
        have heq : idx + (k + 1) = idx + 1 + k := by omega
        rwa [heq] at h)
      (fun e' he' => by rw [hα1]; exact hauth e' (by simp [he']))
    rw [hα1] at hrec
    exact hrec

/-- Concrete `swapPairs` for `swapMappings`. -/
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

theorem metalSwapPairs_refines {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (a b : BitVec 64)
    (rem idx : Nat) (hinv : MetalInv c)
    (ha : ∀ k, k < rem → validUserPage (pageAddr a (idx + k)))
    (hb : ∀ k, k < rem → validUserPage (pageAddr b (idx + k))) :
    MetalInv (metalSwapPairs c a b rem idx) ∧
    metalAlpha (metalSwapPairs c a b rem idx) = swapPairs (metalAlpha c) a b rem idx := by
  induction rem generalizing c idx with
  | zero => exact ⟨hinv, rfl⟩
  | succ r ih =>
    simp only [metalSwapPairs, swapPairs]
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
    have hα1 := installActiveMapping_alpha hinv (pageAddr a idx) ((metalAlpha c).spaces c.active (pageAddr b idx))
    have hauthA1 : authorizedMapping (metalAlpha (installActiveMapping c (pageAddr a idx) ((metalAlpha c).spaces c.active (pageAddr b idx))))
        ((metalAlpha c).spaces c.active (pageAddr a idx)) := by rw [hα1]; exact hauthA
    have hinv2 := installActiveMapping_preserves_inv hinv1 (fun _ => hvb) hauthA1
    have hα2 := installActiveMapping_alpha hinv1 (pageAddr b idx) ((metalAlpha c).spaces c.active (pageAddr a idx))
    rw [hα1] at hα2
    have hrec := ih _ (idx + 1) hinv2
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
    Option (MetalMachineState SpaceId Regs Fx Data × OpOutcome SpaceId)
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
      some ({ c with
                lifecycle := fun x => if x = sid then .destroyed else c.lifecycle x
                pt        := fun x a => if x = sid then .absent else c.pt x a },
            .ok)
    | _ => some (c, .failed .unsupported)

  | .freeUserPages =>
    some ({ c with
              pt     := fun sid a => if sid = c.active then .absent else c.pt sid a
              ledger := fun f =>
                if c.ledger f = .privateBacking c.active then .returned else c.ledger f },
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
    some ({ c with fx := newFx }, .ok)

-- ============================================================================
-- 9. Complete `MachineRefinement` Witness for `arch-metal`
-- ============================================================================

/-- **Complete `arch-metal` Conformance Proof (`MachineRefinement`)**:
    Proves that `MetalMachineState` with `metalStep` refines `ArchAbi.Machine`
    across **all 13 `ArchOp`s** under the single abstraction function `metalAlpha`
    and global inductive invariant `MetalInv`. -/
def metalMachineRefinement {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (privFrame : Nat → BitVec 64)
    (hinj : ∀ i j, privFrame i = privFrame j → i = j)
    (hpool : ∀ n, initLedger (privFrame n) = .unallocated) :
    MachineRefinement (MetalMachineState SpaceId Regs Fx Data) SpaceId Regs Fx Data where
  α := metalAlpha
  Inv := MetalInv
  initState := initMetalState initActive zeroData initRegs initFx initLedger privFrame
  init_ok := metalInit_ok initActive zeroData initRegs initFx initLedger privFrame hinj hpool
  stepConcrete := metalStep
  step_refines := by
    intro c op hinv hv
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
            pool_injective := hinv.pool_injective
            pool_fresh := by
              intro n hn; have hfr := hinv.pool_fresh n hn
              refine ⟨hfr.1, ?_⟩
              intro x a hu
              by_cases hxs : x = sid
              · simp [hxs, pteUsesFrame] at hu
              · simp only [hxs, ↓reduceIte] at hu; exact hfr.2 x a hu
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
          pool_injective := hinv.pool_injective
          pool_fresh := hinv.pool_fresh
        }
      | uncreated | active | destroyed =>
        exact ⟨c, .failed .unsupported, rfl, hinv, rfl, rfl⟩

    | userFork child =>
      simp only [metalStep]
      cases hlc : c.lifecycle child with
      | parked =>
        refine ⟨metalUserFork c child, .ok, rfl,
          metalUserFork_preserves_inv c child hinv hlc,
          metalUserFork_refines c child hlc, by simp [ArchAbi.Machine.step, metalAlpha, hlc]⟩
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
        refine ⟨_, .ok, rfl, ?_, ?_, rfl⟩
        · exact {
            active_live := by simp [hne, hinv.active_live]
            active_unique := by
              intro x hx; by_cases hxs : x = sid
              · subst hxs; simp at hx
              · simp only [hxs, ↓reduceIte] at hx; exact hinv.active_unique x hx
            dead_spaces_empty := by
              intro x a hd; by_cases hxs : x = sid
              · subst hxs; simp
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
            pool_injective := hinv.pool_injective
            pool_fresh := by
              intro n hn; have hfr := hinv.pool_fresh n hn
              refine ⟨hfr.1, ?_⟩
              intro x a hu
              by_cases hxs : x = sid
              · simp [hxs, pteUsesFrame] at hu
              · simp only [hxs, ↓reduceIte] at hu; exact hfr.2 x a hu
          }
        · congr 1; funext x a; by_cases hxs : x = sid <;> simp [hxs, abstractPte]
      | uncreated | active | destroyed =>
        exact ⟨c, .failed .unsupported, rfl, hinv, rfl, rfl⟩

    | freeUserPages =>
      simp only [metalStep, ArchAbi.Machine.step, metalAlpha]
      refine ⟨_, .ok, rfl, ?_, ?_, rfl⟩
      · exact {
          active_live := hinv.active_live
          active_unique := hinv.active_unique
          dead_spaces_empty := by
            intro x a hd; by_cases hxa : x = c.active
            · simp [hxa]
            · simp only [hxa, ↓reduceIte]; exact hinv.dead_spaces_empty x a hd
          mapped_addrs_valid := by
            intro x a hne; by_cases hxa : x = c.active
            · simp [hxa] at hne
            · simp only [hxa, ↓reduceIte] at hne; exact hinv.mapped_addrs_valid x a hne
          exclusive_unique := by
            intro x a acc nx f hm; by_cases hxa : x = c.active
            · simp [hxa] at hm
            · simp only [hxa, ↓reduceIte] at hm
              have hex := hinv.exclusive_unique x a acc nx f hm
              refine ⟨by simp [hex.1], hex.2.1, ?_⟩
              intro x' a' hu
              by_cases hxa' : x' = c.active
              · simp [hxa', pteUsesFrame] at hu
              · simp only [hxa', ↓reduceIte] at hu; exact hex.2.2 x' a' hu
          cow_valid := by
            intro x a acc nx f hm; by_cases hxa : x = c.active
            · simp [hxa] at hm
            · simp only [hxa, ↓reduceIte] at hm
              have hc := hinv.cow_valid x a acc nx f hm
              exact ⟨by simp [hc.1], hc.2⟩
          borrowed_valid := by
            intro x a acc nx f hm; by_cases hxa : x = c.active
            · simp [hxa] at hm
            · simp only [hxa, ↓reduceIte] at hm
              have hsr := hinv.borrowed_valid x a acc nx f hm
              simp [hsr]
          pool_injective := hinv.pool_injective
          pool_fresh := by
            intro n hn; have hfr := hinv.pool_fresh n hn
            refine ⟨by simp [hfr.1], ?_⟩
            intro x a hu
            by_cases hxa : x = c.active
            · simp [hxa, pteUsesFrame] at hu
            · simp only [hxa, ↓reduceIte] at hu; exact hfr.2 x a hu
        }
      · congr 1
        · funext x a; by_cases hxa : x = c.active <;> simp [hxa, abstractPte]
        · funext f
          by_cases hp : c.ledger f = .privateBacking c.active
          · simp [hp]
          · simp [hp]

    | replaceMappings start entries budget =>
      have hr := metalReplacePrefix_refines c start entries budget 0 hinv
      exact ⟨(metalReplacePrefix c start entries budget 0).1,
             (metalReplacePrefix c start entries budget 0).2, rfl,
             hr.1, hr.2.1, hr.2.2⟩

    | fillMappings start count entry budget =>
      have hr := metalReplacePrefix_refines c start (List.replicate count entry) budget 0 hinv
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
          have hr := metalEditPrefix_refines c start edit count budget 0 hinv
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
          have hw := metalWriteEntries_refines c dst (snapshotRange (metalAlpha c) src count) 0 hinv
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
          have hw := metalSwapPairs_refines c a b count 0 hinv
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
          pool_injective := hinv.pool_injective
          pool_fresh := by
            intro n hn
            have hfr := hinv.pool_fresh n hn
            exact ⟨by simp [applySupplyLedger, hfr.1], hfr.2⟩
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
        have hr := metalApplyGuestOps_refines c eff.writes hinv
        refine ⟨_, .executed eff.event, rfl, {
          active_live := hr.1.active_live
          active_unique := hr.1.active_unique
          dead_spaces_empty := hr.1.dead_spaces_empty
          mapped_addrs_valid := hr.1.mapped_addrs_valid
          exclusive_unique := hr.1.exclusive_unique
          cow_valid := hr.1.cow_valid
          borrowed_valid := hr.1.borrowed_valid
          pool_injective := hr.1.pool_injective
          pool_fresh := hr.1.pool_fresh
        }, ?_, rfl⟩
        exact congrArg (fun m => { m with regs := eff.postRegs, fx := eff.postFx }) hr.2

    | switchFx newFx =>
      exact ⟨{ c with fx := newFx }, .ok, rfl, {
        active_live := hinv.active_live
        active_unique := hinv.active_unique
        dead_spaces_empty := hinv.dead_spaces_empty
        mapped_addrs_valid := hinv.mapped_addrs_valid
        exclusive_unique := hinv.exclusive_unique
        cow_valid := hinv.cow_valid
        borrowed_valid := hinv.borrowed_valid
        pool_injective := hinv.pool_injective
        pool_fresh := hinv.pool_fresh
      }, rfl, rfl⟩

end RetroosPaging.MetalMachine
