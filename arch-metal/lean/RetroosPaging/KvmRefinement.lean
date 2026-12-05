import ArchAbi.Refinement
import RetroosPaging.MetalMachine

/-!
# Hosted KVM Backend Conformance & Bare-Metal ↔ KVM Equivalence (Level 6)

Models the `arch-interp --features kvm` backend (`arch-interp/src/kvm/mod.rs`),
which is a distinct implementation of `arch_abi::Core` / `Memory` that marshals
operations across the shared `vm::Exchange` mailbox into a VM running the
freestanding `arch-metal` supervisor.

Instead of re-proving x86 paging, COW, and resource ownership from scratch, this
file proves a `BridgeRefinement` from `KvmMachineState` down to `MetalMachineState`
and **composes** it vertically with `metalMachineRefinement`:

  `KvmMachineState ──kvmProj──▶ MetalMachineState ──metalAlpha──▶ ArchAbi.Machine.MachineState`

Results (0 `sorry`):
  1. `kvmBridgeRefinement`: proves the `Exchange` mailbox round-trip preserves
     `KvmBridgeInv` (`pendingPages = 0`, `inFlight = false`, host/VM register &
     FPU coherence) and commutes with `metalStep`.
  2. `kvmMachineRefinement`: full `MachineRefinement` for KVM obtained via
     `MachineRefinement.compose`.
  3. `metal_kvm_equivalence`: observational equivalence between bare-metal
     `arch-metal` and hosted `arch-interp (KVM)` over arbitrary interleaved
     `List ArchOp` traces, derived directly from `ArchAbi.Refinement.backend_equivalence`.
-/

namespace RetroosPaging.KvmRefinement

open ArchAbi.Spec ArchAbi.Machine ArchAbi.Invariant ArchAbi.Refinement
open RetroosPaging.MetalMachine

-- ============================================================================
-- 1. Concrete KVM Host + `vm::Exchange` Mailbox State
-- ============================================================================

/-- Shared host↔VM `arch_abi::vm::Exchange` mailbox state.
    Between calls, `pendingPages = 0` (`assert_eq!(message.page_count, 0)` in
    `arch-interp/src/kvm/mod.rs`) and `inFlight = false`. -/
structure KvmExchange (SpaceId : Type) where
  pendingPages : Nat
  inFlight     : Bool
  lastOutcome  : Option (OpOutcome SpaceId)

/-- Concrete state of the `arch-interp --features kvm` backend:
    the VM-hosted `arch-metal` supervisor, the shared `Exchange` mailbox, and
    the host-side cached `Regs` / `Fx` snapshot. -/
structure KvmMachineState (SpaceId Regs Fx Data : Type) where
  supervisor : MetalMachineState SpaceId Regs Fx Data
  exchange   : KvmExchange SpaceId
  hostRegs   : Regs
  hostFx     : Fx

/-- Projection from the KVM host machine to its VM-hosted `arch-metal` supervisor. -/
def kvmProj {SpaceId Regs Fx Data : Type}
    (k : KvmMachineState SpaceId Regs Fx Data) :
    MetalMachineState SpaceId Regs Fx Data :=
  k.supervisor

/-- KVM bridge invariant:
    1. No unclaimed pages left in the `Exchange` mailbox (`pendingPages = 0`),
    2. No request still in flight (`inFlight = false`),
    3. Host-side register and FPU state matches the VM supervisor's state. -/
def KvmBridgeInv {SpaceId Regs Fx Data : Type}
    (k : KvmMachineState SpaceId Regs Fx Data) : Prop :=
  k.exchange.pendingPages = 0 ∧
  k.exchange.inFlight = false ∧
  k.hostRegs = k.supervisor.regs ∧
  k.hostFx = k.supervisor.fx

/-- Initial KVM machine state wrapping `initMetalState` with an idle `Exchange` mailbox. -/
def initKvmState {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (privFrame : Nat → BitVec 64) :
    KvmMachineState SpaceId Regs Fx Data where
  supervisor := initMetalState initActive zeroData initRegs initFx initLedger privFrame
  exchange   := { pendingPages := 0, inFlight := false, lastOutcome := none }
  hostRegs   := initRegs
  hostFx     := initFx

/-- Single-step KVM host transition (`request` + `run::until_return` in `kvm/mod.rs`):
    1. Verifies the `Exchange` mailbox is idle (`pendingPages = 0`, `!inFlight`),
    2. Marshals `op` into the VM and runs the freestanding `arch-metal` supervisor
       (`metalStep`),
    3. Unmarshals the outcome, syncs `hostRegs`/`hostFx`, and clears `Exchange`. -/
def kvmStep {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (k : KvmMachineState SpaceId Regs Fx Data)
    (op : ArchOp SpaceId Regs Fx Data) :
    Option (KvmMachineState SpaceId Regs Fx Data × OpOutcome SpaceId) :=
  if k.exchange.pendingPages != 0 || k.exchange.inFlight then
    none
  else
    match metalStep k.supervisor op with
    | none => none
    | some (sup', out) =>
      some ({
        supervisor := sup'
        exchange   := { pendingPages := 0, inFlight := false, lastOutcome := some out }
        hostRegs   := sup'.regs
        hostFx     := sup'.fx
      }, out)

-- ============================================================================
-- 2. KVM Bridge Refinement & Composed `kvmMachineRefinement`
-- ============================================================================

/-- **KVM Bridge Refinement**: proves `kvmStep` refines `metalStep` under `kvmProj`
    and preserves `KvmBridgeInv`. -/
def kvmBridgeRefinement {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (privFrame : Nat → BitVec 64)
    (hinj : ∀ i j, privFrame i = privFrame j → i = j)
    (hpool : ∀ n, initLedger (privFrame n) = .unallocated) :
    BridgeRefinement
      (KvmMachineState SpaceId Regs Fx Data)
      (MetalMachineState SpaceId Regs Fx Data)
      SpaceId Regs Fx Data
      (metalMachineRefinement initActive zeroData initRegs initFx initLedger privFrame hinj hpool) where
  proj := kvmProj
  BridgeInv := KvmBridgeInv
  initHi := initKvmState initActive zeroData initRegs initFx initLedger privFrame
  init_proj := ⟨rfl, rfl, rfl, rfl, rfl⟩
  stepHi := kvmStep
  step_bridge := by
    intro k op sup' out ⟨hp0, hif, _, _⟩ _ _ hmetal
    simp only [metalMachineRefinement, kvmProj] at hmetal
    simp only [kvmStep, kvmProj, hp0, hif, bne_self_eq_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
    rw [hmetal]
    exact ⟨_, rfl, ⟨rfl, rfl, rfl, rfl⟩, rfl⟩

/-- **Complete `arch-interp (KVM)` `MachineRefinement`**, obtained by vertically
    composing `kvmBridgeRefinement` on top of `metalMachineRefinement` (zero
    duplicated paging/COW proofs). -/
def kvmMachineRefinement {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (privFrame : Nat → BitVec 64)
    (hinj : ∀ i j, privFrame i = privFrame j → i = j)
    (hpool : ∀ n, initLedger (privFrame n) = .unallocated) :
    MachineRefinement (KvmMachineState SpaceId Regs Fx Data) SpaceId Regs Fx Data :=
  (metalMachineRefinement initActive zeroData initRegs initFx initLedger privFrame hinj hpool).compose
    (kvmBridgeRefinement initActive zeroData initRegs initFx initLedger privFrame hinj hpool)

-- ============================================================================
-- 3. Bare-Metal ↔ KVM Observational Equivalence Theorem
-- ============================================================================

/-- **Bare-Metal ↔ KVM Backend Equivalence**:
    Starting from their respective initialized states, bare-metal `arch-metal`
    and hosted `arch-interp (KVM)` produce **identical** observable `OpOutcome`s
    and **identical** abstract `ArchAbi.Machine.MachineState`s on every finite
    interleaved sequence of `ArchOp`s. -/
theorem metal_kvm_equivalence {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (privFrame : Nat → BitVec 64)
    (hinj : ∀ i j, privFrame i = privFrame j → i = j)
    (hpool : ∀ n, initLedger (privFrame n) = .unallocated)
    (ops : List (ArchOp SpaceId Regs Fx Data)) :
    let R_metal := metalMachineRefinement initActive zeroData initRegs initFx initLedger privFrame hinj hpool
    let R_kvm   := kvmMachineRefinement   initActive zeroData initRegs initFx initLedger privFrame hinj hpool
    ∃ c_metal' c_kvm' outs,
      runConcreteOps R_metal.stepConcrete R_metal.initState ops = some (c_metal', outs) ∧
      runConcreteOps R_kvm.stepConcrete   R_kvm.initState   ops = some (c_kvm', outs) ∧
      R_metal.α c_metal' = R_kvm.α c_kvm' :=
  backend_equivalence
    (metalMachineRefinement initActive zeroData initRegs initFx initLedger privFrame hinj hpool)
    (kvmMachineRefinement   initActive zeroData initRegs initFx initLedger privFrame hinj hpool)
    _ _ ops
    (metalMachineRefinement initActive zeroData initRegs initFx initLedger privFrame hinj hpool).init_ok.1
    (kvmMachineRefinement   initActive zeroData initRegs initFx initLedger privFrame hinj hpool).init_ok.1
    (metalMachineRefinement initActive zeroData initRegs initFx initLedger privFrame hinj hpool).init_ok.2
    rfl

end RetroosPaging.KvmRefinement
