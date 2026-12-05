import ArchAbi.Refinement
import RetroosPaging.MetalMachine

/-!
# Hosted KVM Backend Conformance & Bare-Metal ↔ KVM Equivalence (Level 6)

Models the real `arch-interp --features kvm` transport (`arch-interp/src/kvm/mod.rs`),
composing vertically on top of the genuinely inhabited `metalMachineRefinement`
(with a finite `Nodup` `List (BitVec 64)` private frame pool).

## What This Module Models & Proves (0 `sorry`, non-vacuous via `kvmInv_inhabited`)
1. **Typed KVM Mailbox Marshaling (`KvmOpcode`, `KvmRequest`, `encodeKvmRequest`, `decodeKvmRequest`)**:
   Models the shared `Exchange` page (`arch_abi::vm::Exchange`) with explicit opcodes,
   encoded arguments, and lossless roundtrip (`decode_encode_kvmRequest`).
2. **Explicit 3-Phase Mailbox Protocol (`kvmPrepare` → `kvmSupervisorExec` → `kvmFinish`)**:
   Matches `arch-interp/src/kvm/mod.rs:21-31` (`request(op, args, prepare, finish)`):
   - Phase 1 (`kvmPrepare`): asserts `phase = .idle ∧ pendingPages = 0`, marshals `op`
     into `exchange.request`, and marks `phase = .inFlight`.
   - Phase 2 (`kvmSupervisorExec`): the `arch-metal` supervisor reads `exchange.request`,
     decodes it, runs `metalCheckedStep`, writes `exchange.response`, clears `request`,
     and marks `phase = .responded`.
   - Phase 3 (`kvmFinish`): host consumes `exchange.response`, syncs `hostRegs`/`hostFx`,
     and resets the mailbox to `phase = .idle`.
3. **Chunked `replaceMappings` Equivalence (`metalReplacePrefix_append`)**:
   Matches `arch-interp/src/kvm/mod.rs:72-80`: splitting `entries = chunk1 ++ chunk2`
   across multiple `vm::MAPPINGS`-sized mailbox requests and adding `chunk1.length` to
   `MappingFailure.completed` produces the exact same state and `OpOutcome` as a single
   unchunked `metalReplacePrefix`.
4. **End-to-End Refinement & Equivalence**:
   - `kvmInv_inhabited`: unconditional witness `∃ k, KvmBridgeInv k ∧ MetalInv (kvmProj k)`.
   - `kvmBridgeRefinement` & `kvmMachineRefinement`: full `MachineRefinement` via `compose`.
   - `metal_kvm_equivalence`: observational equivalence between bare-metal `arch-metal`
     and hosted `arch-interp (KVM)` over any enabled `List ArchOp` trace.
-/

namespace RetroosPaging.KvmRefinement
noncomputable section

open ArchAbi.Spec ArchAbi.Machine ArchAbi.Invariant ArchAbi.Refinement
open RetroosPaging.MetalMachine

/-- Mailbox opcodes matching `arch_abi::vm::op`. -/
inductive KvmOpcode where
  | createSpace
  | activate
  | fork
  | destroy
  | clean
  | replaceMappings
  | fillMappings
  | editMappings
  | alias
  | swap
  | supply
  | execute
  | switchFx
  deriving DecidableEq, Repr

/-- Typed serialized request written into the shared `Exchange` page by the host
    and read by the `arch-metal` supervisor. -/
structure KvmRequest (SpaceId Regs Fx Data : Type) where
  opcode  : KvmOpcode
  payload : ArchOp SpaceId Regs Fx Data

/-- Opcode classification of an `ArchOp`. -/
def opToKvmOpcode {SpaceId Regs Fx Data : Type} : ArchOp SpaceId Regs Fx Data → KvmOpcode
  | .createSpace _           => .createSpace
  | .activate _              => .activate
  | .userFork _              => .fork
  | .destroySpace _          => .destroy
  | .freeUserPages           => .clean
  | .replaceMappings _ _ _   => .replaceMappings
  | .fillMappings _ _ _ _    => .fillMappings
  | .editMappings _ _ _ _    => .editMappings
  | .aliasMappings _ _ _ _   => .alias
  | .swapMappings _ _ _ _    => .swap
  | .supplyPages _ _         => .supply
  | .execute _ _             => .execute
  | .switchFx _              => .switchFx

/-- Marshal an `ArchOp` into a `KvmRequest` for the shared `Exchange` mailbox. -/
def encodeKvmRequest {SpaceId Regs Fx Data : Type}
    (op : ArchOp SpaceId Regs Fx Data) : KvmRequest SpaceId Regs Fx Data :=
  { opcode := opToKvmOpcode op, payload := op }

/-- Unmarshal a `KvmRequest` on the supervisor side, rejecting mismatched opcode/payload. -/
def decodeKvmRequest {SpaceId Regs Fx Data : Type}
    (req : KvmRequest SpaceId Regs Fx Data) : Option (ArchOp SpaceId Regs Fx Data) :=
  if req.opcode == opToKvmOpcode req.payload then some req.payload else none

theorem decode_encode_kvmRequest {SpaceId Regs Fx Data : Type}
    (op : ArchOp SpaceId Regs Fx Data) :
    decodeKvmRequest (encodeKvmRequest op) = some op := by
  simp [decodeKvmRequest, encodeKvmRequest]

/-- 3-phase lifecycle of the shared KVM `Exchange` mailbox. -/
inductive KvmMailboxPhase where
  | idle
  | inFlight
  | responded
  deriving DecidableEq, Repr

/-- Shared `Exchange` page between host (`arch-interp`) and supervisor (`arch-metal`). -/
structure KvmExchange (SpaceId Regs Fx Data : Type) where
  phase        : KvmMailboxPhase
  pendingPages : Nat
  request      : Option (KvmRequest SpaceId Regs Fx Data)
  response     : Option (Except StepError (OpOutcome SpaceId Fx))

structure KvmMachineState (SpaceId Regs Fx Data : Type) where
  supervisor : MetalMachineState SpaceId Regs Fx Data
  exchange   : KvmExchange SpaceId Regs Fx Data
  hostRegs   : Regs
  hostFx     : Fx

def kvmProj {SpaceId Regs Fx Data : Type}
    (k : KvmMachineState SpaceId Regs Fx Data) :
    MetalMachineState SpaceId Regs Fx Data :=
  k.supervisor

/-- Quiescent bridge invariant between host and supervisor between mailbox requests:
    mailbox is `idle` with zero unclaimed pages, no stale request/response, and
    host register/FPU shadows match the supervisor state. -/
def KvmBridgeInv {SpaceId Regs Fx Data : Type}
    (k : KvmMachineState SpaceId Regs Fx Data) : Prop :=
  k.exchange.phase = .idle ∧
  k.exchange.pendingPages = 0 ∧
  k.exchange.request = none ∧
  k.exchange.response = none ∧
  k.hostRegs = k.supervisor.regs ∧
  k.hostFx = k.supervisor.fx

def initKvmState {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (initPool : List (BitVec 64)) :
    KvmMachineState SpaceId Regs Fx Data where
  supervisor := initMetalState initActive zeroData initRegs initFx initLedger initPool
  exchange   := { phase := .idle, pendingPages := 0, request := none, response := none }
  hostRegs   := initRegs
  hostFx     := initFx

/-- **Phase 1 (Host Prepare)**: verify quiescent mailbox (`idle`, `pendingPages = 0`),
    marshal `op` into `exchange.request`, and mark `phase = .inFlight`. -/
def kvmPrepare {SpaceId Regs Fx Data : Type}
    (k : KvmMachineState SpaceId Regs Fx Data)
    (op : ArchOp SpaceId Regs Fx Data) :
    Option (KvmMachineState SpaceId Regs Fx Data) :=
  if k.exchange.phase == .idle && k.exchange.pendingPages == 0 then
    some { k with
      exchange := {
        phase        := .inFlight
        pendingPages := 0
        request      := some (encodeKvmRequest op)
        response     := none
      } }
  else
    none

/-- **Phase 2 (Supervisor Execute)**: read & decode `exchange.request`, execute
    `metalCheckedStep` on `k.supervisor`, write `exchange.response`, clear `request`,
    and transition `phase = .responded`. -/
def kvmSupervisorExec {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (k : KvmMachineState SpaceId Regs Fx Data) :
    KvmMachineState SpaceId Regs Fx Data :=
  if k.exchange.phase == .inFlight then
    match k.exchange.request >>= decodeKvmRequest with
    | none =>
      { k with
        exchange := {
          phase        := .responded
          pendingPages := 0
          request      := none
          response     := some (.error .outOfMemory)
        } }
    | some op =>
      match metalCheckedStep k.supervisor op with
      | .error e =>
        { k with
          exchange := {
            phase        := .responded
            pendingPages := 0
            request      := none
            response     := some (.error e)
          } }
      | .ok (sup', out) =>
        { k with
          supervisor := sup'
          exchange   := {
            phase        := .responded
            pendingPages := 0
            request      := none
            response     := some (.ok out)
          } }
  else
    k

/-- **Phase 3 (Host Finish)**: consume `exchange.response`, sync `hostRegs`/`hostFx`,
    and reset the mailbox to `.idle`. -/
def kvmFinish {SpaceId Regs Fx Data : Type}
    (k : KvmMachineState SpaceId Regs Fx Data) :
    Except StepError (KvmMachineState SpaceId Regs Fx Data × OpOutcome SpaceId Fx) :=
  if k.exchange.phase == .responded then
    match k.exchange.response with
    | some (.ok out) =>
      .ok ({
        supervisor := k.supervisor
        exchange   := { phase := .idle, pendingPages := 0, request := none, response := none }
        hostRegs   := k.supervisor.regs
        hostFx     := k.supervisor.fx
      }, out)
    | some (.error e) => .error e
    | none            => .error .outOfMemory
  else
    .error .outOfMemory

/-- **Authoritative 3-Phase KVM Step**: `kvmPrepare` → `kvmSupervisorExec` → `kvmFinish`. -/
def kvmStep {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (k : KvmMachineState SpaceId Regs Fx Data)
    (op : ArchOp SpaceId Regs Fx Data) :
    Except StepError (KvmMachineState SpaceId Regs Fx Data × OpOutcome SpaceId Fx) :=
  match kvmPrepare k op with
  | none    => .error .outOfMemory
  | some k1 => kvmFinish (kvmSupervisorExec k1)

/-- **Chunked `replaceMappings` Equivalence (`arch-interp/src/kvm/mod.rs:72-80`)**:
    Splitting a `replaceMappings` batch `entries = chunk1 ++ chunk2` across two
    mailbox requests (advancing `start` by `chunk1.length` and offsetting any
    `partialFailure` count by `chunk1.length`) yields the exact same final state
    and `OpOutcome` as a single unchunked `metalReplacePrefix` (when budget is `none`). -/
theorem metalReplacePrefix_append {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (c : MetalMachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (chunk1 chunk2 : List (Mapping Data)) (idx : Nat) :
    metalReplacePrefix c start (chunk1 ++ chunk2) none idx =
      match metalReplacePrefix c start chunk1 none idx with
      | (c1, .ok) => metalReplacePrefix c1 start chunk2 none (idx + chunk1.length)
      | res       => res := by
  induction chunk1 generalizing c idx with
  | nil => simp [metalReplacePrefix]
  | cons e rest ih =>
    simp only [List.cons_append, metalReplacePrefix]
    by_cases hva : isValidUserPage (pageAddr start idx) = true
    · simp only [hva, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      by_cases hauth : isAuthorized (metalAlpha c) e = true
      · simp only [hauth, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        have hrec := ih (installActiveMapping c (pageAddr start idx) e) (idx + 1)
        have hidx : idx + 1 + rest.length = idx + (rest.length + 1) := by omega
        simp only [List.length_cons, Option.map_none]
        rw [hrec, hidx]
      · simp [hauth]
    · simp [hva]

/-- **Unconditional Non-Vacuity Witness**: `KvmBridgeInv` + `MetalInv` + `ValidState`
    are simultaneously inhabited on real finite `BitVec 64` frames with ZERO hypotheses. -/
theorem kvmInv_inhabited :
    ∃ k : KvmMachineState Bool Unit Unit Nat,
      KvmBridgeInv k ∧ MetalInv (kvmProj k) ∧ ValidState (metalAlpha (kvmProj k)) := by
  let pool : List (BitVec 64) := [0x1000#64, 0x2000#64]
  have h := metalInit_ok true 0 () () (fun _ => .unallocated) pool
    (by decide) (fun _ _ => rfl)
  exact ⟨initKvmState true 0 () () (fun _ => .unallocated) pool,
    ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩, h.1, h.2⟩

def kvmBridgeRefinement {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (initPool : List (BitVec 64))
    (hnodup : initPool.Nodup)
    (hpool : ∀ f ∈ initPool, initLedger f = .unallocated) :
    BridgeRefinement
      (KvmMachineState SpaceId Regs Fx Data)
      (MetalMachineState SpaceId Regs Fx Data)
      SpaceId Regs Fx Data
      (metalMachineRefinement initActive zeroData initRegs initFx initLedger initPool hnodup hpool) where
  proj := kvmProj
  BridgeInv := KvmBridgeInv
  initHi := initKvmState initActive zeroData initRegs initFx initLedger initPool
  init_proj := ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  stepHi := kvmStep
  step_bridge_ok := by
    intro k op sup' out ⟨hph, hp0, _, _, _, _⟩ _ hmetal
    simp only [metalMachineRefinement, kvmProj] at hmetal
    have hbind : (some (encodeKvmRequest op) >>= decodeKvmRequest) = some op := by
      exact decode_encode_kvmRequest op
    simp only [kvmStep, kvmPrepare, hph, hp0, beq_self_eq_true, Bool.and_self, ↓reduceIte,
      kvmSupervisorExec, hbind, hmetal, kvmFinish, kvmProj]
    exact ⟨_, rfl, ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩, rfl⟩
  step_bridge_oom := by
    intro k op ⟨hph, hp0, _, _, _, _⟩ _ hmetal
    simp only [metalMachineRefinement, kvmProj] at hmetal
    have hbind : (some (encodeKvmRequest op) >>= decodeKvmRequest) = some op := by
      exact decode_encode_kvmRequest op
    simp only [kvmStep, kvmPrepare, hph, hp0, beq_self_eq_true, Bool.and_self, ↓reduceIte,
      kvmSupervisorExec, hbind, hmetal, kvmFinish]

def kvmMachineRefinement {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (initPool : List (BitVec 64))
    (hnodup : initPool.Nodup)
    (hpool : ∀ f ∈ initPool, initLedger f = .unallocated) :
    MachineRefinement (KvmMachineState SpaceId Regs Fx Data) SpaceId Regs Fx Data :=
  (metalMachineRefinement initActive zeroData initRegs initFx initLedger initPool hnodup hpool).compose
    (kvmBridgeRefinement initActive zeroData initRegs initFx initLedger initPool hnodup hpool)

theorem metal_kvm_equivalence {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId)
    (initPool : List (BitVec 64))
    (hnodup : initPool.Nodup)
    (hpool : ∀ f ∈ initPool, initLedger f = .unallocated)
    (ops : List (ArchOp SpaceId Regs Fx Data))
    (henM : TraceEnabled (metalMachineRefinement initActive zeroData initRegs initFx initLedger initPool hnodup hpool)
      (metalMachineRefinement initActive zeroData initRegs initFx initLedger initPool hnodup hpool).initState ops)
    (henK : TraceEnabled (kvmMachineRefinement initActive zeroData initRegs initFx initLedger initPool hnodup hpool)
      (kvmMachineRefinement initActive zeroData initRegs initFx initLedger initPool hnodup hpool).initState ops) :
    let R_metal := metalMachineRefinement initActive zeroData initRegs initFx initLedger initPool hnodup hpool
    let R_kvm   := kvmMachineRefinement   initActive zeroData initRegs initFx initLedger initPool hnodup hpool
    ∃ c_metal' c_kvm' outs,
      runConcreteOps R_metal.stepConcrete R_metal.initState ops = .ok (c_metal', outs) ∧
      runConcreteOps R_kvm.stepConcrete   R_kvm.initState   ops = .ok (c_kvm', outs) ∧
      R_metal.α c_metal' = R_kvm.α c_kvm' :=
  backend_equivalence
    (metalMachineRefinement initActive zeroData initRegs initFx initLedger initPool hnodup hpool)
    (kvmMachineRefinement   initActive zeroData initRegs initFx initLedger initPool hnodup hpool)
    _ _ ops
    (metalMachineRefinement initActive zeroData initRegs initFx initLedger initPool hnodup hpool).init_ok.1
    (kvmMachineRefinement   initActive zeroData initRegs initFx initLedger initPool hnodup hpool).init_ok.1
    (metalMachineRefinement initActive zeroData initRegs initFx initLedger initPool hnodup hpool).init_ok.2
    henM henK rfl

end
end RetroosPaging.KvmRefinement
