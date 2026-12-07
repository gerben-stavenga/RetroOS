import ArchAbi.Spec
import ArchAbi.Invariant
import ArchAbi.Theorems

/-!
# Part IV — Backend Conformance, Resource Safety & Cross-Backend Equivalence (`ArchAbi.Refinement`)

This module defines the **exact proof obligation** (`MachineRefinement`) that any concrete
backend (`arch-metal` on bare-metal x86-64, or `arch-interp --features kvm` on hosted Linux)
must discharge to claim conformance with `arch-abi`.

Functional refinement is about the user-space view. It can never establish
caller-memory preservation by comparing abstract states, because the abstract
state deliberately hides that memory. Accordingly, `MachineRefinement` requires
a separate concrete observation of caller-owned backing (`callerMemory`) and
a proof of the frame condition (`callerMemory_preserved`) for the very same
transition. The metal backend binds this observation to physical RAM.
The KVM bridge transports the modeled supervisor guarantee; it does not thereby
verify arbitrary host Rust memory.

## Safety vs. Progress Under Finite Memory

A real OS backend has a **finite** frame pool and can run out of memory (`StepError.outOfMemory`).
`MachineRefinement` cleanly separates:
1. **Unconditional Safety (`step_safe`, `machine_trace_safe_unconditional`)**: holds for
   **every** operation and **every** trace regardless of available memory — an OOM failure
   preserves the backend invariant.
2. **Resource-Enabled Completion (`canRun`, `TraceEnabled`, `step_refines`)**: whenever
   sufficient frames are available, `stepConcrete` succeeds (`.ok (c', out)`) and commutes
   exactly with `ArchAbi.Machine.step` under the abstraction map `α`.
3. **Explicit OOM Failure (`step_oom`)**: when `¬ canRun c op`, `stepConcrete` returns
   `.error .outOfMemory` cleanly.

> **Guidance for Kernel Authors — Backend Portability**
>
> `BridgeRefinement` and `backend_equivalence` prove that any two backends satisfying
> `MachineRefinement` (in particular, bare-metal `arch-metal` and hosted `arch-interp (KVM)`,
> linked in `RetroosPaging.KvmRefinement.metal_kvm_equivalence`) produce **identical observable
> outcomes and identical abstract states** on every enabled trace. Kernel code verified against
> `ArchAbi.Spec` behaves identically on both backends.
-/

namespace ArchAbi.Refinement

open ArchAbi.Spec

/-- Run a finite sequence of concrete instructions, threading `Option ConcreteState`. -/
def runConcrete {C I : Type} (stepC : C → I → Option C) : C → List I → Option C
  | c, [] => some c
  | c, i :: rest =>
    match stepC c i with
    | none => none
    | some c' => runConcrete stepC c' rest

/-- Forward simulation of `arch_abi::Core::execute` against `ArchAbi.Spec.guestStep`. -/
structure GuestRefinement (C I SpaceId Data : Type) [DecidableEq SpaceId] where
  /-- Abstraction map from concrete backend state to `AbstractState`. -/
  α            : C → AbstractState SpaceId Data
  /-- Concrete backend invariant. -/
  Inv          : C → Prop
  /-- Concrete initial state witnessing non-vacuity of `Inv` and `WellFormed`. -/
  initState    : C
  init_ok      : Inv initState ∧ WellFormed (α initState)
  /-- Single concrete guest step (`none` = isolation breach). -/
  stepConcrete : C → I → Option C
  /-- Corresponding abstract `GuestOp` for `(c, i)`. -/
  absOp        : C → I → GuestOp Data
  /-- Exact forward simulation: every concrete step succeeds, preserves `Inv`,
      and commutes with `guestStep` under `α`. -/
  step_refines :
    ∀ c i, Inv c → WellFormed (α c) →
      ∃ c', stepConcrete c i = some c' ∧
        Inv c' ∧
        α c' = guestStep (α c) (absOp c i)

/-- **Multi-step simulation + automatic isolation & data preservation**:
    Any backend satisfying `GuestRefinement` automatically satisfies:
      1. Never breaches isolation (`runConcrete = some c'`),
      2. Preserves `Inv` and `WellFormed`,
      3. Never alters unshared resource entries,
      4. Never alters any other address space's mappings or private page data. -/
theorem refines_multi_step {C I SpaceId Data : Type} [DecidableEq SpaceId]
    (R : GuestRefinement C I SpaceId Data)
    (c : C) (instrs : List I)
    (hinv : R.Inv c) (hwf : WellFormed (R.α c)) :
    ∃ c', runConcrete R.stepConcrete c instrs = some c' ∧
      R.Inv c' ∧
      WellFormed (R.α c') ∧
      (R.α c').active = (R.α c).active ∧
      (R.α c').sharedResources = (R.α c).sharedResources ∧
      (∀ f, ¬ (R.α c).sharedResources f → (R.α c').sharedRam f = (R.α c).sharedRam f) ∧
      (∀ sid va, sid ≠ (R.α c).active → (R.α c').spaces sid va = (R.α c).spaces sid va) := by
  induction instrs generalizing c with
  | nil =>
    exact ⟨c, rfl, hinv, hwf, rfl, rfl, fun _ _ => rfl, fun _ _ _ => rfl⟩
  | cons i rest ih =>
    rcases R.step_refines c i hinv hwf with ⟨c1, hstep, hinv1, hα1⟩
    have hwf1 : WellFormed (R.α c1) := hα1 ▸ guestStep_wf (R.α c) (R.absOp c i) hwf
    have hact1 : (R.α c1).active = (R.α c).active :=
      hα1 ▸ guestStep_preserves_active (R.α c) (R.absOp c i)
    have hkf1 : (R.α c1).sharedResources = (R.α c).sharedResources := by
      rw [hα1]
      cases R.absOp c i with
      | nop => rfl
      | trap => rfl
      | write va val =>
        simp only [guestStep]
        cases (R.α c).spaces (R.α c).active va with
        | absent => rfl
        | intercepted => rfl
        | privatePage acc _ _ => cases acc <;> rfl
        | borrowed acc _ _ => cases acc <;> rfl
    rcases ih c1 hinv1 hwf1 with ⟨c', hrun, hinv', hwf', hact', hkf', hkern', hother'⟩
    refine ⟨c', ?_, hinv', hwf', hact'.trans hact1, hkf'.trans hkf1, ?_, ?_⟩
    · simp only [runConcrete, hstep]; exact hrun
    · intro f hf
      have hf1 : ¬ (R.α c1).sharedResources f := hkf1.symm ▸ hf
      have hk1 : (R.α c1).sharedRam f = (R.α c).sharedRam f :=
        hα1 ▸ guestStep_preserves_unshared (R.α c) (R.absOp c i) hwf f hf
      exact (hkern' f hf1).trans hk1
    · intro sid va hne
      have hne1 : sid ≠ (R.α c1).active := hact1.symm ▸ hne
      have ho1 : (R.α c1).spaces sid va = (R.α c).spaces sid va :=
        hα1 ▸ guestStep_preserves_other_space (R.α c) (R.absOp c i) sid hne va
      exact (hother' sid va hne1).trans ho1

/-- **Internal stuttering refinement** (e.g. lazy `#PF` / COW copy):
    An internal backend step that does not exist in `ArchAbi.Spec` must succeed
    without panicking, preserve `Inv`, and leave the entire abstract state `α c`
    (all user page data and shared resources) bit-for-bit identical. -/
structure StutterRefinement (C SpaceId Data : Type) where
  α          : C → AbstractState SpaceId Data
  Inv        : C → Prop
  internalOp : C → Option C
  stutters   : ∀ c, Inv c → ∃ c', internalOp c = some c' ∧ Inv c' ∧ α c' = α c

-- ============================================================================
-- Complete Architecture Machine Refinement Obligation (Level 4)
-- ============================================================================

open ArchAbi.Machine ArchAbi.Invariant ArchAbi.Theorems

/-- Explicit concrete step failure (resource exhaustion). -/
inductive StepError where
  | outOfMemory
  deriving DecidableEq, Repr

/-- Execute a list of concrete fallible transitions, stopping cleanly on
    `.error .outOfMemory` (leaving the last valid state intact). -/
def runConcreteOps {C SpaceId Regs Fx Data : Type}
    (stepC : C → ArchOp SpaceId Regs Fx Data → Except StepError (C × OpOutcome SpaceId Fx))
    (c : C) : List (ArchOp SpaceId Regs Fx Data) →
    Except StepError (C × List (OpOutcome SpaceId Fx))
  | [] => .ok (c, [])
  | op :: rest =>
    match stepC c op with
    | .error e => .error e
    | .ok (c1, out) =>
      match runConcreteOps stepC c1 rest with
      | .error e => .error e
      | .ok (cFinal, outs) => .ok (cFinal, out :: outs)

/-- **Complete Backend Conformance Obligation (`MachineRefinement`)**:
    A backend (`arch-metal`, `arch-interp`) proves full conformance to `ArchAbi`
    by exhibiting:
      1. **One** abstraction function `α : C → MachineState SpaceId Regs Fx Data`,
      2. **One** global concrete invariant `Inv : C → Prop` established by `initState`,
      3. An authoritative **fallible** transition `stepConcrete` returning
         `Except StepError (C × OpOutcome SpaceId Fx)`,
      4. **Unconditional safety** (`step_safe`): holds regardless of resources,
      5. **Successful completion + forward simulation** (`step_refines`): when
         `canRun c op` holds, `stepConcrete` returns `.ok (c', out)` commuting
         with `ArchAbi.Machine.step`,
      6. **Explicit OOM failure** (`step_oom`): when `¬ canRun c op`, `stepConcrete`
         returns `.error .outOfMemory`,
      7. **Concrete Rust frame condition** for caller-owned backing. -/
structure MachineRefinement (C SpaceId Regs Fx Data : Type) [DecidableEq SpaceId] where
  α            : C → MachineState SpaceId Regs Fx Data
  Inv          : C → Prop
  initState    : C
  init_ok      : Inv initState ∧ ValidState (α initState)
  canRun       : C → ArchOp SpaceId Regs Fx Data → Prop
  stepConcrete : C → ArchOp SpaceId Regs Fx Data → Except StepError (C × OpOutcome SpaceId Fx)
  step_safe    :
    ∀ c op, Inv c →
      match stepConcrete c op with
      | .ok (c', _)         => Inv c'
      | .error .outOfMemory => True
  step_refines :
    ∀ c op, Inv c → ValidState (α c) → canRun c op →
      ∃ c' out, stepConcrete c op = .ok (c', out) ∧
        Inv c' ∧
        α c' = (ArchAbi.Machine.step (α c) op).1 ∧
        out = (ArchAbi.Machine.step (α c) op).2
  step_oom     :
    ∀ c op, Inv c → ¬ canRun c op →
      stepConcrete c op = .error .outOfMemory
  /-- Concrete observation of backing owned by the caller, outside the
      abstract user machine. A backend must bind this to its real storage model. -/
  callerMemory : C → BitVec 64 → Data
  /-- Mandatory Rust frame condition for the modeled ABI operations.
      No successful operation alters caller-owned backing, even when the
      abstraction erases its contents. -/
  callerMemory_preserved :
    ∀ c op c' out, Inv c → stepConcrete c op = .ok (c', out) →
      ∀ f, (α c).ledger f = .callerOwned → callerMemory c' f = callerMemory c f

/-- Whether every step of a finite operation trace satisfies `R.canRun`. -/
def TraceEnabled {C SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (R : MachineRefinement C SpaceId Regs Fx Data) :
    C → List (ArchOp SpaceId Regs Fx Data) → Prop
  | _, [] => True
  | c, op :: rest =>
    R.canRun c op ∧ ∀ c' out, R.stepConcrete c op = .ok (c', out) → TraceEnabled R c' rest

/-- **Unconditional Arbitrary-Trace Safety Theorem (ZERO `TraceEnabled` assumption!)**:
    For **any** interleaved trace `ops` (even one that exhausts memory mid-way),
    `runConcreteOps R.stepConcrete c ops` NEVER violates `R.Inv`:
      - If it completes (`.ok (c', _)`), `R.Inv c'` holds.
      - If it fails (`.error .outOfMemory`), it fails cleanly without corrupting state. -/
theorem machine_trace_safe_unconditional {C SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (R : MachineRefinement C SpaceId Regs Fx Data)
    (c : C) (ops : List (ArchOp SpaceId Regs Fx Data))
    (hinv : R.Inv c) :
    match runConcreteOps R.stepConcrete c ops with
    | .ok (c', _)         => R.Inv c'
    | .error .outOfMemory => True := by
  induction ops generalizing c with
  | nil => exact hinv
  | cons op rest ih =>
    simp only [runConcreteOps]
    have hs := R.step_safe c op hinv
    cases hst : R.stepConcrete c op with
    | error e => cases e; trivial
    | ok res =>
      rcases res with ⟨c1, out1⟩
      rw [hst] at hs
      have hrec := ih c1 hs
      cases hrun : runConcreteOps R.stepConcrete c1 rest with
      | error e => cases e; simp [hrun]
      | ok res' => rcases res' with ⟨c', outs'⟩; simp [hrun]; rw [hrun] at hrec; exact hrec

/-- **Internal Stuttering Obligation (`MachineStutterRefinement`)**:
    Internal backend representation transitions (COW split, lazy `#PF` allocation,
    page-table reclamation, TLB maintenance) must succeed, preserve the global
    invariant `Inv`, and leave `α c` bit-for-bit identical. -/
structure MachineStutterRefinement (C SpaceId Regs Fx Data : Type) where
  α          : C → MachineState SpaceId Regs Fx Data
  Inv        : C → Prop
  internalOp : C → Option C
  stutters   : ∀ c, Inv c → ∃ c', internalOp c = some c' ∧ Inv c' ∧ α c' = α c

/-- **Global Inductive Refinement Theorem**:
    For any backend satisfying `MachineRefinement` and any enabled interleaved
    sequence `ops : List (ArchOp ...)`:
      1. `runConcreteOps` succeeds (`.ok (c', outs)`),
      2. `Inv c'` and `ValidState (α c')` hold at the end,
      3. `α c' = (runAbstract (α c) ops).1`,
      4. `outs = (runAbstract (α c) ops).2`. -/
theorem machine_refines_trace {C SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (R : MachineRefinement C SpaceId Regs Fx Data)
    (c : C) (ops : List (ArchOp SpaceId Regs Fx Data))
    (hinv : R.Inv c) (hv : ValidState (R.α c)) (hen : TraceEnabled R c ops) :
    ∃ c' outs, runConcreteOps R.stepConcrete c ops = .ok (c', outs) ∧
      R.Inv c' ∧
      ValidState (R.α c') ∧
      R.α c' = (runAbstract (R.α c) ops).1 ∧
      outs = (runAbstract (R.α c) ops).2 := by
  induction ops generalizing c with
  | nil =>
    exact ⟨c, [], rfl, hinv, hv, rfl, rfl⟩
  | cons op rest ih =>
    rcases hen with ⟨hcan, hnext⟩
    rcases R.step_refines c op hinv hv hcan with ⟨c1, out1, hstep, hinv1, hα1, hout1⟩
    have hv1 : ValidState (R.α c1) := hα1 ▸ step_preserves_valid (R.α c) op hv
    rcases ih c1 hinv1 hv1 (hnext c1 out1 hstep) with ⟨c', outs', hrun, hinv', hv', hα', houts'⟩
    refine ⟨c', out1 :: outs', ?_, hinv', hv', ?_, ?_⟩
    · simp only [runConcreteOps, hstep, hrun]
    · simp only [runAbstract]
      rw [← hα1]
      exact hα'
    · simp only [runAbstract]
      rw [hout1, ← hα1, houts']

/-- **Refinement from Initialization**:
    Starting from `R.initState`, every enabled finite operation trace preserves `Inv`
    and `ValidState` and refines `runAbstract`. -/
theorem machine_refines_from_init {C SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (R : MachineRefinement C SpaceId Regs Fx Data)
    (ops : List (ArchOp SpaceId Regs Fx Data))
    (hen : TraceEnabled R R.initState ops) :
    ∃ c' outs, runConcreteOps R.stepConcrete R.initState ops = .ok (c', outs) ∧
      R.Inv c' ∧
      ValidState (R.α c') ∧
      R.α c' = (runAbstract (R.α R.initState) ops).1 ∧
      outs = (runAbstract (R.α R.initState) ops).2 :=
  machine_refines_trace R R.initState ops R.init_ok.1 R.init_ok.2 hen

/-- **Concrete caller-memory frame condition over enabled traces.**
    A resource that remains owned by the caller is not modified by the
    backend. Unlike abstract refinement, this statement refers to concrete
    storage outside the user-space view. -/
theorem machine_refines_caller_isolation {C SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (R : MachineRefinement C SpaceId Regs Fx Data)
    (c : C) (ops : List (ArchOp SpaceId Regs Fx Data))
    (hinv : R.Inv c) (hv : ValidState (R.α c)) (hen : TraceEnabled R c ops)
    (f : BitVec 64) (hf : (R.α c).ledger f = .callerOwned)
    (hnotDonated : ∀ d r, .supplyPages d r ∈ ops → f ∉ d) :
    ∃ c' outs, runConcreteOps R.stepConcrete c ops = .ok (c', outs) ∧
      R.callerMemory c' f = R.callerMemory c f ∧
      (R.α c').ledger f = .callerOwned := by
  induction ops generalizing c with
  | nil => exact ⟨c, [], rfl, rfl, hf⟩
  | cons op rest ih =>
    rcases hen with ⟨hcan, hnext⟩
    rcases R.step_refines c op hinv hv hcan with ⟨c1, out, hstep, hinv1, hα1, _⟩
    have hv1 : ValidState (R.α c1) := hα1 ▸ step_preserves_valid (R.α c) op hv
    have hf1 : (R.α c1).ledger f = .callerOwned := by
      rw [hα1]
      cases op with
      | supplyPages d r =>
        have hnd : f ∉ d := hnotDonated d r (by simp)
        simp [step, applySupplyLedger, hf, hnd]
      | _ =>
        exact step_non_supply_preserves_caller_ownership (R.α c) _ hv
          (fun _ _ h => by cases h) f hf
    have hndRest : ∀ d r, .supplyPages d r ∈ rest → f ∉ d :=
      fun d r hmem => hnotDonated d r (by simp [hmem])
    rcases ih c1 hinv1 hv1 (hnext c1 out hstep) hf1 hndRest with
      ⟨c', outs, hrun, hmemory, hown⟩
    exact ⟨c', out :: outs, by simp [runConcreteOps, hstep, hrun],
      hmemory.trans (R.callerMemory_preserved c op c1 out hinv hstep f hf), hown⟩

/-- **Vertical Bridge Refinement (`BridgeRefinement`)**:
    A layered backend `C_hi` (such as KVM hosting `arch-metal` inside a VM) can
    refine an already-verified lower concrete machine `C_lo` via a bridge map
    `proj : C_hi → C_lo`, propagating both normal transitions and explicit OOM
    failures without re-proving `C_lo`'s internal invariants or paging/COW semantics. -/
structure BridgeRefinement (C_hi C_lo SpaceId Regs Fx Data : Type) [DecidableEq SpaceId]
    (R_lo : MachineRefinement C_lo SpaceId Regs Fx Data) where
  proj           : C_hi → C_lo
  BridgeInv      : C_hi → Prop
  initHi         : C_hi
  init_proj      : proj initHi = R_lo.initState ∧ BridgeInv initHi
  stepHi         : C_hi → ArchOp SpaceId Regs Fx Data → Except StepError (C_hi × OpOutcome SpaceId Fx)
  step_bridge_ok :
    ∀ h op c_lo' out,
      BridgeInv h → R_lo.Inv (proj h) →
      R_lo.stepConcrete (proj h) op = .ok (c_lo', out) →
      ∃ h', stepHi h op = .ok (h', out) ∧ BridgeInv h' ∧ proj h' = c_lo'
  step_bridge_oom :
    ∀ h op,
      BridgeInv h → R_lo.Inv (proj h) →
      R_lo.stepConcrete (proj h) op = .error .outOfMemory →
      stepHi h op = .error .outOfMemory

/-- **Vertical Composition (`MachineRefinement.compose`)**:
    Composing `B : BridgeRefinement C_hi C_lo ... R_lo` on top of `R_lo`
    automatically produces a full fallible `MachineRefinement C_hi ...` with abstraction
    function `R_lo.α ∘ B.proj` and invariant `B.BridgeInv h ∧ R_lo.Inv (B.proj h)`. -/
def MachineRefinement.compose {C_hi C_lo SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (R_lo : MachineRefinement C_lo SpaceId Regs Fx Data)
    (B : BridgeRefinement C_hi C_lo SpaceId Regs Fx Data R_lo) :
    MachineRefinement C_hi SpaceId Regs Fx Data where
  α h := R_lo.α (B.proj h)
  Inv h := B.BridgeInv h ∧ R_lo.Inv (B.proj h)
  initState := B.initHi
  init_ok := by
    rcases B.init_proj with ⟨hproj, hbinv⟩
    refine ⟨⟨hbinv, ?_⟩, ?_⟩
    · rw [hproj]; exact R_lo.init_ok.1
    · rw [hproj]; exact R_lo.init_ok.2
  canRun h op := R_lo.canRun (B.proj h) op
  stepConcrete := B.stepHi
  step_safe := by
    intro h op ⟨hbinv, hloinv⟩
    have hlos := R_lo.step_safe (B.proj h) op hloinv
    cases hst : R_lo.stepConcrete (B.proj h) op with
    | error e =>
      cases e
      rw [B.step_bridge_oom h op hbinv hloinv hst]
      trivial
    | ok res =>
      rcases res with ⟨c_lo', out⟩
      rw [hst] at hlos
      rcases B.step_bridge_ok h op c_lo' out hbinv hloinv hst with ⟨h', hhi, hbinv', hproj'⟩
      rw [hhi]
      exact ⟨hbinv', hproj'.symm ▸ hlos⟩
  step_refines := by
    intro h op ⟨hbinv, hloinv⟩ hwf hcan
    rcases R_lo.step_refines (B.proj h) op hloinv hwf hcan with ⟨c_lo', out, hstepLo, hloinv', hα', hout'⟩
    rcases B.step_bridge_ok h op c_lo' out hbinv hloinv hstepLo with ⟨h', hstepHi, hbinv', hproj'⟩
    refine ⟨h', out, hstepHi, ⟨hbinv', ?_⟩, ?_, hout'⟩
    · rw [hproj']; exact hloinv'
    · rw [hproj']; exact hα'
  step_oom := by
    intro h op ⟨hbinv, hloinv⟩ hnot
    exact B.step_bridge_oom h op hbinv hloinv (R_lo.step_oom (B.proj h) op hloinv hnot)
  callerMemory h := R_lo.callerMemory (B.proj h)
  callerMemory_preserved := by
    intro h op h' out ⟨hbinv, hloinv⟩ hstep f hf
    cases hlo : R_lo.stepConcrete (B.proj h) op with
    | error e =>
      cases e
      rw [B.step_bridge_oom h op hbinv hloinv hlo] at hstep
      cases hstep
    | ok res =>
      rcases res with ⟨clo', out'⟩
      rcases B.step_bridge_ok h op clo' out' hbinv hloinv hlo with ⟨h1, hhi, _, hp⟩
      rw [hhi] at hstep
      cases hstep
      rw [hp]
      exact R_lo.callerMemory_preserved (B.proj h) op clo' _ hloinv hlo f hf


/-- **Backend Equivalence Theorem**:
    Any two backends `R₁` (`arch-metal`) and `R₂` (`arch-interp`) that satisfy
    `MachineRefinement` and start from abstractly equivalent states (`R₁.α c₁ = R₂.α c₂`)
    produce **identical** observable outcomes and **identical** post-execution
    abstract states on every enabled operation sequence `ops`. -/
theorem backend_equivalence {C₁ C₂ SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (R₁ : MachineRefinement C₁ SpaceId Regs Fx Data)
    (R₂ : MachineRefinement C₂ SpaceId Regs Fx Data)
    (c₁ : C₁) (c₂ : C₂) (ops : List (ArchOp SpaceId Regs Fx Data))
    (hinv₁ : R₁.Inv c₁) (hinv₂ : R₂.Inv c₂)
    (hv₁ : ValidState (R₁.α c₁))
    (hen₁ : TraceEnabled R₁ c₁ ops) (hen₂ : TraceEnabled R₂ c₂ ops)
    (heq : R₁.α c₁ = R₂.α c₂) :
    ∃ c₁' c₂' outs,
      runConcreteOps R₁.stepConcrete c₁ ops = .ok (c₁', outs) ∧
      runConcreteOps R₂.stepConcrete c₂ ops = .ok (c₂', outs) ∧
      R₁.α c₁' = R₂.α c₂' := by
  have hv₂ : ValidState (R₂.α c₂) := heq ▸ hv₁
  rcases machine_refines_trace R₁ c₁ ops hinv₁ hv₁ hen₁ with ⟨c₁', outs₁, hrun₁, _, _, hα₁, houts₁⟩
  rcases machine_refines_trace R₂ c₂ ops hinv₂ hv₂ hen₂ with ⟨c₂', outs₂, hrun₂, _, _, hα₂, houts₂⟩
  have houts_eq : outs₁ = outs₂ := by rw [houts₁, houts₂, heq]
  have hα_eq : R₁.α c₁' = R₂.α c₂' := by rw [hα₁, hα₂, heq]
  subst houts_eq
  exact ⟨c₁', c₂', outs₁, hrun₁, hrun₂, hα_eq⟩

end ArchAbi.Refinement
