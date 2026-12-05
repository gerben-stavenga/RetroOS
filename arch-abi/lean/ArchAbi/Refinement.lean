import ArchAbi.Spec

/-!
# RetroOS `arch-abi` Refinement Obligation

A backend (`arch-metal`, `arch-interp`) proves it **precisely satisfies**
`ArchAbi.Spec` by exhibiting a forward simulation:
  - an abstraction function `α : ConcreteState → AbstractState SpaceId Data`,
  - a concrete invariant `Inv : ConcreteState → Prop` inhabited by `initState`
    (ruling out vacuous `Inv := False`),
  - per-step commutation: `α (stepConcrete c i) = guestStep (α c) (absOp c i)`.

From this single commutation law, `Refinement.lean` automatically derives
for **every** refining backend:
  1. Concrete kernel memory isolation,
  2. Concrete cross-address-space isolation,
  3. Concrete page-data preservation across arbitrary instruction traces.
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
      3. Never alters any kernel frame,
      4. Never alters any other address space's mappings or private page data. -/
theorem refines_multi_step {C I SpaceId Data : Type} [DecidableEq SpaceId]
    (R : GuestRefinement C I SpaceId Data)
    (c : C) (instrs : List I)
    (hinv : R.Inv c) (hwf : WellFormed (R.α c)) :
    ∃ c', runConcrete R.stepConcrete c instrs = some c' ∧
      R.Inv c' ∧
      WellFormed (R.α c') ∧
      (R.α c').active = (R.α c).active ∧
      (R.α c').kernelFrames = (R.α c).kernelFrames ∧
      (∀ f, (R.α c).kernelFrames f → (R.α c').sharedRam f = (R.α c).sharedRam f) ∧
      (∀ sid va, sid ≠ (R.α c).active → (R.α c').spaces sid va = (R.α c).spaces sid va) := by
  induction instrs generalizing c with
  | nil =>
    exact ⟨c, rfl, hinv, hwf, rfl, rfl, fun _ _ => rfl, fun _ _ _ => rfl⟩
  | cons i rest ih =>
    rcases R.step_refines c i hinv hwf with ⟨c1, hstep, hinv1, hα1⟩
    have hwf1 : WellFormed (R.α c1) := hα1 ▸ guestStep_wf (R.α c) (R.absOp c i) hwf
    have hact1 : (R.α c1).active = (R.α c).active :=
      hα1 ▸ guestStep_preserves_active (R.α c) (R.absOp c i)
    have hkf1 : (R.α c1).kernelFrames = (R.α c).kernelFrames := by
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
      have hf1 : (R.α c1).kernelFrames f := hkf1.symm ▸ hf
      have hk1 : (R.α c1).sharedRam f = (R.α c).sharedRam f :=
        hα1 ▸ guestStep_preserves_kernel (R.α c) (R.absOp c i) hwf f hf
      exact (hkern' f hf1).trans hk1
    · intro sid va hne
      have hne1 : sid ≠ (R.α c1).active := hact1.symm ▸ hne
      have ho1 : (R.α c1).spaces sid va = (R.α c).spaces sid va :=
        hα1 ▸ guestStep_preserves_other_space (R.α c) (R.absOp c i) sid hne va
      exact (hother' sid va hne1).trans ho1

/-- **Internal stuttering refinement** (e.g. lazy `#PF` / COW copy):
    An internal backend step that does not exist in `ArchAbi.Spec` must succeed
    without panicking, preserve `Inv`, and leave the entire abstract state `α c`
    (all page data in all spaces + kernel RAM) bit-for-bit identical. -/
structure StutterRefinement (C SpaceId Data : Type) where
  α          : C → AbstractState SpaceId Data
  Inv        : C → Prop
  internalOp : C → Option C
  stutters   : ∀ c, Inv c → ∃ c', internalOp c = some c' ∧ Inv c' ∧ α c' = α c

end ArchAbi.Refinement
