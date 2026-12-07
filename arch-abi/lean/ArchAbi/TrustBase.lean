import ArchAbi.MappingProofs
import ArchAbi.PageSupply
import ArchAbi.Headline

/-!
  RetroOS `arch-abi` Explicit Trusted Computing Base (Axioms)
  ===========================================================

  This file makes every unproved assumption in `arch-abi/lean` an EXPLICIT `axiom`
  instead of hiding it as a hypothesis `A → C` on a theorem.

  Running `#print axioms` on any unconditional theorem below prints the exact
  set of unproved assumptions that the theorem depends on. To shrink the TCB,
  each axiom below must be replaced by a proof over the Aeneas-extracted real
  Rust backend (`arch-metal` / `arch-interp`).

  Each axiom's statement is a named `…Body` definition used by BOTH the axiom
  and the satisfiability witness, so the two cannot drift apart. Headline
  theorems carry `@[retroos_headline]` and are checked by `ArchAbi/Audit.lean`.
-/

open Aeneas Aeneas.Std Result
open mapping_core

namespace ArchAbi.TrustBase

-- ============================================================================
-- 0. Axiom Bodies (shared by the axioms and the satisfiability witness)
-- ============================================================================

/-- Body of `real_edit_range_conforms`: running the extracted `mapping.edit_range`
    on backend `inst` refines running it on `EditModel.ops freshFrame`. -/
abbrev EditConformsBody (B : Type) (inst : mapping.EditMappings B)
    (toModel : B → ArchAbi.MappingProofs.EditModel)
    (freshFrame : Nat → page_entry.PhysicalFrame) : Prop :=
  ∀ (b : B) (start : mapping.UserPage) (count : Std.Usize)
    (op : mapping.Edit) (zero : page_entry.PhysicalFrame)
    (P : core.result.Result Unit mapping.MappingFailure → ArchAbi.MappingProofs.EditModel → Prop),
    mapping.edit_range (ArchAbi.MappingProofs.EditModel.ops freshFrame)
      (toModel b) start count op zero ⦃ mres => P mres.1 mres.2 ⦄ →
    mapping.edit_range inst b start count op zero ⦃ res => P res.1 (toModel res.2) ⦄

/-- Body of `real_rearrange_conforms`: running the extracted `mapping.rearrange`
    on backend `inst` refines running it on `RearrangeModel.ops`. -/
abbrev RearrangeConformsBody (B : Type) (inst : mapping.Rearrange B)
    (toModel : B → ArchAbi.MappingProofs.RearrangeModel) : Prop :=
  ∀ (b : B) (a dst : mapping.UserPage) (count : Std.Usize) (swap : Bool)
    (P : core.result.Result Unit mapping.MappingError → ArchAbi.MappingProofs.RearrangeModel → Prop),
    mapping.rearrange ArchAbi.MappingProofs.RearrangeModel.ops
      (toModel b) a dst count swap ⦃ mres => P mres.1 mres.2 ⦄ →
    mapping.rearrange inst b a dst count swap ⦃ res => P res.1 (toModel res.2) ⦄

-- ============================================================================
-- 1. Explicit TCB Axioms (Unproved Backend Conformance Assumptions)
-- ============================================================================

/-- Opaque type representing a real Rust `EditMappings` backend (e.g. `arch-metal`
    `LowMmu` / `IntelMmu` or `arch-interp`), not yet extracted via Aeneas. -/
axiom RealEditBackend : Type

/-- The real Rust `EditMappings` implementation for `RealEditBackend`. -/
axiom RealEditBackend.inst : mapping.EditMappings RealEditBackend

/-- Abstraction map from a real backend state to our `MappingProofs.EditModel`. -/
axiom RealEditBackend.toModel : RealEditBackend → ArchAbi.MappingProofs.EditModel

/-- Fresh-frame generator of the real backend's `copy` method. -/
axiom RealEditBackend.freshFrame : Nat → page_entry.PhysicalFrame

/-- **AXIOM (Unproved)**: Running the real Aeneas-extracted `mapping.edit_range`
    on `RealEditBackend.inst` refines running it on `EditModel.ops RealEditBackend.freshFrame`.
    *To eliminate*: extract `arch-metal`'s `impl EditMappings` via Charon + Aeneas
    and prove it refines `EditModel.ops`. -/
axiom real_edit_range_conforms :
  EditConformsBody RealEditBackend RealEditBackend.inst RealEditBackend.toModel
    RealEditBackend.freshFrame

/-- Opaque type representing a real Rust `Rearrange` backend, not yet extracted. -/
axiom RealRearrangeBackend : Type

/-- The real Rust `Rearrange` implementation for `RealRearrangeBackend`. -/
axiom RealRearrangeBackend.inst : mapping.Rearrange RealRearrangeBackend

/-- Abstraction map from a real backend state to `MappingProofs.RearrangeModel`. -/
axiom RealRearrangeBackend.toModel : RealRearrangeBackend → ArchAbi.MappingProofs.RearrangeModel

/-- **AXIOM (Unproved)**: Running the real Aeneas-extracted `mapping.rearrange`
    on `RealRearrangeBackend.inst` refines running it on `RearrangeModel.ops`.
    *To eliminate*: extract `arch-metal`'s `impl Rearrange` via Charon + Aeneas
    and prove it refines `RearrangeModel.ops`. -/
axiom real_rearrange_conforms :
  RearrangeConformsBody RealRearrangeBackend RealRearrangeBackend.inst
    RealRearrangeBackend.toModel

-- ============================================================================
-- 2. Unconditional Theorems Over Real Backends (Exposing the Exact TCB)
-- ============================================================================

/-- **Unconditional** `ReserveZero` correctness on the real `RealEditBackend`.
    `#print axioms` on this theorem explicitly reports `real_edit_range_conforms`. -/
@[retroos_headline]
theorem real_edit_range_reserve_zero
    (b : RealEditBackend) (start : mapping.UserPage) (count : Std.Usize)
    (access : mapping.Protection) (executable : Bool) (only_if_vacant : Bool)
    (zero : page_entry.PhysicalFrame)
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → ArchAbi.MappingProofs.validUserOffset start (count.val - 1))
    (hvac : only_if_vacant = true →
      ∀ k, k < count.val →
        (RealEditBackend.toModel b).entries (start.val + k * 4096) = page_entry.PageEntry.Absent) :
    mapping.edit_range RealEditBackend.inst b start count
      (mapping.Edit.ReserveZero access executable only_if_vacant) zero ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      (RealEditBackend.toModel res.2).nextFrame = (RealEditBackend.toModel b).nextFrame ∧
      (RealEditBackend.toModel res.2).refBalance = (RealEditBackend.toModel b).refBalance ∧
      (∀ va, ArchAbi.MappingProofs.inPageRange start.val count.val va →
        (RealEditBackend.toModel res.2).entries va =
          ArchAbi.MappingProofs.reserveZeroEntry access executable zero) ∧
      (∀ va, ¬ ArchAbi.MappingProofs.inPageRange start.val count.val va →
        (RealEditBackend.toModel res.2).entries va = (RealEditBackend.toModel b).entries va) ⦄ :=
  real_edit_range_conforms b start count
    (mapping.Edit.ReserveZero access executable only_if_vacant) zero
    (fun r m =>
      r = core.result.Result.Ok () ∧
      m.nextFrame = (RealEditBackend.toModel b).nextFrame ∧
      m.refBalance = (RealEditBackend.toModel b).refBalance ∧
      (∀ va, ArchAbi.MappingProofs.inPageRange start.val count.val va →
        m.entries va = ArchAbi.MappingProofs.reserveZeroEntry access executable zero) ∧
      (∀ va, ¬ ArchAbi.MappingProofs.inPageRange start.val count.val va →
        m.entries va = (RealEditBackend.toModel b).entries va))
    (ArchAbi.MappingProofs.edit_range_reserve_zero_spec RealEditBackend.freshFrame
      (RealEditBackend.toModel b) start count access executable only_if_vacant zero
      hstart hcount hvac)

/-- **Unconditional** `memmove`-safe aliasing on the real `RealRearrangeBackend`
    (no hypothesis on backend internal state: either `NeedPages` with zero
    mutations, or `Ok ()` with the exact overlapping-safe alias result).
    `#print axioms` on this theorem explicitly reports `real_rearrange_conforms`. -/
@[retroos_headline]
theorem real_rearrange_alias_memmove_safe
    (b : RealRearrangeBackend) (src dst : mapping.UserPage) (count : Std.Usize)
    (hsrc : ArchAbi.Spec.validUserPage src.bv)
    (hdst : ArchAbi.Spec.validUserPage dst.bv)
    (hcsrc : count.val > 0 → ArchAbi.MappingProofs.validUserOffset src (count.val - 1))
    (hcdst : count.val > 0 → ArchAbi.MappingProofs.validUserOffset dst (count.val - 1)) :
    mapping.rearrange RealRearrangeBackend.inst b src dst count false ⦃ res =>
      (res.1 = core.result.Result.Err mapping.MappingError.NeedPages ∧
       RealRearrangeBackend.toModel res.2 = RealRearrangeBackend.toModel b) ∨
      (res.1 = core.result.Result.Ok () ∧
       (RealRearrangeBackend.toModel res.2).netRetain = (RealRearrangeBackend.toModel b).netRetain ∧
       (∀ k, k < count.val →
         (RealRearrangeBackend.toModel res.2).entries (dst.val + k * 4096) =
           (RealRearrangeBackend.toModel b).entries (src.val + k * 4096)) ∧
       (∀ va, ¬ ArchAbi.MappingProofs.inPageRange dst.val count.val va →
         (RealRearrangeBackend.toModel res.2).entries va =
           (RealRearrangeBackend.toModel b).entries va)) ⦄ :=
  real_rearrange_conforms b src dst count false
    (fun r m =>
      (r = core.result.Result.Err mapping.MappingError.NeedPages ∧
       m = RealRearrangeBackend.toModel b) ∨
      (r = core.result.Result.Ok () ∧
       m.netRetain = (RealRearrangeBackend.toModel b).netRetain ∧
       (∀ k, k < count.val →
         m.entries (dst.val + k * 4096) =
           (RealRearrangeBackend.toModel b).entries (src.val + k * 4096)) ∧
       (∀ va, ¬ ArchAbi.MappingProofs.inPageRange dst.val count.val va →
         m.entries va = (RealRearrangeBackend.toModel b).entries va)))
    (ArchAbi.MappingProofs.rearrange_alias_total_spec
      (RealRearrangeBackend.toModel b) src dst count hsrc hdst hcsrc hcdst)

-- ============================================================================
-- 3. Axiom Satisfiability (Consistency Witness — Zero Custom Axioms)
-- ============================================================================

/-- Proves that the `ArchAbi.TrustBase` axioms are satisfiable (consistent):
    instantiating `RealEditBackend := EditModel` and `RealRearrangeBackend := RearrangeModel`
    satisfies both conformance axioms identically, using ZERO custom axioms. -/
theorem archAbi_trustbase_axioms_satisfiable :
    -- The two axiom groups share no constants, so independent witnesses
    -- establish that they hold simultaneously.
    (∃ (B : Type) (inst : mapping.EditMappings B) (toModel : B → ArchAbi.MappingProofs.EditModel)
       (freshFrame : Nat → page_entry.PhysicalFrame),
      EditConformsBody B inst toModel freshFrame) ∧
    (∃ (B : Type) (inst : mapping.Rearrange B) (toModel : B → ArchAbi.MappingProofs.RearrangeModel),
      RearrangeConformsBody B inst toModel) := by
  let zeroFrame : page_entry.PhysicalFrame := Array.repeat 5#usize 0#u8
  refine ⟨⟨ArchAbi.MappingProofs.EditModel,
      ArchAbi.MappingProofs.EditModel.ops (fun _ => zeroFrame),
      id, fun _ => zeroFrame, fun _ _ _ _ _ _ h => h⟩,
    ⟨ArchAbi.MappingProofs.RearrangeModel,
      ArchAbi.MappingProofs.RearrangeModel.ops,
      id, fun _ _ _ _ _ _ h => h⟩⟩

end ArchAbi.TrustBase
