import ArchAbi.MappingProofs
import ArchAbi.PageSupply
import ArchAbi.Headline

/-!
  RetroOS `arch-abi` Backend Conformance Contracts
  ================================================

  `arch-abi` is backend-agnostic and declares **zero** custom axioms.
  This module states the conformance obligations (`EditConformsBody`,
  `RearrangeConformsBody`) that any concrete backend (`arch-metal`,
  `arch-interp`) must prove — or explicitly record in its own `TrustBase` —
  when instantiating `mapping.edit_range` and `mapping.rearrange`.
-/

open Aeneas Aeneas.Std Result
open mapping_core

namespace ArchAbi.TrustBase

-- ============================================================================
-- 0. Backend Conformance Contracts
-- ============================================================================

/-- Conformance obligation for `EditMappings`: running the extracted
    `mapping.edit_range` on backend `inst` refines running it on
    `EditModel.ops freshFrame`. -/
abbrev EditConformsBody (B : Type) (inst : mapping.EditMappings B)
    (toModel : B → ArchAbi.MappingProofs.EditModel)
    (freshFrame : Nat → page_entry.PhysicalFrame) : Prop :=
  ∀ (b : B) (start : mapping.UserPage) (count : Std.Usize)
    (op : mapping.Edit) (zero : page_entry.PhysicalFrame)
    (P : core.result.Result Unit mapping.MappingFailure → ArchAbi.MappingProofs.EditModel → Prop),
    mapping.edit_range (ArchAbi.MappingProofs.EditModel.ops freshFrame)
      (toModel b) start count op zero ⦃ mres => P mres.1 mres.2 ⦄ →
    mapping.edit_range inst b start count op zero ⦃ res => P res.1 (toModel res.2) ⦄

/-- Conformance obligation for `Rearrange`: running the extracted
    `mapping.rearrange` on backend `inst` refines running it on
    `RearrangeModel.ops`. -/
abbrev RearrangeConformsBody (B : Type) (inst : mapping.Rearrange B)
    (toModel : B → ArchAbi.MappingProofs.RearrangeModel) : Prop :=
  ∀ (b : B) (a dst : mapping.UserPage) (count : Std.Usize) (swap : Bool)
    (P : core.result.Result Unit mapping.MappingError → ArchAbi.MappingProofs.RearrangeModel → Prop),
    mapping.rearrange ArchAbi.MappingProofs.RearrangeModel.ops
      (toModel b) a dst count swap ⦃ mres => P mres.1 mres.2 ⦄ →
    mapping.rearrange inst b a dst count swap ⦃ res => P res.1 (toModel res.2) ⦄

-- ============================================================================
-- 1. Contract Satisfiability (Consistency Witness — Zero Custom Axioms)
-- ============================================================================

/-- Proves that both backend conformance contracts are satisfiable (consistent):
    `EditModel` and `RearrangeModel` satisfy them identically using ZERO custom
    axioms. -/
theorem mapping_contracts_satisfiable :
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
