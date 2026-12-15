import ArchAbi.MappingProofs
import ArchAbi.Headline
import X86.SystemIsolation
import X86.RealDispatch

/-!
  RetroOS `arch-x86` Explicit Trusted Computing Base (Axioms)
  ===========================================================

  Edit-range refinement remains axiomatic. Alias and dispatch refinement
  are explicit parameters, checked independently of that axiom.
-/

open Aeneas Aeneas.Std Result
open mapping_core

namespace X86.TrustBase

/-- Opaque type representing `arch-x86/core/src/mapping.rs`'s `EditMappings`
    backend, not yet extracted via Aeneas. -/
axiom X86EditBackend : Type

/-- `arch-x86`'s real Rust `EditMappings` implementation. -/
axiom X86EditBackend.inst : mapping.EditMappings X86EditBackend

/-- Abstraction map from `arch-x86`'s edit backend state to `EditModel`. -/
axiom X86EditBackend.toModel : X86EditBackend → ArchAbi.MappingProofs.EditModel

/-- Fresh-frame generator of `arch-x86`'s `copy` method. -/
axiom X86EditBackend.freshFrame : Nat → page_entry.PhysicalFrame

/-- **Unproved Backend Conformance (`EditMappings`)**:
    Running the Aeneas-extracted `mapping.edit_range` on `X86EditBackend.inst`
    refines running it on `EditModel.ops X86EditBackend.freshFrame`.
    *To eliminate*: extract `arch-x86/core/src/mapping.rs`'s `impl EditMappings`
    via Charon + Aeneas and prove it refines `EditModel.ops`. -/
axiom x86_edit_range_conforms :
  ArchAbi.MappingProofs.EditConformsBody X86EditBackend X86EditBackend.inst
    X86EditBackend.toModel X86EditBackend.freshFrame

/-- **Unconditional** `ReserveZero` correctness on `X86EditBackend`.
    `#print axioms` on this theorem explicitly reports `x86_edit_range_conforms`. -/
@[retroos_headline]
theorem x86_edit_range_reserve_zero
    (b : X86EditBackend) (start : mapping.UserPage) (count : Std.Usize)
    (access : mapping.Protection) (executable : Bool) (only_if_vacant : Bool)
    (zero : page_entry.PhysicalFrame)
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → ArchAbi.MappingProofs.validUserOffset start (count.val - 1))
    (hvac : only_if_vacant = true →
      ∀ k, k < count.val →
        (X86EditBackend.toModel b).entries (start.val + k * 4096) =
          page_entry.PageEntry.Absent) :
    mapping.edit_range X86EditBackend.inst b start count
      (mapping.Edit.ReserveZero access executable only_if_vacant) zero ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      (X86EditBackend.toModel res.2).nextFrame = (X86EditBackend.toModel b).nextFrame ∧
      (X86EditBackend.toModel res.2).refBalance = (X86EditBackend.toModel b).refBalance ∧
      (∀ va, ArchAbi.MappingProofs.inPageRange start.val count.val va →
        (X86EditBackend.toModel res.2).entries va =
          ArchAbi.MappingProofs.reserveZeroEntry access executable zero) ∧
      (∀ va, ¬ ArchAbi.MappingProofs.inPageRange start.val count.val va →
        (X86EditBackend.toModel res.2).entries va = (X86EditBackend.toModel b).entries va) ⦄ :=
  x86_edit_range_conforms b start count
    (mapping.Edit.ReserveZero access executable only_if_vacant) zero
    (fun r m =>
      r = core.result.Result.Ok () ∧
      m.nextFrame = (X86EditBackend.toModel b).nextFrame ∧
      m.refBalance = (X86EditBackend.toModel b).refBalance ∧
      (∀ va, ArchAbi.MappingProofs.inPageRange start.val count.val va →
        m.entries va = ArchAbi.MappingProofs.reserveZeroEntry access executable zero) ∧
      (∀ va, ¬ ArchAbi.MappingProofs.inPageRange start.val count.val va →
        m.entries va = (X86EditBackend.toModel b).entries va))
    (ArchAbi.MappingProofs.edit_range_reserve_zero_spec X86EditBackend.freshFrame
      (X86EditBackend.toModel b) start count access executable only_if_vacant zero
      hstart hcount hvac)

open ArchAbi.MappingProofs

/-- One call can choose its own allocation.
    The model's failure injection is separate from the observable entries. -/
def CowAliasRefines (B : Type) (inst : mapping.Rearrange B)
    (view : B → RearrangeModel) : Prop :=
  ∀ (b : B) src dst count,
    ∃ (fresh : Nat → page_entry.PhysicalFrame),
    ∀ (P : core.result.Result Unit mapping.MappingError → RearrangeModel → Prop),
      mapping.rearrange (cowOps fresh) (view b) src dst count false
        ⦃ r => P r.1 r.2 ⦄ →
      mapping.rearrange inst b src dst count false
        ⦃ r => P r.1 (view r.2) ⦄

def ValidAliasRange (page : mapping.UserPage) (count : Std.Usize) : Prop :=
  ArchAbi.Spec.validUserPage page.bv ∧
    (count.val > 0 → validUserOffset page (count.val - 1))

/-- Conditional transfer to a backend. Retry may keep private source pages.
    Success copies the prepared snapshot, including for overlapping ranges. -/
@[retroos_conditional]
theorem x86_rearrange_alias_memmove_safe
    {B : Type} (inst : mapping.Rearrange B) (view : B → RearrangeModel)
    (refines : CowAliasRefines B inst view)
    (b : B) (src dst : mapping.UserPage) (count : Std.Usize)
    (srcValid : ValidAliasRange src count) (dstValid : ValidAliasRange dst count) :
    ∃ fresh : Nat → page_entry.PhysicalFrame, mapping.rearrange inst b src dst count false ⦃ r =>
      AliasResult fresh (view b) src dst count
        r.1 (view r.2) ⦄ := by
  obtain ⟨fresh, transfer⟩ := refines b src dst count
  exact ⟨fresh, transfer (AliasResult fresh (view b)
    src dst count) (rearrange_cow_alias_spec _ _ _ _ _ srcValid.1 dstValid.1 srcValid.2 dstValid.2)⟩

/-- Witnesses only the two mapping contracts. -/
theorem mapping_models_inhabited :
    (∃ (B : Type) (inst : mapping.EditMappings B) (toModel : B → EditModel)
       (freshFrame : Nat → page_entry.PhysicalFrame),
      EditConformsBody B inst toModel freshFrame) ∧
    (∃ (B : Type) (inst : mapping.Rearrange B) (view : B → RearrangeModel),
      CowAliasRefines B inst view) := by
  let fresh := fun (_ : Nat) => Array.repeat 5#usize 0#u8
  refine ⟨mapping_contracts_satisfiable.1, RearrangeModel, cowOps fresh, id, ?_⟩
  intro b src dst count
  exact ⟨fresh, fun _ h => h⟩

end X86.TrustBase
