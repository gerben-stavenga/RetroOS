import ArchAbi.MappingProofs
import ArchAbi.Headline
import X86.SystemIsolation
import X86.RealDispatch

open Aeneas Aeneas.Std Result
open mapping_core

namespace X86.TrustBase

open ArchAbi.MappingProofs

def ValidAliasRange (page : mapping.UserPage) (count : Std.Usize) : Prop :=
  ArchAbi.Spec.validUserPage page.bv ∧
    (count.val > 0 → validUserOffset page (count.val - 1))

def Vacancy (model : EditModel) (start : mapping.UserPage) (count : Std.Usize)
    (only_if_vacant : Bool) : Prop :=
  only_if_vacant = true → ∀ k, k < count.val →
    model.entries (start.val + k * 4096) = page_entry.PageEntry.Absent

/-- ReserveZero for any implementation refining the edit model. -/
@[retroos_conditional]
theorem x86_edit_range_reserve_zero
    {B : Type} (inst : mapping.EditMappings B) (view : B → EditModel)
    (fresh : Nat → page_entry.PhysicalFrame)
    (conforms : EditConformsBody B inst view fresh)
    (b : B) (start : mapping.UserPage) (count : Std.Usize)
    (access : mapping.Protection) (executable : Bool) (only_if_vacant : Bool)
    (zero : page_entry.PhysicalFrame)
    (valid : ValidAliasRange start count)
    (hvac : Vacancy (view b) start count only_if_vacant) :
    mapping.edit_range inst b start count
      (mapping.Edit.ReserveZero access executable only_if_vacant) zero ⦃ res =>
      res.1 = core.result.Result.Ok () ∧
      (view res.2).nextFrame = (view b).nextFrame ∧
      (view res.2).refBalance = (view b).refBalance ∧
      (∀ va, ArchAbi.MappingProofs.inPageRange start.val count.val va →
        (view res.2).entries va =
          ArchAbi.MappingProofs.reserveZeroEntry access executable zero) ∧
      (∀ va, ¬ ArchAbi.MappingProofs.inPageRange start.val count.val va →
        (view res.2).entries va = (view b).entries va) ⦄ :=
  conforms b start count
    (mapping.Edit.ReserveZero access executable only_if_vacant) zero
    (fun r m =>
      r = core.result.Result.Ok () ∧
      m.nextFrame = (view b).nextFrame ∧
      m.refBalance = (view b).refBalance ∧
      (∀ va, ArchAbi.MappingProofs.inPageRange start.val count.val va →
        m.entries va = ArchAbi.MappingProofs.reserveZeroEntry access executable zero) ∧
      (∀ va, ¬ ArchAbi.MappingProofs.inPageRange start.val count.val va →
        m.entries va = (view b).entries va))
    (ArchAbi.MappingProofs.edit_range_reserve_zero_spec fresh
      (view b) start count access executable only_if_vacant zero
      valid.1 valid.2 hvac)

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
