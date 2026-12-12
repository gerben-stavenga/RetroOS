import ArchAbi.MappingProofs
import ArchAbi.Headline
import X86.SystemIsolation

/-!
  RetroOS `arch-x86` Explicit Trusted Computing Base (Axioms)
  ===========================================================

  `arch-x86` is shared between bare metal (`arch-metal`) and hosted KVM
  (`arch-interp`). Its pure paging/PF/descriptor/trap cores are extracted and
  proved directly; the remaining unproved backend glue in
  `arch-x86/src/glue/mapping.rs` (`impl EditMappings` and `impl Rearrange`)
  is recorded here as explicit axioms so both `Metal` and `Kvm` inherit them.
-/

open Aeneas Aeneas.Std Result
open mapping_core

namespace X86.TrustBase

/-- Opaque type representing `arch-x86/src/glue/mapping.rs`'s `EditMappings`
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
    *To eliminate*: extract `arch-x86/src/glue/mapping.rs`'s `impl EditMappings`
    via Charon + Aeneas and prove it refines `EditModel.ops`. -/
axiom x86_edit_range_conforms :
  ArchAbi.MappingProofs.EditConformsBody X86EditBackend X86EditBackend.inst
    X86EditBackend.toModel X86EditBackend.freshFrame

/-- Opaque type representing `arch-x86/src/glue/mapping.rs`'s `Rearrange`
    backend, not yet extracted via Aeneas. -/
axiom X86RearrangeBackend : Type

/-- `arch-x86`'s real Rust `Rearrange` implementation. -/
axiom X86RearrangeBackend.inst : mapping.Rearrange X86RearrangeBackend

/-- Abstraction map from `arch-x86`'s rearrange backend state to `RearrangeModel`. -/
axiom X86RearrangeBackend.toModel : X86RearrangeBackend → ArchAbi.MappingProofs.RearrangeModel

/-- **Unproved Backend Conformance (`Rearrange`)**:
    Running the Aeneas-extracted `mapping.rearrange` on `X86RearrangeBackend.inst`
    refines running it on `RearrangeModel.ops`.
    *To eliminate*: extract `arch-x86/src/glue/mapping.rs`'s `impl Rearrange`
    via Charon + Aeneas and prove it refines `RearrangeModel.ops`. -/
axiom x86_rearrange_conforms :
  ArchAbi.MappingProofs.RearrangeConformsBody X86RearrangeBackend X86RearrangeBackend.inst
    X86RearrangeBackend.toModel

/-- Shared `arch-x86` Ring-0 trap dispatcher (`arch-x86/src/glue/`), used by
    both bare metal (`arch-metal`) and hosted KVM (`arch-interp`). -/
axiom x86Ring0Dispatch : X86.UnifiedCpuIsolation.UnifiedCpuState → Nat → X86.SystemIsolation.Ring0Outcome

/-- **AXIOM 3a (Shared `arch-x86` Ring-0 Resume & Paging Glue Conformance)**:
    For any valid boot configuration `(kf, vb, kcs, uis)`, when `arch-x86`'s
    ring-0 dispatcher resumes ring 3 itself (`.resume`) or executes a paging
    transition (`.viaPaging`), its unproved glue obeys the effect side
    conditions (`EffectsAllowed` / `PagingEffectsAllowed`) and leaves through
    the extracted `guest_exit_core`, which admits the frame.
    Both `Metal` and `Kvm` inherit this directly from `X86`. -/
axiom x86_ring0_resume_conforms :
  ∀ (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16),
    X86.SystemIsolation.Ax3aBody kf vb kcs uis x86Ring0Dispatch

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

/-- **Unconditional** `memmove`-safe aliasing on `X86RearrangeBackend`
    (either `NeedPages` with zero mutations, or `Ok ()` with the exact
    overlapping-safe alias result).
    `#print axioms` on this theorem explicitly reports `x86_rearrange_conforms`. -/
@[retroos_headline]
theorem x86_rearrange_alias_memmove_safe
    (b : X86RearrangeBackend) (src dst : mapping.UserPage) (count : Std.Usize)
    (hsrc : ArchAbi.Spec.validUserPage src.bv)
    (hdst : ArchAbi.Spec.validUserPage dst.bv)
    (hcsrc : count.val > 0 → ArchAbi.MappingProofs.validUserOffset src (count.val - 1))
    (hcdst : count.val > 0 → ArchAbi.MappingProofs.validUserOffset dst (count.val - 1)) :
    mapping.rearrange X86RearrangeBackend.inst b src dst count false ⦃ res =>
      (res.1 = core.result.Result.Err mapping.MappingError.NeedPages ∧
       X86RearrangeBackend.toModel res.2 = X86RearrangeBackend.toModel b) ∨
      (res.1 = core.result.Result.Ok () ∧
       (X86RearrangeBackend.toModel res.2).netRetain = (X86RearrangeBackend.toModel b).netRetain ∧
       (∀ k, k < count.val →
         (X86RearrangeBackend.toModel res.2).entries (dst.val + k * 4096) =
           (X86RearrangeBackend.toModel b).entries (src.val + k * 4096)) ∧
       (∀ va, ¬ ArchAbi.MappingProofs.inPageRange dst.val count.val va →
         (X86RearrangeBackend.toModel res.2).entries va =
           (X86RearrangeBackend.toModel b).entries va)) ⦄ :=
  x86_rearrange_conforms b src dst count false
    (fun r m =>
      (r = core.result.Result.Err mapping.MappingError.NeedPages ∧
       m = X86RearrangeBackend.toModel b) ∨
      (r = core.result.Result.Ok () ∧
       m.netRetain = (X86RearrangeBackend.toModel b).netRetain ∧
       (∀ k, k < count.val →
         m.entries (dst.val + k * 4096) =
           (X86RearrangeBackend.toModel b).entries (src.val + k * 4096)) ∧
       (∀ va, ¬ ArchAbi.MappingProofs.inPageRange dst.val count.val va →
         m.entries va = (X86RearrangeBackend.toModel b).entries va)))
    (ArchAbi.MappingProofs.rearrange_alias_total_spec
      (X86RearrangeBackend.toModel b) src dst count hsrc hdst hcsrc hcdst)

/-- Joint satisfiability witness for `X86.TrustBase` (zero custom axioms). -/
theorem x86_trustbase_axioms_satisfiable :
    (∃ (B : Type) (inst : mapping.EditMappings B) (toModel : B → ArchAbi.MappingProofs.EditModel)
       (freshFrame : Nat → page_entry.PhysicalFrame),
      ArchAbi.MappingProofs.EditConformsBody B inst toModel freshFrame) ∧
    (∃ (B : Type) (inst : mapping.Rearrange B) (toModel : B → ArchAbi.MappingProofs.RearrangeModel),
      ArchAbi.MappingProofs.RearrangeConformsBody B inst toModel) ∧
    (∃ (dispatch : X86.UnifiedCpuIsolation.UnifiedCpuState → Nat → X86.SystemIsolation.Ring0Outcome),
      ∀ kf vb kcs uis, X86.SystemIsolation.Ax3aBody kf vb kcs uis dispatch) := by
  have ⟨h1, h2⟩ := ArchAbi.MappingProofs.mapping_contracts_satisfiable
  exact ⟨h1, h2, ⟨fun c _ => .viaKernel c, fun _ _ _ _ =>
    ⟨(fun _ _ _ _ _ _ _ _ hd => nomatch hd), (fun _ _ _ _ _ _ _ _ hd => nomatch hd)⟩⟩⟩

end X86.TrustBase
