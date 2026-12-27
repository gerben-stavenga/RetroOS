/-
  Witness.lean
  ============
  Concrete non-vacuity witnesses proving that our core invariants (`GenericInv` for
  both Legacy `Entry32` and PAE/Long4 `Entry64`, and `GdtSafe` for the runtime GDT)
  are SATISFIABLE on real concrete states—with ZERO `todo_*` axioms!

  If any invariant were accidentally contradictory (`False`), this file would fail
  to compile.
-/
import ArchX86Core
import GenericPaging
import Ring3Isolation

open Aeneas Aeneas.Std Aeneas.Std.WP
open Aeneas.Std.Result
open GenericPaging
open X86.Ring3Isolation

namespace Witness

/-- A concrete `GenericHw E` with empty user page tables (`ram = 0`), for any `Machine`. -/
def emptyGenericHw (E : Type) [EntryModel E] (m : arch_x86_core.core_state.Machine) : GenericHw E where
  ram             := fun _ _ => 0#64
  rootFrame       := 0x100#64
  cr0             := 0x8000_0001#u32
  cr2             := 0#u64
  cr3             := 0x0010_0000#u32
  cr4             := 0#u32
  tlb             := fun _ => none
  refs            := fun _ => 0
  zeroFrame       := 0x200#64
  isShared        := fun _ => false
  sharedResources := fun _ => False
  machine         := m

/-- **Witness 1 (`GenericInv` is satisfiable for ALL `E`: Legacy `Entry32` AND PAE/Long4 `Entry64`)**: -/
theorem emptyGenericHw_satisfies_inv (E : Type) [EntryModel E] (m : arch_x86_core.core_state.Machine) :
    GenericInv (emptyGenericHw E m) := by
  have hp0 : ∀ idx, EntryModel.isPresent (userPde (emptyGenericHw E m) idx) = false := by
    intro idx
    unfold userPde emptyGenericHw EntryModel.isPresent
    cases EntryModel.isPae (E := E) <;> simp
  exact {
    walk_leaf_slot := fun idx _ _ hp _ _ => by rw [hp0 idx] at hp; cases hp
    ram_hi_zero    := fun _ _ _ => by simp [emptyGenericHw]
    pt_not_root    := fun idx _ hp => by rw [hp0 idx] at hp; cases hp
    pt_not_pd      := fun idx _ _ hp _ _ => by rw [hp0 idx] at hp; cases hp
    pt_not_zero    := fun idx _ hp => by rw [hp0 idx] at hp; cases hp
    pt_not_shared  := fun idx _ hp => by rw [hp0 idx] at hp; cases hp
    pt_not_data    := fun idx _ _ _ hp _ => by rw [hp0 idx] at hp; cases hp
    pt_unique      := fun idx _ _ _ _ hp _ => by rw [hp0 idx] at hp; cases hp
    refs_lt_max    := fun _ => by simp [emptyGenericHw]
  }

/-- Instantiated for Legacy 2-level (`Entry32`) and PAE / Long4 (`Entry64`): -/
theorem witness_inv_entry32 (m : arch_x86_core.core_state.Machine) :
    GenericInv (emptyGenericHw arch_x86_core.paging.Entry32 m) :=
  emptyGenericHw_satisfies_inv arch_x86_core.paging.Entry32 m

theorem witness_inv_entry64 (m : arch_x86_core.core_state.Machine) :
    GenericInv (emptyGenericHw arch_x86_core.paging.Entry64 m) :=
  emptyGenericHw_satisfies_inv arch_x86_core.paging.Entry64 m

/-- **Witness 2 (`GdtSafe` is satisfiable on the real `descriptors.build_runtime_gdt_core` output)**: -/
theorem witness_runtime_gdt_safe :
    ∃ gdt,
      arch_x86_core.descriptors.build_runtime_gdt_core
        0xC090_0000#u64 103#u32 0xC090_1000#u32 0x0FFF#u16
        0xC090_2000#u64 103#u32 0xC090_3000#u32 = ok gdt ∧
      GdtSafe (List.map (fun x => x.bv) gdt.val) := by
  have hspec := build_runtime_gdt_core_safe
    0xC090_0000#u64 103#u32 0xC090_1000#u32 0x0FFF#u16
    0xC090_2000#u64 103#u32 0xC090_3000#u32
  generalize hr : arch_x86_core.descriptors.build_runtime_gdt_core
    0xC090_0000#u64 103#u32 0xC090_1000#u32 0x0FFF#u16
    0xC090_2000#u64 103#u32 0xC090_3000#u32 = r at hspec
  cases r with
  | ret gdt => simp only [spec_ok] at hspec; exact ⟨gdt, rfl, hspec⟩
  | vis e f => exact absurd hspec (by simp [spec_vis])
  | div => exact absurd hspec (by simp [spec_div])

#print axioms Witness.witness_inv_entry32
#print axioms Witness.witness_inv_entry64
#print axioms Witness.witness_runtime_gdt_safe

end Witness
