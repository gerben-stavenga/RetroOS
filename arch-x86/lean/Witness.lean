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

/-- A concrete `GenericHw E` with empty user page tables (and self-recursive root slot:
    `rootFrame[768]` for Legacy `Entry32`, `rootFrame[3]` for PAE/Long `Entry64`),
    for any `Machine` (setting `physical_bits := 36`). -/
def emptyGenericHw (E : Type) [EntryModel E] (m : arch_x86_core.core_state.Machine) : GenericHw E where
  ram             := fun f i =>
    if EntryModel.isPae (E := E) then
      if (f == 0x100#64) && (i == 3) then 0x100003#64
      else if (f == 0x100#64) && (i == 5) then 0x300003#64
      else if (f == 0x400#64) && (i == 3) then 0x100001#64
      else 0#64
    else
      if (f == 0x100#64) && (i == 768) then 0x100003#64 else 0#64
  cr0             := 0x8000_0001#u32
  cr2             := 0#u64
  cr3             := if EntryModel.isPae (E := E) then 0x0040_0000#u32 else 0x0010_0000#u32
  cr4             := if EntryModel.isPae (E := E) then 0x20#u32 else 0#u32
  tlb             := fun _ => none
  refs            := fun _ => 0
  zeroFrame       := 0x200#64
  isShared        := fun _ => false
  sharedResources := fun _ => False
  kernelFrames    := fun f => f == 0x400#64
  machine         := { m with caps := { m.caps with physical_bits := 36#u32 } }

private lemma emptyGenericHw_rootFrame (E : Type) [EntryModel E] (m : arch_x86_core.core_state.Machine) :
    (emptyGenericHw E m).rootFrame = 0x100#64 := by
  unfold GenericHw.rootFrame GenericHw.paeEnabled GenericHw.cr3Frame emptyGenericHw
  cases hp : EntryModel.isPae (E := E) <;> simp only [hp, ↓reduceIte, Bool.false_eq_true] <;> decide

/-- **Witness 1 (`GenericInv` is satisfiable for ALL `E`: Legacy `Entry32` AND PAE/Long4 `Entry64`)**: -/
theorem emptyGenericHw_satisfies_inv (E : Type) [EntryModel E] (m : arch_x86_core.core_state.Machine) :
    GenericInv (emptyGenericHw E m) := by
  have hrf := emptyGenericHw_rootFrame E m
  have hp0 : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde (emptyGenericHw E m) idx) = false := by
    intro idx hidx
    unfold userPde EntryModel.isPresent
    rw [hrf]
    unfold emptyGenericHw
    cases hp : EntryModel.isPae (E := E)
    · have hk : idx / 1024 ≠ 768 := by omega
      simp [hk]
    · have hk : idx / 262144 ≠ 3 := by omega
      have hk5 : idx / 262144 ≠ 5 := by omega
      simp [hk, hk5, X86.PageWalk.present64]
  exact {
    walk_leaf_slot   := fun idx _ hidx hp _ _ _ => by rw [hp0 idx hidx] at hp; cases hp
    ram_hi_zero      := fun hp f i => by
      simp only [emptyGenericHw, hp, Bool.false_eq_true, ↓reduceIte]
      split_ifs <;> decide
    pt_not_root      := fun idx hidx hp => by rw [hp0 idx hidx] at hp; cases hp
    pt_not_pd        := fun idx _ hidx hp _ _ => by rw [hp0 idx hidx] at hp; cases hp
    pt_not_zero      := fun idx hidx hp => by rw [hp0 idx hidx] at hp; cases hp
    pt_not_shared    := fun idx hidx hp => by rw [hp0 idx hidx] at hp; cases hp
    pt_not_data      := fun idx _ hidx _ hp _ => by rw [hp0 idx hidx] at hp; cases hp
    pt_unique        := fun idx _ hidx _ _ hp _ => by rw [hp0 idx hidx] at hp; cases hp
    refs_lt_max      := fun _ => by simp [emptyGenericHw]
    root_not_zero    := by rw [hrf]; simp [emptyGenericHw]
    root_ne_null     := by rw [hrf]; decide
    pt_ne_null       := fun idx hidx hp => by rw [hp0 idx hidx] at hp; cases hp
    root_not_shared  := by rw [hrf]; simp [emptyGenericHw]
    root_not_data    := fun idx hidx hp => by rw [hp0 idx hidx] at hp; cases hp
    legacy_root_self := fun hp => by
      rw [hrf]; simp only [emptyGenericHw, hp, Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, Bool.and_self]
      exact ⟨by decide, by decide, by decide⟩
    pae_root_self    := fun hp => by
      rw [hrf]; simp only [emptyGenericHw, hp, ↓reduceIte, beq_self_eq_true, Bool.and_self]
      exact ⟨by decide, by decide, by decide⟩
    pae_pd_not_root  := fun hp k hk => by
      have hne3 : k ≠ 3 := by omega
      have hne5 : k ≠ 5 := by omega
      have hne256 : (256#64 == 1024#64) = false := by decide
      rw [hrf]; simp only [emptyGenericHw, hp, ↓reduceIte, beq_self_eq_true, Bool.true_and, beq_iff_eq, hne3, hne5, hne256, Bool.false_and, Bool.false_eq_true]
      clear * -; decide
    pae_phys_bits    := fun hp => by
      refine ⟨by simp [emptyGenericHw], by simp [emptyGenericHw], fun k hk => ?_⟩
      have hne5 : k ≠ 5 := by omega
      rw [hrf]; simp only [emptyGenericHw, hp, ↓reduceIte, beq_self_eq_true, Bool.true_and, beq_iff_eq, hne5]
      by_cases h3 : k = 3
      · subst h3; simp only [↓reduceIte]; clear * -; decide
      · simp [h3]
    cr4_pae_matches  := by
      unfold GenericHw.paeEnabled emptyGenericHw
      cases EntryModel.isPae (E := E) <;> simp <;> decide
    cr0_pg_on        := by simp [emptyGenericHw]
    tlb_coherent     := fun _ _ _ _ h => by simp [emptyGenericHw] at h
    kernel_not_root  := by rw [hrf]; simp [emptyGenericHw]
    kernel_not_pt    := fun idx hidx hp => by rw [hp0 idx hidx] at hp; cases hp
    kernel_not_data  := fun idx hidx hp => by rw [hp0 idx hidx] at hp; cases hp
    pae_pml4_mapped  := fun hp => by
      rw [hrf]; simp only [emptyGenericHw, hp, ↓reduceIte, beq_self_eq_true, Bool.true_and]
      exact ⟨by decide, by decide⟩
    pae_pml4_disjoint := fun hp => by
      refine ⟨?_, ?_, ?_, ?_, fun k hk _ => ?_, fun idx hidx hup => by rw [hp0 idx hidx] at hup; cases hup⟩
      · rw [hrf]; simp only [emptyGenericHw, hp, ↓reduceIte, beq_self_eq_true, Bool.true_and]; decide
      · rw [hrf]; simp only [emptyGenericHw, hp, ↓reduceIte, beq_self_eq_true, Bool.true_and]; decide
      · rw [hrf]; simp [emptyGenericHw]
      · rw [hrf]; simp only [emptyGenericHw, hp, ↓reduceIte, beq_self_eq_true, Bool.true_and]; decide
      · have hne3 : k ≠ 3 := by omega
        have hne5 : k ≠ 5 := by omega
        have hne256 : (256#64 == 1024#64) = false := by decide
        rw [hrf]; simp only [emptyGenericHw, hp, ↓reduceIte, beq_self_eq_true, Bool.true_and, beq_iff_eq, hne3, hne5, hne256, Bool.false_and, Bool.false_eq_true]
        clear * -; decide
    pae_cr3_valid := fun hp => by
      rw [hrf]
      unfold GenericHw.cr3Frame emptyGenericHw
      simp only [hp, ↓reduceIte, Bool.false_eq_true]
      clear * -
      exact ⟨by decide, by decide⟩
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
