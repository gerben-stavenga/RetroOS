import X86.DispatchState
import X86.BootProofs

/-! Regression checks for the dispatch contract. None assumes a hardware implementation. -/
namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.SystemIsolation X86.SelfMap X86.UnifiedCpuIsolation X86.BootProofs

/-- Read each visible recursive slot. Inaccessible slots can be filled with zero. -/
theorem legacy_coupled (cpu : UnifiedCpuState) (sm : SelfMapped false cpu) :
    ∃ e, Coupled cpu E32 e := by
  obtain ⟨mode, root, parents⟩ : SelfMappedLegacy cpu := sm
  let slot : Fin 1048576 → paging.Entry32 := fun i =>
    ⟨(windowLegacy cpu.mem cpu.cr3 i.val).getD 0#32⟩
  let e : Std.Array paging.Entry32 1048576#usize := Std.Array.from (List.ofFn slot) List.length_ofFn
  have wm : WindowMatchesLegacy cpu.mem cpu.cr3 e := by
    intro i hi w t win atSlot
    have eq : slot ⟨i, hi⟩ = t := by
      simpa only [e, Std.Array.from_val, List.getElem?_ofFn, hi, ↓reduceDIte, Option.some.injEq] using atSlot
    subst t
    simp [slot, win]
  refine ⟨e, .inl ⟨rfl, HEq.rfl, mode, root, wm, ?_⟩⟩
  intro idx d hi atSlot present
  let q := idx / 1024
  have hq : q < 768 := by unfold q; omega
  have win := windowLegacy_eq cpu.mem cpu.cr3 root (786432 + q) (by omega)
  rw [show (786432 + q) / 1024 = 768 by omega, root.1, ite_eq_left rfl,
    root.2, show (786432 + q) % 1024 = q by omega] at win
  have value := wm (786432 + q) (by omega) _ d win atSlot
  rw [value] at present ⊢
  exact parents q hq present

/-- The same CPU satisfies functional boot, resume safety and array coupling. -/
theorem boot_coupled_inhabited :
    ∃ before cpu e,
      FunctionalBootFrom before cpu (fun f => f = 0x3#64) 0x100000#32 false ∧
      ResumeSafe cpu (fun f => f = 0x3#64) 0x100000#32 0x08#16 0x9B#16 false ∧
      Coupled cpu E32 e := by
  obtain ⟨before, cpu, boot, mode⟩ := legacyBoot_inhabited
  rw [mode] at boot
  have safe := functionalBootFrom_implies_resumeSafe boot
  obtain ⟨e, coupled⟩ := legacy_coupled cpu safe.2.2.2
  exact ⟨before, cpu, e, boot, safe, coupled⟩

/-- A positive reserve leaves room for the increment used by take_page. -/
theorem fault_counter_has_room {M : X86HwModel} {s : Start M} {h st e}
    (snap : Snapshot s h st e) (avail : 1 ≤ st.supply.core.reserve.count.val) :
    st.supply.core.fault_pages_current.val + 1 ≤ UScalar.max .Usize :=
  Nat.le_trans (Nat.add_le_add_left avail _) snap.bounds.current

/-- A present supervisor-only parent cannot be the result of a committed
    operation from a coupled state, for either entry format. -/
private theorem badParent {E : Type} {inst : paging.Entry E} {v : E} {cpu} {arr : Array E 1048576#usize}
    (coupled : Coupled cpu inst arr) (read : arr.val[786432]? = some v)
    (raw : inst.from_raw 1#u64 = ok v) : False := by
  rcases coupled with ⟨hE, hi, _, _, _, up⟩ | ⟨hE, hi, up, _⟩
  · subst hE; cases eq_of_heq hi
    have val : E32.from_raw 1#u64 = ok 1#u32 := by
      simp [paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw, lift]
      decide
    rw [val] at raw
    cases Result.ok_injective raw
    exact up 0 _ (by decide) read (by decide) (by decide)
  · subst hE; cases eq_of_heq hi
    have val : E64.from_raw 1#u64 = ok 1#u64 := by rfl
    rw [val] at raw
    cases Result.ok_injective raw
    exact up 0 _ (by decide) read (by decide) (by decide)

theorem bad_parent_rejected {M : X86HwModel} {s : Start M} {h st e h' st'} {e' : Tables M} {flag v}
    (start : Coupled (s.now h st e) M.eInst e)
    (read : e'.val[786432]? = some v) (raw : M.eInst.from_raw 1#u64 = ok v) :
    ¬ Moves s h st e h' st' e' flag := by
  intro step
  exact badParent (step.commit start).2 read raw

end X86.RealDispatch
