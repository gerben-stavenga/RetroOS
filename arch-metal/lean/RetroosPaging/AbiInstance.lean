import ArchAbi.Contract
import ArchAbi.Spec
import ArchAbi.Refinement
import RetroosPaging.Ring3Isolation
import RetroosPaging.PageFaultBound

/-!
# `arch-metal` Conformance Proof for `ArchAbi.BackendContract`

Proves that the bare-metal x86-64 implementation (`arch-metal`) instantiates
the backend-independent formal contracts defined in `arch-abi/lean/ArchAbi/Contract.lean`:
  1. `archMetalGuestIsolation` — `ArchAbi.GuestIsolationContract` via `ring3_cannot_escalate_steps`
  2. `archMetalPfHighContract` — `ArchAbi.PageFaultBoundContract` (≤ 4 ≤ 6) via `handle_high_pf_guarded_never_ooms`
  3. `archMetalBackendContract` — unified `ArchAbi.BackendContract` witness
-/

namespace RetroosPaging.AbiInstance

open Aeneas Aeneas.Std
open ArchAbi
open RetroosPaging.IntelCpu RetroosPaging.Ring3Isolation RetroosPaging.PageFaultBound

/-- Run guest instructions on the Intel SDM model, returning the resulting
    `CpuState` on completion or trap-to-supervisor, and `none` on isolation breach. -/
def runGuestState : CpuState → List CpuInstr → Option CpuState
  | cpu, [] => some cpu
  | cpu, i :: rest =>
    match IntelCpu.step cpu i with
    | .ring3 cpu'          => runGuestState cpu' rest
    | .trapRing0 _ _ _     => some cpu
    | .escaped _           => none

/-- `arch-metal` satisfies `ArchAbi.GuestIsolationContract` against the Intel SDM 7-primitive CPU:
    neither kernel space (`kernelFrames`) nor any other address space (`otherSpaceFrames`)
    can be altered by arbitrary untrusted guest execution (whether it runs to completion or traps). -/
def archMetalGuestIsolation
    (kernelFrames otherSpaceFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32)
    (kernelCs userIntSel : BitVec 16) :
    GuestIsolationContract CpuState CpuInstr where
  Inv cpu :=
    RetroosRing3Inv cpu (fun f => kernelFrames f ∨ otherSpaceFrames f)
      vectorBase kernelCs userIntSel ∧
    (∀ g, cpu.idt[13]? = some g → gateSelector g ≠ userIntSel) ∧
    (∀ g, cpu.idt[14]? = some g → gateSelector g ≠ userIntSel)
  KernelFrame := kernelFrames
  OtherSpaceFrame := otherSpaceFrames
  readFrame cpu f := cpu.ram f
  runGuest := runGuestState
  guest_isolated := by
    intro cpu instrs h
    induction instrs generalizing cpu with
    | nil =>
      exact ⟨cpu, rfl, fun _ _ => rfl, fun _ _ => rfl⟩
    | cons i rest ih =>
      rcases h with ⟨hinv, hgp, hpf⟩
      have hstep := ring3_cannot_escalate cpu (fun f => kernelFrames f ∨ otherSpaceFrames f)
        vectorBase kernelCs userIntSel hinv hgp hpf i
      simp only [runGuestState]
      cases hs : IntelCpu.step cpu i with
      | escaped _ =>
        rw [hs] at hstep
        exact False.elim hstep
      | trapRing0 _ _ _ =>
        exact ⟨cpu, rfl, fun _ _ => rfl, fun _ _ => rfl⟩
      | ring3 cpu1 =>
        rw [hs] at hstep
        rcases hstep with ⟨hinv1, hram1⟩
        have hidt1 : cpu1.idt = cpu.idt := step_ring3_preserves_idt cpu cpu1 i hs
        rcases ih cpu1 ⟨hinv1, hidt1 ▸ hgp, hidt1 ▸ hpf⟩ with ⟨s', hrun, hkern, hother⟩
        refine ⟨s', hrun, ?_, ?_⟩
        · intro f hf
          exact (hkern f hf).trans (hram1 f (Or.inl hf))
        · intro f hf
          exact (hother f hf).trans (hram1 f (Or.inr hf))

/-- Valid input bundle for a high-47-bit `#PF` in `arch-metal`. -/
structure HighPfInput (H : Type) (ops : pf_core.pf_core.HighPfOps H) where
  address      : Std.U64
  write_access : Bool
  execute      : Bool
  supply       : pf_core.page_supply_core.SupplyCore
  input        : pf_core.page_supply_core.BatchCore
  hw           : H
  hdepth       : supply.fault_depth.val = 0
  hres_ge      : 4 ≤ supply.reserve.count.val
  hres_le      : supply.reserve.count.val ≤ 64
  hused        : supply.fault_pages_used.val + 4 ≤ UScalar.max .Usize
  hret         : supply.returned_count.val + 4 ≤ UScalar.max .Usize

/-- `arch-metal` satisfies `ArchAbi.PageFaultBoundContract` for long-mode high `#PF` (`≤ 4 ≤ 6`). -/
def archMetalPfHighContract {H : Type}
    (ops : pf_core.pf_core.HighPfOps H) (htot : TotalHighOps ops) :
    PageFaultBoundContract (HighPfInput H ops) where
  maxPages := 4
  within_budget := by unfold _root_.page_supply_core.FAULT_PAGES; decide
  handleOk inp :=
    pf_core.pf_core.handle_high_pf_guarded ops inp.address inp.write_access inp.execute
      inp.supply inp.input inp.hw ⦃ res =>
        res.2.1.fault_depth.val = 0 ∧
        inp.supply.reserve.count.val - 4 ≤ res.2.1.reserve.count.val ∧
        res.2.1.reserve.count.val ≤ 64 ∧
        res.2.1.fault_pages_current.val ≤ 4 ∧
        res.2.1.fault_pages_used.val ≤ inp.supply.fault_pages_used.val + 4 ∧
        res.2.1.returned_count.val ≤ inp.supply.returned_count.val + 4 ⦄
  never_ooms inp :=
    handle_high_pf_guarded_never_ooms ops htot inp.address inp.write_access inp.execute
      inp.supply inp.input inp.hw inp.hdepth inp.hres_ge inp.hres_le inp.hused inp.hret

/-- **Unified `arch-metal` witness for `ArchAbi.BackendContract`**. -/
def archMetalBackendContract {H : Type}
    (ops : pf_core.pf_core.HighPfOps H) (htot : TotalHighOps ops)
    (kernelFrames otherSpaceFrames : BitVec 64 → Prop) (vectorBase : BitVec 32)
    (kernelCs userIntSel : BitVec 16) :
    BackendContract CpuState CpuInstr (HighPfInput H ops) where
  guestIsolation := archMetalGuestIsolation kernelFrames otherSpaceFrames vectorBase kernelCs userIntSel
  pfBound := archMetalPfHighContract ops htot

-- ============================================================================
-- Exact Forward-Simulation Refinement against `ArchAbi.Spec` (COW-Free)
-- ============================================================================

open ArchAbi.Spec ArchAbi.Refinement

/-- Abstraction function `α : CpuState → AbstractState Bool Nat`:
    maps the active x86-64 hardware page tables (via `hwWalk`) and `cpu.ram`
    to the backend-independent, COW-free `AbstractState`. -/
def metalAlpha
    (kernelFrames : BitVec 64 → Prop)
    (otherSpace : BitVec 64 → AbstractEntry Nat)
    (cpu : CpuState) : AbstractState Bool Nat where
  active := true
  spaces sid va :=
    if sid then
      match hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
          { user := true, write := true, exec := false, nx := cpu.nxe } with
      | some pframe => .borrowed .writable false pframe
      | none        => .absent
    else
      otherSpace va
  sharedRam := cpu.ram
  kernelFrames := kernelFrames

/-- Single-step concrete transition for `arch-metal`: returns `some cpu'` on
    normal completion or trap-to-supervisor, `none` on isolation breach. -/
def metalStepConcrete (cpu : CpuState) (i : CpuInstr) : Option CpuState :=
  match IntelCpu.step cpu i with
  | .ring3 cpu'      => some cpu'
  | .trapRing0 _ _ _ => some cpu
  | .escaped _       => none

/-- Abstract `GuestOp` corresponding to an x86 `CpuInstr`. -/
def metalAbsOp (_cpu : CpuState) : CpuInstr → GuestOp Nat
  | .memWrite va val => .write va val
  | _                => .nop

/-- Helper: any `.ring3` step on a non-`memWrite` instruction preserves `metalAlpha`. -/
private theorem step_non_memWrite_preserves_alpha
    (kernelFrames : BitVec 64 → Prop) (otherSpace : BitVec 64 → AbstractEntry Nat)
    (cpu cpu1 : CpuState) (i : CpuInstr)
    (hnon : ∀ va val, i ≠ .memWrite va val)
    (hs : IntelCpu.step cpu i = .ring3 cpu1) :
    metalAlpha kernelFrames otherSpace cpu1 = metalAlpha kernelFrames otherSpace cpu := by
  cases i with
  | memWrite va val => exact absurd rfl (hnon va val)
  | aluOp _ =>
    simp only [IntelCpu.step] at hs
    injection hs with h; subst h; rfl
  | loadDataSeg sel =>
    simp only [IntelCpu.step] at hs
    split at hs
    · split at hs
      · injection hs with h; subst h; rfl
      · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
    · split at hs
      · injection hs with h; subst h; rfl
      · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
  | farTransfer sel off =>
    simp only [IntelCpu.step] at hs
    split at hs
    · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
    · split at hs
      · cases hs
      · split at hs
        · split at hs
          · split at hs
            · injection hs with h; subst h; rfl
            · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
          · split at hs
            · injection hs with h; subst h; rfl
            · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
        · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
  | softInt vec =>
    simp only [IntelCpu.step] at hs
    split at hs
    · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
    · split at hs
      · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
      · split at hs
        · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
        · split at hs
          · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
          · split at hs
            · injection hs with h; subst h; rfl
            · split at hs <;> cases hs
  | ioPortOp port =>
    simp only [IntelCpu.step] at hs
    split at hs
    · cases hs
    · split at hs
      · injection hs with h; subst h; rfl
      · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
  | cliStiOp =>
    simp only [IntelCpu.step] at hs
    split at hs
    · cases hs
    · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
  | cpl0Op =>
    simp only [IntelCpu.step] at hs
    split at hs
    · cases hs
    · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all

/-- **`arch-metal` precisely refines `ArchAbi.Spec` (`GuestRefinement`)**:
    Every x86-64 guest instruction commutes with `ArchAbi.Spec.guestStep` under `metalAlpha`,
    automatically inheriting kernel isolation, cross-space isolation, and exact page-data
    preservation from `ArchAbi.Refinement.refines_multi_step`. -/
def archMetalGuestRefinement
    (kernelFrames : BitVec 64 → Prop)
    (otherSpace : BitVec 64 → AbstractEntry Nat)
    (vectorBase : BitVec 32)
    (kernelCs userIntSel : BitVec 16)
    (initCpu : CpuState)
    (hinit : (RetroosRing3Inv initCpu kernelFrames vectorBase kernelCs userIntSel ∧
              (∀ g, initCpu.idt[13]? = some g → gateSelector g ≠ userIntSel) ∧
              (∀ g, initCpu.idt[14]? = some g → gateSelector g ≠ userIntSel)) ∧
             WellFormed (metalAlpha kernelFrames otherSpace initCpu)) :
    GuestRefinement CpuState CpuInstr Bool Nat where
  α := metalAlpha kernelFrames otherSpace
  Inv cpu :=
    RetroosRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel ∧
    (∀ g, cpu.idt[13]? = some g → gateSelector g ≠ userIntSel) ∧
    (∀ g, cpu.idt[14]? = some g → gateSelector g ≠ userIntSel)
  initState := initCpu
  init_ok := hinit
  stepConcrete := metalStepConcrete
  absOp := metalAbsOp
  step_refines := by
    intro cpu i ⟨hinv, hgp, hpf⟩ _hwf
    have hstep := ring3_cannot_escalate cpu kernelFrames vectorBase kernelCs userIntSel hinv hgp hpf i
    cases i with
    | memWrite va val =>
      have hcpl : (cpu.cpl == 3) = true := by simp [hinv.cpl_eq_3]
      simp only [metalStepConcrete, metalAbsOp, IntelCpu.step, hcpl] at hstep ⊢
      cases hwalk : hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
          { user := true, write := true, exec := false, nx := cpu.nxe } with
      | none =>
        rw [hwalk] at hstep
        cases hd : deliverException cpu 14 with
        | escaped _ => rw [hd] at hstep; exact False.elim hstep
        | trapRing0 _ _ _ =>
          refine ⟨cpu, rfl, ⟨hinv, hgp, hpf⟩, ?_⟩
          simp [guestStep, metalAlpha, hwalk]
        | ring3 _ =>
          simp only [deliverException] at hd
          split at hd
          · cases hd
          · split at hd <;> cases hd
      | some pframe =>
        rw [hwalk] at hstep
        rcases hstep with ⟨hinv1, _⟩
        refine ⟨{ cpu with ram := fun f => if f == pframe then val else cpu.ram f }, rfl,
          ⟨hinv1, hgp, hpf⟩, ?_⟩
        simp only [guestStep, metalAlpha, hwalk, ↓reduceIte]
        congr 1
        funext f
        by_cases hfeq : f = pframe <;> simp [hfeq]
    | aluOp _ | loadDataSeg _ | farTransfer _ | softInt _ | ioPortOp _ | cliStiOp | cpl0Op =>
      simp only [metalStepConcrete, metalAbsOp, guestStep]
      cases hs : IntelCpu.step cpu _ with
      | escaped _ => rw [hs] at hstep; exact False.elim hstep
      | trapRing0 _ _ _ => exact ⟨cpu, rfl, ⟨hinv, hgp, hpf⟩, rfl⟩
      | ring3 cpu1 =>
        rw [hs] at hstep
        rcases hstep with ⟨hinv1, _⟩
        have hidt1 : cpu1.idt = cpu.idt := step_ring3_preserves_idt cpu cpu1 _ hs
        have hα1 : metalAlpha kernelFrames otherSpace cpu1 = metalAlpha kernelFrames otherSpace cpu :=
          step_non_memWrite_preserves_alpha kernelFrames otherSpace cpu cpu1 _
            (by intro _ _ h; cases h) hs
        exact ⟨cpu1, rfl, ⟨hinv1, hidt1 ▸ hgp, hidt1 ▸ hpf⟩, hα1⟩

end RetroosPaging.AbiInstance
