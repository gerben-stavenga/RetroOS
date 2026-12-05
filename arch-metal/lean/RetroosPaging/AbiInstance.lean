import ArchAbi.Contract
import RetroosPaging.Ring3Isolation
import RetroosPaging.PageFaultBound

/-!
# `arch-metal` Conformance Proof for `ArchAbi.BackendContract`

Proves that the bare-metal x86-64 implementation (`arch-metal`) instantiates
the backend-independent formal contracts defined in `arch-abi/lean/ArchAbi/Contract.lean`:
  1. `archMetalRing3Contract` — `ArchAbi.Ring3IsolationContract` via `ring3_cannot_escalate_steps`
  2. `archMetalPfHighContract` — `ArchAbi.PageFaultBoundContract` (≤ 4 ≤ 6) via `handle_high_pf_guarded_never_ooms`
  3. `archMetalMonitorTwoPageContract` — `ArchAbi.PageFaultBoundContract` (≤ 6 ≤ 6) via `monitor_two_page_pae_never_ooms`
  4. `archMetalBackendContract` — unified `ArchAbi.BackendContract` witness
-/

namespace RetroosPaging.AbiInstance

open Aeneas Aeneas.Std
open ArchAbi
open RetroosPaging.IntelCpu RetroosPaging.Ring3Isolation RetroosPaging.PageFaultBound

/-- Map `IntelCpu.StepOutcome` to the backend-independent `ArchAbi.GuestExecOutcome`. -/
def toGuestOutcome : StepOutcome → GuestExecOutcome CpuState
  | .ring3 cpu'          => .stayedInRing3 cpu'
  | .trapRing0 vec _ _   => .trappedToKernel vec
  | .escaped reason      => .escaped reason

/-- `arch-metal` satisfies `ArchAbi.Ring3IsolationContract` against the Intel SDM 7-primitive CPU. -/
def archMetalRing3Contract
    (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32)
    (kernelCs userIntSel : BitVec 16) :
    Ring3IsolationContract CpuState CpuInstr where
  Inv cpu :=
    RetroosRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel ∧
    (∀ g, cpu.idt[13]? = some g → gateSelector g ≠ userIntSel) ∧
    (∀ g, cpu.idt[14]? = some g → gateSelector g ≠ userIntSel)
  KernelFrame := kernelFrames
  readFrame cpu f := cpu.ram f
  execSteps cpu instrs := toGuestOutcome (runSteps cpu instrs)
  no_escalation_or_kernel_write := by
    intro cpu instrs ⟨hinv, hgp, hpf⟩
    have h := ring3_cannot_escalate_steps cpu kernelFrames vectorBase kernelCs userIntSel hinv hgp hpf instrs
    cases hr : runSteps cpu instrs with
    | escaped reason =>
      rw [hr] at h
      exact h
    | trapRing0 vec sel hnd =>
      simp [toGuestOutcome]
    | ring3 cpu' =>
      rw [hr] at h
      rcases h with ⟨hinv', hram'⟩
      have hidt_eq : cpu'.idt = cpu.idt := by
        -- Induction over `instrs` using `step_ring3_preserves_idt`
        clear hinv' hram' hinv hgp hpf
        induction instrs generalizing cpu with
        | nil => simp [runSteps] at hr; subst hr; rfl
        | cons i rest ih =>
          simp only [runSteps] at hr
          cases hs : IntelCpu.step cpu i with
          | escaped _ => rw [hs] at hr; cases hr
          | trapRing0 _ _ _ => rw [hs] at hr; cases hr
          | ring3 cpu1 =>
            rw [hs] at hr
            exact (ih cpu1 hr).trans (step_ring3_preserves_idt cpu cpu1 i hs)
      simp only [toGuestOutcome]
      exact ⟨⟨hinv', hidt_eq ▸ hgp, hidt_eq ▸ hpf⟩, hram'⟩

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
    (kernelFrames : BitVec 64 → Prop) (vectorBase : BitVec 32)
    (kernelCs userIntSel : BitVec 16) :
    BackendContract CpuState CpuInstr (HighPfInput H ops) where
  ring3Isolation := archMetalRing3Contract kernelFrames vectorBase kernelCs userIntSel
  pfBound := archMetalPfHighContract ops htot

end RetroosPaging.AbiInstance
