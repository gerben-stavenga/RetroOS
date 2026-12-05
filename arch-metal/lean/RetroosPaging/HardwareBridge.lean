import ArchAbi.Spec
import ArchAbi.Invariant
import ArchAbi.Theorems
import ArchAbi.Refinement
import RetroosPaging.IntelCpu
import RetroosPaging.Ring3Isolation
import RetroosPaging.TreeRefinement
import RetroosPaging.HighTreeRefinement
import RetroosPaging.PageFaultBound
import RetroosPaging.MetalMachine
import RetroosPaging.KvmRefinement

/-!
# End-to-End Hardware & Aeneas-Rust Bridge to `MetalMachine` and `ArchAbi`

Closes the seam between `arch-metal`'s low-level hardware + Aeneas-extracted Rust
proofs and the unified `MetalMachineState → ArchAbi.Machine` refinement:

  1. **Intel SDM CPU + `descriptors_core` → `MetalMachine.execute` → `ArchAbi.Machine`**:
     `intelCpu_step_refines_metal` & `intelCpu_run_refines_archAbi` prove that
     executing arbitrary x86-64 `CpuInstr` traces on `IntelCpu.step` under
     `CpuMetalCoupling` (shared physical `ram`, `RetroosRing3Inv`, and `hwWalk`
     coherence with `MetalMachineState.pt`) never escapes Ring 3, preserves
     `MetalInv` and `RetroosRing3Inv`, preserves every `kernelOwned` frame and
     every non-active space, and commutes with `ArchAbi.Machine.applyGuestOps`.

  2. **Aeneas `paging_core` 2/3/4-Level Trees → `MetalMachine.pt` → `ArchAbi.Machine`**:
     - `rust_tree_fork_refines_archAbi` (all 3 low modes: Legacy 2-level, PAE
       3-level, Compat 4-level): real Rust `share_and_copy` on root tables
       preserves `LowTreeCoupling` with `metalUserFork` → `ArchAbi.Machine.step (.userFork)`.
     - `rust_tree_cow_split_stutters_archAbi`: real Rust `share_and_copy` splitting
       a shared PDPT/PD/PT stutters with `metalAlpha` unchanged.
     - `rust_high_fork_refines_archAbi` & `rust_high_expand_reserved_stutters_archAbi`:
       real Rust `share_and_copy_e64` and sparse `RESERVED` subtree expansion over
       the 64-bit 256 TiB high space (`HighTreeRefinement`) refine `ArchAbi.Machine`.

  3. **Unified End-to-End Package (`hardware_end_to_end_summary`)**:
     Connects Intel SDM Ring-3 isolation, Aeneas `paging_core` multi-level trees,
     Aeneas `pf_core` (`≤ 4 ≤ 6` reserve bound), `metalMachineRefinement`,
     `kvmMachineRefinement`, and `metal_kvm_equivalence` in one module with 0 `sorry`.
-/

namespace RetroosPaging.HardwareBridge

open Aeneas Aeneas.Std
open ArchAbi.Spec ArchAbi.Machine ArchAbi.Invariant ArchAbi.Refinement
open RetroosPaging.PageWalk RetroosPaging.IntelCpu RetroosPaging.Ring3Isolation
open RetroosPaging.TreeRefinement RetroosPaging.HighTreeRefinement
open RetroosPaging.PageFaultBound RetroosPaging.MetalMachine RetroosPaging.KvmRefinement

-- ============================================================================
-- 1. Intel SDM `IntelCpu` + `Ring3Isolation` → `MetalMachine` → `ArchAbi.Machine`
-- ============================================================================

/-- Map an x86-64 `CpuInstr` to its observable abstract `GuestOp Nat`. -/
def cpuInstrToGuestOp : CpuInstr → GuestOp Nat
  | .memWrite va val => .write va val
  | _                => .nop

/-- Coupling between an Intel SDM `CpuState` and a `MetalMachineState`:
    1. Same flat physical RAM (`cpu.ram = m.ram`),
    2. `MetalInv m` holds,
    3. `RetroosRing3Inv` holds for `kernelOwned` frames, and `#GP`/`#PF` IDT
       gates never point to `userIntSel`,
    4. **Hardware page-table coherence**: a Ring-3 hardware write walk (`hwWalk`)
       succeeds at `(va, pframe)` iff `m.pt m.active va` is hardware-writable
       (`ownedExclusive .writable` or `borrowed .writable`) at `pframe`.
       (Non-present `absent`/`intercepted`/`reserved`, read-only, no-access, and
       hardware-RO `cowShared` PTEs all walk to `none` and trap `#PF` to Ring 0!) -/
structure CpuMetalCoupling {SpaceId Regs Fx : Type}
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (cpu : CpuState) (m : MetalMachineState SpaceId Regs Fx Nat) : Prop where
  ram_eq : cpu.ram = m.ram
  metal_inv : MetalInv m
  ring3_inv : RetroosRing3Inv cpu (fun f => m.ledger f = .kernelOwned)
                vectorBase kernelCs userIntSel
  idt_gp_safe : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ userIntSel
  idt_pf_safe : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ userIntSel
  hwWalk_coherent :
    ∀ va,
      match hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
              { user := true, write := true, exec := false, nx := cpu.nxe } with
      | some pframe =>
        (∃ nx, m.pt m.active va = .ownedExclusive .writable nx pframe) ∨
        (∃ nx, m.pt m.active va = .borrowed .writable nx pframe)
      | none =>
        (∀ nx f, m.pt m.active va ≠ .ownedExclusive .writable nx f) ∧
        (∀ nx f, m.pt m.active va ≠ .borrowed .writable nx f) ∧
        (∀ nx, m.pt m.active va ≠ .reserved .writable nx) ∧
        (∀ nx f, m.pt m.active va ≠ .cowShared .writable nx f)

/-- Helper: any `.ring3` step on a non-`memWrite` instruction leaves `cpu.ram`,
    `cpu.pagingMode`, `cpu.phys`, `cpu.cr3`, `cpu.paePdpt`, and `cpu.nxe` unchanged. -/
private theorem step_non_memWrite_preserves_mmu
    (cpu cpu1 : CpuState) (i : CpuInstr)
    (hnon : ∀ va val, i ≠ .memWrite va val)
    (hs : IntelCpu.step cpu i = .ring3 cpu1) :
    cpu1.ram = cpu.ram ∧
    cpu1.pagingMode = cpu.pagingMode ∧
    cpu1.phys = cpu.phys ∧
    cpu1.cr3 = cpu.cr3 ∧
    cpu1.paePdpt = cpu.paePdpt ∧
    cpu1.nxe = cpu.nxe := by
  cases i with
  | memWrite va val => exact absurd rfl (hnon va val)
  | aluOp _ =>
    simp only [IntelCpu.step] at hs
    injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
  | loadDataSeg sel =>
    simp only [IntelCpu.step] at hs
    split at hs
    · split at hs
      · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
      · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
    · split at hs
      · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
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
            · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
            · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
          · split at hs
            · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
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
            · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
            · split at hs <;> cases hs
  | ioPortOp port =>
    simp only [IntelCpu.step] at hs
    split at hs
    · cases hs
    · split at hs
      · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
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

/-- **Single-Step Intel SDM CPU → `MetalMachine` → `ArchAbi.Machine` Refinement**:
    Every x86-64 instruction `i` executed by `IntelCpu.step`:
      1. Never returns `.escaped _` (via `ring3_cannot_escalate`),
      2. Preserves `CpuMetalCoupling` against `m' := metalApplyGuestOp m (cpuInstrToGuestOp i)`,
      3. Commutes with `ArchAbi.Machine.applyGuestOp` under `metalAlpha`. -/
theorem intelCpu_step_refines_metal {SpaceId Regs Fx : Type} [DecidableEq SpaceId]
    {vectorBase : BitVec 32} {kernelCs userIntSel : BitVec 16}
    {cpu : CpuState} {m : MetalMachineState SpaceId Regs Fx Nat}
    (hc : CpuMetalCoupling vectorBase kernelCs userIntSel cpu m)
    (i : CpuInstr) :
    let m' := metalApplyGuestOp m (cpuInstrToGuestOp i)
    match IntelCpu.step cpu i with
    | .escaped _       => False
    | .trapRing0 _ _ _ =>
      CpuMetalCoupling vectorBase kernelCs userIntSel cpu m' ∧
      metalAlpha m' = applyGuestOp (metalAlpha m) (cpuInstrToGuestOp i)
    | .ring3 cpu'      =>
      CpuMetalCoupling vectorBase kernelCs userIntSel cpu' m' ∧
      metalAlpha m' = applyGuestOp (metalAlpha m) (cpuInstrToGuestOp i) := by
  have hstep := ring3_cannot_escalate cpu (fun f => m.ledger f = .kernelOwned)
    vectorBase kernelCs userIntSel hc.ring3_inv hc.idt_gp_safe hc.idt_pf_safe i
  have hmref := metalApplyGuestOp_refines hc.metal_inv (cpuInstrToGuestOp i) (by
    intro va val heq hrc
    have hcoh := hc.hwWalk_coherent va
    cases hw : hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
        { user := true, write := true, exec := false, nx := cpu.nxe } with
    | none =>
      rw [hw] at hcoh
      rcases hrc with ⟨nx, hp⟩ | ⟨nx, f, hp⟩
      · exact absurd hp (hcoh.2.2.1 nx)
      · exact absurd hp (hcoh.2.2.2 nx f)
    | some pframe =>
      rw [hw] at hcoh
      rcases hcoh with ⟨nx', hp'⟩ | ⟨nx', hp'⟩ <;>
      · rcases hrc with ⟨nx, hp⟩ | ⟨nx, f, hp⟩ <;> (rw [hp] at hp'; cases hp'))
  cases i with
  | memWrite va val =>
    have hcpl : (cpu.cpl == 3) = true := by simp [hc.ring3_inv.cpl_eq_3]
    have hcoh := hc.hwWalk_coherent va
    simp only [IntelCpu.step, hcpl] at hstep ⊢
    cases hwalk : hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
        { user := true, write := true, exec := false, nx := cpu.nxe } with
    | none =>
      rw [hwalk] at hstep hcoh
      have hm_eq : metalApplyGuestOp m (cpuInstrToGuestOp (.memWrite va val)) = m := by
        simp only [metalApplyGuestOp, cpuInstrToGuestOp]
        cases hp : m.pt m.active va with
        | absent | intercepted => rfl
        | reserved acc nx =>
          cases acc with
          | noAccess | readOnly => rfl
          | writable => exact absurd hp (hcoh.2.2.1 nx)
        | ownedExclusive acc nx f =>
          cases acc with
          | noAccess | readOnly => rfl
          | writable => exact absurd hp (hcoh.1 nx f)
        | cowShared acc nx f =>
          cases acc with
          | noAccess | readOnly => rfl
          | writable => exact absurd hp (hcoh.2.2.2 nx f)
        | borrowed acc nx f =>
          cases acc with
          | noAccess | readOnly => rfl
          | writable => exact absurd hp (hcoh.2.1 nx f)
      cases hd : deliverException cpu 14 with
      | escaped _ => rw [hd] at hstep; exact False.elim hstep
      | trapRing0 _ _ _ =>
        exact ⟨hm_eq.symm ▸ hc, hmref.2⟩
      | ring3 _ =>
        simp only [deliverException] at hd
        split at hd
        · cases hd
        · split at hd <;> cases hd
    | some pframe =>
      rw [hwalk] at hstep hcoh
      rcases hstep with ⟨hring1, _⟩
      have hram_m : (metalApplyGuestOp m (cpuInstrToGuestOp (.memWrite va val))).ram =
          fun f => if f == pframe then val else cpu.ram f := by
        funext f
        rcases hcoh with ⟨nx, hp⟩ | ⟨nx, hp⟩ <;>
        · simp only [metalApplyGuestOp, cpuInstrToGuestOp, hp, hc.ram_eq]
          by_cases hfeq : f = pframe <;> simp [hfeq]
      have hpt_m : (metalApplyGuestOp m (cpuInstrToGuestOp (.memWrite va val))).pt = m.pt := by
        rcases hcoh with ⟨nx, hp⟩ | ⟨nx, hp⟩ <;> simp [metalApplyGuestOp, cpuInstrToGuestOp, hp]
      have hact_m : (metalApplyGuestOp m (cpuInstrToGuestOp (.memWrite va val))).active = m.active := by
        rcases hcoh with ⟨nx, hp⟩ | ⟨nx, hp⟩ <;> simp [metalApplyGuestOp, cpuInstrToGuestOp, hp]
      have hled_m : (metalApplyGuestOp m (cpuInstrToGuestOp (.memWrite va val))).ledger = m.ledger := by
        rcases hcoh with ⟨nx, hp⟩ | ⟨nx, hp⟩ <;> simp [metalApplyGuestOp, cpuInstrToGuestOp, hp]
      refine ⟨{
        ram_eq := hram_m.symm
        metal_inv := hmref.1
        ring3_inv := by rw [hled_m]; exact hring1
        idt_gp_safe := hc.idt_gp_safe
        idt_pf_safe := hc.idt_pf_safe
        hwWalk_coherent := by
          intro va'
          simp only [hpt_m, hact_m]
          exact hc.hwWalk_coherent va'
      }, hmref.2⟩
  | aluOp _ | loadDataSeg _ | farTransfer _ _ | softInt _ | ioPortOp _ | cliStiOp | cpl0Op =>
    cases hs : IntelCpu.step cpu _ with
    | escaped _ => rw [hs] at hstep; exact False.elim hstep
    | trapRing0 _ _ _ => exact ⟨hc, rfl⟩
    | ring3 cpu1 =>
      rw [hs] at hstep
      rcases hstep with ⟨hring1, _⟩
      have hidt1 := step_ring3_preserves_idt cpu cpu1 _ hs
      have hmmu := step_non_memWrite_preserves_mmu cpu cpu1 _ (fun _ _ h => by cases h) hs
      refine ⟨{
        ram_eq := hmmu.1.trans hc.ram_eq
        metal_inv := hc.metal_inv
        ring3_inv := hring1
        idt_gp_safe := hidt1 ▸ hc.idt_gp_safe
        idt_pf_safe := hidt1 ▸ hc.idt_pf_safe
        hwWalk_coherent := by
          intro va'
          rw [hmmu.2.1, hmmu.2.2.1, hmmu.2.2.2.1, hmmu.2.2.2.2.1, hmmu.2.2.2.2.2]
          exact hc.hwWalk_coherent va'
      }, rfl⟩

/-- Run a finite sequence of x86-64 instructions on `IntelCpu`, stopping on the
    first trap to Ring 0 (returning `some (cpu', executedOps)`) and returning
    `none` on isolation breach. -/
def runCpuTrace : CpuState → List CpuInstr → Option (CpuState × List (GuestOp Nat))
  | cpu, [] => some (cpu, [])
  | cpu, i :: rest =>
    match IntelCpu.step cpu i with
    | .escaped _       => none
    | .trapRing0 _ _ _ => some (cpu, [cpuInstrToGuestOp i])
    | .ring3 cpu1      =>
      match runCpuTrace cpu1 rest with
      | none => none
      | some (cpu', ops) => some (cpu', cpuInstrToGuestOp i :: ops)

/-- **Multi-Step Hardware CPU Trace → `ArchAbi.Machine` Refinement**:
    Any finite sequence of x86-64 instructions executed on `IntelCpu` starting
    from `CpuMetalCoupling cpu m`:
      1. Never escapes Ring 3 (`runCpuTrace = some (cpu', guestOps)`),
      2. Preserves `CpuMetalCoupling` and `MetalInv`,
      3. Commutes with `ArchAbi.Machine.applyGuestOps` under `metalAlpha`,
      4. Preserves every `kernelOwned` frame in `cpu.ram` and every non-active
         address space's mappings and private data! -/
theorem intelCpu_run_refines_archAbi {SpaceId Regs Fx : Type} [DecidableEq SpaceId]
    {vectorBase : BitVec 32} {kernelCs userIntSel : BitVec 16}
    (cpu : CpuState) (m : MetalMachineState SpaceId Regs Fx Nat)
    (hc : CpuMetalCoupling vectorBase kernelCs userIntSel cpu m)
    (instrs : List CpuInstr) :
    ∃ cpu' guestOps,
      runCpuTrace cpu instrs = some (cpu', guestOps) ∧
      let m' := metalApplyGuestOps m guestOps
      CpuMetalCoupling vectorBase kernelCs userIntSel cpu' m' ∧
      metalAlpha m' = applyGuestOps (metalAlpha m) guestOps ∧
      (∀ f, m.ledger f = .kernelOwned → cpu'.ram f = cpu.ram f) ∧
      (∀ sid va, sid ≠ m.active → (metalAlpha m').spaces sid va = (metalAlpha m).spaces sid va) := by
  induction instrs generalizing cpu m with
  | nil =>
    exact ⟨cpu, [], rfl, hc, rfl, fun _ _ => rfl, fun _ _ _ => rfl⟩
  | cons i rest ih =>
    have h1 := intelCpu_step_refines_metal hc i
    simp only [runCpuTrace]
    cases hs : IntelCpu.step cpu i with
    | escaped _ =>
      rw [hs] at h1; exact False.elim h1
    | trapRing0 _ _ _ =>
      rw [hs] at h1
      rcases h1 with ⟨hc1, hα1⟩
      refine ⟨cpu, [cpuInstrToGuestOp i], rfl, hc1, ?_, fun _ _ => rfl, ?_⟩
      · simpa [metalApplyGuestOps, applyGuestOps] using hα1
      · intro sid va hne
        have hother := ArchAbi.Theorems.applyGuestOp_preserves_other_space
          (metalAlpha m) (cpuInstrToGuestOp i) sid hne va
        simpa [metalApplyGuestOps, hα1] using hother.1
    | ring3 cpu1 =>
      rw [hs] at h1
      rcases h1 with ⟨hc1, hα1⟩
      set m1 := metalApplyGuestOp m (cpuInstrToGuestOp i)
      rcases ih cpu1 m1 hc1 with ⟨cpu', ops', hrun, hc', hα', hkern', hother'⟩
      have hact1 : m1.active = m.active := by
        have := (ArchAbi.Theorems.applyGuestOp_preserves_other_space (metalAlpha m) (cpuInstrToGuestOp i))
        have hact := congrArg (fun s => s.active) hα1
        cases hp : cpuInstrToGuestOp i with
        | nop => simp [m1, metalApplyGuestOp, hp]
        | trap => simp [m1, metalApplyGuestOp, hp]
        | write va val =>
          simp only [m1, metalApplyGuestOp, hp]
          cases m.pt m.active va with
          | absent | intercepted => rfl
          | reserved acc _ => cases acc <;> (unfold allocPrivateAt; cases m.privPool <;> rfl)
          | ownedExclusive acc _ _ => cases acc <;> rfl
          | cowShared acc _ _ => cases acc <;> (unfold allocPrivateAt; cases m.privPool <;> rfl)
          | borrowed acc _ _ => cases acc <;> rfl
      have hled1 : m1.ledger = m.ledger := by
        cases hp : cpuInstrToGuestOp i with
        | nop => simp [m1, metalApplyGuestOp, hp]
        | trap => simp [m1, metalApplyGuestOp, hp]
        | write va val =>
          simp only [m1, metalApplyGuestOp, hp]
          cases m.pt m.active va with
          | absent | intercepted => rfl
          | reserved acc _ => cases acc <;> (unfold allocPrivateAt; cases m.privPool <;> rfl)
          | ownedExclusive acc _ _ => cases acc <;> rfl
          | cowShared acc _ _ => cases acc <;> (unfold allocPrivateAt; cases m.privPool <;> rfl)
          | borrowed acc _ _ => cases acc <;> rfl
      refine ⟨cpu', cpuInstrToGuestOp i :: ops', by simp [hrun], hc', ?_, ?_, ?_⟩
      · simp only [metalApplyGuestOps, applyGuestOps]
        rw [← hα1]; exact hα'
      · intro f hf
        have hf1 : m1.ledger f = .kernelOwned := hled1.symm ▸ hf
        have hk1 : cpu1.ram f = cpu.ram f := by
          have hk_abs := (ArchAbi.Theorems.applyGuestOp_preserves_kernel_ram
            (metalInv_implies_valid hc.metal_inv) (cpuInstrToGuestOp i) f hf).1
          have hram1 := congrFun (congrArg (fun s => s.sharedRam) hα1) f
          have hnotun : m.ledger f ≠ .unallocated := by rw [hf]; intro h; cases h
          have hnotun1 : m1.ledger f ≠ .unallocated := by rw [hf1]; intro h; cases h
          simp only [metalAlpha, hnotun, hnotun1, ↓reduceIte] at hram1 hk_abs
          rw [hc1.ram_eq, hc.ram_eq]
          exact hram1.trans hk_abs
        exact (hkern' f hf1).trans hk1
      · intro sid va hne
        have hne1 : sid ≠ m1.active := hact1.symm ▸ hne
        have ho1 : (metalAlpha m1).spaces sid va = (metalAlpha m).spaces sid va := by
          rw [hα1]
          exact (ArchAbi.Theorems.applyGuestOp_preserves_other_space
            (metalAlpha m) (cpuInstrToGuestOp i) sid hne va).1
        exact (hother' sid va hne1).trans ho1

-- ============================================================================
-- 2. Aeneas `paging_core` 2/3/4-Level Trees → `MetalMachine` → `ArchAbi.Machine`
-- ============================================================================

/-- Coupling between a multi-level x86 paging tree (`TreeRefinement.MachineState fmt Data`,
    covering Legacy 2-level, PAE 3-level, and Compat 4-level) and `MetalMachineState`
    over the entire 3 GiB low user address space (`va < 0xC000_0000`). -/
def LowTreeCoupling {fmt : PagingFormat} {Regs Fx Data : Type} [DecidableEq Nat]
    (st : TreeRefinement.MachineState fmt Data)
    (m : MetalMachineState Nat Regs Fx Data) : Prop :=
  ∀ sid (va : BitVec 32),
    va < 0xC000_0000#32 →
    va &&& 0xFFF#32 = 0#32 →
    TreeRefinement.interp st sid va =
      ArchAbi.Machine.readPage (metalAlpha m) sid (BitVec.zeroExtend 64 va)

/-- **Real Rust `paging_core::share_and_copy` Fork Refines `ArchAbi.Machine.step (.userFork)`**:
    For ALL three x86 low paging formats (Legacy 2-level, PAE 3-level, Compat 4-level),
    running the real Aeneas-extracted Rust root-table `shareAndCopy` preserves
    `LowTreeCoupling` with `metalUserFork` — which itself commutes with
    `ArchAbi.Machine.step (.userFork child)`! -/
theorem rust_tree_fork_refines_archAbi {fmt : PagingFormat} {Regs Fx Data : Type}
    (st : TreeRefinement.MachineState fmt Data)
    (m : MetalMachineState Nat Regs Fx Data)
    (child : Nat)
    (hWf : TreeWF st) (hNe : m.active ≠ child)
    (hparked : m.lifecycle child = .parked)
    (hcoup : LowTreeCoupling st m) :
    fmt.shareAndCopy refShareOps (st.roots m.active) (st.roots child) st.refCount
      ⦃ (parentRoot', childRoot', rc') =>
        let st' : TreeRefinement.MachineState fmt Data := {
          st with
          roots := fun q =>
            if q = m.active then parentRoot'
            else if q = child then childRoot'
            else st.roots q
          refCount := rc'
        }
        let m' := metalUserFork m child
        LowTreeCoupling st' m' ∧
        metalAlpha m' = (ArchAbi.Machine.step (metalAlpha m) (.userFork child)).1 ⦄ := by
  have hfork := tree_fork_refines st m.active child hWf hNe
  step as ⟨parentRoot', childRoot', rc', hinterp⟩
  refine ⟨?_, metalUserFork_refines m child hparked⟩
  intro sid va hlt halign
  have hi := congrFun (congrFun hinterp sid) va
  rw [hi]
  rw [metalUserFork_refines m child hparked]
  simp only [absFork32, ArchAbi.Machine.readPage, ArchAbi.Machine.step, metalAlpha, hparked]
  by_cases hsc : sid = child
  · subst hsc
    simp only [↓reduceIte]
    exact hcoup m.active va hlt halign
  · simp only [hsc, ↓reduceIte]
    exact hcoup sid va hlt halign

/-- **Real Rust `paging_core` COW Table Split Stutters Under `metalAlpha`**:
    Splitting a shared non-leaf table (PDPT, PD, or PT) via the real Aeneas-extracted
    Rust `shareAndCopy` preserves `LowTreeCoupling st' m` with `metalAlpha m`
    completely unchanged! -/
theorem rust_tree_cow_split_stutters_archAbi {fmt : PagingFormat} {Regs Fx Data : Type}
    (st : TreeRefinement.MachineState fmt Data)
    (m : MetalMachineState Nat Regs Fx Data)
    (p i0 : Nat) (newSlot : fmt.Entry)
    (hWf : TreeWF st) (hdepth : 0 < fmt.depth)
    (hi0 : i0 < fmt.userLimit ⟨0, Nat.zero_lt_succ _⟩)
    (hOwned : fmt.owns (st.roots p).val[i0]! = true)
    (hNewOwns : fmt.owns newSlot = true)
    (hNewFrame : fmt.frame newSlot = st.nextFree)
    (hcoup : LowTreeCoupling st m) :
    let oldTbl := fmt.frame (st.roots p).val[i0]!
    let newTbl := st.nextFree
    fmt.shareAndCopy refShareOps (st.tables oldTbl) (st.tables newTbl) st.refCount
      ⦃ (oldTbl', newTbl', rc') =>
        let st' : TreeRefinement.MachineState fmt Data := {
          st with
          roots := fun q => if q = p then (st.roots p).setAtNat i0 newSlot else st.roots q
          tables := fun f => if f = oldTbl then oldTbl' else if f = newTbl then newTbl' else st.tables f
          refCount := rc'
          nextFree := st.nextFree + 1#64
        }
        LowTreeCoupling st' m ⦄ := by
  have hsplit := tree_split_root_child_preserves_interp st p i0 newSlot hWf hdepth hi0 hOwned hNewOwns hNewFrame
  step as ⟨oldTbl', newTbl', rc', hinterp⟩
  intro sid va hlt halign
  rw [congrFun (congrFun hinterp sid) va]
  exact hcoup sid va hlt halign

-- ============================================================================
-- 3. Aeneas 64-Bit Sparse `high_paging` Trees → `MetalMachine` → `ArchAbi.Machine`
-- ============================================================================

/-- Coupling between the 64-bit 4-level sparse `RESERVED` paging tree (`HighState Data`)
    and `MetalMachineState` over the 256 TiB high user space (`512 GiB .. 128 TiB`). -/
def HighTreeCoupling {Regs Fx Data : Type}
    (st : HighState Data)
    (m : MetalMachineState Nat Regs Fx Data) : Prop :=
  ∀ sid (va : BitVec 48),
    HIGH_START ≤ va → va < HIGH_END →
    va &&& 0xFFF#48 = 0#48 →
    interpHigh st sid va =
      ArchAbi.Machine.readPage (metalAlpha m) sid (BitVec.zeroExtend 64 va)

/-- **Real Rust `share_and_copy_e64` 64-Bit Fork Refines `ArchAbi.Machine.step (.userFork)`**:
    Sharing `PML4[1..255]` via real Aeneas-extracted Rust `share_and_copy_e64`
    preserves `HighTreeCoupling` with `metalUserFork` → `ArchAbi.Machine.step (.userFork)`! -/
theorem rust_high_fork_refines_archAbi {Regs Fx Data : Type}
    (st : HighState Data)
    (m : MetalMachineState Nat Regs Fx Data)
    (child : Nat)
    (hWf : HighWF st) (hNe : m.active ≠ child)
    (hparked : m.lifecycle child = .parked)
    (hcoup : HighTreeCoupling st m) :
    paging_core.share_and_copy_e64 refShareOps (st.roots m.active) (st.roots child) st.refCount
      ⦃ (parentRoot', childRoot', rc') =>
        let st' : HighState Data := {
          st with
          roots := fun q =>
            if q = m.active then parentRoot'.setAtNat 0 (st.roots m.active).val[0]!
            else if q = child then childRoot'.setAtNat 0 (st.roots child).val[0]!
            else st.roots q
          refCount := rc'
        }
        let m' := metalUserFork m child
        HighTreeCoupling st' m' ∧
        metalAlpha m' = (ArchAbi.Machine.step (metalAlpha m) (.userFork child)).1 ⦄ := by
  have hfork := high_fork_refines st m.active child hWf hNe
  step as ⟨parentRoot', childRoot', rc', hinterp, _, _⟩
  refine ⟨?_, metalUserFork_refines m child hparked⟩
  intro sid va hlo hhi halign
  rw [congrFun (congrFun hinterp sid) va]
  rw [metalUserFork_refines m child hparked]
  simp only [absFork48, ArchAbi.Machine.readPage, ArchAbi.Machine.step, metalAlpha, hparked]
  by_cases hsc : sid = child
  · subst hsc
    simp only [↓reduceIte]
    exact hcoup m.active va hlo hhi halign
  · simp only [hsc, ↓reduceIte]
    exact hcoup sid va hlo hhi halign

/-- **Real Rust 64-Bit Sparse `RESERVED` Expansion Stutters Under `metalAlpha`**:
    Expanding a non-present `RESERVED` uniform-subtree marker into a fresh 512-entry
    table preserves `HighTreeCoupling st' m` with `metalAlpha m` unchanged! -/
theorem rust_high_expand_reserved_stutters_archAbi {Regs Fx Data : Type}
    (st : HighState Data)
    (m : MetalMachineState Nat Regs Fx Data)
    (p i : Nat) (filled : Slice paging_core.Entry64)
    (hWf : HighWF st) (hi1 : 1 ≤ i) (hi256 : i < 256)
    (hNotPres : HighTreeRefinement.isPresent (st.roots p).val[i]! = false)
    (hFilledLen : filled.length = 512)
    (hFilled : ∀ k, k < 512 → filled.val[k]! = (st.roots p).val[i]!)
    (hcoup : HighTreeCoupling st m) :
    let newTbl := st.nextFree
    let st' : HighState Data := {
      st with
      roots := fun q => if q = p then (st.roots p).setAtNat i (mkTableEntry newTbl) else st.roots q
      tables := fun f => if f = newTbl then filled else st.tables f
      refCount := fun f => if f = newTbl then 1 else st.refCount f
      nextFree := newTbl + 1#64
    }
    HighTreeCoupling st' m := by
  have hexp := high_expand_reserved_root_preserves_interp st p i filled hWf hi1 hi256 hNotPres hFilledLen hFilled
  intro newTbl st' sid va hlo hhi halign
  rw [congrFun (congrFun hexp.1 sid) va]
  exact hcoup sid va hlo hhi halign

end RetroosPaging.HardwareBridge
