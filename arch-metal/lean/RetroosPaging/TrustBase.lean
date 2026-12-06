/-
  RetroOS `arch-metal` Explicit Trusted Computing Base (Axioms)
  =============================================================

  This file makes every unproved assumption in `arch-metal/lean` an EXPLICIT `axiom`
  instead of hiding it as a hypothesis `A → C` on a theorem.

  Previously, theorems like `unified_ring3_trace_safe`,
  `supplyMetalTrace_end_to_end_conservation`, and `intelCpu_cow_pf_resume_refines`
  proved `A → C` (e.g., "IF `UnifiedRing3Inv` holds at boot, THEN Ring 3 cannot escape").
  Because `A` was a hypothesis rather than an axiom, `#print axioms` showed only
  standard Lean axioms — hiding the unproved boot, hardware, and unextracted-Rust gaps.

  Here, every unproved gap is declared as an explicit `axiom`, and the top-level
  correctness claims are stated UNCONDITIONALLY (without `UnifiedRing3Inv`,
  `SupplyMetalCoupling`, or `CpuMetalCowCoupling` hypotheses) so that
  `#print axioms` transparently lists the entire Trusted Computing Base.
-/

import RetroosPaging.UnifiedCpuIsolation
import RetroosPaging.SupplyRefinement
import RetroosPaging.HardwareBridge

namespace RetroosPaging.TrustBase

open IntelCpu
open UnifiedCpuIsolation
open MetalMachine
open HardwareBridge
open SupplyRefinement
open ArchAbi.Machine

-- ============================================================================
-- 1. Booted System Constants & Explicit TCB Axioms
-- ============================================================================

/-- The concrete booted CPU state produced by `arch-metal` boot & ring-3 entry code. -/
axiom bootedCpu : UnifiedCpuState

/-- Kernel-owned physical frames configured by `arch-metal` boot. -/
axiom bootedKernelFrames : BitVec 64 → Prop

/-- Interrupt stub table base, kernel CS, and user-mode interrupt selector. -/
axiom bootedVectorBase : BitVec 32
axiom bootedKernelCs : BitVec 16
axiom bootedUserIntSel : BitVec 16

/-- **AXIOM 1 (Unproved Boot Invariant — Ring 3)**:
    The real Rust boot and ring-3 entry code in `arch-metal/src/` establishes
    `UnifiedRing3Inv` (unified physical memory isolation of page tables, GDT,
    LDT, IDT, and kernel frames) before entering Ring 3.
    *To eliminate*: extract and verify `arch-metal` boot / GDT / IDT / paging init. -/
axiom boot_establishes_unified_ring3_inv :
  UnifiedRing3Inv bootedCpu bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel

/-- **AXIOM 2 (Unproved Boot Invariant — IDT `#GP`/`#PF` Gates)**:
    The real Rust IDT setup in `arch-metal/src/` installs ring-0 kernel gates for
    vector 13 (`#GP`) and vector 14 (`#PF`), never targeting `bootedUserIntSel`.
    *To eliminate*: extract and verify `arch-metal` IDT initialization. -/
axiom boot_idt_gp_pf_safe :
  (∀ g, bootedCpu.idt[13]? = some g → gateSelector g ≠ bootedUserIntSel) ∧
  (∀ g, bootedCpu.idt[14]? = some g → gateSelector g ≠ bootedUserIntSel)

/-- Concrete booted coupled supply + `MetalMachine` state. -/
axiom bootedSupplyState : CoupledSystemState Nat Nat Nat Nat

/-- **AXIOM 3 (Unproved Boot Invariant — Frame Supply Coupling)**:
    The real Rust boot + `PageSupply` initialization in `arch-metal/src/` establishes
    `SupplyMetalCoupling` (all entrusted frames accounted for across `reserve + returned +
    liveData + ptFrames`).
    *To eliminate*: extract and verify `arch-metal` allocator/boot initialization. -/
axiom boot_establishes_supply_metal_coupling :
  SupplyMetalCoupling
    bootedSupplyState.metal bootedSupplyState.supply bootedSupplyState.hw
    bootedSupplyState.managed bootedSupplyState.ptFrames bootedSupplyState.entrusted

/-- Concrete booted `CpuState` + `MetalMachineState` pair for COW `#PF` execution. -/
axiom bootedCowCpu : IntelCpu.CpuState
axiom bootedCowMetal : MetalMachineState Nat Nat Nat Nat

/-- **AXIOM 4 (Unproved Boot/Runtime Coupling — COW `#PF` Path)**:
    The real Rust `arch-metal` MMU maintains `CpuMetalCowCoupling`, 4-level long mode,
    40-bit PFN bounds, and well-formed 4-level page-table paths on every active COW page.
    *To eliminate*: extract and verify `arch-metal`'s full `IntelMmu` / `LowMmu` / `#PF`
    handler (beyond `pf_core.rs`) and prove it maintains `CpuMetalCowCoupling` and
    `Long4LeafPathWF` across all transitions. -/
axiom boot_establishes_cow_coupling :
  CpuMetalCowCoupling bootedVectorBase bootedKernelCs bootedUserIntSel bootedCowCpu bootedCowMetal ∧
  bootedCowCpu.pagingMode = .long64 ∧
  (∀ f ∈ bootedCowMetal.privPool, f < 0x100_0000_0000#64) ∧
  (∀ va, Long4LeafPathWF bootedCowCpu.phys bootedCowCpu.cr3 va bootedCowCpu.nxe)

-- ============================================================================
-- 2. Unconditional Top-Level Correctness Theorems (No Hidden `A →` Hypotheses)
-- ============================================================================

/-- **UNCONDITIONAL Ring-3 Isolation Theorem**:
    For ANY finite sequence of Ring-3 instructions executed from `bootedCpu`,
    execution NEVER escapes Ring 3, any trap enters Ring 0 at `bootedKernelCs`
    and the exact stub offset, and every kernel frame, page-table frame,
    descriptor-table frame, hardware page walk, and GDT/LDT/IDT is preserved.

    Run `#print axioms retroos_ring3_isolation_unconditional` to inspect the exact
    unproved assumptions (`boot_establishes_unified_ring3_inv`, `boot_idt_gp_pf_safe`). -/
theorem retroos_ring3_isolation_unconditional (instrs : List UnifiedCpuInstr) :
    match unifiedRunTrace bootedCpu instrs with
    | .escaped _ => False
    | .trapRing0 vec sel off =>
      sel = bootedKernelCs ∧ off = bootedVectorBase + BitVec.ofNat 32 ((vec % 256) * 8)
    | .ring3 cpu' =>
      UnifiedRing3Inv cpu' bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel ∧
      (∀ f idx, bootedKernelFrames f → cpu'.mem f idx = bootedCpu.mem f idx) ∧
      (∀ f idx, isPtFrame bootedCpu.mem bootedCpu.pagingMode bootedCpu.cr3 bootedCpu.paePdpt f →
        cpu'.mem f idx = bootedCpu.mem f idx) ∧
      (∀ f idx, isDescFrame bootedCpu f → cpu'.mem f idx = bootedCpu.mem f idx) ∧
      (∀ va acc,
        hwWalk cpu'.pagingMode (toPhysMem cpu'.mem) cpu'.cr3 cpu'.paePdpt va acc =
        hwWalk bootedCpu.pagingMode (toPhysMem bootedCpu.mem) bootedCpu.cr3 bootedCpu.paePdpt va acc) ∧
      cpu'.gdt = bootedCpu.gdt ∧ cpu'.ldt = bootedCpu.ldt ∧ cpu'.idt = bootedCpu.idt :=
  unified_ring3_trace_safe bootedCpu bootedKernelFrames bootedVectorBase bootedKernelCs
    bootedUserIntSel boot_establishes_unified_ring3_inv
    boot_idt_gp_pf_safe.1 boot_idt_gp_pf_safe.2 instrs

/-- **UNCONDITIONAL End-to-End Frame Conservation Theorem**:
    After ANY finite interleaved trace of ABI ops, real Rust `supply_pages_core`,
    `take_page_core`, and `release_page_core` starting from `bootedSupplyState`,
    the frames retained internally (`reserve + returned + liveData + ptFrames`)
    equal the exact number of frames entrusted through the ABI.

    Run `#print axioms retroos_frame_conservation_unconditional` to inspect the exact
    unproved assumption (`boot_establishes_supply_metal_coupling`). -/
theorem retroos_frame_conservation_unconditional
    {st' : CoupledSystemState Nat Nat Nat Nat}
    (htrace : CoupledTrace bootedSupplyState st') :
    st'.supply.reserve.count.val + st'.supply.returned_count.val +
      (liveFrames st'.metal st'.managed).length + st'.ptFrames = st'.entrusted.length :=
  (supplyMetalTrace_end_to_end_conservation boot_establishes_supply_metal_coupling htrace).2

/-- **UNCONDITIONAL Zero-Leak Teardown Theorem**:
    After ANY trace from `bootedSupplyState`, once all user mappings and internal
    page tables are torn down, 100% of entrusted frames are back in `reserve + returned`.

    Run `#print axioms retroos_teardown_zero_leak_unconditional` to inspect the exact
    unproved assumption (`boot_establishes_supply_metal_coupling`). -/
theorem retroos_teardown_zero_leak_unconditional
    {st' : CoupledSystemState Nat Nat Nat Nat}
    (htrace : CoupledTrace bootedSupplyState st')
    (hemptyData : ∀ s a f, st'.metal.ledger f = .unallocated → ¬ pteUsesFrame f (st'.metal.pt s a))
    (hemptyPt : st'.ptFrames = 0) :
    st'.supply.reserve.count.val + st'.supply.returned_count.val = st'.entrusted.length ∧
    (∀ f, st'.metal.ledger f = .unallocated → st'.metal.refCount f = 0) :=
  supplyMetalTrace_teardown_returns_all_entrusted
    boot_establishes_supply_metal_coupling htrace hemptyData hemptyPt

/-- **UNCONDITIONAL COW `#PF` → Split → Leaf PTE Write → Resume Refinement Theorem**:
    On any active COW page in `bootedCowCpu` / `bootedCowMetal` with at least one
    free private frame, a Ring-3 write traps with `#PF` (vector 14), splits the COW
    frame, writes the leaf PTE via `writeLeafPte4`, and resumes to refine `ArchAbi.Spec`
    without modifying any `kernelOwned` RAM.

    Run `#print axioms retroos_cow_pf_resume_unconditional` to inspect the exact
    unproved assumption (`boot_establishes_cow_coupling`). -/
theorem retroos_cow_pf_resume_unconditional
    {va : BitVec 64} {nx : Bool} {oldFrame : BitVec 64} (val : Nat)
    (hcow : bootedCowMetal.pt bootedCowMetal.active (pageBase va) =
      .cowShared .writable nx oldFrame)
    (havail : 1 ≤ bootedCowMetal.privPool.length)
    (hold_pfn : oldFrame < 0x100_0000_0000#64) :
    (∃ targetSel targetOff,
      IntelCpu.step bootedCowCpu (.memWrite va val) = .trapRing0 14 targetSel targetOff) ∧
    (∃ m_res nf cpu',
      metalTryCowSplit bootedCowMetal.active (pageBase va) bootedCowMetal = some m_res ∧
      MetalInv m_res ∧
      metalAlpha m_res = metalAlpha bootedCowMetal ∧
      m_res.pt m_res.active (pageBase va) = .ownedExclusive .writable nx nf ∧
      let phys_res := writeLeafPte4 bootedCowCpu.phys bootedCowCpu.cr3 va ((nf <<< 12) ||| 0x7#64)
      let cpu_res : IntelCpu.CpuState := { bootedCowCpu with phys := phys_res, ram := m_res.ram }
      let m' := metalApplyGuestOp m_res (.write (pageBase va) val)
      CpuMetalCowCoupling bootedVectorBase bootedKernelCs bootedUserIntSel cpu_res m_res ∧
      IntelCpu.step cpu_res (.memWrite va val) = .ring3 cpu' ∧
      CpuMetalCowCoupling bootedVectorBase bootedKernelCs bootedUserIntSel cpu' m' ∧
      metalAlpha m' = applyGuestOp (metalAlpha bootedCowMetal) (.write (pageBase va) val) ∧
      (∀ f, bootedCowMetal.ledger f = .kernelOwned → cpu'.ram f = bootedCowCpu.ram f)) := by
  have ⟨hc, hmode, hpool, hpath⟩ := boot_establishes_cow_coupling
  exact intelCpu_cow_pf_resume_refines hc val hmode (hpath va) hcow havail hpool hold_pfn

end RetroosPaging.TrustBase
