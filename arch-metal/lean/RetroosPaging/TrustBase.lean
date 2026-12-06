/-
  RetroOS `arch-metal` Explicit Trusted Computing Base (Axioms)
  =============================================================

  This file obeys two strict rules for headline correctness theorems:
    1. **No system-state hypotheses**: headline theorems take only hypotheses
       about their inputs (e.g., "for any COW page `va`"), NEVER about RetroOS's
       internal state or behaviour — every unproved system assumption is an
       explicit `axiom` exposed by `#print axioms`.
    2. **No quietly narrowed conclusions**: full-run Ring-3 isolation covers
       arbitrarily many Ring-3 → trap → Ring-0 → resume cycles (explicitly
       exposing the unproved Ring-0 handler axiom), while the single-burst
       memory-preservation theorem is explicitly named `..._until_first_trap`.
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

/-- Opaque Ring-0 trap handler + `iret` resume transition in `arch-metal`. -/
axiom ring0HandleAndResume : UnifiedCpuState → Nat → UnifiedCpuState

/-- **AXIOM 3 (Unproved Ring-0 Trap Handler & `iret` Soundness)**:
    When Ring 3 traps into Ring 0 at `bootedKernelCs` with vector `vec`, the real
    Rust Ring-0 trap dispatcher (`arch-metal`) preserves `UnifiedRing3Inv` and
    safe `#GP`/`#PF` IDT gates before resuming Ring 3 via `iret`.
    *To eliminate*: extract and verify `arch-metal`'s Ring-0 trap dispatch,
    syscall/`#PF`/`#GP` handlers, and `iret` return path. -/
axiom ring0_handler_preserves_ring3_inv
    (cpu : UnifiedCpuState) (vec : Nat)
    (hinv : UnifiedRing3Inv cpu bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel)
    (hgp : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ bootedUserIntSel)
    (hpf : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ bootedUserIntSel) :
    let cpu' := ring0HandleAndResume cpu vec
    UnifiedRing3Inv cpu' bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel ∧
    (∀ g, cpu'.idt[13]? = some g → gateSelector g ≠ bootedUserIntSel) ∧
    (∀ g, cpu'.idt[14]? = some g → gateSelector g ≠ bootedUserIntSel)

/-- Concrete booted coupled supply + `MetalMachine` state. -/
axiom bootedSupplyState : CoupledSystemState Nat Nat Nat Nat

/-- **AXIOM 4 (Unproved Boot Invariant — Frame Supply Coupling)**:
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

/-- **AXIOM 5 (Unproved Boot/Runtime Coupling — COW `#PF` Path)**:
    The real Rust `arch-metal` MMU maintains:
    - `CpuMetalCowCoupling` in 4-level long mode,
    - 40-bit PFN bounds on both `privPool` frames and mapped COW frames,
    - well-formed 4-level page-table paths on every VA, and
    - at least 1 reserved private frame (`FaultGuard` enforces `FAULT_PAGES = 6`
      before Ring-3 entry).
    *To eliminate*: extract and verify `arch-metal`'s full `IntelMmu` / `LowMmu` / `#PF`
    handler (beyond `pf_core.rs`) and `FaultGuard` entry check. -/
axiom boot_establishes_cow_coupling :
  CpuMetalCowCoupling bootedVectorBase bootedKernelCs bootedUserIntSel bootedCowCpu bootedCowMetal ∧
  bootedCowCpu.pagingMode = .long64 ∧
  1 ≤ bootedCowMetal.privPool.length ∧
  (∀ f ∈ bootedCowMetal.privPool, f < 0x100_0000_0000#64) ∧
  (∀ s va acc nx f, bootedCowMetal.pt s va = .cowShared acc nx f → f < 0x100_0000_0000#64) ∧
  (∀ va, Long4LeafPathWF bootedCowCpu.phys bootedCowCpu.cr3 va bootedCowCpu.nxe)

-- ============================================================================
-- 2. Full-Run Ring-3 → Trap → Ring-0 → Resume Execution Model
-- ============================================================================

/-- Single step of the full Ring-3 + Ring-0 trap-resume loop:
    - `.ring3 cpu'` advances Ring-3 state to `cpu'`
    - `.trapRing0 vec _ _` invokes `ring0HandleAndResume cpu vec` and resumes Ring 3
    - `.escaped _` returns `none` (security violation). -/
noncomputable def fullSystemStep (cpu : UnifiedCpuState) (instr : UnifiedCpuInstr) : Option UnifiedCpuState :=
  match unifiedStep cpu instr with
  | .escaped _         => none
  | .ring3 cpu'        => some cpu'
  | .trapRing0 vec _ _ => some (ring0HandleAndResume cpu vec)

/-- Full multi-trap execution trace: runs arbitrarily many Ring-3 instructions
    interleaved with Ring-0 trap handling and `iret` resumes. Returns `none` iff
    Ring 3 ever escapes. -/
noncomputable def fullSystemTrace : UnifiedCpuState → List UnifiedCpuInstr → Option UnifiedCpuState
  | cpu, []            => some cpu
  | cpu, instr :: rest =>
    match fullSystemStep cpu instr with
    | none      => none
    | some cpu1 => fullSystemTrace cpu1 rest

private theorem fullSystemTrace_preserves_inv
    (cpu : UnifiedCpuState)
    (hinv : UnifiedRing3Inv cpu bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel)
    (hgp : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ bootedUserIntSel)
    (hpf : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ bootedUserIntSel)
    (instrs : List UnifiedCpuInstr) :
    ∃ cpu', fullSystemTrace cpu instrs = some cpu' ∧
      UnifiedRing3Inv cpu' bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel ∧
      (∀ g, cpu'.idt[13]? = some g → gateSelector g ≠ bootedUserIntSel) ∧
      (∀ g, cpu'.idt[14]? = some g → gateSelector g ≠ bootedUserIntSel) := by
  induction instrs generalizing cpu with
  | nil => exact ⟨cpu, rfl, hinv, hgp, hpf⟩
  | cons instr rest ih =>
    have h1 := unified_ring3_step_safe cpu bootedKernelFrames bootedVectorBase
      bootedKernelCs bootedUserIntSel hinv hgp hpf instr
    simp only [fullSystemTrace, fullSystemStep]
    cases hs : unifiedStep cpu instr with
    | escaped r => rw [hs] at h1; exact False.elim h1
    | ring3 cpu1 =>
      rw [hs] at h1
      rcases h1 with ⟨hinv1, _, _, _, _, _, _, hidt1⟩
      have hgp1 : ∀ g, cpu1.idt[13]? = some g → gateSelector g ≠ bootedUserIntSel := by
        rw [hidt1]; exact hgp
      have hpf1 : ∀ g, cpu1.idt[14]? = some g → gateSelector g ≠ bootedUserIntSel := by
        rw [hidt1]; exact hpf
      exact ih cpu1 hinv1 hgp1 hpf1
    | trapRing0 vec sel off =>
      have ⟨hinv1, hgp1, hpf1⟩ := ring0_handler_preserves_ring3_inv cpu vec hinv hgp hpf
      exact ih (ring0HandleAndResume cpu vec) hinv1 hgp1 hpf1

-- ============================================================================
-- 3. Unconditional Headline Correctness Theorems
-- ============================================================================

/-- **UNCONDITIONAL Full-Run Ring-3 Isolation Theorem (across arbitrarily many
    Ring-3 → trap → Ring-0 → resume cycles)**:
    Starting from `bootedCpu`, for ANY finite instruction trace `instrs`,
    Ring 3 NEVER escapes (`fullSystemTrace` never returns `none`), and
    `UnifiedRing3Inv` holds at every resume point and at the end of the run.

    Run `#print axioms retroos_ring3_isolation_full_run` to inspect all unproved
    assumptions (`boot_establishes_unified_ring3_inv`, `boot_idt_gp_pf_safe`,
    and `ring0_handler_preserves_ring3_inv`). -/
theorem retroos_ring3_isolation_full_run (instrs : List UnifiedCpuInstr) :
    ∃ cpu', fullSystemTrace bootedCpu instrs = some cpu' ∧
      UnifiedRing3Inv cpu' bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel := by
  have ⟨cpu', htr, hinv', _, _⟩ := fullSystemTrace_preserves_inv bootedCpu
    boot_establishes_unified_ring3_inv boot_idt_gp_pf_safe.1 boot_idt_gp_pf_safe.2 instrs
  exact ⟨cpu', htr, hinv'⟩

/-- **Single-Burst Ring-3 Isolation Until First Trap**:
    Starting from `bootedCpu`, during Ring-3 execution **until the first trap to Ring 0**,
    execution never escapes, any trap enters Ring 0 at `bootedKernelCs` with the
    exact stub offset, and while still in Ring 3 every kernel frame, page-table frame,
    descriptor-table frame, hardware page walk, and GDT/LDT/IDT is unchanged. -/
theorem retroos_ring3_isolation_until_first_trap (instrs : List UnifiedCpuInstr) :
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
    equal the exact number of frames entrusted through the ABI. -/
theorem retroos_frame_conservation_unconditional
    {st' : CoupledSystemState Nat Nat Nat Nat}
    (htrace : CoupledTrace bootedSupplyState st') :
    st'.supply.reserve.count.val + st'.supply.returned_count.val +
      (liveFrames st'.metal st'.managed).length + st'.ptFrames = st'.entrusted.length :=
  (supplyMetalTrace_end_to_end_conservation boot_establishes_supply_metal_coupling htrace).2

/-- **UNCONDITIONAL Zero-Leak Teardown Theorem**:
    After ANY trace from `bootedSupplyState`, once all user mappings and internal
    page tables are torn down, 100% of entrusted frames are back in `reserve + returned`. -/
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
    For ANY active COW user page `va` and write value `val` (taking NO hypotheses
    about RetroOS's internal frame pool or PFN ranges), a Ring-3 write traps with
    `#PF` (vector 14), splits the COW frame, writes the leaf PTE via `writeLeafPte4`,
    and resumes to refine `ArchAbi.Spec` without modifying any `kernelOwned` RAM. -/
theorem retroos_cow_pf_resume_unconditional
    {va : BitVec 64} {nx : Bool} {oldFrame : BitVec 64} (val : Nat)
    (hcow : bootedCowMetal.pt bootedCowMetal.active (pageBase va) =
      .cowShared .writable nx oldFrame) :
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
  have ⟨hc, hmode, havail, hpool, hcow_pfn, hpath⟩ := boot_establishes_cow_coupling
  exact intelCpu_cow_pf_resume_refines hc val hmode (hpath va) hcow havail hpool
    (hcow_pfn bootedCowMetal.active (pageBase va) .writable nx oldFrame hcow)

end RetroosPaging.TrustBase
