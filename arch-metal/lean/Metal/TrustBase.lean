import X86.UnifiedCpuIsolation
import X86.Ring0Trap
import X86.PagingIsolation
import X86.SupplyRefinement
import X86.HardwareBridge
import X86.SystemIsolation
import X86.BootProofs
import X86.TrustBase
import ArchAbi.Headline

/-! Boot and runtime contracts are explicit premises. The boot witnesses
    below cover the initial states only. A concrete dispatch implementation
    must still establish hardware refinement and handler preservation. -/

namespace Metal.TrustBase

open X86
open IntelCpu
open UnifiedCpuIsolation
open MetalMachine
open HardwareBridge
open SupplyRefinement
open ArchAbi.Machine
open Ring0Trap
open PagingIsolation
open X86.SystemIsolation
open X86.BootProofs
open X86.RealDispatch

abbrev bootedKernelCs : BitVec 16 := 0x08#16
abbrev bootedUserIntSel : BitVec 16 := 0x9B#16

def ring0_kernel_path_preserves_ring3_inv (M : X86HwModel)
    (kf : BitVec 64 → Prop) (vb : BitVec 32) (pae : Bool) : Prop :=
  Ax3bBody kf vb bootedKernelCs bootedUserIntSel pae (realX86Ring0Dispatch M)

/-- Full-run isolation requires the same model on both dispatch paths. -/
@[retroos_conditional]
theorem retroos_ring3_isolation_full_run (M : X86HwModel)
    {preBootCpu bootedCpu : UnifiedCpuState} {bootedKernelFrames : BitVec 64 → Prop} {bootedVectorBase : BitVec 32}
    (boot : FunctionalBootFrom preBootCpu bootedCpu bootedKernelFrames bootedVectorBase (bootPae bootedCpu))
    (spec : HwSpec M bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel (bootPae bootedCpu))
    (handler : ring0_kernel_path_preserves_ring3_inv M bootedKernelFrames bootedVectorBase (bootPae bootedCpu))
    (instrs : List UnifiedCpuInstr) :
    ∃ cpu', fullSystemTrace (realX86Ring0Dispatch M) bootedCpu instrs = some cpu' ∧
      UnifiedRing3Inv cpu' bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel := by
  have safe := functionalBootFrom_implies_resumeSafe boot
  have ⟨cpu', htr, hinv', _, _, _⟩ := fullSystemTrace_preserves_inv (realX86Ring0Dispatch M)
    bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel (bootPae bootedCpu)
    (realX86Ring0Dispatch_satisfies_ax3a M bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel (bootPae bootedCpu) spec)
    handler
    bootedCpu safe.1 safe.2.1 safe.2.2.1 safe.2.2.2 instrs
  exact ⟨cpu', htr, hinv'⟩

/-- **Single-Burst Ring-3 Isolation Until First Trap**:
    Starting from `bootedCpu`, during Ring-3 execution **until the first trap to Ring 0**,
    execution never escapes, any trap enters Ring 0 at `bootedKernelCs` with the
    exact stub offset, and while still in Ring 3 every kernel frame, page-table frame,
    descriptor-table frame, hardware page walk, and GDT/LDT/IDT is unchanged. -/
@[retroos_conditional]
theorem retroos_ring3_isolation_until_first_trap
    {preBootCpu bootedCpu : UnifiedCpuState} {bootedKernelFrames : BitVec 64 → Prop} {bootedVectorBase : BitVec 32}
    (boot : FunctionalBootFrom preBootCpu bootedCpu bootedKernelFrames bootedVectorBase (bootPae bootedCpu))
    (instrs : List UnifiedCpuInstr) :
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
      cpu'.gdt = bootedCpu.gdt ∧ cpu'.ldt = bootedCpu.ldt ∧ cpu'.idt = bootedCpu.idt := by
  have safe := functionalBootFrom_implies_resumeSafe boot
  exact unified_ring3_trace_safe bootedCpu bootedKernelFrames bootedVectorBase bootedKernelCs
    bootedUserIntSel safe.1
    safe.2.1 safe.2.2.1 instrs

/-- **End-to-End Frame Conservation Theorem**:
    After ANY finite interleaved trace of ABI ops, real Rust `supply_pages_core`,
    `take_page_core`, and `release_page_core` starting from `bootedSupplyState`,
    the frames retained internally (`reserve + returned + liveData + ptFrames`)
    equal the exact number of frames entrusted through the ABI. -/
@[retroos_conditional]
theorem retroos_frame_conservation
    {bootedSupplyState : CoupledSystemState Bool Unit Unit Nat}
    (initial : Ax4Body bootedSupplyState)
    {st' : CoupledSystemState Bool Unit Unit Nat}
    (htrace : CoupledTrace bootedSupplyState st') :
    st'.supply.reserve.count.val + st'.supply.returned_count.val +
      (liveFrames st'.metal st'.managed).length + st'.ptFrames = st'.entrusted.length :=
  (supplyMetalTrace_end_to_end_conservation initial htrace).2

def TornDown (st : CoupledSystemState Bool Unit Unit Nat) : Prop :=
  (∀ s a f, st.metal.ledger f = .unallocated → ¬ pteUsesFrame f (st.metal.pt s a)) ∧
  st.ptFrames = 0

/-- **Zero-Leak Teardown Theorem**:
    After ANY trace from `bootedSupplyState`, once all user mappings and internal
    page tables are torn down, 100% of entrusted frames are back in `reserve + returned`. -/
@[retroos_conditional]
theorem retroos_teardown_zero_leak
    {bootedSupplyState : CoupledSystemState Bool Unit Unit Nat}
    (initial : Ax4Body bootedSupplyState)
    {st' : CoupledSystemState Bool Unit Unit Nat}
    (htrace : CoupledTrace bootedSupplyState st')
    (empty : TornDown st') :
    st'.supply.reserve.count.val + st'.supply.returned_count.val = st'.entrusted.length ∧
    (∀ f, st'.metal.ledger f = .unallocated → st'.metal.refCount f = 0) :=
  supplyMetalTrace_teardown_returns_all_entrusted
    initial htrace empty.1 empty.2

/-- **x86-64 Long-Mode COW `#PF` → Split → Leaf PTE Write → Resume (From Boot State)**:
    For ANY active COW user page `va` and write value `val` in the booted x86-64
    long-mode state (`bootedCowCpu` / `bootedCowMetal`), a Ring-3 write traps with
    `#PF` (vector 14), splits the COW frame, writes the leaf PTE via `writeLeafPte4`,
    and resumes to refine `ArchAbi.Spec` without modifying any `callerOwned` RAM.

    *Scope*: covers x86-64 long mode from `bootedCowCpu`/`bootedCowMetal`; 386 legacy
    and 686 PAE paging modes, and COW faults after arbitrary reachable kernel states,
    are not yet proved. -/
@[retroos_conditional]
theorem retroos_cow_pf_resume_long64_from_boot
    {bootedVectorBase : BitVec 32} {bootedCowCpu : IntelCpu.CpuState}
    {bootedCowMetal : MetalMachineState Bool Unit Unit Nat}
    (initial : Ax5Body bootedVectorBase bootedKernelCs bootedUserIntSel bootedCowCpu bootedCowMetal)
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
      (∀ f, bootedCowMetal.ledger f = .callerOwned → cpu'.ram f = bootedCowCpu.ram f)) := by
  have ⟨hc, hmode, havail, hpool, hcow_pfn, hpath⟩ := initial
  exact intelCpu_cow_pf_resume_refines hc val hmode (hpath va nx oldFrame hcow) hcow havail hpool
    (hcow_pfn bootedCowMetal.active (pageBase va) .writable nx oldFrame hcow)

-- ============================================================================
-- 4. Boot witnesses
-- ============================================================================

/-- Simultaneous boot witnesses. Dispatch refinement is a separate open obligation. -/
theorem boot_models_inhabited :
    ∃ (cpu0 cpu1 : UnifiedCpuState) (kf : BitVec 64 → Prop) (vb : BitVec 32)
      (st : CoupledSystemState Bool Unit Unit Nat)
      (cowCpu : IntelCpu.CpuState) (cowM : MetalMachineState Bool Unit Unit Nat),
      FunctionalBootFrom cpu0 cpu1 kf vb (bootPae cpu1) ∧
      Ax4Body st ∧ Ax5Body vb bootedKernelCs bootedUserIntSel cowCpu cowM := by
  rcases functionalBootFrom_inhabited with ⟨cpu0, cpu1, hboot⟩
  rcases supplyMetalCoupling_inhabited with ⟨m, s, hw, managed, pt, ent, hsupply, _⟩
  rcases cpuMetalCowCoupling_cow_inhabited with
    ⟨cowCpu, cowM, hc, hmode, havail, hpool, hcow_pfn, hpath, _⟩
  exact ⟨cpu0, cpu1, (fun f => f = 0x3#64), 0x100000#32,
    ⟨m, s, hw, managed, pt, ent⟩, cowCpu, cowM,
    hboot, hsupply,
    ⟨hc, hmode, havail, hpool, hcow_pfn, hpath⟩⟩

end Metal.TrustBase
