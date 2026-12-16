import X86.SystemIsolation
import X86.BootProofs
import X86.TrustBase
import ArchAbi.Headline

/-! Boot and runtime contracts are explicit premises. The boot witnesses
    below cover the initial states only. A concrete dispatch implementation
    must still establish hardware refinement and handler preservation. -/

namespace Kvm.TrustBase

open X86
open IntelCpu
open UnifiedCpuIsolation
open X86.SystemIsolation
open X86.BootProofs
open X86.RealDispatch

abbrev kvmKernelCs : BitVec 16 := 0x08#16
abbrev kvmUserIntSel : BitVec 16 := 0x9B#16

def kvm_proxy_preserves_ring3_inv (M : X86HwModel)
    (kf : BitVec 64 → Prop) (vb : BitVec 32) (pae : Bool) : Prop :=
  Ax3bBody kf vb kvmKernelCs kvmUserIntSel pae (realX86Ring0Dispatch M)

/-- Full-run isolation requires the same model on both dispatch paths. -/
@[retroos_conditional]
theorem kvm_ring3_isolation_full_run (M : X86HwModel)
    {kvmPreBootCpu kvmBootedCpu : UnifiedCpuState} {kvmKernelFrames : BitVec 64 → Prop} {kvmVectorBase : BitVec 32}
    (boot : FunctionalBootFrom kvmPreBootCpu kvmBootedCpu kvmKernelFrames kvmVectorBase (bootPae kvmBootedCpu))
    (spec : HwSpec M kvmKernelFrames kvmVectorBase kvmKernelCs kvmUserIntSel (bootPae kvmBootedCpu))
    (handler : kvm_proxy_preserves_ring3_inv M kvmKernelFrames kvmVectorBase (bootPae kvmBootedCpu))
    (instrs : List UnifiedCpuInstr) :
    ∃ cpu', fullSystemTrace (realX86Ring0Dispatch M) kvmBootedCpu instrs = some cpu' ∧
      UnifiedRing3Inv cpu' kvmKernelFrames kvmVectorBase kvmKernelCs kvmUserIntSel := by
  have safe := functionalBootFrom_implies_resumeSafe boot
  have ⟨cpu', htr, hinv', _, _, _⟩ := fullSystemTrace_preserves_inv (realX86Ring0Dispatch M)
    kvmKernelFrames kvmVectorBase kvmKernelCs kvmUserIntSel (bootPae kvmBootedCpu)
    (realX86Ring0Dispatch_satisfies_ax3a M kvmKernelFrames kvmVectorBase kvmKernelCs kvmUserIntSel (bootPae kvmBootedCpu) spec)
    handler
    kvmBootedCpu safe.1
    safe.2.1 safe.2.2.1 safe.2.2.2 instrs
  exact ⟨cpu', htr, hinv'⟩

/-- **KVM Single-Burst Ring-3 Isolation Until First Trap**:
    Starting from `kvmBootedCpu`, during Ring-3 execution until the first trap
    to Ring 0, execution never escapes and all supervisor/page-table/descriptor
    frames remain unchanged. -/
@[retroos_conditional]
theorem kvm_ring3_isolation_until_first_trap
    {kvmPreBootCpu kvmBootedCpu : UnifiedCpuState} {kvmKernelFrames : BitVec 64 → Prop} {kvmVectorBase : BitVec 32}
    (boot : FunctionalBootFrom kvmPreBootCpu kvmBootedCpu kvmKernelFrames kvmVectorBase (bootPae kvmBootedCpu))
    (instrs : List UnifiedCpuInstr) :
    match unifiedRunTrace kvmBootedCpu instrs with
    | .escaped _ => False
    | .trapRing0 vec sel off =>
      sel = kvmKernelCs ∧ off = kvmVectorBase + BitVec.ofNat 32 ((vec % 256) * 8)
    | .ring3 cpu' =>
      UnifiedRing3Inv cpu' kvmKernelFrames kvmVectorBase kvmKernelCs kvmUserIntSel ∧
      (∀ f idx, kvmKernelFrames f → cpu'.mem f idx = kvmBootedCpu.mem f idx) ∧
      (∀ f idx, isPtFrame kvmBootedCpu.mem kvmBootedCpu.pagingMode kvmBootedCpu.cr3 kvmBootedCpu.paePdpt f →
        cpu'.mem f idx = kvmBootedCpu.mem f idx) ∧
      (∀ f idx, isDescFrame kvmBootedCpu f → cpu'.mem f idx = kvmBootedCpu.mem f idx) ∧
      (∀ va acc,
        hwWalk cpu'.pagingMode (toPhysMem cpu'.mem) cpu'.cr3 cpu'.paePdpt va acc =
        hwWalk kvmBootedCpu.pagingMode (toPhysMem kvmBootedCpu.mem) kvmBootedCpu.cr3 kvmBootedCpu.paePdpt va acc) ∧
      cpu'.gdt = kvmBootedCpu.gdt ∧ cpu'.ldt = kvmBootedCpu.ldt ∧ cpu'.idt = kvmBootedCpu.idt := by
  have safe := functionalBootFrom_implies_resumeSafe boot
  exact unified_ring3_trace_safe kvmBootedCpu kvmKernelFrames kvmVectorBase kvmKernelCs
    kvmUserIntSel safe.1
    safe.2.1 safe.2.2.1 instrs

-- ============================================================================
-- 3. Boot witness
-- ============================================================================

theorem kvm_boot_inhabited :
    ∃ (cpu0 cpu1 : UnifiedCpuState) (kf : BitVec 64 → Prop) (vb : BitVec 32),
      FunctionalBootFrom cpu0 cpu1 kf vb (bootPae cpu1) := by
  rcases functionalBootFrom_inhabited with ⟨cpu0, cpu1, hboot⟩
  exact ⟨cpu0, cpu1, _, _, hboot⟩

end Kvm.TrustBase
