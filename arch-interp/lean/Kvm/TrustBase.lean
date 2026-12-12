import X86.SystemIsolation
import X86.BootProofs
import X86.TrustBase
import ArchAbi.Headline

/-!
  RetroOS `arch-interp` (KVM) Explicit Trusted Computing Base (Axioms)
  ====================================================================

  Hosted KVM runs `arch-x86` Ring 0 inside a KVM guest and puts only the
  279-line mailbox proxy (`arch-interp/supervisor/vm.rs`) in Ring 1; the
  Rust kernel runs in the Linux host process outside the guest CPU.

  Shared Ring-0 trap/resume glue (Axiom 3a: `x86Ring0Dispatch`,
  `x86_ring0_resume_conforms`) and `fullSystemTrace_preserves_inv` are
  inherited directly from `X86` — `Kvm` has **zero** dependency on `Metal`.
-/

namespace Kvm.TrustBase

open X86
open IntelCpu
open UnifiedCpuIsolation
open X86.SystemIsolation
open X86.BootProofs
open X86.TrustBase

-- ============================================================================
-- 1. KVM Booted VM Constants & Explicit TCB Axioms (KVM-Specific)
-- ============================================================================

/-- The pre-descriptor KVM guest CPU state right before `setup_descriptor_tables`
    and the initial Ring-3 `iret` (paging already active, GDT/IDT not yet built). -/
axiom kvmPreBootCpu : UnifiedCpuState

/-- The concrete booted KVM guest CPU state produced by `arch-interp/supervisor`
    boot & ring-3 entry code (unified physical memory model). -/
axiom kvmBootedCpu : UnifiedCpuState

/-- Supervisor-owned physical frames configured by KVM VM boot. -/
axiom kvmKernelFrames : BitVec 64 → Prop

/-- Interrupt stub table base (`vector_base_32`) in KVM. -/
axiom kvmVectorBase : BitVec 32

/-- Concrete RetroOS ring-0 code selector (`KERNEL_CS = 0x08`) and ring-3 user
    code selector (`arch_abi::USER_CS = 0x23`), proved by `BootProofs`. -/
abbrev kvmKernelCs : BitVec 16 := 0x08#16
abbrev kvmUserIntSel : BitVec 16 := 0x23#16

/-- **KVM AXIOM 1 (Pre-Descriptor VM Boot Memory Safety & Functional Boot Glue)**:
    Before running `arch-x86`'s functional descriptor/exit builders in the KVM
    guest, initial paging satisfies `PreBootMemSafe` (only the 3 paging-isolation
    fields + descriptor-frame disjointness from page tables — NO assumptions on
    GDT, IDT, LDT, CPL, RFLAGS, or `#GP`/`#PF` gates), and `kvmBootedCpu` is the
    result of running `build_runtime_gdt_core`, `build_idt32_entry_core`, and
    `guest_exit_core` on `kvmPreBootCpu`.
    *Proved from this axiom*: BOTH `UnifiedRing3Inv` (`Ax1Body`) AND safe
    `#GP`/`#PF` IDT gates (`Ax2Body`, formerly KVM Axiom 2 — now eliminated!). -/
axiom kvm_boot_from_pre_mem_safe :
  FunctionalBootFrom kvmPreBootCpu kvmBootedCpu kvmKernelFrames kvmVectorBase

private theorem kvm_boot_establishes_resumeSafe :
    ResumeSafe kvmBootedCpu kvmKernelFrames kvmVectorBase kvmKernelCs kvmUserIntSel :=
  functionalBootFrom_implies_resumeSafe kvm_boot_from_pre_mem_safe

/-- **KVM AXIOM 3b (KVM Ring-1 Mailbox Proxy Path)**:
    When Ring 0 hands a trap to Ring 1 inside KVM, only the 279-line mailbox
    proxy (`arch-interp/supervisor/vm.rs`) executes in Ring 1 — VM-exiting to
    the host kernel over the `Exchange` page and dispatching returned `ArchOp`s
    back through `arch-x86` Ring 0 — and preserves `UnifiedRing3Inv` and safe
    `#GP`/`#PF` gates. -/
axiom kvm_proxy_preserves_ring3_inv :
  Ax3bBody kvmKernelFrames kvmVectorBase kvmKernelCs kvmUserIntSel x86Ring0Dispatch

-- ============================================================================
-- 2. Unconditional Headline Correctness Theorems (Inheriting 3a from `X86`)
-- ============================================================================

/-- **UNCONDITIONAL KVM Full-Run Ring-3 Isolation Theorem**:
    Starting from `kvmBootedCpu`, for ANY finite instruction trace `instrs`,
    Ring 3 NEVER escapes (`fullSystemTrace` never returns `none`), and
    `UnifiedRing3Inv` holds at every resume point and at the end of the run.
    Inherits Axiom 3a (`x86_ring0_resume_conforms`) directly from `X86`. -/
@[retroos_headline]
theorem kvm_ring3_isolation_full_run (instrs : List UnifiedCpuInstr) :
    ∃ cpu', fullSystemTrace x86Ring0Dispatch kvmBootedCpu instrs = some cpu' ∧
      UnifiedRing3Inv cpu' kvmKernelFrames kvmVectorBase kvmKernelCs kvmUserIntSel := by
  have ⟨cpu', htr, hinv', _, _⟩ := fullSystemTrace_preserves_inv x86Ring0Dispatch
    kvmKernelFrames kvmVectorBase kvmKernelCs kvmUserIntSel
    (x86_ring0_resume_conforms kvmKernelFrames kvmVectorBase kvmKernelCs kvmUserIntSel)
    kvm_proxy_preserves_ring3_inv
    kvmBootedCpu kvm_boot_establishes_resumeSafe.1
    kvm_boot_establishes_resumeSafe.2.1 kvm_boot_establishes_resumeSafe.2.2 instrs
  exact ⟨cpu', htr, hinv'⟩

/-- **KVM Single-Burst Ring-3 Isolation Until First Trap**:
    Starting from `kvmBootedCpu`, during Ring-3 execution until the first trap
    to Ring 0, execution never escapes and all supervisor/page-table/descriptor
    frames remain unchanged. -/
@[retroos_headline]
theorem kvm_ring3_isolation_until_first_trap (instrs : List UnifiedCpuInstr) :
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
      cpu'.gdt = kvmBootedCpu.gdt ∧ cpu'.ldt = kvmBootedCpu.ldt ∧ cpu'.idt = kvmBootedCpu.idt :=
  unified_ring3_trace_safe kvmBootedCpu kvmKernelFrames kvmVectorBase kvmKernelCs
    kvmUserIntSel kvm_boot_establishes_resumeSafe.1
    kvm_boot_establishes_resumeSafe.2.1 kvm_boot_establishes_resumeSafe.2.2 instrs

-- ============================================================================
-- 3. Joint Consistency Witness (Zero Custom Axioms)
-- ============================================================================

theorem kvm_axioms_satisfiable :
    ∃ (cpu0 cpu1 : UnifiedCpuState) (kf : BitVec 64 → Prop) (vb : BitVec 32)
      (dispatch : UnifiedCpuState → Nat → Ring0Outcome),
      FunctionalBootFrom cpu0 cpu1 kf vb ∧
      Ax3aBody kf vb kvmKernelCs kvmUserIntSel dispatch ∧
      Ax3bBody kf vb kvmKernelCs kvmUserIntSel dispatch := by
  rcases functionalBootFrom_inhabited with ⟨cpu0, cpu1, hboot⟩
  exact ⟨cpu0, cpu1, (fun f => f = 0x3#64), 0x100000#32, (fun c _ => .viaKernel c),
    hboot,
    ⟨(fun _ _ _ _ _ _ _ _ hd => nomatch hd), (fun _ _ _ _ _ _ _ _ hd => nomatch hd)⟩,
    (fun _ _ _ hs hd => by cases hd; exact hs)⟩

end Kvm.TrustBase
