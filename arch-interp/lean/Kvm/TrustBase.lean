import X86.SystemIsolation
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
open X86.TrustBase

-- ============================================================================
-- 1. KVM Booted VM Constants & Explicit TCB Axioms (KVM-Specific)
-- ============================================================================

/-- The concrete booted KVM guest CPU state produced by `arch-interp/supervisor`
    boot & ring-3 entry code (unified physical memory model). -/
axiom kvmBootedCpu : UnifiedCpuState

/-- Supervisor-owned physical frames configured by KVM VM boot. -/
axiom kvmKernelFrames : BitVec 64 → Prop

/-- Interrupt stub table base, kernel CS, and user-mode interrupt selector in KVM. -/
axiom kvmVectorBase : BitVec 32
axiom kvmKernelCs : BitVec 16
axiom kvmUserIntSel : BitVec 16

/-- **KVM AXIOM 1 (Unproved VM Boot Invariant — Ring 3)**:
    The KVM guest boot code (`arch-interp/supervisor`) establishes
    `UnifiedRing3Inv` before entering Ring 3. -/
axiom kvm_boot_establishes_unified_ring3_inv :
  Ax1Body kvmBootedCpu kvmKernelFrames kvmVectorBase kvmKernelCs kvmUserIntSel

/-- **KVM AXIOM 2 (Unproved VM Boot Invariant — IDT `#GP`/`#PF` Gates)**:
    The KVM guest IDT setup installs ring-0 gates for vectors 13 (`#GP`) and
    14 (`#PF`), never targeting `kvmUserIntSel`. -/
axiom kvm_boot_idt_gp_pf_safe : Ax2Body kvmBootedCpu kvmUserIntSel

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
    kvmBootedCpu kvm_boot_establishes_unified_ring3_inv
    kvm_boot_idt_gp_pf_safe.1 kvm_boot_idt_gp_pf_safe.2 instrs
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
    kvmUserIntSel kvm_boot_establishes_unified_ring3_inv
    kvm_boot_idt_gp_pf_safe.1 kvm_boot_idt_gp_pf_safe.2 instrs

-- ============================================================================
-- 3. Joint Consistency Witness (Zero Custom Axioms)
-- ============================================================================

theorem kvm_axioms_satisfiable :
    ∃ (cpu : UnifiedCpuState) (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
      (dispatch : UnifiedCpuState → Nat → Ring0Outcome),
      Ax1Body cpu kf vb kcs uis ∧ Ax2Body cpu uis ∧
      Ax3aBody kf vb kcs uis dispatch ∧ Ax3bBody kf vb kcs uis dispatch := by
  rcases unifiedRing3Inv_inhabited with ⟨cpu, _, hinv, hgp, hpf, _⟩
  exact ⟨cpu, (fun f => f = 0x3#64), 0x100000#32, 0x08#16, 0x1B#16, (fun c _ => .viaKernel c),
    hinv, ⟨hgp, hpf⟩,
    ⟨(fun _ _ _ _ _ _ _ _ hd => nomatch hd), (fun _ _ _ _ _ _ _ _ hd => nomatch hd)⟩,
    (fun _ _ _ hs hd => by cases hd; exact hs)⟩

end Kvm.TrustBase
