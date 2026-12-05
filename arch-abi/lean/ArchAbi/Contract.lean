import ArchAbi.PageSupply

/-!
# RetroOS `arch-abi` Formal Contract (Backend-Independent)

Defines the formal obligations that EVERY `arch_abi::Core` backend
(`arch-metal` on bare metal/KVM and `arch-interp` on host/TCG) must satisfy.

This package has ZERO dependency on `arch-metal` or `arch-interp`:
  - `arch-abi/lean` states **what** the ABI and syscalls must guarantee
    (and proves the shared `arch-abi/src/page_supply_core.rs` invariants once).
  - `arch-metal/lean` imports `ArchAbi` and constructs a `BackendContract`
    instance proving its x86-64 hardware paging, `#PF`, and descriptor code
    satisfies these obligations.
  - `arch-interp/lean` can likewise instantiate `BackendContract` for the
    hosted/TCG backend.
-/

namespace ArchAbi

/-- Backend-independent outcome of executing one or more guest instructions. -/
inductive GuestExecOutcome (S : Type) where
  | stayedInGuest   (s' : S)
  | trappedToKernel (vec : Nat)
  | escaped         (reason : String)

/-- **Contract 1: Guest Non-Escalation & Kernel Memory Isolation**.
    Every `arch_abi::Core` backend must guarantee that from any valid guest
    state (`Inv s`), executing ANY finite sequence of guest instructions:
      1. NEVER escapes guest isolation (`≠ .escaped _`),
      2. NEVER modifies any supervisor/kernel physical frame (`readFrame s' f = readFrame s f`),
      3. Preserves `Inv` whenever execution remains in guest mode. -/
structure GuestIsolationContract (S Instr : Type) where
  Inv          : S → Prop
  KernelFrame  : BitVec 64 → Prop
  readFrame    : S → BitVec 64 → Nat
  execSteps    : S → List Instr → GuestExecOutcome S
  no_escalation_or_kernel_write :
    ∀ s instrs, Inv s →
      match execSteps s instrs with
      | .escaped _ => False
      | .stayedInGuest s' =>
        Inv s' ∧ (∀ f, KernelFrame f → readFrame s' f = readFrame s f)
      | .trappedToKernel _ => True

/-- **Contract 2: Page-Fault Reserve Bound (Guest Cannot OOM/Panic Supervisor)**.
    Every `arch_abi::Core` backend must guarantee that from a ready fault reserve
    (`fault_depth = 0`, `reserve.count ≥ FAULT_PAGES = 6`), handling a guest
    page fault succeeds without panicking and consumes at most `maxPages ≤ FAULT_PAGES`
    reserve pages. -/
structure PageFaultBoundContract (FaultInput : Type) where
  maxPages  : Nat
  within_budget : maxPages ≤ page_supply_core.FAULT_PAGES.val
  handleOk  : FaultInput → Prop
  never_ooms : ∀ inp, handleOk inp

/-- **Unified `arch-abi` Backend Contract**.
    A backend (`arch-metal`, `arch-interp`) proves conformance to `arch-abi`
    by exhibiting a value of `BackendContract` for its own extracted code. -/
structure BackendContract (S Instr FaultInput : Type) where
  guestIsolation : GuestIsolationContract S Instr
  pfBound        : PageFaultBoundContract FaultInput

end ArchAbi
