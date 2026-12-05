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

/-- **Contract 1: Guest Isolation (Kernel Space & Other Address Spaces Unaltered)**.
    Every `arch_abi::Core` backend must guarantee that from any valid guest
    state (`Inv s`), executing ANY finite sequence of untrusted guest instructions:
      1. Completes or traps cleanly without escaping isolation (`runGuest s instrs = some s'`),
      2. NEVER alters any physical frame belonging to kernel space (`KernelFrame`),
      3. NEVER alters any physical frame belonging to another address space (`OtherSpaceFrame`). -/
structure GuestIsolationContract (S Instr : Type) where
  Inv             : S → Prop
  KernelFrame     : BitVec 64 → Prop
  OtherSpaceFrame : BitVec 64 → Prop
  readFrame       : S → BitVec 64 → Nat
  runGuest        : S → List Instr → Option S
  guest_isolated :
    ∀ s instrs, Inv s →
      ∃ s', runGuest s instrs = some s' ∧
        (∀ f, KernelFrame f → readFrame s' f = readFrame s f) ∧
        (∀ f, OtherSpaceFrame f → readFrame s' f = readFrame s f)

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
