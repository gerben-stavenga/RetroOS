import ArchAbi.PageSupply

/-!
# RetroOS `arch-abi` Formal Contract (Backend-Independent)

Defines proof obligations, separate from the abstract user machine, that EVERY `arch_abi::Core` backend
(`arch-metal` on bare metal/KVM and `arch-interp` on host/TCG) must satisfy.

This package has ZERO dependency on `arch-metal` or `arch-interp`:
  - `arch-abi/lean` states **what** the ABI and syscalls must guarantee
    (and proves the shared `arch-abi/src/page_supply_core.rs` invariants once).
  - `arch-metal/lean` imports `ArchAbi` and constructs a `BackendContract`
    instance for its modeled guest execution and extracted guarded fault code.
    Actual Rust/hardware conformance requires the additional implementation proofs.
  - `arch-interp/lean` can likewise instantiate `BackendContract` for the
    hosted/TCG backend.
-/

namespace ArchAbi

/-- User-space isolation: execution preserves the private resources of
    other address spaces. Locations are backend-defined, not CPU addresses. -/
structure GuestIsolationContract (S Instr Loc Value : Type) where
  Inv             : S → Prop
  OtherSpaceLocation : Loc → Prop
  readLocation    : S → Loc → Value
  runGuest        : S → List Instr → Option S
  guest_isolated :
    ∀ s instrs, Inv s →
      ∃ s', runGuest s instrs = some s' ∧
        (∀ f, OtherSpaceLocation f → readLocation s' f = readLocation s f)

/-- Separate Rust memory obligation on the *same* concrete guest execution.
    The backend must identify storage outside the allowed guest write domain
    and show that it is unchanged. The ABI does not specify what this storage
    looks like or how it is protected. -/
structure RustGuestFrameContract {S Instr Loc Value : Type}
    (G : GuestIsolationContract S Instr Loc Value) where
  callerLocation : Loc → Prop
  preservesCaller :
    ∀ s instrs s', G.Inv s → G.runGuest s instrs = some s' →
      ∀ f, callerLocation f → G.readLocation s' f = G.readLocation s f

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
    by exhibiting a value of `BackendContract` for its execution model,
    with user isolation and concrete Rust frame preservation both mandatory. -/
structure BackendContract (S Instr Loc Value FaultInput : Type) where
  guestIsolation : GuestIsolationContract S Instr Loc Value
  rustFrame : RustGuestFrameContract guestIsolation
  pfBound        : PageFaultBoundContract FaultInput

end ArchAbi
