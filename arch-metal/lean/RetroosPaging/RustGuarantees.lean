import RetroosPaging.AbiInstance
import RetroosPaging.MetalMachine
import RetroosPaging.UnifiedCpuIsolation

/-!
# Metal — honoring the Rust memory boundary

The operating system sees a safe Rust interface. It lends mutable access
to a core and to any explicit mutable arguments, and it transfers owned
resources through the API. The architecture must not treat this as
permission to modify unrelated Rust objects.

The abstract ABI describes user address spaces and user-space isolation.
It does not describe the kernel's address space. Maintaining the
kernel's own mappings, the privileged processor state and the hardware
mechanisms that protect them belongs to this backend.

## Two mandatory proofs

**Functional refinement** establishes that the backend implements the
specified user-space operations, including independent private memory
and explicitly shared memory.

**The Rust frame condition** establishes that the same concrete
operations preserve caller-owned storage. This is a separate required
field of `MachineRefinement`, not an optional metal-specific theorem.
The guest-execution contract also requires both user-space isolation and
concrete caller-memory preservation over the same execution model.

The concrete metal machine binds the caller-memory observer to its
physical RAM. Caller-owned frame contents do not enter the abstract
state. This prevents the abstraction from being used as a circular
argument for hardware protection.

## What is currently proved

- [The concrete machine](RetroosPaging/MetalMachine/) proves that its
  abstraction ignores caller-owned memory contents and proves that its
  modeled ABI operations preserve those contents, independently of the
  amount of private backing available.
- [The backend contract instance](RetroosPaging/AbiInstance/) proves
  user-space isolation and the separate Rust frame obligation on the
  modeled CPU's guest burst up to the first trap.
- [Unified CPU isolation](RetroosPaging/UnifiedCpuIsolation/) proves
  modeled guest writes preserve protected memory, page tables and
  descriptor structures while executing in Ring 3.
- [The trusted assumptions](RetroosPaging/TrustBase/) identify what
  remains assumed about initialization and the privileged trap-and-resume
  path.

The theorem below states the concrete memory obligation for each
successful modeled ABI transition. Ordinary ABI error outcomes are also
covered, because they are returned as part of such a transition.

This is not yet an end-to-end Rust soundness proof. Relating the actual
Rust objects, borrows, ownership transfers, hardware mappings and
assembly to the modeled write domain remains necessary. The modeled
KVM bridge transports the supervisor's guarantee, not a proof about
arbitrary host memory. The outer out-of-memory result has no modeled
successor state, so actual failure-path effects also need refinement.
-/

namespace RetroosPaging.RustGuarantees

open ArchAbi.Machine ArchAbi.Refinement MetalMachine

/-- Concrete modeled ABI frame condition. Caller-owned RAM is read from
    the metal state itself, never from the abstract user-space projection. -/
theorem metal_rust_frame_condition
    {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {c c' : MetalMachineState SpaceId Regs Fx Data}
    {op : ArchOp SpaceId Regs Fx Data} {out : OpOutcome SpaceId Fx}
    (hinv : MetalInv c)
    (hstep : metalCheckedStep c op = .ok (c', out)) :
    ∀ f, c.ledger f = .callerOwned → c'.ram f = c.ram f := by
  have hs := metalCheckedStep_safe hinv op
  rw [hstep] at hs
  exact hs.2

end RetroosPaging.RustGuarantees

#print axioms RetroosPaging.RustGuarantees.metal_rust_frame_condition
#print axioms RetroosPaging.MetalMachine.metalAlpha_ignores_caller_memory
