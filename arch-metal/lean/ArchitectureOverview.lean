import ArchAbi.ProofOverview
import Metal.ProofOverview
import Kvm.KvmRefinement

/-!
# What is RetroOS arch?

The purpose of RetroOS arch is to separate the operating system from the
mechanics of the x86 processor. We want to write the actual operating system
in ordinary Rust, using a library that takes care of the low-level work
needed to run it on x86.

The operating system should decide what to do: which program should run,
what memory it should have, how to handle a system call, and what to do
when an application exits. It should not need to know how to switch
hardware page tables, enter or leave a processor privilege level, or
save and restore the processor's internal state. Those are responsibilities
of the architecture library.

This is not an attempt to hide the fact that RetroOS runs x86 applications.
Where the operating system needs x86 registers, segments or port I/O for
compatibility, the library exposes those concepts through ordinary Rust
types and methods. It hides the hardware-specific means of implementing them.

## A library with interchangeable backends

The library's public interface is called the architecture ABI
(`arch-abi`). It is a Rust interface that describes how the kernel runs
programs, manages address spaces, accesses their memory, and receives
execution events. The kernel depends on this interface rather than any one
implementation.

![RetroOS overall architecture: Kernel over arch-abi and its Bare Metal, Hosted KVM, and Hosted Interpreter backends](diagrams/retroos-arch-overview.svg)

Different backends can implement the same interface:

- **Bare metal (`arch-metal`).** Runs applications directly on the x86
  processor and performs the privileged hardware operations needed to
  manage memory and execute them.
- **Hosted KVM (`arch-interp`).** Runs the kernel as an ordinary Linux
  host program, using a virtual machine containing the metal supervisor
  to carry out architecture operations and execute applications.
- **Hosted interpreter (`arch-interp`).** Uses a software x86 engine to
  execute applications instead of relying on hardware virtualization.

The kernel can therefore use the same architecture interface on a physical
machine or in a hosted environment. The implementations may differ
internally, but the behavior promised to the operating system is shared.

## An example: running a program

The kernel chooses a program to run, asks the architecture library to
activate its address space, and calls `execute`. The library runs the program
until a system call, interrupt, exception or other execution event occurs,
then returns that event and the saved register state to the kernel.

The kernel handles the event in Rust and decides what should run next.
On bare metal, this involves hardware privilege transitions. With KVM,
it involves virtual machine execution. The kernel does not need separate
scheduling or system-call logic for either backend.

The same separation applies to memory: the kernel asks for a new address
space or a copy of an existing one, while the architecture library manages
page tables and the internal bookkeeping needed to implement that request.

![Ring 3 to Ring 1 reflection and Ring 1 to Ring 0 int3 syscalls](diagrams/ring-syscalls-and-reflection.svg)

## Why formally verify this boundary?

The architecture library is the foundation on which the operating system
is built. If the contract says that two programs have independent private
memory, the kernel should be able to rely on that promise without having
to understand how every backend implements it.

We write the intended behavior as a mathematical specification in Lean
and prove that lower-level algorithms and backend models satisfy it.
Where possible, these proofs use definitions extracted directly from Rust,
rather than a separate reimplementation of the algorithms.

The specification only describes user address spaces and their isolation.
The separate backend proof also has to establish Rust's mutation boundary:
operations must not modify storage the caller did not authorize. For metal,
this means proving concrete protection of the operating system's memory
without introducing kernel mappings into the abstract user machine.

The goal is to let a human review what the library promises and have Lean
check that the implementation satisfies those promises. Wherever that
connection has not yet been proved, the remaining assumptions are stated
explicitly. The KVM equivalence proof currently concerns the modeled
mailbox protocol and enabled operation traces, not the actual Linux KVM
implementation or all hosted backends.

## Continue reading

- [Architecture ABI — Rust interface and functions](ArchAbi/Interface/) —
  the library the operating system uses, explained method by method.
- [Trust model and kernel-facing invariants](ArchAbi/TrustModel/) — who
  is trusted for what: proved arch, a kernel trusted for its Rust memory
  safety, adversarial user code; the alias and "kernel without secrets"
  rules.
- [Abstract machine specification](ArchAbi/Spec/) — the formal meaning of
  the library operations.
- [ABI guarantees](ArchAbi/Theorems/) — properties of the abstract machine.
- [Metal — Rust memory guarantees](Metal/RustGuarantees/) — the
  mandatory concrete memory obligations of the backend.
- [x86 refinement](X86/MetalMachine/) — how the shared x86 machine
  model implements the ABI contract.
- [KVM backend refinement](Kvm/KvmRefinement/) — how the hosted
  backend model relates to the x86 machine and the ABI.
- [Ring-1 boundary and devices](Metal/Ring1Boundary/) — what the
  ring-1 axiom really covers, how it is to shrink, and the planned
  architecture-owned DMA (not yet implemented).
- [ABI verification overview](ArchAbi/ProofOverview/) and
  [metal trusted assumptions](Metal/ProofOverview/) — what is
  independently proved and what still needs verification.
-/
