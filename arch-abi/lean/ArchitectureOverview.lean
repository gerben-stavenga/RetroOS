import ArchAbi.ProofOverview

/-!
# What is RetroOS arch?

The purpose of RetroOS arch is to separate the operating system from the
mechanics of the x86 processor. We want to write the actual operating system
in ordinary Rust, using a library that acts as an **execution engine over
user-space code**.

The operating system decides *what* to do: which program should run,
what memory it should have, how to handle a system call, and what to do
when an application exits. It does not need to know how to switch
hardware page tables, enter or leave a processor privilege level, or
save and restore the processor's internal state. Those are responsibilities
of the architecture library.

This is not an attempt to hide the fact that RetroOS runs x86 applications.
Where the operating system needs x86 registers, segments or port I/O for
compatibility, the library exposes those concepts through ordinary Rust
types and methods. It hides the hardware-specific means of implementing them.

## An execution engine with interchangeable backends

The library's public interface is called the architecture ABI
(`arch-abi`). It provides two core capabilities to the kernel:

1. **Manage user address spaces.** Create, activate, fork, map, edit,
   rearrange, and tear down isolated user address spaces, backed by
   frames donated through the page supply.
2. **Execute user code and return events.** Run user-space code via
   `execute`. CPU exceptions reflect back to user space so the user-space
   libOS handles them; `execute` returns to the kernel only on a user arch
   system call (`KernelEvent::Syscall`), a hardware interrupt
   (`KernelEvent::Irq`), or an unreflected CPU exception
   (`KernelEvent::Exception(u8)`), together with the saved user register state.

![RetroOS arch-abi overview: execution engine over user-space code and its interchangeable backends](diagrams/retroos-arch-overview.svg)

Different backends implement the same `arch-abi` interface:

- **Bare metal (`arch-metal` + `arch-x86`).** Runs applications directly
  on the x86 processor and performs the privileged hardware operations
  needed to manage memory and execute them.
- **Hosted KVM (`arch-interp` + `arch-x86`).** Runs the kernel as an
  ordinary Linux host program, using a virtual machine containing the
  shared `arch-x86` supervisor to carry out architecture operations and
  execute applications.
- **Hosted interpreter (`arch-interp`).** Uses a software x86 engine to
  execute applications instead of relying on hardware virtualization.

The kernel can therefore use the same architecture interface on a physical
machine or in a hosted environment. The implementations differ internally,
but the behavior promised to the operating system is shared.

## An example: running a program

The kernel chooses a program to run, asks the architecture library to
activate its address space, and calls `execute`. The engine runs the
user-space program — reflecting any CPU exceptions back to the user-space
libOS via `UserTrapConfig` — until the program invokes a kernel system call
(`Syscall`), a hardware interrupt arrives (`Irq`), or an unreflected exception
occurs (`Exception`), then returns that `KernelEvent` and the
saved register state to the kernel.

The kernel handles the reflected event in safe Rust and decides what
should run next. On bare metal, this involves x86 privilege transitions;
with KVM, it involves virtual machine execution. The kernel does not need
separate scheduling or system-call logic for either backend.

The same separation applies to memory: the kernel asks for a new address
space or a copy of an existing one, while the architecture library manages
page tables and the internal bookkeeping needed to implement that request.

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
  ring-1 preservation premise covers, metal's non-ABI kernel-memory calls, and
  planned architecture-owned DMA.
- [ABI verification overview](ArchAbi/ProofOverview/) and
  [metal trusted assumptions](Metal/ProofOverview/) — what is
  independently proved and what still needs verification.
-/
