import ArchAbi.Invariant

/-!
# Trust model and the kernel-facing invariants

The architecture ABI sits between two very different kinds of code. This
chapter states who is trusted for what, and which invariants the
architecture and the kernel uphold at the boundary between them. Parts of
it are proved in the following chapters; the rest is an explicit design
rule, marked as such.

## Three tiers

| Tier | Runs in | Status | On violation |
|---|---|---|---|
| Architecture (`arch`) | ring 0 | **proved** against extracted Rust; every gap is a named axiom | must never fail |
| Kernel | ring 1 | **trusted** because it is memory-safe Rust (see below) | panics; no recovery paths |
| User code, including the libOS personalities (DOS.DLL, `lib/linux`, Wine DLLs) | ring 3 | **adversarial** | the process gets an error or a reflected fault, or is killed |

The personalities do their decoding, marshalling and frame building in
ring 3, inside the process they serve. A bug there harms only that
process, so they are not part of any trusted base.

## Why the kernel can be trusted: Rust memory safety

The kernel is not verified. We trust that it cannot corrupt memory it does
not own because it is written in Rust and gets its pointers only from
sources the architecture controls. Concretely, the kernel's trust rests on
four statements:

1. **Safe Rust.** Kernel crates are written without `unsafe`
   (`#![forbid(unsafe_code)]`), so a kernel bug cannot fabricate a pointer.
2. **Trusted crates are sound and reach-restricted.** `unsafe` is allowed
   only inside designated crates that expose a safe facade (for example
   `bytemuck`, the allocator and the architecture's own handles). Such a
   crate must be *sound* (no undefined behaviour reachable through its
   safe API) **and** *reach-restricted*: every pointer its facade produces
   points into one of the memory classes below. Rust's soundness alone is
   not enough: a sound `Mmio::new(physical_address)` could still address a
   page table.
3. **Every pointer source is an architecture-issued handle.**

   | Kernel-accessible memory | Comes from |
   |---|---|
   | Kernel heap | the global allocator, over the range the architecture hands out at boot |
   | Statics and stacks | the compiler; each stack sits above a guard page |
   | User data the kernel must see | aliases issued by the architecture (the IPC page, shared-page rings, the landing scratch page) |
   | Device registers | MMIO handles the architecture issues only for non-RAM ranges |
   | I/O ports | port handles restricted to the I/O permission policy |
   | DMA targets | DMA buffers and bus addresses issued by the architecture (see the metal chapter on the ring-1 boundary) |

4. **The compiler is correct.** rustc has known soundness bugs that safe
   code can trigger deliberately. The kernel is not adversarial, so this
   is an acceptable named assumption, but it is an assumption, not a
   theorem.

Under these statements the metal backend's axiom about ring-1 execution
shrinks from "the entire kernel behaves" to "safe Rust plus the trusted
crates stay within their memory, plus each kernel call's checks". The
latter checks are ordinary proof obligations for the architecture.

**Status.** Statement 1 is not yet enforced: the kernel still contains
`unsafe` blocks, mostly in device drivers and alias accessors, which must
move behind trusted-crate facades. Statement 3 holds for aliases and the
heap; MMIO and DMA handles do not exist yet.

## The kernel never touches user virtual addresses

The kernel reads and writes user memory only through pages the
architecture has explicitly aliased into the kernel window. It never
translates or dereferences a user virtual address, and nothing reachable
from user input can make the kernel panic on an inaccessible address.

- System-call arguments are marshalled by the ring-3 libOS into the
  per-space IPC page (`ensure_ipc` / `ipc`) or into negotiated shared-page
  rings; the kernel treats their contents as untrusted values.
- Trap records are read from the architecture's landing scratch page
  (`landing_scratch`), which is read-only to ring 3.
- Program images, stacks and the vDSO are installed as private mappings
  built from owned pages, not by copying into user memory.

**Status.** The kernel no longer uses `GuestBytes`. The trait and its
backend implementations remain in `arch-abi`, `arch-metal` and
`arch-interp` and are to be deleted.

## Alias lifetime

Aliases are now how the kernel sees user data, so their lifetime is the
central memory-safety invariant at this boundary:

> A kernel-writable alias points only to a frame that is **privately owned
> by the active address space** or is an **explicitly shared writable
> resource**. It never points to a copy-on-write frame, and never to a
> frame that has been freed or handed to another owner.

The backends maintain this by clearing the per-core alias slots on
address-space switch and teardown, clearing the IPC alias on fork, and
re-establishing aliases only for privately owned frames. Using an alias
without first establishing it faults instead of reaching another
process's frame.

The abstract machine already proves the shared half of this rule: a
`.shared` mapping always references a resource marked shared, never a
caller-owned one.
-/

#check @ArchAbi.Invariant.ValidState
#check @ArchAbi.Invariant.valid_shared_not_caller

/-!
**Status.** The alias rule itself is not yet in the model: the abstract
machine has no notion of a kernel alias, and shared writable frames
(rings mapped writable into two address spaces) are not yet a separate
ownership class. Both are needed before the rule becomes a theorem.

## Confidentiality: a kernel without secrets

The isolation proofs are about integrity. For confidentiality RetroOS
takes the position that **the kernel address space holds only metadata**:
page and frame numbers, process identifiers, handles and indexes. Data
belongs in frames that are mapped only into processes entitled to them:

- file contents live in cache frames, reached only through transient
  mappings, and are copied frame to frame;
- transient mappings and aliases are torn down before ring 3 resumes, so
  at every ring-3 entry the kernel half maps only metadata and frames
  of the current address space.

Speculative reads of kernel memory (Meltdown, Spectre against the
kernel) then reveal only metadata, without the per-trap cost of
unmapping the kernel. Cross-process channels that bypass the kernel
(branch-predictor poisoning, MDS, L1TF, sibling hyperthreads) are handled
by flushing on address-space switch, not by proof.

**Status.** Not yet true. Input queues, framebuffer and console
mappings, network and pipe buffers, Windows registry and object contents
still live in kernel memory, and the per-core alias and temporary
windows are shared by all cores' page tables. Side channels are outside
the scope of the proofs.

## Out of scope

The proofs assume a correct processor, firmware and toolchain. They say
nothing about side channels, denial of service or the functional
correctness of the personalities. Those limits are stated here so that
the trusted assumptions in the following chapters are read with them in
mind.
-/
