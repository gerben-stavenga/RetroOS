import Metal.TrustBase

/-!
# Metal — the ring-1 boundary and devices

The full-run isolation theorem steps ring 3 and lets ring 0 handle each
trap. Whenever ring 0 hands a trap to the ring-1 kernel, the theorem
requires the following preservation proof.
-/

#check @Metal.TrustBase.ring0_kernel_path_preserves_ring3_inv

/-!
## Scope of the ring-1 obligation

Ring-1 execution is not modeled. The contract requires that **all**
ring-1 code, including every kernel call it makes, preserves the ring-3
invariant. That is much more than "descriptor and context switches",
because on metal ring 1 is a supervisor privilege level:

- its data segments are flat, so it can store anywhere in the kernel half;
- the recursive page-table window at `0xC000_0000` is supervisor-writable;
- the GDT, IDT and TSS live in ordinary kernel data.

A single stray store from ring 1 can therefore break ring-3 isolation
without involving ring 0 at all. Reducing this assumption means confining
ring 1, and the next sections record the agreed ways to do it.

## Ring 1 → Ring 0 `int3` syscalls

On bare metal, ring 1 invokes ring 0 via `int3` traps (`arch_dispatch`).
In addition to the `arch-abi` operations (execution and user address-space
management), `arch-metal` exposes a small set of **non-ABI calls** for
managing the kernel's own address space (mostly the kernel heap allocator),
physical device windows, allowlisted MSRs, and core idle/halt:

![Bare-metal Ring 1 to Ring 0 int3 syscalls: arch-abi calls vs non-ABI metal kernel calls](diagrams/metal-ring1-syscalls.svg)

## Confining ring 1

### By language: safe Rust (the agreed primary route)

Following [the trust model](ArchAbi/TrustModel/), ring 1 is trusted
because it is memory-safe Rust whose pointers come only from
architecture-issued handles. With that axiom, the preservation proof has two parts.

1. the Rust axiom (safe Rust, sound and reach-restricted trusted crates, a
   correct compiler);
2. each kernel call's checks, which are ordinary, provable obligations on
   extracted cores.

Metal must supply what the language cannot:

| Obligation | Why | Status |
|---|---|---|
| Guard page under every ring-1 stack | stack overflow is memory corruption even in safe Rust | TODO |
| Physical-frame predicate on `MAP_KERNEL_PHYSICAL` | it currently checks only the virtual window, so ring 1 can map a page-table frame | TODO |
| Physical-frame predicate on `FRAME_OPERATION` copy-to/copy-from physical | it checks only the range, so ring 0 will copy over page tables or descriptors on request | TODO |
| Mapping decisions in extracted cores, not glue | glue such as a hand-written writable bit escapes the proofs | partly done |

The predicate is shared: a frame is admissible for ring 1 if it is not a
page-table frame, not an architecture or descriptor frame and not a
kernel-image frame. Non-RAM ranges (device memory) are admissible for
MMIO only.

### By hardware: the expand-down fence (optional reinforcement)

Ring-1 data segments become expand-down with the limit just below the
architecture region, so the processor itself rejects ring-1 stores to the
page-table window, architecture data and per-core alias slots. The code
segment can stay flat because code segments are never writable;
`CR4.SMEP` stops ring 1 jumping into user pages, and the LDT is cleared
while ring 1 runs. Pointer arguments from ring 1 to ring 0 must then be
checked against the fence. This turns the Rust axiom into a hardware
guarantee and also covers `unsafe` code and native dependencies, at the
cost of a layout change. **Status: not started.**

### Ports and interrupts

Ring 1 still executes `cli`/`sti`, which requires an I/O privilege level
of at least 1, and an I/O privilege level of 1 or more also grants ring 1
every I/O port. Denying ring 1 sensitive ports (PCI configuration, the
8237 DMA controller, interrupt controllers) therefore first requires ring
1 to stop using `cli`, which the synchronous interrupt design allows.
**Status: TODO.**

## Devices and DMA (TODO: not implemented)

Memory safety does not extend to bus-master devices: writing a bus
address into a device register is a safe store as far as Rust is
concerned, but the device then writes wherever that address points.
The agreed split keeps drivers in ring 1 and moves only the decisions
about reachable memory into the architecture:

| Stays in ring-1 drivers | Moves into the architecture |
|---|---|
| Descriptor rings, register sequences, completion handling | Allocating DMA buffers from a dedicated pool (never page-table or architecture frames; honouring limits such as the ISA 8237's 16 MiB and 64 KiB boundaries) |
| Writing bus addresses into descriptors | Issuing bus addresses for those buffers (`DmaAddr`) |
| | Programming the IOMMU, when one exists |
| | Owning PCI configuration writes: BARs, the bus-master enable bit, MSI address and data |
| | Issuing MMIO handles, only for ranges the firmware memory map does not list as RAM |

The decision logic (is this range RAM, is this frame admissible for DMA,
which IOMMU entries to write) belongs in extracted cores in `arch-x86`;
the register writes are thin glue in `arch-metal`; `arch-interp`
implements the same interface over its emulated devices.

- **With an IOMMU** (VT-d or AMD-Vi, with interrupt remapping) a device
  can reach only frames the architecture mapped for it, so device DMA
  becomes a proved property instead of an assumption. MSI writes are DMA
  writes to the local APIC, which is why interrupt remapping is required.
- **Without an IOMMU** (the 386 and 686 targets and QEMU's default)
  nothing constrains the device itself. Device DMA then stays a named
  assumption: *drivers write only architecture-issued bus addresses into
  DMA address registers, and devices honour them*.

## Shared mappings across cores

Two further obligations concern the per-core alias and temporary windows:

- **Alias lifetime** (stated in the trust model): a ring-1-writable alias
  maps only a privately owned frame of the active space or an explicitly
  shared writable frame. The glue clears aliases on switch, fork and
  teardown; the rule is not yet in the model.
- **Per-core windows.** The alias and temporary windows are per-core
  slots in page tables shared by all cores. For the "kernel without
  secrets" position they must become per-core page tables (or be flushed
  on every core) and be torn down before ring 3 resumes. **Status: TODO.**

## Remaining assumptions after all of the above

Even with every item here done, the following stay axioms: a correct
processor (including its memory ordering), firmware and system
management mode, the unproved boot code (Axioms 1 and 2), device DMA on
machines without an IOMMU, and the toolchain.
-/
