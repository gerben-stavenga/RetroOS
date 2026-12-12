/-!
# The architecture ABI — the Rust interface

The architecture ABI is the library interface that the operating system
uses. It tells the kernel what it can ask the architecture to do and what
the architecture will return. The formal machine specification comes
after this interface; it describes the meaning of these operations
mathematically.

The declarations below describe the public kernel-facing interface in
`arch-abi/src/arch.rs`. Types are shown by their Rust names; default method
bodies and crate-name qualifiers are omitted for readability. Shared
implementation helpers and backend-internal paging traits are not part of
this list.

## 1. Running programs: `Core`

A `Core` is the architecture handle for one processor or host thread.
It is used by the kernel scheduler to run a program and regain control
when the program needs operating-system services.

```rust
pub trait Core: Sized + X86 + Memory + Diagnostics + 'static
```

- `execute(&mut self, regs: &mut Regs, io: &IoPolicy, max_time: Duration) -> (KernelEvent, SupplyStatus)`

  Run the active address space using the supplied register state and I/O
  permissions. Stop when an event requires the kernel's attention or the
  execution budget expires. Update the registers and report the event and
  the status of the architecture's reserved pages. A zero time budget
  returns immediately without executing instructions.

- `idle(&mut self, max_time: Duration) -> KernelEvent`

  Wait until an interruption or the time budget expires when the kernel
  has nothing to run. A zero budget returns immediately.

- `interrupt_processor(&mut self, processor: u32)`

  Request that another processor stop its current execution loan and
  return control to its kernel. The default implementation does nothing.

- `now(&self) -> u64`

  Return the monotonic time in nanoseconds for scheduling and timing.

- `shutdown(&mut self) -> !`

  Shut down the machine or exit the hosted program. Does not return.

- `halt_forever(&mut self) -> !`

  Stop execution permanently, for example after an unrecoverable kernel
  error. Does not return.

### What comes back from execution?

`Regs` holds the program's x86 register state. The architecture returns a
`KernelEvent` rather than asking the kernel to decode hardware traps.

| Event | Meaning to the operating system |
|---|---|
| `Irq` | An interruption or scheduling point occurred. |
| `PageFault { addr }` | A memory access needs the kernel's attention. |
| `Exception(vector)` | The CPU raised an application exception. |
| `SoftInt(vector)` | The program issued a software interrupt, including `INT 0x80`. |
| `Syscall` | The program used the 64-bit system-call instruction. |
| `Hlt` | The program requested a halt; the scheduler may yield. |
| `In`, `Out` | Trapped scalar port input or output. |
| `Ins`, `Outs` | Trapped string port input or output. |
| `Fault` | An instruction or protection fault that could not be handled internally. |
| `VifWindow` | The virtual interrupt-enable state changed; the DOS personality handles policy. |
| `DebugTrap` | A guest debug exception occurred. |
| `EmulatedStep` | A monitored instruction completed while single-stepping. |

`IoPolicy` describes which scalar x86 I/O ports a program may access
directly. `deny_all()` creates a policy denying all ports; `allow(port, count)`
permits a covered range. `denied_bytes()` exposes the encoded policy to the
backend.

## 2. Managing programs' memory: `Memory`

Each program has an address space: a collection of virtual addresses
and the memory and permissions attached to them. The architecture owns
the internal representation of these mappings.

`AddressSpace: Default + Send` is an associated type chosen by the backend.
It is an owned handle, not a copyable hardware page-table pointer. A default
handle represents an empty space. A parked space can move to another core;
only one core owns an active space at a time.

### Address-space lifecycle

- `activate(&mut self, incoming: Self::AddressSpace) -> Self::AddressSpace`

  Make the incoming address space active and return the previously active
  one to the kernel. This does not change the saved registers or floating-point
  state.

- `user_fork(&mut self, child: &mut Self::AddressSpace, pages: PageInput) -> ((), PageInput)`

  Create a child address space from the active space. Private memory is
  logically copied: subsequent writes to private pages need not affect the
  other program. Explicitly shared memory remains shared. Copy-on-write is
  an implementation strategy. Return any unused supplied backing pages.

- `free_user_pages(&mut self)`

  Remove user mappings from the active space and release their architecture
  references when the program exits. Returned frames can be reclaimed through
  the page-supply interface.

- `destroy_space(&mut self, root: &mut Self::AddressSpace)`

  Release the address-space object after its user pages have been freed and
  the kernel has switched away from it.

### Mapping and editing virtual memory

A `UserPage` is a validated, page-aligned user virtual address. A page is
4 KiB. A range starts at a `UserPage` and has a page count, not a byte count.

- `edit_mappings(&mut self, start: UserPage, count: usize, edit: Edit, pages: PageInput) -> (Result<(), MappingFailure>, PageInput)`

  Apply a range operation such as reserving zero-filled memory, changing
  permissions or making memory private. Strict edits check the complete
  range before changing it. Operations report how many pages were completed
  if they need more backing.

- `replace_mappings(&mut self, start: UserPage, entries: &[Install<'_>], pages: PageInput) -> (Result<(), MappingFailure>, PageInput)`

  Install a sequence of authorized mappings beginning at the given page.
  Each entry describes the desired backing and permissions. Return unused
  backing and, on partial failure, the completed prefix.

- `fill_mappings(&mut self, start: UserPage, count: usize, entry: Install<'_>, pages: PageInput) -> (Result<(), MappingFailure>, PageInput)`

  Install the same authorized mapping across consecutive pages. The
  architecture handles reference counts for each owned mapping.

- `alias_mappings(&mut self, source: UserPage, destination: UserPage, count: usize, pages: PageInput) -> (Result<(), MappingError>, PageInput)`

  Make the destination range refer to the source range's mappings.
  Overlapping ranges have memory-move semantics. The architecture prepares
  copy-on-write sources before aliasing. If more backing is needed,
  destination mappings remain unchanged and the whole operation can be retried.

- `swap_mappings(&mut self, a: UserPage, b: UserPage, count: usize, pages: PageInput) -> (Result<(), MappingError>, PageInput)`

  Swap consecutive pairs of mappings in ascending order, including
  overlapping ranges. The architecture manages their lifetimes. If more
  backing is needed, mappings remain unchanged apart from internal table
  preparation; retry the whole operation.

### The range operations supported by `edit_mappings`

| `Edit` variant | Meaning |
|---|---|
| `ReserveZero` | Install logically zero-filled pages with the requested access and execution permissions, optionally requiring the range to be vacant. |
| `CommitZero` | Install actual private, writable zero-filled pages. |
| `Protect` | Change read, write and execution permissions; choose whether missing pages are skipped or rejected. |
| `Discard` | Discard the current backing contents and replace them with logically zero-filled memory while retaining the access policy. |
| `MakePrivate` | Materialize mappings as private writable copies of their current data. |

`Install<'_>` is authorization to install a mapping, not just a snapshot of
one. Its constructors distinguish owned pages, explicitly authorized
borrowed frames, absent mappings and intercepted mappings. The architecture
retains its own reference when installing owned backing. Shared writable
memory remains the caller's responsibility to synchronize.

### Supplying physical memory

The kernel lends the architecture mutable state through `&mut` and
transfers owned backing explicitly through `PageInput`. The functional
ABI describes user-space behavior, not the caller's address space.
Preserving unrelated Rust memory is a separate required concrete proof
obligation for a backend.

The kernel owns the physical memory allocation policy. The architecture
does not call back into the kernel allocator during a mapping operation or
a guest page fault. Instead, the kernel supplies explicitly owned pages
that the architecture may use.

- `supply_pages(&mut self, pages: PageInput) -> (usize, PageInput)`

  Transfer owned pages into the current core's private fault reserve.
  Return the available reserve capacity and pages the architecture has
  retired or did not accept. An empty input can be used to drain further
  returned pages.

`PageInput` is a batch of owned backing pages. A mapping call consumes the
batch and returns the pages that it did not use. `SupplyStatus { needed,
returned }` tells the kernel how many pages the fault reserve needs and
how many are available to reclaim. Replenish the reserve before running
the next program.

A `MappingError::NeedPages` is a request for more backing, not a reason
to silently obtain memory from the kernel. `MappingFailure { completed,
error }` describes the successful prefix of a partially completed
range operation; the kernel resumes at that prefix instead of repeating it.

## 3. Accessing a program's memory

The kernel exchanges data with a program only through pages the
architecture aliases into the kernel window (see
[the trust model](ArchAbi/TrustModel/)):

- `ensure_ipc(&mut self, pages: PageInput) -> ((), PageInput)` — Give the
  active space a private IPC page at `landing::IPC_VA` and alias it into
  this core's kernel window. Uses at most three supplied frames.
- `ipc(&mut self) -> &mut [u8; PAGE_SIZE]` — The active space's IPC page,
  as ordinary kernel memory. Requires a prior `ensure_ipc` on this space;
  its contents are untrusted program data.
- `landing_scratch(&self) -> &[u8; PAGE_SIZE]` — The active space's
  landing scratch page, which holds the architecture's trap records and
  is read-only to the program.

### `GuestBytes` (deprecated)

The kernel no longer uses this trait; it remains in the interface only
until it is deleted from the backends.

A program's memory is not ordinary borrowed Rust memory: the program or
devices may change it, and guest addresses may be unaligned or zero.
These operations copy values or bytes to and from the active space
instead of returning Rust references into guest RAM.

- `read<T: Copy>(&self, addr: u64) -> T` — Copy a value from guest memory.
  The chosen type must permit the bit pattern read from the guest.
- `write<T: Copy>(&mut self, addr: u64, val: T)` — Copy a value into guest memory.
- `copy_from(&self, addr: u64, dst: &mut [u8], pages: PageInput) -> (Option<()>, PageInput)` —
  Copy guest bytes into a kernel-owned buffer.
- `copy_to(&mut self, addr: u64, src: &[u8], pages: PageInput) -> (Option<()>, PageInput)` —
  Copy a kernel-owned buffer into guest memory.
- `copy_cstr(&self, addr: u64, dst: &mut [u8]) -> usize` —
  Copy a bounded NUL-terminated string without copying the terminating NUL.
  Return the number of bytes copied.
- `zero(&mut self, addr: u64, len: usize)` — Set a guest byte range to zero.
- `copy_within(&mut self, src: u64, dst: u64, len: usize)` —
  Copy bytes within guest memory, including overlapping ranges.

The two bulk transfers use supplied backing for demand or copy-on-write
resolution. They return `None` on inaccessible memory; a successful
prefix may already have been copied. Access is to the active space, not
to an arbitrary parked address-space handle.

## 4. Providing x86 services: `X86`

RetroOS runs x86 applications, including older DOS and protected-mode
programs. Some x86 concepts must therefore remain visible to the operating
system. The library provides them as Rust operations rather than requiring
the kernel to issue privileged instructions or manipulate hardware tables.

### Port I/O and interrupts

| Rust method | Meaning |
|---|---|
| `inb(&mut self, port: u16) -> u8` | Read an 8-bit I/O port value. |
| `inw(&mut self, port: u16) -> u16` | Read a 16-bit I/O port value. |
| `inl(&mut self, port: u16) -> u32` | Read a 32-bit I/O port value. |
| `outb(&mut self, port: u16, val: u8)` | Write an 8-bit I/O port value. |
| `outw(&mut self, port: u16, val: u16)` | Write a 16-bit I/O port value. |
| `outl(&mut self, port: u16, val: u32)` | Write a 32-bit I/O port value. |
| `isa_unmask_irq(&mut self, line: u8)` | Permit further interrupts on a previously masked ISA line. |
| `isa_enable_irq(&mut self, line: u8)` | Configure and enable an ISA interrupt line; optional on a backend. |

### Segmentation and thread-local storage

- `load_ldt(&mut self, ldt: &[u64])` — Install the current program's local
  descriptor table.
- `on_ldt_changed(&mut self)` — Notify the backend that the active program's
  descriptors have changed. Some backends can use them directly; others
  need to synchronize their own copy.
- `set_tls_entry(&mut self, index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32` —
  Configure a thread-local storage descriptor. Return its index or -1 on error.
- `seg_base(sel: u16) -> u32` — Return the linear base of a segment selector.
- `seg_is_32(sel: u16) -> bool` — Report whether a segment is 32-bit.
- `int_intercepted(vector: u8) -> bool` — Report whether a virtual-8086
  software interrupt is intercepted rather than reflected by the monitor.

### Floating-point and extended processor state

`Fx: Copy + Default + Send + 'static` is the backend-selected representation
of a saved floating-point/SSE state. The kernel stores this state without
depending on its internal layout.

- `switch_fx(&mut self, fx: &mut Self::Fx)` — Swap the active floating-point
  state with the saved state of a thread.
- `fx_state_bytes(fx: &Self::Fx) -> Option<&[u8; 512]>` — Expose the
  standard x86 FXSAVE image when supported, for example for a Linux signal frame.
- `fx_state_bytes_mut(fx: &mut Self::Fx) -> Option<&mut [u8; 512]>` —
  Provide mutable access to that saved image when supported.
- `clean_fx_template(&self) -> Self::Fx` — Return clean initial state for a
  new thread.
- `fpu_st0(&self) -> [u8; 10]` — Read the current x87 top-of-stack value
  without popping it.
- `fpu_pop(&mut self)` — Pop the x87 stack.

### Capabilities and optional facilities

- `user_64_supported(&self) -> bool` — Report whether the backend can run
  64-bit user code.
- `set_debug_watch(&mut self, addrs: Option<(u32, u32)>)` — Configure or
  disable guest write-watchpoints, when supported.
- `set_user_pf_handler(&mut self, cfg: Option<(u32, u32, u32, u32, u32, u32)>)` —
  Configure or disable an optional user-mode handler for selected page faults
  or port-output events. The default implementation does nothing.

## 5. Diagnostics and profiling: `Diagnostics`

These optional facilities help the kernel inspect architecture behavior
and measure performance. They are not the mechanisms that define the
normal execution or memory-management semantics. Backends may use the
default no-op implementations and return a zero or empty result.

- `check_address_space(&mut self, expected: u64) -> u64` — Obtain a diagnostic
  summary of the active mappings; a nonzero expected value requests a comparison.
- `execution_profile_set(&mut self, enabled: bool)` — Enable or disable profiling.
- `execution_profile_reset(&mut self)` — Clear the accumulated profiling counters.
- `execution_profile_begin(&mut self)` — Begin measuring an execution cycle.
- `execution_profile_time(&mut self, stage: ExecutionProfileStage)` — Record
  timing for a particular execution stage.
- `execution_profile(&self) -> ExecutionProfile` — Retrieve accumulated
  measurements.

## 6. A parked thread: `Vcpu`

While a thread is not running, the kernel stores its register state and
owned address-space handle together in a `Vcpu<A: Core>`. The object is
not copyable or cloneable: the address-space handle has one owner.

```rust
pub struct Vcpu<A: Core> {
    pub regs: Regs,
    pub space: A::AddressSpace,
}
```

- `Vcpu::new(regs: Regs, space: A::AddressSpace) -> Self` — Bundle the
  register state with the address space.
- `Vcpu::empty() -> Self` — Construct a cleared register state and a
  default empty address space.
- `deref(&self) -> &Regs` and `deref_mut(&mut self) -> &mut Regs` —
  Allow ordinary Rust access to the saved registers. These are Rust
  trait implementations, not accessors into guest memory.

## Next: the meaning of the interface

A Rust signature tells us which inputs and outputs are available. It
does not by itself tell us that forked private memory remains independent,
that a failed mapping operation has the promised effects, or that program
execution preserves isolation.

The [abstract machine specification](ArchAbi/Spec/) describes those
properties in Lean, independently of the hardware implementation.
The [kernel-facing guarantees](ArchAbi/Theorems/) derive properties from that
specification. The [verification overview](ArchAbi/ProofOverview/) records
the current proof dependencies and unresolved assumptions.

This API reference is an explanation of the intended Rust interface,
not a claim that every method has an implementation-conformance proof.
-/
