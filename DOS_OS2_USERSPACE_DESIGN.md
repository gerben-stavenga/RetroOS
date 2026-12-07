# Guest-resident DOS and OS/2 compatibility runtimes

Status: proposed architecture, not an implementation plan already executed.

RetroOS should move compatibility work that does not require kernel privilege into guest-executable runtimes. The DOS personality should acquire a synthetic BIOS ROM and a guest-resident DOS/DPMI runtime; the OS/2 personality should acquire real userspace compatibility DLLs instead of exporting a personality trap for almost every API. Windows already demonstrates this separation through Wine and `RETROOS.DLL`.

The goal is to reduce guest/kernel boundary crossings, not to introduce DOS or OS/2 policy into ring 0, and not to replace native execution with a general-purpose instruction interpreter. The portable kernel remains the authority for scheduling, isolation, filesystem and device ownership, and real privilege transitions.

## Synthetic BIOS ROM layout and preserved regions

The DOS synthetic BIOS ROM occupies `0xF0000..0xFFFFF` (64 KiB), mapped read-only and executable in guest address spaces. Fixed IBM PC compatibility addresses must be preserved and never overlapped by generated code or tables:

| Physical range | Real-mode address | Size | Contents and preservation rule |
|---|---|---:|---|
| `0xF0000..0xFFA6D` | `F000:0000..FA6D` | 64,110 B | ROM code and tables: 16-bit VM86 handlers (`CS = 0xF000`), PM16 default handlers (`ROM_CS16`, `D=0`), and PM32 default handlers (`ROM_CS32`, `D=1`) sharing macro-generated BDA/DOS logic |
| `0xFFA6E..0xFFE6D` | `F000:FA6E..FE6D` | 1,024 B | **Preserved**: IBM 8x8 ROM font (low 128 glyphs), read directly by DOS games |
| `0xFFE6E..0xFFE6F` | `F000:FE6E..FE6F` | 2 B | Alignment padding |
| `0xFFE70..0xFFF6F` | `F000:FE70..FF6F` | 256 B | Shared `0xCC` (`INT3`) default-vector trap table (vectors `0x00..=0xFF`, 1 byte/slot), shared by VM86, PM16, and PM32 |
| `0xFFF70..0xFFFAF` | `F000:FF70..FFAF` | 64 B | Shared `0xCC` (`INT3`) control, PMDOS, and callback trap slots (`256..319`) |
| `0xFFFB0` | `F000:FFB0` | 1 B | `rom_iret`: real `IRET` (`0xCF`) dummy handler for default/probed no-op vectors |
| `0xFFFB1..0xFFFB2` | `F000:FFB1..FFB2` | 2 B | `rom_hlt_park`: suspended-call `HLT` park (`F4 F4`) |
| `0xFFFB3..0xFFFEF` | `F000:FFB3..FFEF` | 61 B | Reserved / zero padding |
| `0xFFFF0..0xFFFFF` | `F000:FFF0..FFFF` | 16 B | **Preserved IBM BIOS tail**: `FFFF:0000` (`0xFFFF0`) reset vector (`JMP FAR` / reboot trap), `F000:FFF5..FFFC` static 8-byte ASCII BIOS release date (`MM/DD/YY`), `F000:FFFE` model ID (`0xFC` = PC/AT), `F000:FFFF` checksum |

Outside `0xF0000..0xFFFFF`, the following low-memory invariants must also be preserved:

- **IVT (`0x00000..0x003FF`)**: Unserviced user vectors (`0x60..0x66`, `0x78..0x7F`, etc.) must stay `0000:0000` (NULL) so TSRs can scan for free vectors and extenders find a duplicate dummy entry. Data-pointer vectors (`INT 1Fh` upper 8x8 font, `INT 43h` active graphics font) remain data pointers, not handlers. Default/no-op vectors that DOS programs probe for `0xCF` (`IRET`) must point to `rom_iret` (`0xFFFB0`), not a trap slot.
- **BDA (`0x00400..0x004FF`)**: Remains writable RAM at canonical IBM offsets (`Bda` in `kernel/src/kernel/dos/bios.rs`), zeroed and seeded at boot.
- **Legacy `0x00500` stub array**: Removed; writable DOS low-memory data structures (fonts, video static info, PSP/DTA) stay writable RAM where required.

## Motivation and measured baseline

A clean Borland C IDE Make of WOLFSRC compiled 36,633 lines, regenerated 31 object files, and linked successfully. Measurements on the same development host were:

| Configuration | Elapsed time |
|---|---:|
| RetroOS metal backend under QEMU/KVM, SMB-backed C:, profiled | 26.22 s |
| RetroOS metal backend under QEMU/KVM, SMB-backed C:, unprofiled | 24.80 s |
| DOSEMU2 under KVM, direct host files, idle throttling disabled | 12.05 s |

The storage backends differ, so the comparison is not a pure measure of CPU or interrupt overhead. Profiling overhead is small relative to the gap. The validated 26.22 s RetroOS capture recorded:

| Disjoint wall-time category | Time | Share |
|---|---:|---:|
| Guest execution | 1.76 s | 6.7% |
| Architecture entry/exit | 5.86 s | 22.3% |
| Kernel event dispatch (including instrumentation) | 13.73 s | 52.4% |
| Scheduler and loop control | 2.86 s | 10.9% |
| Other kernel work | 2.01 s | 7.7% |

Guest execution includes all application, IDE, assembler and linker instructions, so actual compiler computation is only a subset. There were 1.89 million architecture entries. The largest recurring interrupt classes were:

| Event | Count | Dispatch time |
|---|---:|---:|
| INT 16h, AH=B0h | 250,286 | 1.58 s |
| INT 16h, AH=01h/02h/11h/12h | 500,570 | 2.65 s |
| INT 28h (DOS idle) | 250,279 | 1.28 s |
| Internal DPMI continuation returns | 637,412 | 1.63 s |

The counts are kernel-observed events, not necessarily unique application requests. The time in each row excludes architecture entry/exit. Separately, SMB receive consumed 4.31 s and directory scans 2.97 s; those nested measurements overlap other categories and must not be added to the wall-time ledger.

Disassembly of the installed BC executable established that AH=B0h is a private Borland keyboard hook, not a BIOS function. It sets a one-shot flag and returns; the following conventional AH=01h/02h query is translated to AH=11h/12h when enhanced keyboard support is detected. The hook chains to the previous vector. A runtime must honor the hook rather than assume a keyboard request will reach the BIOS.

Baseline artifacts, when available locally, are under `build/wolf-compile-profile/` and `build/wolf-dosemu/`. They are generated build artifacts, not required inputs to this architecture.

## Architectural boundary

| Responsibility | Guest runtime | Portable kernel | Ring 0 / arch |
|---|---|---|---|
| Compatibility API semantics | Owns local operations and marshaling | Owns necessary privileged or shared operations | None |
| Guest-local interrupt handlers | Execute as guest code | Deliver protected-mode interrupts and inject virtual IRQs | Generic trap entry/exit |
| Files and process resources | API adaptation and local bookkeeping | Authoritative ownership and I/O | CPU/memory mechanism |
| Descriptors and address spaces | Request operations | Validate and manage state | Install hardware state |
| Virtual devices | Local, guest-owned computation | Input, presentation, device state and arbitration | Generic hardware mechanism |

On metal, the portable kernel runs at ring 1; in hosted/KVM it executes in the host process. Guest ring-0 code already exists in both cases. The hosted backend intentionally exits through an I/O handoff; metal can perform ordinary in-VM privilege transitions. Neither backend should acquire compatibility-specific ring-0 handlers to achieve this design.

A protected-mode software interrupt still enters the architecture path. In particular, BIOS vectors overlap CPU exception numbers, and real DPMI clients execute `INT` instructions directly. We cannot simply redirect arbitrary exception IDT entries to ring-3 code or assume that guest hooks are harmless. The opportunity is to eliminate *additional* guest/kernel round trips after the initial delivery, and to let applications that already call a runtime entry point complete locally.

## DOS personality

### F000 synthetic BIOS ROM

Replace the current low-memory executable stub array at physical `0x500` with a RetroOS-owned ROM image in `0xF0000..0xFFFFF`. The current implementation installs an IVT pointing at `0050:vector*2`, with a second logical alias `0000:0500+slot*2` for internal control operations. The new ROM must contain all guest-visible BIOS, DOS and DPMI entry stubs, plus later guest-executable handlers. No executable stub array or legacy stub alias remains at `0x500`. The BDA and DOS data structures remain writable where required; relocating the array does not imply making those data structures ROM.

The ROM is generated as part of the build, shared where possible, and mapped read-only and executable in guest address spaces. Keep existing guest-visible font compatibility, including `F000:FA6E`, and ensure no generated code overlaps that region. Do not execute platform firmware or rely on whatever bytes firmware left behind.

### Shared `0xCC` (`INT3`) trap table and ROM code views

Place a single 320-byte table of 1-byte `0xCC` (`INT3`) instructions at `0xFFE70..0xFFFAF`, directly between the preserved 8x8 font (`0xFFA6E..0xFFE6D`) and the preserved BIOS tail (`0xFFFF0..0xFFFFF`):

- `0xFFE70..0xFFF6F` (256 B): default interrupt vector slots `0..255`
- `0xFFF70..0xFFFAF` (64 B): control, PMDOS, and callback slots `256..319`
- `0xFFFB0` (1 B): `rom_iret` (`0xCF`), `0xFFFB1..0xFFFB2` (2 B): `rom_hlt_park` (`F4 F4`)

Because `0xCC` is 1 byte with identical encoding in every mode, **VM86 (`CS = 0xF000`), PM16 (`ROM_CS16`, base `0xF0000`, `D=0`), and PM32 (`ROM_CS32`, base `0xF0000`, `D=1`) all share this exact 320-byte table** with one uniform decode:

```text
id = saved_ip - 0xFE70 - 1    // valid for saved_ip in 0xFE71..=0xFFB0
```

This avoids `CS`-shifting alias arithmetic, eliminates the old `STUB_SEG`/`CTRL_STUB_SEG` and `VECTOR_STUB_SEL`/`SPECIAL_STUB_SEL` split, and leaves `INT 31h` dedicated solely to the DPMI API.

Per the x86 specification, 1-byte `0xCC` always traps directly to ring-0 IDT vector 3 in VM86 (bypassing the VME IRB), PM16, and PM32, landing as `KE::SoftInt(3)` with no `#GP` instruction decoding. Debugger compatibility is preserved: the DOS dispatcher checks whether `CS` is a ROM view (`0xF000`, `ROM_CS16`, `ROM_CS32`) and `saved_ip` is in `0xFE71..=0xFFB0`; any `0xCC` outside the read-only ROM trap table routes to guest `IVT[3]` or DPMI exception 3 as a normal breakpoint. A descriptor or ROM address is not a capability; the kernel validates every privileged request and internal continuation against the actual process and pending state.

### VM86 fast paths

Implement small, real 16-bit BIOS and DOS handlers in `0xF0000..0xFFA6D` (`CS = 0xF000`) that run at their normal IVT targets, return with the correct interrupt-frame semantics, and tail-jump to their `0xFFE70` `0xCC` trap slot only when their operation cannot be completed locally. With VME enabled (`CR4.VME = 1`), clear the TSS Interrupt Redirection Bitmap (IRB) bits for guest-local vectors so `INT n` in VM86 vectors directly through the IVT and returns via `IRET` with **zero ring-0 traps** (386/486 without VME and TCG's `reflect_vm86_inline` execute the exact same ROM code). Begin with frequently polled functions rather than trying to reproduce a complete BIOS immediately.

| Service | Guest-local operation | Kernel fallback or constraint |
|---|---|---|
| INT 16h AH=01h/11h | Keyboard peek and ZF, including conventional/extended behavior | Preserve hook chaining and BIOS buffer semantics |
| INT 16h AH=02h/12h | Read standard/extended shift flags | Match reference BIOS semantics; verify enhanced flags |
| INT 16h AH=00h/10h, AH=05h | Consume/insert buffered keystroke | Blocking read when empty; preserve insertion/full-buffer behavior |
| INT 28h | Default idle `IRET` | Never bypass installed hooks or change scheduling policy implicitly |
| INT 11h, INT 12h | Read equipment and conventional memory fields from BDA | None when default handler and seeded data are valid |
| INT 10h AH=03h/0Fh | Read BDA cursor/mode data | Other video operations remain in kernel |
| INT 33h AX=0003h | Return mouse position/buttons from guest-visible state | Preserve mouse driver ranges, scaling and hooks |
| INT 21h AH=0Bh, AH=06h/DL=FFh, AH=44h status | Nonblocking DOS console status/read | Only for eligible standard console handles; redirected files, pipes and devices use kernel |
| INT 21h AH=19h/1Ah/2Fh | Current drive and DTA | Requires explicit ownership of per-process state |
| INT 21h AH=30h/34h/35h/51h/62h | Version, InDOS pointer, IVT lookup, PSP | Match ABI and process state; vector hooks remain effective |

INT 21h/AH=25h vector installation is local only where the IVT itself is authoritative and no kernel bookkeeping is required; otherwise retain the current service. DOS time queries can use published time state later if justified by workloads. Do not move timer IRQ processing into firmware: existing ring-0 timer delivery and kernel virtual timing already provide the cadence. Keep IRQ injection, keyboard input delivery and INT 15h/AH=4Fh interception working; the latter is a genuine key-event hook, unlike INT 16h polling.

### DPMI runtime and hooked interrupts

Initial protected-mode `INT` delivery remains in the portable kernel. Guest-installed handlers may run arbitrary code, modify registers, call other interrupts, change vectors, or return without chaining. Never substitute a BIOS query for an installed handler.

Provide real guest-executable default PM entries that implement the same local BIOS operations where possible. For an existing saved default-vector entry reached by a guest hook, the runtime can complete locally only if doing so preserves the current real-mode interrupt hook semantics. Otherwise it must reflect through the current IVT using the existing continuation machinery.

```text
PM application --INT 16h--> arch --> portable kernel
                                      |
                                      v
                               PM guest hook
                                      |
                          chains to saved default
                                      |
                                      v
                               PM ROM routine
                              /              \
                      local service      kernel reflection
                      guest IRET         to current RM hook
```

The default handler selection must account for dynamic IVT edits, including direct guest writes, not merely calls to a set-vector API. In PM ROM routines, a single 32-bit `cmp` against the live real-mode IVT entry through `LOW_MEM_SEL` verifies whether `IVT[n]` still points at the RetroOS ROM default; if modified, the routine falls through to slot `n` of the `0xFFE70` `0xCC` table for kernel reflection. Because BDA keyboard `kb_head` (consumer) and `kb_tail` (`IRQ1` producer) form a single-producer/single-consumer ring on a single-core guest, PM ROM `INT 16h` peek/pop/flags routines avoid `CLI`/`STI` (which `#GP` at `IOPL=1`); rare `AH=05h` falls back to the kernel. Support both 16-bit (`ROM_CS16`) and 32-bit (`ROM_CS32`) frame widths, flag preservation, nested hooks and stack behavior; a 16-bit `IRET` is not interchangeable with a 32-bit `IRETD`.

Where an existing implementation enters VM86 solely to execute a known RetroOS `0xCC` fallback and then a continuation trap, consider completing the default service and restoring the continuation directly in the portable kernel. Do so only after checking actual vector targets and entry semantics; it is not permissible to skip arbitrary guest code. This is an independent optimization, including for services not yet moved into the ROM.

Move DPMI client-local policy gradually: vector bookkeeping when ownership allows it, register-block manipulation, nonprivileged preparation and ordinary return handling. Descriptor installation, memory allocation/mapping, real/protected-mode switching, exceptions, virtual interrupt delivery and validation of host continuations remain kernel services. Ring-3 PM code cannot return to VM86 on its own. Preserve all DPMI raw-switch and callback contracts; do not turn an internal trampoline into a callable privilege boundary without checking the pending operation.

### Planar VGA and Mode X

Planar accesses and draw loops are a separate workload with the same boundary-crossing problem. The existing kernel instruction-by-instruction emulator is expensive. Do not simply relocate that interpreter or add VGA-specific ring-0 code.

Explore guest-resident, native helpers in ROM for bounded, well-defined planar operations. The portable kernel takes the initial device-access event, recognizes an operation it can represent, and invokes a helper that performs the equivalent native work against guest-local plane buffers and state. Start with explicit operations or proven loop shapes, not speculative general instruction translation. Unrecognized instructions, ambiguous memory effects and operations requiring device ownership retain the existing emulator path.

VM86 and PM need native helpers in their own execution mode; PM ring 3 cannot switch itself back to VM86. Account for the complete cost of the initial trap, executing the helper, any necessary return trap, and presentation. Keep workloads interruptible and preserve architectural registers, flags, ordering, VGA latch semantics and observable register changes. This is a later experiment, not a requirement for the initial BIOS migration.

## OS/2 personality

### Current implementation and target

Today, OS/2 compatibility DLLs are ordinary LX modules, but most exports are immediately `INT 82h`. The kernel identifies a service by the registered selector and post-INT IP, reads arguments from the caller's stack and completes the ABI return. See `lib/os2/doscalls/doscalls.asm` and `kernel/src/kernel/os2/mod.rs`.

Unlike DOS, OS/2 already has an API-level DLL indirection. We can replace stub-only DLL implementations with guest-native code without changing applications. Follow the Wine architecture: public API behavior in normal LX modules, private kernel-service entry points in a small backend module. Keep the existing `INT 82h` mechanism for private services. No new ring-0 personality or native OS/2 call gate is necessary.

```text
application -> DOSCALLS / KBDCALLS / VIOCALLS / PMWIN / PMGPI / ...
                    |                           |
              local return               private backend DLL
                                                |
                                              INT 82h
                                                |
                                          portable kernel
```

Proposed internal backend name: `RETROOS.DLL` in the OS/2 system DLL directory (an LX module distinct from the Windows PE DLL). The name is a build/layout choice, not part of the public OS/2 ABI. Public DLL names, exported names, ordinals and argument conventions must remain unchanged. Support existing 16-bit far-call exports and 32-bit calls; preserve loader fixups, dynamic loading and callback behavior.

### Migration candidates

| Area | Guest-local responsibilities | Kernel responsibilities |
|---|---|---|
| DOSCALLS | Process information queries, local environment/path formatting, simple system facts, API argument adaptation | Filesystem, handles, process/thread lifecycle, synchronization, memory maps |
| KBDCALLS / MOUCALLS | Nonblocking status and simple state queries when published state permits | Input routing, queue ownership, blocking reads, device configuration |
| VIOCALLS | Local text-cell operations, cursor/state queries and buffering | Shared display ownership, presentation, blocking and cross-process effects |
| NLS / UCONV / MSG | Pure character conversion, locale data lookup, message formatting | Locale authority and access to external resources where needed |
| PMWIN / PMGPI / PMWP | Pure geometry and drawing computations, local object bookkeeping, message adaptation | Cross-process windows, input delivery, timers, authoritative objects, shared surfaces |

Prioritize using real profiles of OS/2 workloads. The BC profile motivates the architectural change, but it does not establish which OS/2 exports are hot. Do not mechanically move every API out of the kernel: shared operations and calls that already do substantial I/O may see little benefit from a DLL wrapper.

### Private service ABI and loader

Use an explicit internal service contract with documented argument layouts, return conventions, and versioning. During migration, retain unmigrated public `INT 82h` exports as compatibility gates. Once a public export gains an implementation, it must execute guest code; register only explicitly declared private or still-unmigrated trap entries. Gate registration must not assume every public export begins with a trap, and the loader must resolve ordinary LX functions correctly at both startup and dynamic load.

Reuse the existing two-byte trap and runtime gate resolution initially, with a small set of backend services rather than a one-to-one clone of the public API. A private entry's saved instruction address identifies a service, not permission to use it. The kernel remains responsible for checking arguments, handles, access and ownership. Preserve the correct near/far return, stack cleanup and exception/callback state for each ABI. Build with the existing NASM/Watcom LX toolchain; choose a compatible higher-level implementation language for complex DLL logic rather than requiring handwritten assembly for every public API.

## Shared state and ownership

The fundamental migration problem is not code placement but state placement. A local routine cannot read an authoritative Rust object directly. For every moved service, choose one owner for each relevant field:

- Guest-owned compatibility state (for example DTA or local GUI bookkeeping): the runtime and any retained kernel implementation read/write the same guest representation.
- Kernel-owned resources (for example file handles, shared input and process ownership): use kernel services or validated read-only published snapshots. Guests cannot grant themselves access by editing a mirror.
- Shared producer/consumer state (for example input or presentation): define the ordering, synchronization, lifetime and fallback behavior explicitly. Never treat a writable guest field as trusted kernel state.

Use fixed layouts for guest-visible structures, versioned where internal, and established public layouts where applications already access them (BDA, PSP, OS/2 information blocks). Derive assembly offsets and Rust definitions from a shared contract where practical. Keep per-process mutable state separate from shared ROM/DLL code. Handle fork/exec, process teardown, hook replacement and concurrent threads explicitly.

The architecture layer supplies generic mapping, interrupt and execution mechanisms. A guest helper is ordinary guest code, not a trusted extension of ring 0. Even a read-only runtime can be invoked with arbitrary registers or entry points, so privileged operations must be validated at the kernel boundary.

## Implementation sequence and validation

1. **Move the DOS trap ABI into ROM without changing behavior.** Generate the ROM and `0xFFE70` shared `0xCC` trap table, migrate IVT and all PM/control/callback entry points, remove the old executable array at `0x500`, and verify ROM protection, guest `INT 3` breakpoint routing, fonts, and both DPMI frame widths. Keep existing blocking `HLT` behavior (`0xFFFB1`).
2. **Add guest-local VM86 handlers.** Start with keyboard status/flags, INT 28h and simple equipment/memory queries; then use real profiles to select DOS console/mouse functions. Retain kernel fallbacks and test redirected I/O and installed hooks.
3. **Reduce DPMI default-handler round trips.** Measure BC again after introducing native PM defaults and direct dispatch where the actual current handler is a kernel stub. Confirm Borland's B0h hook continues to execute and its translated enhanced queries return correct flags. Optimize remaining continuation costs only after measurement.
4. **Introduce OS/2 private backend and real DLL exports.** First migrate a pure or local API end-to-end, including both loader paths and ABI tests. Then migrate hot KBD/VIO/DOS queries and other measured operations in small groups.
5. **Experiment with native VGA helpers.** Compare against current emulation for representative planar and Mode X workloads; keep only improvements that preserve output and architectural semantics.

For every stage, run existing DOS/DPMI and OS/2 compatibility tests across metal, hosted/KVM and interpreter where supported. Include tests for interrupt hook chaining (including direct IVT writes), keyboard empty/nonempty and Ctrl-Break, flags and register preservation, nested DPMI callbacks, 16-/32-bit stacks, raw mode switching, blocking fallbacks, ROM write protection and process isolation. For OS/2, verify ordinals, near/far ABI returns, startup/dynamic loading, thread and process information, NLS and GUI callbacks.

Measure full BC Make with only `GAMEPAL.OBJ` and `SIGNON.OBJ` present beforehand, delete generated object files afterward, and verify successful compilation/linking. Use a fresh guest or guest-visible cleanup so stale directory caches cannot turn the next Make into an up-to-date check. Report unprofiled wall time as well as a validated profile, architecture entries, event counts and dispatch time. Compare the same storage backend where possible; separately quantify SMB/directory costs rather than attributing all of the DOSEMU difference to DPMI.

Success is fewer boundary crossings and lower wall time with unchanged behavior. Matching DOSEMU2's roughly 12 s build is a useful reference, not a promised result from the ROM alone. In particular, the original protected-mode `INT 16h` calls into Borland's own hook still cross the architecture boundary, and SMB overhead remains independent of guest-native BIOS services.

## Related source

- [RetroOS design principles](DESIGN.md)
- [DOS low-memory layout and stubs](kernel/src/kernel/dos/dos/lowmem.rs)
- [Substitute BIOS installation](kernel/src/kernel/dos/bios.rs) and [keyboard handler](kernel/src/kernel/dos/bios/keyboard.rs)
- [DPMI mode transitions](kernel/src/kernel/dos/mode_transitions.rs) and [descriptor setup](kernel/src/kernel/dos/dpmi/descriptors.rs)
- [OS/2 personality](kernel/src/kernel/os2/mod.rs) and [DOSCALLS gate exports](lib/os2/doscalls/doscalls.asm)
- [Wine NTDLL adaptation](lib/wine/build_ntdll.py), [userspace backend](lib/wine/backend.rs), and [private Windows gates](kernel/src/kernel/windows/mod.rs)
