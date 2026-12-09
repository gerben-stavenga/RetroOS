//! Fixed user-visible pages that arch maps into every user address space.
//!
//! The IDT is global and static. Per-process behaviour lives only in user
//! pages, which switch with CR3 anyway:
//!
//! | Address        | Scope              | User access | Contents                               |
//! |----------------|--------------------|-------------|----------------------------------------|
//! | [`VCPU_VA`]    | kernel static      | read/write  | virtual-IF word (VIF/VIP)              |
//! | [`LANDING_VA`] | one global frame x2| read/exec   | INT slots, stubs, time data            |
//! | [`TABLE_VA`]   | per address space  | read/write  | handler table, exception stack pointer |
//! | [`SCRATCH_VA`] | kernel static      | read only   | reflected trap state, written by arch  |
//! | [`ARCH_STACK_VA`] | per address space | read/write | arch `#GP` handler stack + far pointer |
//! | [`IPC_VA`]        | per address space | read/write | 4 KiB kernel↔user IPC page (aliased)   |
//!
//! Soft interrupts are a 32-bit (and 16-bit) protected-mode feature. 64-bit
//! application code does not get them: there `INT n` stays a kernel matter.
//!
//! `INT v` from 32-bit code reaches slot v, `jmp dword cs:[table + v*4]`, so it
//! continues at the handler the process installed, or at the default no-op
//! return, with only the frame a 32-bit gate pushes (EIP, CS, EFLAGS) on the
//! application stack. The `cs:` override matters: DS still belongs to the
//! interrupted code, while CS is always the flat user code segment.
//!
//! How `INT v` reaches the slot depends on the CPU mode, invisibly:
//! * legacy mode (IDT32): the ring-3 gate targets the slot directly;
//! * long mode (IDT64, the application runs in compatibility mode): a gate
//!   cannot target 32-bit code, so it traps to ring 0, which records the
//!   interrupted CS:EIP and the slot in the scratch page and resumes at
//!   [`REFLECT_VA`]: `push cs:[S_FLAGS]; push cs:[S_CS]; push cs:[S_EIP]; jmp cs:[S_SLOT]`
//!   builds the same frame and continues at the same slot. Only the delivery
//!   costs a ring-0 trip; the handler's `iretd` returns directly.
//!
//! Exceptions and INTs are orthogonal: the table holds 256 INT entries, then
//! 32 exception entries. The vector a CPU exception shares with an INT never
//! selects the INT entry.

/// First byte of the reserved kernel-provided range at the top of user space
/// (`elf::USER_STACK_TOP`); every fixed page below lies inside it.
pub const RESERVED_BASE: u64 = 0xBFFF_0000;
/// End of user space (the 3 GiB split).
pub const RESERVED_END: u64 = 0xC000_0000;

/// Two global read-only pages: INT slots (page 0) and stubs + time (page 1).
pub const LANDING_VA: u64 = 0xBFFF_C000;
pub const LANDING_PAGES: usize = 2;
pub const LANDING_BYTES: usize = LANDING_PAGES * PAGE;
/// Arch virtual-IF page (`VIF`/`VIP`), backed by a kernel static frame so
/// ring 0 reads and writes it directly without touching user page tables.
pub const VCPU_VA: u64 = LANDING_VA + LANDING_BYTES as u64;
/// Per-process handler table, user read/write.
pub const TABLE_VA: u64 = 0xBFFF_B000;
/// Reflection scratch page, user read-only: backed by a kernel static frame
/// that ring 0 writes directly through its kernel address.
pub const SCRATCH_VA: u64 = 0xBFFF_A000;

/// Per-process stack of the arch `#GP` handler: a private zeroed page, user
/// read/write. Its first 6 bytes are the [`RESUME_VA`] far pointer used by
/// `user_traps.asm` to resume strict-mode `CLI`/`STI` in ring 3.
pub const ARCH_STACK_VA: u64 = 0xBFFF_9000;
/// Initial ESP of the arch `#GP` handler.
pub const ARCH_STACK_TOP: u64 = ARCH_STACK_VA + PAGE as u64;
/// The 6-byte `m16:32` far pointer the arch `#GP` handler resumes the client
/// through (pure ring 3; ring 0 never reads it).
pub const RESUME_VA: u64 = ARCH_STACK_VA;

/// Per-address-space 4 KiB IPC page (user read/write), aliased into the
/// active core's kernel window so Ring 1 reads/writes it as ordinary kernel
/// memory without touching user addresses.
pub const IPC_VA: u64 = 0xBFFF_8000;

/// The fixed pages, lowest first: `[IPC_VA, VCPU_VA + PAGE)`.
pub const FIXED_FIRST: u64 = IPC_VA;
pub const FIXED_END: u64 = VCPU_VA + PAGE as u64;

const PAGE: usize = 4096;

/// Kernel requests outside the arch contract panic (trust model): no kernel
/// mapping operation may name the arch-owned fixed pages. Both backends check
/// every mapping request with this. A range running past user space is
/// already rejected whole (`MappingError::InvalidAddress`, nothing changed),
/// so only otherwise-valid requests reach the assertion.
pub fn assert_not_fixed(page: crate::UserPage, count: usize) {
    let start = page.address();
    let end = start.saturating_add((count as u64).saturating_mul(PAGE as u64));
    if end > RESERVED_END {
        return;
    }
    assert!(end <= FIXED_FIRST || start >= FIXED_END,
        "kernel mapping operation on arch fixed pages ({start:#x}, {count} pages)");
}

// ---------------------------------------------------------------------------
// Table layout (32-bit handler offsets)
// ---------------------------------------------------------------------------

pub const INT_ENTRIES: usize = 256;
pub const EXCEPTION_ENTRIES: usize = 32;
/// Bytes per table entry: a 32-bit handler offset in the flat user code segment.
pub const ENTRY_BYTES: usize = 4;
pub const TABLE_ENTRIES: usize = INT_ENTRIES + EXCEPTION_ENTRIES;

pub const fn int_entry(v: u8) -> usize { v as usize }
pub const fn exception_entry(e: u8) -> usize {
    assert!((e as usize) < EXCEPTION_ENTRIES);
    INT_ENTRIES + e as usize
}
/// User address of table entry `index`.
pub const fn entry_va(index: usize) -> u64 {
    assert!(index < TABLE_ENTRIES);
    TABLE_VA + (index * ENTRY_BYTES) as u64
}

/// The bits of [`VCPU_VA`] arch carries (VIF bit 19, VIP bit 20).
pub const VCPU_BITS: u32 = (1 << 19) | (1 << 20);
/// Stack top the arch `#GP` / exception dispatcher switches to before
/// continuing at the table entry (0: stay on the arch stack). The process sets it.
pub const EXC_STACK_VA: u64 = TABLE_VA + 0xF04;
/// When nonzero, `user_traps.asm` forwards protected-mode `CLI`/`STI` to the
/// process's exception-13 handler instead of handling them on the strict fast path
/// (used by DOS learning/stepping modes `viopl >= 2`).
pub const GP_PASSTHROUGH_VA: u64 = TABLE_VA + 0xF08;

/// Whether `INT v` from 32-bit protected-mode code is a ring-3 soft interrupt
/// (slot v) rather than a kernel gate. Vectors 9, 0Fh, 11h and 12h are BIOS
/// interrupts to DOS; their CPU exceptions cannot occur (no coprocessor
/// segment overrun, CR0.AM and CR4.MCE are never set).
pub const fn user_gate(v: u8) -> bool {
    (v >= crate::USER_INT_VEC_START && v < crate::USER_INT_VEC_END)
        || matches!(v, 0x09 | 0x0F | 0x11 | 0x12)
}

// ---------------------------------------------------------------------------
// Landing page 0: INT slots
// ---------------------------------------------------------------------------

/// `2E FF 25 disp32`: `jmp dword cs:[disp32]`.
pub const SLOT_BYTES: usize = 7;
const _: () = assert!(INT_ENTRIES * SLOT_BYTES <= PAGE);

/// IDT32 gate offset (and reflection target) for vector `v`.
pub const fn slot_va(v: u8) -> u64 { LANDING_VA + (v as usize * SLOT_BYTES) as u64 }

/// Arch ring-3 trap code (`user_traps.asm`), in landing page 0 after the
/// slots. Ring 0 resumes its handlers with the client state in
/// [`GP_RECORD_VA`], flat segments and ESP = [`ARCH_STACK_TOP`]; the client
/// stack is never touched.
pub const USER_TRAPS_VA: u64 = LANDING_VA + 0x700;
const USER_TRAPS: &[u8] = include_bytes!(env!("ARCH_USER_TRAPS"));
const _: () = assert!(INT_ENTRIES * SLOT_BYTES <= 0x700 && 0x700 + USER_TRAPS.len() <= PAGE);
/// Arch exception dispatcher: switches to [`EXC_STACK_VA`] (if nonzero) and
/// jumps to `TABLE_VA[256 + eax]`, leaving the vector in `eax` for
/// [`UNHANDLED_VA`].
pub const EXC_DISPATCH_VA: u64 = USER_TRAPS_VA;
/// Arch `#GP` handler: owns virtual IF for strict-mode protected-mode code
/// (unprefixed `CLI`/`STI` with TF clear) and passes every other `#GP` to
/// [`EXC_DISPATCH_VA`] with `eax = 13`.
pub const GP_HANDLER_VA: u64 = USER_TRAPS_VA + 0x40;

// ---------------------------------------------------------------------------
// Landing page 1: stubs and time data
// ---------------------------------------------------------------------------

const STUBS: usize = PAGE;
/// Default INT handler: `iretd`.
pub const DEFAULT_RETURN_VA: u64 = LANDING_VA + STUBS as u64;
/// `int3; ret`: the near kernel syscall stub. A trap whose IP is
/// `SYSCALL_NEAR_VA + 1` came from this `CC`.
pub const SYSCALL_NEAR_VA: u64 = LANDING_VA + (STUBS + 0x10) as u64;
/// `int3; retf`: the far (16/32-bit) kernel syscall stub.
pub const SYSCALL_FAR_VA: u64 = LANDING_VA + (STUBS + 0x18) as u64;
/// `int3; iretd`: default exception handler. Reports the unhandled event,
/// whose facts are in the scratch page, to the kernel.
pub const UNHANDLED_VA: u64 = LANDING_VA + (STUBS + 0x20) as u64;
/// Ring-0 reflection frame stub (long mode, compatibility-mode code), see the
/// module docs.
pub const REFLECT_VA: u64 = LANDING_VA + (STUBS + 0x40) as u64;
/// Transitional bridge: 256 × `jmp far USER_INT_SEL:(v * 8)` (`EA imm32
/// imm16`, 7 bytes), the target the IDT gates had before the landing page.
/// Until personalities install their own handlers, the default INT entry of
/// every ring-3 vector points here, so `LDT[USER_INT_LDT_IDX]` (DOS.DLL's
/// dispatcher, or the kernel's `int3; iretd` backfill) keeps receiving the
/// same frame.
const BRIDGE: usize = STUBS + 0x100;
const BRIDGE_BYTES: usize = 7;
pub const fn bridge_va(v: u8) -> u64 { LANDING_VA + (BRIDGE + v as usize * BRIDGE_BYTES) as u64 }
/// Start of the time data block in landing page 1.
pub const TIME_VA: u64 = LANDING_VA + (STUBS + 0x800) as u64;
/// Byte offset of [`TIME_VA`] inside the `LANDING_BYTES` image.
pub const TIME_OFFSET: usize = STUBS + 0x800;
const _: () = assert!(BRIDGE + INT_ENTRIES * BRIDGE_BYTES <= STUBS + 0x800);

/// Read-only calibrated monotonic TSC clock parameters at [`TIME_VA`].
/// `now_ns = mul_u64_u64_shr32(rdtsc().wrapping_sub(tsc_epoch), tsc_ns_mult)`.
/// `tsc_ns_mult == 0` means no stable user TSC clock is available.
#[repr(C, align(8))]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct TimeData {
    pub tsc_epoch: u64,
    pub tsc_ns_mult: u64,
}

// ---------------------------------------------------------------------------
// Scratch page: what ring 0 records for [`REFLECT_VA`] (32-bit little endian)
// ---------------------------------------------------------------------------

/// Interrupted EIP (the return address of the frame).
pub const S_EIP: u64 = SCRATCH_VA;
/// Interrupted CS (zero-extended selector).
pub const S_CS: u64 = SCRATCH_VA + 4;
/// Slot to continue at: [`slot_va`] of the vector.
pub const S_SLOT: u64 = SCRATCH_VA + 8;
/// EFLAGS image of the gate frame: the interrupted code's flags, TF included.
/// The handler itself runs with TF clear, as behind a hardware trap gate.
pub const S_FLAGS: u64 = SCRATCH_VA + 12;
/// Bytes of the reflection record.
pub const S_REFLECT_BYTES: usize = 16;

/// The reflection record for `INT v` interrupted at `cs:eip` with `eflags`.
pub const fn reflect_record(v: u8, cs: u16, eip: u32, eflags: u32) -> [u8; S_REFLECT_BYTES] {
    let mut r = [0u8; S_REFLECT_BYTES];
    let e = eip.to_le_bytes();
    let c = (cs as u32).to_le_bytes();
    let s = (slot_va(v) as u32).to_le_bytes();
    let f = eflags.to_le_bytes();
    let mut i = 0;
    while i < 4 {
        r[i] = e[i];
        r[4 + i] = c[i];
        r[8 + i] = s[i];
        r[12 + i] = f[i];
        i += 1;
    }
    r
}

/// The client state ring 0 records for the arch `#GP` handler, at
/// [`GP_RECORD_VA`]. Little-endian `u32` fields; selectors zero-extended.
/// `esp` is followed by `ss`, an `lss` operand.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct GpRecord {
    pub eip: u32,
    pub cs: u32,
    pub eflags: u32,
    pub esp: u32,
    pub ss: u32,
    pub ds: u32,
    pub es: u32,
    pub fs: u32,
    pub gs: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub esi: u32,
    pub edi: u32,
    pub ebp: u32,
    /// The exception error code (or DR6 for `#DB`).
    pub err: u32,
    /// Faulting linear address for `#PF` (`CR2`).
    pub cr2: u32,
}

/// Where ring 0 writes the [`GpRecord`] (after the `INT` reflection record).
pub const GP_RECORD_VA: u64 = SCRATCH_VA + 0x20;
pub const GP_RECORD_BYTES: usize = core::mem::size_of::<GpRecord>();
/// Where ring 0 writes a full 64-bit [`crate::Regs`] snapshot on a `Mode64` exception.
pub const FAULT64_RECORD_VA: u64 = SCRATCH_VA + 0x100;

impl GpRecord {
    /// The record as bytes, for ring 0's scratch-page write.
    pub const fn to_bytes(&self) -> [u8; GP_RECORD_BYTES] {
        let words = [self.eip, self.cs, self.eflags, self.esp, self.ss, self.ds, self.es,
            self.fs, self.gs, self.eax, self.ebx, self.ecx, self.edx, self.esi, self.edi,
            self.ebp, self.err, self.cr2];
        let mut out = [0u8; GP_RECORD_BYTES];
        let mut i = 0;
        while i < words.len() {
            let b = words[i].to_le_bytes();
            out[i * 4] = b[0];
            out[i * 4 + 1] = b[1];
            out[i * 4 + 2] = b[2];
            out[i * 4 + 3] = b[3];
            i += 1;
        }
        out
    }

    /// Decode a [`GpRecord`] read from [`GP_RECORD_VA`].
    pub const fn from_bytes(b: &[u8; GP_RECORD_BYTES]) -> Self {
        const fn w(b: &[u8; GP_RECORD_BYTES], i: usize) -> u32 {
            u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]])
        }
        Self {
            eip: w(b, 0), cs: w(b, 1), eflags: w(b, 2), esp: w(b, 3), ss: w(b, 4),
            ds: w(b, 5), es: w(b, 6), fs: w(b, 7), gs: w(b, 8),
            eax: w(b, 9), ebx: w(b, 10), ecx: w(b, 11), edx: w(b, 12),
            esi: w(b, 13), edi: w(b, 14), ebp: w(b, 15), err: w(b, 16), cr2: w(b, 17),
        }
    }
}

/// What a vector-3 trap at `ip` (the address after the `CC`) means.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StubTrap {
    Syscall,
    Unhandled,
}

/// Classify a vector-3 trap by its linear return address. Only the `CC`
/// bytes of the arch-owned, read-only stubs qualify, so no user memory is read.
pub const fn stub_trap(linear_ip: u64) -> Option<StubTrap> {
    if linear_ip == SYSCALL_NEAR_VA + 1 || linear_ip == SYSCALL_FAR_VA + 1 {
        Some(StubTrap::Syscall)
    } else if linear_ip == UNHANDLED_VA + 1 {
        Some(StubTrap::Unhandled)
    } else {
        None
    }
}

const fn put(page: &mut [u8; LANDING_BYTES], at: usize, bytes: &[u8]) {
    let mut i = 0;
    while i < bytes.len() {
        page[at + i] = bytes[i];
        i += 1;
    }
}

const fn le32(x: u32) -> [u8; 4] { x.to_le_bytes() }

/// `2E FF /reg disp32` (ModRM `mod=00 rm=101`): a `cs:`-relative absolute
/// memory operand, 7 bytes. `/4` = `jmp near`, `/6` = `push`.
const fn cs_abs(page: &mut [u8; LANDING_BYTES], at: usize, reg: u8, address: u64) -> usize {
    put(page, at, &[0x2E, 0xFF, (reg << 3) | 0x05]);
    put(page, at + 3, &le32(address as u32));
    at + 7
}

/// The two landing pages. Unused bytes are `CC`, so a stray jump traps; such
/// a trap is never a syscall because only the stub addresses qualify.
pub const fn landing_image() -> [u8; LANDING_BYTES] {
    let mut page = [0xCCu8; LANDING_BYTES];
    let mut v = 0;
    while v < INT_ENTRIES {
        cs_abs(&mut page, v * SLOT_BYTES, 4, entry_va(v));
        v += 1;
    }
    put(&mut page, STUBS, &[0xCF]);
    put(&mut page, STUBS + 0x10, &[0xCC, 0xC3]);
    put(&mut page, STUBS + 0x18, &[0xCC, 0xCB]);
    put(&mut page, STUBS + 0x20, &[0xCC, 0xCF]);
    // Reflection frame stub: the 32-bit gate frame, then the slot.
    let at = cs_abs(&mut page, STUBS + 0x40, 6, S_FLAGS);
    let at = cs_abs(&mut page, at, 6, S_CS);
    let at = cs_abs(&mut page, at, 6, S_EIP);
    cs_abs(&mut page, at, 4, S_SLOT);
    put(&mut page, (USER_TRAPS_VA - LANDING_VA) as usize, USER_TRAPS);
    let mut v = 0;
    while v < INT_ENTRIES {
        let b = BRIDGE + v * BRIDGE_BYTES;
        put(&mut page, b, &[0xEA]);
        put(&mut page, b + 1, &le32((v * 8) as u32));
        put(&mut page, b + 5, &crate::USER_INT_SEL.to_le_bytes());
        v += 1;
    }
    // Time data starts zeroed; the kernel publishes into it.
    let mut t = STUBS + 0x800;
    while t < LANDING_BYTES {
        page[t] = 0;
        t += 1;
    }
    page
}

/// Default handler for table entry `i`.
pub const fn default_entry(i: usize) -> u64 {
    if i >= INT_ENTRIES { UNHANDLED_VA }
    else { bridge_va(i as u8) }
}

/// The handler table a new address space starts with: every ring-3 INT goes
/// through the transitional bridge, the other INTs return immediately, every
/// exception reports to the kernel.
pub const fn default_table() -> [u8; PAGE] {
    let mut table = [0u8; PAGE];
    let mut i = 0;
    while i < TABLE_ENTRIES {
        let bytes = (default_entry(i) as u32).to_le_bytes();
        let mut b = 0;
        while b < ENTRY_BYTES {
            table[i * ENTRY_BYTES + b] = bytes[b];
            b += 1;
        }
        i += 1;
    }
    table
}

pub static LANDING_IMAGE: [u8; LANDING_BYTES] = landing_image();
pub static DEFAULT_TABLE: [u8; PAGE] = default_table();

const _: () = assert!(RESERVED_BASE <= FIXED_FIRST && FIXED_END <= RESERVED_END);
const _: () = assert!(TABLE_ENTRIES * ENTRY_BYTES <= (EXC_STACK_VA - TABLE_VA) as usize);
const _: () = assert!(TABLE_VA + PAGE as u64 <= LANDING_VA && SCRATCH_VA + PAGE as u64 <= TABLE_VA
    && ARCH_STACK_TOP <= SCRATCH_VA);
const _: () = assert!(GP_RECORD_VA + GP_RECORD_BYTES as u64 <= SCRATCH_VA + PAGE as u64
    && SCRATCH_VA + S_REFLECT_BYTES as u64 <= GP_RECORD_VA);
const _: () = assert!(GP_PASSTHROUGH_VA + 4 <= TABLE_VA + PAGE as u64);
// Every fixed address fits the 32-bit offsets the table and stubs hold.
const _: () = assert!(FIXED_END <= 1 << 32);

#[cfg(test)]
mod tests {
    use super::*;

    fn rd32(b: &[u8], at: usize) -> u32 { u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]) }

    #[test]
    fn slots_jump_through_their_table_entries() {
        let img = landing_image();
        for v in 0..=255u8 {
            let s = (slot_va(v) - LANDING_VA) as usize;
            assert_eq!(&img[s..s + 3], &[0x2E, 0xFF, 0x25]);
            assert_eq!(u64::from(rd32(&img, s + 3)), entry_va(int_entry(v)));
        }
    }

    #[test]
    fn stubs_are_in_place() {
        let img = landing_image();
        let at = |va: u64| (va - LANDING_VA) as usize;
        assert_eq!(img[at(DEFAULT_RETURN_VA)], 0xCF);
        assert_eq!(&img[at(SYSCALL_NEAR_VA)..at(SYSCALL_NEAR_VA) + 2], &[0xCC, 0xC3]);
        assert_eq!(&img[at(SYSCALL_FAR_VA)..at(SYSCALL_FAR_VA) + 2], &[0xCC, 0xCB]);
        assert_eq!(img[at(UNHANDLED_VA)], 0xCC);
        assert_eq!(stub_trap(SYSCALL_NEAR_VA + 1), Some(StubTrap::Syscall));
        assert_eq!(stub_trap(SYSCALL_FAR_VA + 1), Some(StubTrap::Syscall));
        assert_eq!(stub_trap(UNHANDLED_VA + 1), Some(StubTrap::Unhandled));
        assert_eq!(stub_trap(SYSCALL_NEAR_VA), None);
        assert_eq!(stub_trap(slot_va(3) + 1), None);
        let r = at(REFLECT_VA);
        assert_eq!((&img[r..r + 3], u64::from(rd32(&img, r + 3))), (&[0x2E, 0xFF, 0x35][..], S_FLAGS));
        assert_eq!((&img[r + 7..r + 10], u64::from(rd32(&img, r + 10))), (&[0x2E, 0xFF, 0x35][..], S_CS));
        assert_eq!((&img[r + 14..r + 17], u64::from(rd32(&img, r + 17))), (&[0x2E, 0xFF, 0x35][..], S_EIP));
        assert_eq!((&img[r + 21..r + 24], u64::from(rd32(&img, r + 24))), (&[0x2E, 0xFF, 0x25][..], S_SLOT));
        for v in 0..=255u8 {
            let b = at(bridge_va(v));
            assert_eq!(img[b], 0xEA);
            assert_eq!(rd32(&img, b + 1), u32::from(v) * 8);
            assert_eq!(u16::from_le_bytes([img[b + 5], img[b + 6]]), crate::USER_INT_SEL);
        }
        assert!(img[at(TIME_VA)..].iter().all(|&b| b == 0));
        // The arch #GP handler, at its assembled origin.
        let g = at(USER_TRAPS_VA);
        assert_eq!(&img[g..g + USER_TRAPS.len()], USER_TRAPS);
    }

    #[test]
    fn gp_handler_matches_the_layout() {
        // user_traps.asm spells its addresses as `equ`s; each must appear as
        // an operand in the assembled bytes.
        let has = |v: u64| USER_TRAPS.windows(4).any(|w| w == (v as u32).to_le_bytes());
        for v in [GP_RECORD_VA, VCPU_VA, EXC_STACK_VA, GP_PASSTHROUGH_VA, entry_va(exception_entry(0)), RESUME_VA,

                  GP_RECORD_VA + core::mem::offset_of!(GpRecord, esp) as u64,
                  GP_RECORD_VA + core::mem::offset_of!(GpRecord, ebp) as u64,
                  GP_RECORD_VA + core::mem::offset_of!(GpRecord, gs) as u64] {
            assert!(has(v), "user_traps.asm does not reference {v:#x}");
        }
        assert_eq!(core::mem::offset_of!(GpRecord, ss), core::mem::offset_of!(GpRecord, esp) + 4);
    }

    #[test]
    fn reflect_record_feeds_the_stub() {
        let r = reflect_record(0x21, 0x87, 0x7026, 0x1302);
        assert_eq!((rd32(&r, 0), rd32(&r, 4), u64::from(rd32(&r, 8)), rd32(&r, 12)),
            (0x7026, 0x87, slot_va(0x21), 0x1302));
        assert_eq!((S_EIP - SCRATCH_VA, S_CS - SCRATCH_VA, S_SLOT - SCRATCH_VA, S_FLAGS - SCRATCH_VA),
            (0, 4, 8, 12));
    }

    #[test]
    fn default_table_points_at_default_handlers() {
        let t = default_table();
        for i in 0..TABLE_ENTRIES {
            let want = default_entry(i);
            assert_eq!(want == UNHANDLED_VA, i >= INT_ENTRIES);
            assert_eq!(u64::from(rd32(&t, i * ENTRY_BYTES)), want);
        }
    }
}
