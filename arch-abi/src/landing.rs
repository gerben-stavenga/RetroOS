//! Fixed user-visible pages that arch maps into every user address space.
//!
//! The IDT is global and static. Per-process behaviour lives only in user
//! pages, which switch with CR3 anyway:
//!
//! | Address        | Scope              | User access | Contents                               |
//! |----------------|--------------------|-------------|----------------------------------------|
//! | [`LANDING_VA`] | one global frame x2| read/exec   | INT slots, stubs, time data            |
//! | [`TABLE_VA`]   | per address space  | read/write  | handler table, virtual-IF word         |
//! | [`SCRATCH_VA`] | per address space  | read only   | reflected trap state, written by arch  |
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
//!   [`REFLECT_VA`]: `pushfd; push cs:[S_CS]; push cs:[S_EIP]; jmp cs:[S_SLOT]`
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
/// Per-process handler table, user read/write.
pub const TABLE_VA: u64 = 0xBFFF_B000;
/// Per-process reflection scratch page, user read-only, written by arch.
pub const SCRATCH_VA: u64 = 0xBFFF_A000;

/// The fixed pages, lowest first: `[SCRATCH_VA, LANDING_VA + LANDING_BYTES)`.
pub const FIXED_FIRST: u64 = SCRATCH_VA;
pub const FIXED_END: u64 = LANDING_VA + LANDING_BYTES as u64;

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

/// Virtual interrupt state of the running guest, in the table page: an
/// EFLAGS-shaped word of which only VIF (bit 19) and VIP (bit 20) mean
/// anything. While a guest runs without hardware-held VIF (everything but
/// VM86 under VME), this word is its virtual IF: arch stores the saved
/// registers' VIF/VIP here on every resume and loads them back on every trap,
/// so ring-3 code (the arch `#GP` handler) may change virtual IF in place.
pub const VCPU_VA: u64 = TABLE_VA + 0xF00;
/// The bits of [`VCPU_VA`] arch carries.
pub const VCPU_BITS: u32 = (1 << 19) | (1 << 20);

/// Whether `INT v` from 32-bit protected-mode code is a ring-3 soft interrupt
/// (slot v) rather than a kernel gate. `0x80` stays a kernel gate until a
/// user-space Linux library exists. Vectors 9, 0Fh, 11h and 12h are BIOS
/// interrupts to DOS; their CPU exceptions cannot occur (no coprocessor
/// segment overrun, CR0.AM and CR4.MCE are never set).
pub const fn user_gate(v: u8) -> bool {
    (v >= crate::vm::USER_INT_VEC_START && v < crate::vm::USER_INT_VEC_END && v != 0x80)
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
const _: () = assert!(BRIDGE + INT_ENTRIES * BRIDGE_BYTES <= STUBS + 0x800);

// ---------------------------------------------------------------------------
// Scratch page: what ring 0 records for [`REFLECT_VA`] (32-bit little endian)
// ---------------------------------------------------------------------------

/// Interrupted EIP (the return address of the frame).
pub const S_EIP: u64 = SCRATCH_VA;
/// Interrupted CS (zero-extended selector).
pub const S_CS: u64 = SCRATCH_VA + 4;
/// Slot to continue at: [`slot_va`] of the vector.
pub const S_SLOT: u64 = SCRATCH_VA + 8;
/// Bytes of the reflection record.
pub const S_REFLECT_BYTES: usize = 12;

/// The reflection record for `INT v` interrupted at `cs:eip`.
pub const fn reflect_record(v: u8, cs: u16, eip: u32) -> [u8; S_REFLECT_BYTES] {
    let mut r = [0u8; S_REFLECT_BYTES];
    let e = eip.to_le_bytes();
    let c = (cs as u32).to_le_bytes();
    let s = (slot_va(v) as u32).to_le_bytes();
    let mut i = 0;
    while i < 4 {
        r[i] = e[i];
        r[4 + i] = c[i];
        r[8 + i] = s[i];
        i += 1;
    }
    r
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
    let at = STUBS + 0x40;
    put(&mut page, at, &[0x9C]);
    let at = cs_abs(&mut page, at + 1, 6, S_CS);
    let at = cs_abs(&mut page, at, 6, S_EIP);
    cs_abs(&mut page, at, 4, S_SLOT);
    let mut v = 0;
    while v < INT_ENTRIES {
        let b = BRIDGE + v * BRIDGE_BYTES;
        put(&mut page, b, &[0xEA]);
        put(&mut page, b + 1, &le32((v * 8) as u32));
        put(&mut page, b + 5, &crate::vm::USER_INT_SEL.to_le_bytes());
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
    else if user_gate(i as u8) { bridge_va(i as u8) }
    else { DEFAULT_RETURN_VA }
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
const _: () = assert!(TABLE_ENTRIES * ENTRY_BYTES <= (VCPU_VA - TABLE_VA) as usize);
const _: () = assert!(TABLE_VA + PAGE as u64 <= LANDING_VA && SCRATCH_VA + PAGE as u64 <= TABLE_VA);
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
        assert_eq!(img[r], 0x9C);
        assert_eq!((&img[r + 1..r + 4], u64::from(rd32(&img, r + 4))), (&[0x2E, 0xFF, 0x35][..], S_CS));
        assert_eq!((&img[r + 8..r + 11], u64::from(rd32(&img, r + 11))), (&[0x2E, 0xFF, 0x35][..], S_EIP));
        assert_eq!((&img[r + 15..r + 18], u64::from(rd32(&img, r + 18))), (&[0x2E, 0xFF, 0x25][..], S_SLOT));
        for v in 0..=255u8 {
            let b = at(bridge_va(v));
            assert_eq!(img[b], 0xEA);
            assert_eq!(rd32(&img, b + 1), u32::from(v) * 8);
            assert_eq!(u16::from_le_bytes([img[b + 5], img[b + 6]]), crate::vm::USER_INT_SEL);
        }
        assert!(img[at(TIME_VA)..].iter().all(|&b| b == 0));
    }

    #[test]
    fn reflect_record_feeds_the_stub() {
        let r = reflect_record(0x21, 0x87, 0x7026);
        assert_eq!((rd32(&r, 0), rd32(&r, 4), u64::from(rd32(&r, 8))), (0x7026, 0x87, slot_va(0x21)));
        assert_eq!((S_EIP - SCRATCH_VA, S_CS - SCRATCH_VA, S_SLOT - SCRATCH_VA), (0, 4, 8));
    }

    #[test]
    fn default_table_points_at_default_handlers() {
        let t = default_table();
        for i in 0..TABLE_ENTRIES {
            let want = default_entry(i);
            assert_eq!(want == DEFAULT_RETURN_VA, i < INT_ENTRIES && !user_gate(i as u8));
            assert_eq!(u64::from(rd32(&t, i * ENTRY_BYTES)), want);
        }
    }
}
