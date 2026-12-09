//! Pure, zero-`unsafe` x86-64 descriptor & Ring-3 exit sanitization core.
//!
//! Used directly by `arch-metal/src/descriptors.rs` and `arch-metal/src/entry.rs`,
//! and extracted via Charon + Aeneas into Lean 4 (`DescriptorsCore.lean`) to prove
//! end-to-end Ring-3 non-escalation against the Intel SDM CPU model.

#![allow(dead_code)]

pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_CS64: u16 = 0x10;
pub const KERNEL_DS: u16 = 0x18;
pub const USER_CS_VAL: u16 = 0x23;
pub const USER_DS_VAL: u16 = 0x2B;
pub const USER_CS64_VAL: u16 = 0x33;
pub const TSS32_SEL: u16 = 0x38;
pub const RING1_CS: u16 = 0x51;
pub const RING1_DS: u16 = 0x59;
pub const LDT_SEL: u16 = 0x60;
pub const TSS64_SEL: u16 = 0x80;

pub const GDT_NULL: usize = 0;
pub const GDT_KERNEL_CS: usize = 1;
pub const GDT_KERNEL_CS64: usize = 2;
pub const GDT_KERNEL_DS: usize = 3;
pub const GDT_USER_CS: usize = 4;
pub const GDT_USER_DS: usize = 5;
pub const GDT_USER_CS64: usize = 6;
pub const GDT_TSS32: usize = 7;
pub const GDT_BIOS_DATA: usize = 8;
pub const GDT_ESPFIX_SS: usize = 9;
pub const GDT_RING1_CS: usize = 10;
pub const GDT_RING1_DS: usize = 11;
pub const GDT_LDT: usize = 12;
pub const GDT_TLS_START: usize = 13;
pub const GDT_TSS64_LO: usize = 16;
pub const GDT_TSS64_HI: usize = 17;
pub const GDT_KERNEL_TLS: usize = 18;
pub const GDT_ENTRIES: usize = 19;

pub const IOPB_DATA_BYTES: usize = 124;
pub const IOPB_SIZE: usize = 125;

pub const SYSCALL_FMASK: u64 = 0x47700;

const IF_FLAG_U64: u64 = 1 << 9;
const IOPL_SHIFT_U64: u64 = 12;
const IOPL_MASK_U64: u64 = 3 << 12;
const VIF_FLAG_U64: u64 = 1 << 19;
const VIP_FLAG_U64: u64 = 1 << 20;
const VM_FLAG_U64: u64 = 1 << 17;
const SHADOW_FLAGS_U64: u64 = (1 << 32) | (1 << 33) | (1 << 34);

/// Pack an 8-byte x86 segment/system descriptor into little-endian `u64`.
pub const fn pack_gdt_entry(
    limit_low: u16,
    base_low: u16,
    base_mid: u8,
    access: u8,
    granularity: u8,
    base_high: u8,
) -> u64 {
    (limit_low as u64)
        | ((base_low as u64) << 16)
        | ((base_mid as u64) << 32)
        | ((access as u64) << 40)
        | ((granularity as u64) << 48)
        | ((base_high as u64) << 56)
}

pub const fn gdt_null() -> u64 {
    0
}

pub const fn gdt_segment32(is_code: bool, dpl: u8, base: u32) -> u64 {
    let type_bits: u8 = if is_code { 0x0A } else { 0x02 };
    let access: u8 = 0x80 | ((dpl & 3) << 5) | 0x10 | type_bits;
    let granularity: u8 = 0xCF;
    pack_gdt_entry(
        0xFFFF,
        base as u16,
        (base >> 16) as u8,
        access,
        granularity,
        (base >> 24) as u8,
    )
}

pub const fn gdt_segment64(dpl: u8) -> u64 {
    let access: u8 = 0x80 | ((dpl & 3) << 5) | 0x10 | 0x0A;
    let granularity: u8 = 0xAF;
    pack_gdt_entry(0xFFFF, 0, 0, access, granularity, 0)
}

pub const fn gdt_tss_low(base: u64, limit: u32) -> u64 {
    let access: u8 = 0x89;
    let granularity: u8 = ((limit >> 16) & 0x0F) as u8;
    pack_gdt_entry(
        limit as u16,
        base as u16,
        (base >> 16) as u8,
        access,
        granularity,
        (base >> 24) as u8,
    )
}

pub const fn gdt_espfix_ss(base: u32, limit_low: u16) -> u64 {
    let access: u8 = 0x80 | (1 << 5) | 0x10 | 0x02;
    pack_gdt_entry(
        limit_low,
        base as u16,
        (base >> 16) as u8,
        access,
        0,
        (base >> 24) as u8,
    )
}

pub const fn gdt_ldt_desc(base: u32, limit: u32) -> u64 {
    let access: u8 = 0x82;
    let granularity: u8 = ((limit >> 16) & 0x0F) as u8;
    pack_gdt_entry(
        limit as u16,
        base as u16,
        (base >> 16) as u8,
        access,
        granularity,
        (base >> 24) as u8,
    )
}

pub const fn gdt_tls_desc(base: u32, limit: u32, limit_in_pages: bool) -> u64 {
    let limit_actual = if limit_in_pages {
        limit & 0xFFFFF
    } else if limit > 0xFFFFF {
        0xFFFFF
    } else {
        limit
    };
    let g_bit: u8 = if limit_in_pages { 0x80 } else { 0 };
    let granularity: u8 = g_bit | 0x40 | (((limit_actual >> 16) as u8) & 0x0F);
    let access: u8 = 0x80 | (3 << 5) | 0x10 | 0x02;
    pack_gdt_entry(
        limit_actual as u16,
        base as u16,
        (base >> 16) as u8,
        access,
        granularity,
        (base >> 24) as u8,
    )
}

/// Build the full 19-entry runtime GDT after `setup_descriptor_tables`.
pub fn build_runtime_gdt_core(
    tss32_addr: u64,
    tss32_limit: u32,
    espfix_base: u32,
    espfix_limit_low: u16,
    tss64_addr: u64,
    tss64_limit: u32,
    kernel_tls_base: u32,
) -> [u64; GDT_ENTRIES] {
    [
        gdt_null(),                                    // 0x00: Null
        gdt_segment32(true, 0, 0),                     // 0x08: Kernel Code 32-bit (Ring 0)
        gdt_segment64(0),                              // 0x10: Kernel Code 64-bit (Ring 0, SYSCALL CS)
        gdt_segment32(false, 0, 0),                    // 0x18: Kernel Data (Ring 0, SYSCALL SS)
        gdt_segment32(true, 3, 0),                     // 0x20: User Code 32-bit (Ring 3)
        gdt_segment32(false, 3, 0),                    // 0x28: User Data (Ring 3)
        gdt_segment64(3),                              // 0x30: User Code 64-bit (Ring 3)
        gdt_tss_low(tss32_addr, tss32_limit),          // 0x38: TSS32 (DPL=0, S=0, Type=9)
        gdt_segment32(false, 3, 0x400),                // 0x40: BIOS Data Area alias (Ring 3 data)
        gdt_espfix_ss(espfix_base, espfix_limit_low),  // 0x48: Ring-1 espfix 16-bit SS
        gdt_segment32(true, 1, 0),                     // 0x50: Ring-1 Code 32-bit
        gdt_segment32(false, 1, 0),                    // 0x58: Ring-1 Data 32-bit
        gdt_null(),                                    // 0x60: LDT (filled by load_ldt_core)
        gdt_null(),                                    // 0x68: TLS slot 0
        gdt_null(),                                    // 0x70: TLS slot 1
        gdt_null(),                                    // 0x78: TLS slot 2
        gdt_tss_low(tss64_addr, tss64_limit),          // 0x80: TSS64 low (DPL=0, S=0, Type=9)
        gdt_null(),                                    // 0x88: TSS64 high
        gdt_segment32(false, 1, kernel_tls_base),      // 0x90: Ring-1 kernel TLS
    ]
}

/// Update one of the 3 per-thread TLS slots (`GDT[13..16]`).
/// Returns the written GDT index, or `-1` if `index` is out of range.
pub fn set_tls_entry_core(
    gdt: &mut [u64; GDT_ENTRIES],
    index: i32,
    base: u32,
    limit: u32,
    limit_in_pages: bool,
) -> i32 {
    let idx = if index == -1 {
        GDT_TLS_START
    } else if index >= 13 && index < 16 {
        index as usize
    } else {
        return -1;
    };
    gdt[idx] = gdt_tls_desc(base, limit, limit_in_pages);
    idx as i32
}

/// Install the LDT system descriptor into `GDT[12]`.
pub fn load_ldt_core(gdt: &mut [u64; GDT_ENTRIES], base: u32, limit: u32) {
    gdt[GDT_LDT] = gdt_ldt_desc(base, limit);
}

/// Pack a 32-bit IDT gate (8 bytes) into little-endian `u64`.
pub const fn pack_idt32_gate(offset: u32, selector: u16, type_attr: u8) -> u64 {
    ((offset & 0xFFFF) as u64)
        | ((selector as u64) << 16)
        | ((type_attr as u64) << 40)
        | ((((offset >> 16) & 0xFFFF) as u64) << 48)
}

/// Return whether vector `vec` is a Ring-3 direct trap gate in 32-bit IDT.
pub const fn is_user_trap_vec(vec: usize, user_start: usize, user_end: usize) -> bool {
    if vec >= user_start && vec < user_end && vec != 0x80 {
        true
    } else if vec == 0x09 || vec == 0x0F || vec == 0x11 || vec == 0x12 {
        true
    } else {
        false
    }
}

/// Build one 32-bit IDT entry (`0..256`).
pub fn build_idt32_entry_core(
    vec: usize,
    vector_base_32: u32,
    user_start: usize,
    user_end: usize,
    toggle_vec: usize,
    user_int_sel: u16,
) -> u64 {
    if is_user_trap_vec(vec, user_start, user_end) {
        let off = ((vec as u32) & 0xFF) << 3;
        pack_idt32_gate(off, user_int_sel, 0xEF)
    } else {
        let dpl: u8 = if vec == 3 || vec == 4 || vec == 0x80 || vec == toggle_vec {
            3
        } else {
            0
        };
        let type_attr: u8 = 0x80 | ((dpl & 3) << 5) | 0x0E;
        let handler = vector_base_32.wrapping_add(((vec as u32) & 0xFF) << 3);
        pack_idt32_gate(handler, KERNEL_CS, type_attr)
    }
}

/// Build the low 64 bits of a 64-bit IDT entry (`0..256`; high 64 bits are 0).
pub fn build_idt64_entry_lo_core(
    vec: usize,
    vector_base_32: u32,
    user_start: usize,
    user_end: usize,
) -> u64 {
    let dpl: u8 = if vec == 3 || vec == 4 || (vec >= user_start && vec < user_end) {
        3
    } else {
        0
    };
    let type_attr: u8 = 0x80 | ((dpl & 3) << 5) | 0x0E;
    let handler = vector_base_32.wrapping_add(((vec as u32) & 0xFF) << 3);
    pack_idt32_gate(handler, KERNEL_CS64, type_attr)
}

/// Compute the `IA32_STAR` MSR value for `SYSCALL`.
pub const fn build_syscall_star_core(user_cs: u16) -> u64 {
    (((user_cs & !3) as u64) << 48) | ((KERNEL_CS64 as u64) << 32)
}

/// Sanitize `RFLAGS` on every Ring-0 -> Ring-3 exit (`entry.rs::dispatch`).
///
/// Guarantees:
/// - `IF = 1` (interrupts always enabled in Ring 3)
/// - `IOPL = 1` (`CPL(3) > IOPL(1)`, so `CLI`/`STI`/`IN`/`OUT` are hardware-gated)
/// - Shadow bits `32..34` cleared
/// - `VIF`/`VIP` cleared when `!hardware_vif`
pub const fn sanitize_ring3_rflags_core(mut rflags: u64, hardware_vif: bool) -> u64 {
    if !hardware_vif {
        rflags &= !(VIF_FLAG_U64 | VIP_FLAG_U64);
    }
    rflags |= IF_FLAG_U64;
    rflags &= !SHADOW_FLAGS_U64;
    (rflags & !IOPL_MASK_U64) | (1 << IOPL_SHIFT_U64)
}

/// The single ring-0 -> ring-3 exit decision (`entry.rs::dispatch`): a frame
/// returns to ring 3 iff it is VM86 or its CS has RPL 3, and then always with
/// [`sanitize_ring3_rflags_core`] flags. `None`: the frame is not a guest's
/// (ring 0 or the ring-1 kernel resumes).
pub const fn guest_exit_core(cs: u64, rflags: u64, hardware_vif: bool) -> Option<u64> {
    if rflags & VM_FLAG_U64 != 0 || cs & 3 == 3 {
        Some(sanitize_ring3_rflags_core(rflags, hardware_vif))
    } else {
        None
    }
}

/// Copy a 124-byte `IoPolicy` into a 125-byte TSS IOPB with mandatory `0xFF` terminator.
pub fn install_io_policy_core(denied: &[u8; IOPB_DATA_BYTES]) -> [u8; IOPB_SIZE] {
    let mut bitmap = [0xFFu8; IOPB_SIZE];
    let mut i = 0;
    while i < IOPB_DATA_BYTES {
        bitmap[i] = denied[i];
        i += 1;
    }
    bitmap
}
