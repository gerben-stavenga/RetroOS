use super::*;

/// Convert selector to LDT index.
pub(super) fn sel_to_idx(sel: u16) -> usize {
    (sel >> 3) as usize
}

/// Build a data descriptor (present, DPL=3, writable).
/// db = D/B bit: false = 16-bit, true = 32-bit.
pub(super) fn make_data_desc_ex(base: u32, limit: u32, db: bool) -> u64 {
    let (limit_val, g) = if limit > 0xFFFFF {
        (limit >> 12, 1u64)
    } else {
        (limit, 0u64)
    };
    let access: u64 = 0xF2;
    let flags: u64 = (g << 7) | ((db as u64) << 6);
    build_descriptor(base, limit_val, access, flags)
}

/// Build a code descriptor (present, DPL=3, readable).
/// db = D bit: false = 16-bit, true = 32-bit.
pub(super) fn make_code_desc_ex(base: u32, limit: u32, db: bool) -> u64 {
    let (limit_val, g) = if limit > 0xFFFFF {
        (limit >> 12, 1u64)
    } else {
        (limit, 0u64)
    };
    let access: u64 = 0xFA;
    let flags: u64 = (g << 7) | ((db as u64) << 6);
    build_descriptor(base, limit_val, access, flags)
}

/// Get the base address from an LDT descriptor.
pub(in crate::kernel::dos) fn desc_base(desc: u64) -> u32 {
    let b0 = ((desc >> 16) & 0xFFFF) as u32;
    let b1 = ((desc >> 32) & 0xFF) as u32;
    let b2 = ((desc >> 56) & 0xFF) as u32;
    b0 | (b1 << 16) | (b2 << 24)
}

/// Get the limit from an LDT descriptor, taking the G bit into account.
pub(in crate::kernel::dos) fn desc_limit(desc: u64) -> u32 {
    let l0 = (desc & 0xFFFF) as u32;
    let l1 = ((desc >> 48) & 0x0F) as u32;
    let raw = l0 | (l1 << 16);
    if desc & (1 << 55) != 0 {
        (raw << 12) | 0xFFF
    } else {
        raw
    }
}

/// Populate the kernel-owned LDT slots and default pm_vectors immediately
/// after a new `DosState` has been installed in its thread. Keeping this
/// post-construction step out of `DosState::new()` lets that large state be
/// returned directly into its destination instead of duplicated on the
/// kernel stack.
pub(in crate::kernel::dos) fn install_kernel_ldt_slots<A: crate::Core>(
    _machine: &mut A,
    dos: &mut thread::DosState<A>,
) {
    // Reserve + install each kernel slot.
    let mark = |dos: &mut thread::DosState<A>, idx: usize, desc: u64| {
        dos.ldt[idx] = desc;
        dos.ldt_alloc[idx / 32] |= 1 << (idx % 32);
    };
    mark(dos, dos_abi::ROM_LDT_IDX, make_code_desc_ex(dos::ROM_BASE, 0xFFFF, false));
    mark(dos, dos_abi::USER_INT_LDT_IDX, make_code_desc_ex(dos_abi::DOS_DLL_BASE, 0x00FF_FFFF, true));
    mark(dos, LOW_MEM_LDT_IDX, make_data_desc_ex(0, 0xFFFFF, true));
    let host_base = dos::host_stack_base();
    let host_limit = dos::host_stack_size() - 1;
    mark(dos, (dos_abi::HOST_STACK_PM16_SEL >> 3) as usize, make_data_desc_ex(host_base, host_limit, false));
    mark(dos, (dos_abi::HOST_STACK_PM32_SEL >> 3) as usize, make_data_desc_ex(host_base, host_limit, true));
    // `enter_pm_psp_view` fills PSP_LDT_IDX on each RM→PM transition.
    dos.ldt_alloc[PSP_LDT_IDX / 32] |= 1 << (PSP_LDT_IDX % 32);

    super::super::dosabi::reset_pm_vectors_mem(&dos.low_mem, &dos.dll_rw);
}

pub(super) fn ldt_is_allocated(ldt_alloc: &[u32], idx: usize) -> bool {
    if idx >= LDT_ENTRIES {
        return false;
    }
    let word = idx / 32;
    let bit = idx % 32;
    ldt_alloc[word] & (1 << bit) != 0
}

pub(in crate::kernel::dos) fn valid_ldt_selector_idx(ldt_alloc: &[u32], sel: u16) -> Option<usize> {
    if sel & 0x0004 == 0 {
        return None;
    }
    let idx = sel_to_idx(sel);
    if ldt_is_allocated(ldt_alloc, idx) {
        Some(idx)
    } else {
        None
    }
}

/// Build an x86 segment descriptor from components.
/// flags: high nibble of byte 6: bit 7 = G, bit 6 = D/B, bit 5 = L, bit 4 = AVL.
fn build_descriptor(base: u32, limit: u32, access: u64, flags: u64) -> u64 {
    let mut desc: u64 = 0;
    desc |= (limit & 0xFFFF) as u64;
    desc |= ((base & 0xFFFF) as u64) << 16;
    desc |= (((base >> 16) & 0xFF) as u64) << 32;
    desc |= (access & 0xFF) << 40;
    let byte6 = (((limit >> 16) & 0x0F) as u64) | (flags & 0xF0);
    desc |= byte6 << 48;
    desc |= (((base >> 24) & 0xFF) as u64) << 56;
    desc
}

/// Linear base of a protected-mode selector (GDT flat = 0, LDT = descriptor base).
pub(in crate::kernel::dos) fn seg_base(ldt: &[u64], sel: u16) -> u32 {
    if sel & 4 == 0 {
        return 0;
    }
    let idx = (sel >> 3) as usize;
    if idx < ldt.len() { desc_base(ldt[idx]) } else { 0 }
}

/// Byte limit of a protected-mode selector (GDT flat = 0xFFFF_FFFF, LDT = descriptor limit).
pub(in crate::kernel::dos) fn seg_limit(ldt: &[u64], sel: u16) -> u32 {
    if sel & 4 == 0 {
        return 0xFFFF_FFFF;
    }
    let idx = (sel >> 3) as usize;
    if idx < ldt.len() { desc_limit(ldt[idx]) } else { 0 }
}

/// True if a protected-mode selector is 32-bit (D/B=1).
pub(in crate::kernel::dos) fn seg_is_32(ldt: &[u64], sel: u16) -> bool {
    if sel & 4 == 0 {
        return true;
    }
    let idx = (sel >> 3) as usize;
    if idx < ldt.len() { (ldt[idx] & (1u64 << 54)) != 0 } else { true }
}
