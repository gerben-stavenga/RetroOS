//! Pure, zero-unsafe x86 page-fault resolution core calling `page_supply_core`
//! directly (no mock allocator trait).
//!
//! Covers all three hardware page-fault paths:
//!   - Legacy 32-bit low-4GiB `#PF` (`≤ 2` reserve pages: 1 PD + 1 leaf)
//!   - PAE/Compat 64-bit low-4GiB `#PF` (`≤ 3` reserve pages: 1 PDPT + 1 PD + 1 leaf)
//!   - Long-mode high 47-bit `#PF` (`≤ 4` reserve pages: 3 tables + 1 leaf)

#[cfg(not(pf_extract))]
use arch_abi::backend::page_supply_core::{
    BatchCore, SupplyCore, SupplyMemOps, release_page_core, take_page_core,
};
#[cfg(not(pf_extract))]
use arch_abi::page_supply::FrameOwnership;
#[cfg(pf_extract)]
use crate::page_supply_core::{
    BatchCore, SupplyCore, SupplyMemOps, release_page_core, take_page_core,
};

pub const PRESENT: u64 = 1 << 0;
pub const READ_WRITE: u64 = 1 << 1;
pub const USER: u64 = 1 << 2;
pub const BLOCKED: u64 = 1 << 8;
pub const SOFT_RO: u64 = 1 << 9;
pub const RESERVED: u64 = 1 << 10;
pub const FOREIGN: u64 = 1 << 11;
pub const NO_EXECUTE: u64 = 1 << 63;

pub const ADDR_MASK_32: u64 = 0xFFFF_F000;
pub const ADDR_MASK_64: u64 = 0x000F_FFFF_FFFF_F000;

pub const PAGE_TABLE_BASE_IDX: usize = 0xC0000;
pub const HIGH_START: u64 = 1 << 39;
pub const HIGH_END: u64 = 1 << 47;

/// Hardware I/O callbacks for Legacy 32-bit and PAE/Compat 64-bit recursive `#PF` resolution.
/// Allocation and release are NOT trait methods — they call `take_page_core`
/// and `release_page_core` directly.
pub trait LowPfOps {
    fn read_entry(&self, idx: usize) -> u64;
    fn write_entry(&mut self, idx: usize, raw: u64) -> u64;
    fn temp_swap_in<'a>(&'a mut self, page: u64) -> (u64, &'a mut [u8; 4096]);
    fn invlpg(&mut self, page_idx: usize);
    fn invalidate_tlb(&mut self);
    fn flush_tlb(&mut self);
}

/// Hardware I/O callbacks for 64-bit high (`[1<<39, 1<<47)`) `#PF` resolution.
pub trait HighPfOps {
    fn read_root(&self, index: usize) -> u64;
    fn write_root(&mut self, index: usize, raw: u64);
    fn temp_swap_in<'a>(&'a mut self, page: u64) -> (u64, &'a mut [u8; 4096]);
    fn flush_tlb(&mut self);
}

#[inline]
fn low_release_page<H: LowPfOps>(supply: &mut SupplyCore, ownership: FrameOwnership, hw: &mut H, page: u64) {
    struct LinkWriter<'a, H: LowPfOps>(&'a mut H);
    impl<H: LowPfOps> SupplyMemOps for LinkWriter<'_, H> {
        fn read_link(&mut self, _page: u64) -> u64 { unreachable!() }
        fn write_link(&mut self, page: u64, next: u64) {
            let (saved, buf) = self.0.temp_swap_in(page);
            buf[..8].copy_from_slice(&next.to_ne_bytes());
            let _ = self.0.temp_swap_in(saved);
        }
    }
    release_page_core(supply, page, ownership.release_unless_unique(page), &mut LinkWriter(hw));
}

#[inline(never)]
fn low_copy_phys_page<H: LowPfOps>(hw: &mut H, src: u64, dst: u64) {
    let mut tmp = [0u8; 4096];
    let (saved, buf) = hw.temp_swap_in(src);
    tmp.copy_from_slice(buf);
    let (_, buf) = hw.temp_swap_in(dst);
    buf.copy_from_slice(&tmp);
    let _ = hw.temp_swap_in(saved);
}

#[inline]
fn low_share_and_copy_from_phys<H: LowPfOps>(
    hw: &mut H,
    ownership: FrameOwnership,
    is_pae: bool,
    old_phys: u64,
    child_base: usize,
) {
    let addr_mask = if is_pae { ADDR_MASK_64 } else { ADDR_MASK_32 };
    let n = if is_pae { 512 } else { 1024 };
    let sz = 4096 / n;
    let mut dst_buf = [0u64; 1024];
    let (saved, buf) = hw.temp_swap_in(old_phys);
    let mut i = 0;
    while i < n {
        let off = i * sz;
        let mut raw = if is_pae {
            u64::from_ne_bytes(buf[off..off + 8].try_into().unwrap())
        } else {
            u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as u64
        };
        if ((raw & PRESENT) != 0 || (raw & RESERVED) != 0) && (raw & FOREIGN) == 0 {
            raw &= !READ_WRITE;
            if is_pae {
                buf[off..off + 8].copy_from_slice(&raw.to_ne_bytes());
            } else {
                buf[off..off + 4].copy_from_slice(&(raw as u32).to_ne_bytes());
            }
            ownership.retain((raw & addr_mask) >> 12);
        }
        dst_buf[i] = raw;
        i += 1;
    }
    let _ = hw.temp_swap_in(saved);
    let mut j = 0;
    while j < n {
        let _ = hw.write_entry(child_base + j, dst_buf[j]);
        j += 1;
    }
}

#[inline]
fn high_release_page<H: HighPfOps>(supply: &mut SupplyCore, ownership: FrameOwnership, hw: &mut H, page: u64) {
    struct LinkWriter<'a, H: HighPfOps>(&'a mut H);
    impl<H: HighPfOps> SupplyMemOps for LinkWriter<'_, H> {
        fn read_link(&mut self, _page: u64) -> u64 { unreachable!() }
        fn write_link(&mut self, page: u64, next: u64) {
            let (saved, buf) = self.0.temp_swap_in(page);
            buf[..8].copy_from_slice(&next.to_ne_bytes());
            let _ = self.0.temp_swap_in(saved);
        }
    }
    release_page_core(supply, page, ownership.release_unless_unique(page), &mut LinkWriter(hw));
}

#[inline]
fn high_read_table<H: HighPfOps>(hw: &mut H, frame: u64, index: usize) -> u64 {
    let (saved, buf) = hw.temp_swap_in(frame);
    let off = index * 8;
    let raw = u64::from_ne_bytes(buf[off..off + 8].try_into().unwrap());
    let _ = hw.temp_swap_in(saved);
    raw
}

#[inline]
fn high_write_table<H: HighPfOps>(hw: &mut H, frame: u64, index: usize, raw: u64) {
    let (saved, buf) = hw.temp_swap_in(frame);
    let off = index * 8;
    buf[off..off + 8].copy_from_slice(&raw.to_ne_bytes());
    let _ = hw.temp_swap_in(saved);
}

#[inline]
fn high_fill_table<H: HighPfOps>(hw: &mut H, frame: u64, fill: u64) {
    let (saved, buf) = hw.temp_swap_in(frame);
    let bytes = fill.to_ne_bytes();
    let mut i = 0;
    while i < 512 {
        buf[i * 8..i * 8 + 8].copy_from_slice(&bytes);
        i += 1;
    }
    let _ = hw.temp_swap_in(saved);
}

#[inline(never)]
fn high_copy_phys_page<H: HighPfOps>(hw: &mut H, src: u64, dst: u64) {
    let mut tmp = [0u8; 4096];
    let (saved, buf) = hw.temp_swap_in(src);
    tmp.copy_from_slice(buf);
    let (_, buf) = hw.temp_swap_in(dst);
    buf.copy_from_slice(&tmp);
    let _ = hw.temp_swap_in(saved);
}

fn new_entry(ppage: u64, rw: bool, user: bool, nx: bool) -> u64 {
    let mut raw = (ppage << 12) | PRESENT;
    if rw {
        raw |= READ_WRITE;
    }
    if user {
        raw |= USER;
    }
    if nx {
        raw |= NO_EXECUTE;
    }
    raw
}

fn cow_low_pf<H: LowPfOps>(
    idx: usize,
    is_pae: bool,
    ownership: FrameOwnership,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) {
    let addr_mask = if is_pae { ADDR_MASK_64 } else { ADDR_MASK_32 };
    let epp = if is_pae { 512 } else { 1024 };
    let cur = hw.read_entry(idx);
    let old_phys = (cur & addr_mask) >> 12;
    let is_foreign = (cur & FOREIGN) != 0;
    let owns = ((cur & PRESENT) != 0 || (cur & BLOCKED) != 0) && !is_foreign;
    if idx < PAGE_TABLE_BASE_IDX {
        if ownership.references(old_phys) == 1 && !is_foreign {
            let _ = hw.write_entry(idx, cur | READ_WRITE);
        } else {
            let new_phys = take_page_core(supply, input)
                .expect("COW has no supplied backing page");
            low_copy_phys_page(hw, old_phys, new_phys);
            let kept = cur & !addr_mask & !FOREIGN;
            let _ = hw.write_entry(idx, kept | (new_phys << 12) | READ_WRITE);
            if owns {
                low_release_page(supply, ownership, hw, old_phys);
            }
        }
        hw.invlpg(idx);
        return;
    }

    if ownership.references(old_phys) == 1 && !is_foreign {
        let _ = hw.write_entry(idx, cur | READ_WRITE);
        hw.invalidate_tlb();
        return;
    }

    let new_phys = take_page_core(supply, input)
        .expect("COW has no supplied backing page");
    let kept = cur & !addr_mask & !FOREIGN;
    let _ = hw.write_entry(idx, kept | (new_phys << 12) | READ_WRITE);
    hw.invalidate_tlb();
    let child_base = (idx - PAGE_TABLE_BASE_IDX) * epp;
    low_share_and_copy_from_phys(hw, ownership, is_pae, old_phys, child_base);
    if owns {
        low_release_page(supply, ownership, hw, old_phys);
    }
    hw.flush_tlb();
}

/// Legacy 32-bit low-4GiB page-fault resolution (`index < 0xC0000`).
/// Consumes at most 2 pages from `supply` (1 PD + 1 leaf).
pub fn resolve_low_pf_e32_core<H: LowPfOps>(
    index: usize,
    error: u64,
    zero_page: u64,
    ownership: FrameOwnership,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> bool {
    let parent = PAGE_TABLE_BASE_IDX + index / 1024;
    let p_cur = hw.read_entry(parent);
    if (p_cur & PRESENT) == 0 {
        let _ = hw.write_entry(parent, new_entry(zero_page, false, true, false));
        hw.flush_tlb();
    }
    if (hw.read_entry(parent) & READ_WRITE) == 0 {
        cow_low_pf(parent, false, ownership, supply, input, hw);
    }

    let mut entry = hw.read_entry(index);
    if (entry & PRESENT) == 0 {
        if entry != 0 {
            return false;
        }
        entry = new_entry(zero_page, false, true, false);
        let _ = hw.write_entry(index, entry);
    }
    if (entry & USER) == 0 {
        return false;
    }
    if (error & 2) != 0 {
        if (entry & SOFT_RO) != 0 {
            return false;
        }
        if (entry & READ_WRITE) == 0 {
            cow_low_pf(index, false, ownership, supply, input, hw);
        }
    }
    hw.invlpg(index);
    true
}

/// Guarded Legacy 32-bit `#PF`: enters fault mode, resolves fault, exits fault mode.
pub fn handle_low_pf_e32_guarded<H: LowPfOps>(
    index: usize,
    error: u64,
    zero_page: u64,
    ownership: FrameOwnership,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> bool {
    supply.fault_enter();
    let ok = resolve_low_pf_e32_core(index, error, zero_page, ownership, supply, input, hw);
    supply.fault_exit();
    ok
}

fn prep_table_e64_pf<H: LowPfOps>(
    slot: usize,
    user: bool,
    zero_page: u64,
    ownership: FrameOwnership,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) {
    if (hw.read_entry(slot) & PRESENT) == 0 {
        let _ = hw.write_entry(slot, new_entry(zero_page, false, user, false));
        hw.flush_tlb();
    }
    if (hw.read_entry(slot) & READ_WRITE) == 0 {
        cow_low_pf(slot, true, ownership, supply, input, hw);
    }
}

/// PAE/Compat 64-bit low-4GiB page-fault resolution (`index < 0xC0000`).
/// Consumes at most 3 pages from `supply` (1 PDPT + 1 PD + 1 leaf).
pub fn resolve_low_pf_e64_core<H: LowPfOps>(
    index: usize,
    error: u64,
    legacy: bool,
    nx_enabled: bool,
    is_pae: bool,
    zero_page: u64,
    ownership: FrameOwnership,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> bool {
    let pd = PAGE_TABLE_BASE_IDX + index / 512;
    let pdpt = PAGE_TABLE_BASE_IDX + pd / 512;

    // Level 2 (PDPT user slot: 0xC0600..0xC0603) and Level 1 (PD user slot).
    prep_table_e64_pf(pdpt, !is_pae, zero_page, ownership, supply, input, hw);
    prep_table_e64_pf(pd, true, zero_page, ownership, supply, input, hw);

    // Leaf PTE.
    let mut entry = hw.read_entry(index);
    if (entry & PRESENT) == 0 {
        if entry != 0 {
            return false;
        }
        entry = new_entry(zero_page, false, true, nx_enabled && !legacy);
        let _ = hw.write_entry(index, entry);
    }
    if (entry & USER) == 0 || ((error & 16) != 0 && (entry & NO_EXECUTE) != 0) {
        return false;
    }
    if (error & 2) != 0 {
        if (entry & SOFT_RO) != 0 {
            return false;
        }
        if (entry & READ_WRITE) == 0 {
            cow_low_pf(index, true, ownership, supply, input, hw);
        }
    }
    hw.invlpg(index);
    true
}

/// Guarded PAE/Compat 64-bit `#PF`: enters fault mode, resolves fault, exits fault mode.
pub fn handle_low_pf_e64_guarded<H: LowPfOps>(
    index: usize,
    error: u64,
    legacy: bool,
    nx_enabled: bool,
    is_pae: bool,
    zero_page: u64,
    ownership: FrameOwnership,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> bool {
    supply.fault_enter();
    let ok = resolve_low_pf_e64_core(
        index, error, legacy, nx_enabled, is_pae, zero_page, ownership, supply, input, hw,
    );
    supply.fault_exit();
    ok
}

fn high_privatize_table_pf<H: HighPfOps>(
    entry: &mut u64,
    ownership: FrameOwnership,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> u64 {
    let cur = *entry;
    if (cur & PRESENT) == 0 {
        let page = take_page_core(supply, input)
            .expect("user access has no supplied table page");
        high_fill_table(hw, page, cur);
        *entry = (page << 12) | PRESENT | READ_WRITE | USER;
        return page;
    }
    let old_page = (cur & ADDR_MASK_64) >> 12;
    if ownership.references(old_page) > 1 {
        let page = take_page_core(supply, input)
            .expect("user access has no supplied table page");
        high_fill_table(hw, page, 0);
        let mut index: usize = 0;
        while index < 512 {
            let mut child = high_read_table(hw, old_page, index);
            if ((child & PRESENT) != 0 || (child & RESERVED) != 0) && (child & FOREIGN) == 0 {
                child &= !READ_WRITE;
                let child_page = (child & ADDR_MASK_64) >> 12;
                ownership.retain(child_page);
                high_write_table(hw, old_page, index, child);
            }
            high_write_table(hw, page, index, child);
            index += 1;
        }
        high_release_page(supply, ownership, hw, old_page);
        *entry = (page << 12) | PRESENT | READ_WRITE | USER;
        return page;
    }
    *entry = cur | READ_WRITE;
    old_page
}

fn cow_high_leaf_pf<H: HighPfOps>(
    mut e0: u64,
    ownership: FrameOwnership,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> u64 {
    let old_page = (e0 & ADDR_MASK_64) >> 12;
    if (e0 & FOREIGN) != 0 || ownership.references(old_page) > 1 {
        let page = take_page_core(supply, input)
            .expect("user access has no supplied data page");
        high_copy_phys_page(hw, old_page, page);
        if (e0 & FOREIGN) == 0 {
            high_release_page(supply, ownership, hw, old_page);
        }
        e0 = (e0 & !ADDR_MASK_64 & !FOREIGN) | (page << 12);
    }
    e0 | READ_WRITE
}

fn resolve_high_leaf_pf<H: HighPfOps>(
    pt_frame: u64,
    i0: usize,
    write_access: bool,
    execute: bool,
    ownership: FrameOwnership,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> Option<u64> {
    let mut e0 = high_read_table(hw, pt_frame, i0);
    if e0 == 0 {
        return None;
    }
    if (e0 & PRESENT) == 0 {
        if (e0 & RESERVED) == 0 || (e0 & BLOCKED) != 0 {
            return None;
        }
        e0 = (e0 & !RESERVED) | PRESENT;
    }
    if (e0 & USER) == 0
        || (write_access && (e0 & SOFT_RO) != 0)
        || (execute && (e0 & NO_EXECUTE) != 0)
    {
        high_write_table(hw, pt_frame, i0, e0);
        return None;
    }
    if write_access && (e0 & READ_WRITE) == 0 {
        e0 = cow_high_leaf_pf(e0, ownership, supply, input, hw);
    }
    high_write_table(hw, pt_frame, i0, e0);
    Some((e0 & ADDR_MASK_64) >> 12)
}

/// Long-mode high (`[1<<39, 1<<47)`) page-fault resolution.
/// Unrolled 3-level table walk + leaf COW.
/// Consumes at most 4 pages from `supply` (PDPT + PD + PT + leaf).
pub fn resolve_high_pf_core<H: HighPfOps>(
    address: u64,
    write_access: bool,
    execute: bool,
    ownership: FrameOwnership,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> Option<u64> {
    if address < HIGH_START || address >= HIGH_END {
        return None;
    }

    // Level 3: PML4 entry -> PDPT frame.
    let i3 = (address >> 39) as usize;
    let mut e3 = hw.read_root(i3);
    if e3 == 0 {
        return None;
    }
    let p3 = high_privatize_table_pf(&mut e3, ownership, supply, input, hw);
    hw.write_root(i3, e3);

    // Level 2: PDPT entry -> PD frame.
    let i2 = ((address >> 30) & 511) as usize;
    let mut e2 = high_read_table(hw, p3, i2);
    if e2 == 0 {
        return None;
    }
    let p2 = high_privatize_table_pf(&mut e2, ownership, supply, input, hw);
    high_write_table(hw, p3, i2, e2);

    // Level 1: PD entry -> PT frame.
    let i1 = ((address >> 21) & 511) as usize;
    let mut e1 = high_read_table(hw, p2, i1);
    if e1 == 0 {
        return None;
    }
    let p1 = high_privatize_table_pf(&mut e1, ownership, supply, input, hw);
    high_write_table(hw, p2, i1, e1);

    // Level 0: PT leaf entry.
    let i0 = ((address >> 12) & 511) as usize;
    resolve_high_leaf_pf(p1, i0, write_access, execute, ownership, supply, input, hw)
}

/// Guarded long-mode high `#PF`: enters fault mode, resolves fault, flushes TLB, exits fault mode.
pub fn handle_high_pf_guarded<H: HighPfOps>(
    address: u64,
    write_access: bool,
    execute: bool,
    ownership: FrameOwnership,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> bool {
    supply.fault_enter();
    let res = resolve_high_pf_core(address, write_access, execute, ownership, supply, input, hw).is_some();
    hw.flush_tlb();
    supply.fault_exit();
    res
}
