//! Pure, zero-unsafe x86 page-fault resolution core calling `page_supply_core`
//! directly (no mock allocator trait).
//!
//! Covers all three hardware page-fault paths:
//!   - Legacy 32-bit low-4GiB `#PF` (`≤ 2` reserve pages: 1 PD + 1 leaf)
//!   - PAE/Compat 64-bit low-4GiB `#PF` (`≤ 3` reserve pages: 1 PDPT + 1 PD + 1 leaf)
//!   - Long-mode high 47-bit `#PF` (`≤ 4` reserve pages: 3 tables + 1 leaf)

#[cfg(not(pf_extract))]
use arch_abi::backend::page_supply_core::{
    BatchCore, RefCount, SupplyCore, SupplyMemOps, release_page_core, take_page_core,
};
#[cfg(pf_extract)]
use crate::page_supply_core::{
    BatchCore, RefCount, SupplyCore, SupplyMemOps, release_page_core, take_page_core,
};

pub const PRESENT: u64 = 1 << 0;
pub const READ_WRITE: u64 = 1 << 1;
pub const USER: u64 = 1 << 2;
pub const BLOCKED: u64 = 1 << 8;
pub const SOFT_RO: u64 = 1 << 9;
pub const RESERVED: u64 = 1 << 10;
pub const FOREIGN: u64 = 1 << 11;
pub const NO_EXECUTE: u64 = 1 << 63;

pub const ADDR_MASK_32: u32 = 0xFFFF_F000;
pub const ADDR_MASK_64: u64 = 0x000F_FFFF_FFFF_F000;

pub const PAGE_TABLE_BASE_IDX: usize = 0xC0000;
pub const HIGH_START: u64 = 1 << 39;
pub const HIGH_END: u64 = 1 << 47;

/// Hardware I/O callbacks for Legacy 32-bit recursive `#PF` resolution.
/// Allocation and release are NOT trait methods — they call `take_page_core`
/// and `release_page_core` directly.
pub trait LowPfOps32: SupplyMemOps {
    fn read_entry(&self, idx: usize) -> u32;
    fn write_entry(&mut self, idx: usize, raw: u32);
    fn replace_mapping(&mut self, idx: usize, raw: u32);
    fn get_ref_count(&self, page: u64) -> RefCount;
    fn copy_phys_page(&mut self, src_page: u64, dst_page: u64);
    fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize);
    fn invlpg(&mut self, page_idx: usize);
    fn invalidate_tlb(&mut self);
    fn flush_tlb(&mut self);
}

/// Hardware I/O callbacks for PAE/Compat 64-bit recursive `#PF` resolution.
pub trait LowPfOps64: SupplyMemOps {
    fn read_entry(&self, idx: usize) -> u64;
    fn write_entry(&mut self, idx: usize, raw: u64);
    fn replace_mapping(&mut self, idx: usize, raw: u64);
    fn get_ref_count(&self, page: u64) -> RefCount;
    fn copy_phys_page(&mut self, src_page: u64, dst_page: u64);
    fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize);
    fn invlpg(&mut self, page_idx: usize);
    fn invalidate_tlb(&mut self);
    fn flush_tlb(&mut self);
}

/// Hardware I/O callbacks for 64-bit high (`[1<<39, 1<<47)`) `#PF` resolution.
pub trait HighPfOps: SupplyMemOps {
    fn read_root(&self, index: usize) -> u64;
    fn write_root(&mut self, index: usize, raw: u64);
    fn read_table(&self, frame: u64, index: usize) -> u64;
    fn write_table(&mut self, frame: u64, index: usize, raw: u64);
    fn fill_table(&mut self, frame: u64, fill: u64);
    fn copy_phys_page(&mut self, src_page: u64, dst_page: u64);
    fn get_ref_count(&self, page: u64) -> RefCount;
    fn inc_shared_count(&mut self, page: u64);
    fn flush_tlb(&mut self);
}

fn new_entry32(ppage: u64, rw: bool, user: bool) -> u32 {
    let mut raw = ((ppage as u32) << 12) | (PRESENT as u32);
    if rw {
        raw |= READ_WRITE as u32;
    }
    if user {
        raw |= USER as u32;
    }
    raw
}

fn new_entry64(ppage: u64, rw: bool, user: bool, nx: bool) -> u64 {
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

fn cow_low_e32_pf<H: LowPfOps32>(
    idx: usize,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) {
    let cur = hw.read_entry(idx);
    let old_phys = ((cur & ADDR_MASK_32) >> 12) as u64;
    let is_foreign = (cur & (FOREIGN as u32)) != 0;
    let owns = ((cur & (PRESENT as u32)) != 0 || (cur & (BLOCKED as u32)) != 0) && !is_foreign;
    if idx < PAGE_TABLE_BASE_IDX {
        if hw.get_ref_count(old_phys) == 1 && !is_foreign {
            hw.write_entry(idx, cur | (READ_WRITE as u32));
        } else {
            let new_phys = take_page_core(supply, input, hw)
                .expect("COW has no supplied backing page");
            hw.copy_phys_page(old_phys, new_phys);
            let kept = cur & !ADDR_MASK_32 & !(FOREIGN as u32);
            hw.write_entry(idx, kept | ((new_phys as u32) << 12) | (READ_WRITE as u32));
            if owns {
                release_page_core(supply, old_phys, hw);
            }
        }
        hw.invlpg(idx);
        return;
    }

    if hw.get_ref_count(old_phys) == 1 && !is_foreign {
        hw.write_entry(idx, cur | (READ_WRITE as u32));
        hw.invalidate_tlb();
        return;
    }

    let new_phys = take_page_core(supply, input, hw)
        .expect("COW has no supplied backing page");
    let kept = cur & !ADDR_MASK_32 & !(FOREIGN as u32);
    hw.write_entry(idx, kept | ((new_phys as u32) << 12) | (READ_WRITE as u32));
    hw.invalidate_tlb();
    let child_base = (idx - PAGE_TABLE_BASE_IDX) * 1024;
    hw.share_and_copy_from_phys(old_phys, child_base);
    if owns {
        release_page_core(supply, old_phys, hw);
    }
    hw.flush_tlb();
}

/// Legacy 32-bit low-4GiB page-fault resolution (`index < 0xC0000`).
/// Consumes at most 2 pages from `supply` (1 PD + 1 leaf).
pub fn resolve_low_pf_e32_core<H: LowPfOps32>(
    index: usize,
    error: u64,
    zero_page: u64,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> bool {
    let parent = PAGE_TABLE_BASE_IDX + index / 1024;
    let p_cur = hw.read_entry(parent);
    if (p_cur & (PRESENT as u32)) == 0 {
        hw.replace_mapping(parent, new_entry32(zero_page, false, true));
        hw.flush_tlb();
    }
    if (hw.read_entry(parent) & (READ_WRITE as u32)) == 0 {
        cow_low_e32_pf(parent, supply, input, hw);
    }

    let mut entry = hw.read_entry(index);
    if (entry & (PRESENT as u32)) == 0 {
        if entry != 0 {
            return false;
        }
        entry = new_entry32(zero_page, false, true);
        hw.replace_mapping(index, entry);
    }
    if (entry & (USER as u32)) == 0 {
        return false;
    }
    if (error & 2) != 0 {
        if (entry & (SOFT_RO as u32)) != 0 {
            return false;
        }
        if (entry & (READ_WRITE as u32)) == 0 {
            cow_low_e32_pf(index, supply, input, hw);
        }
    }
    hw.invlpg(index);
    true
}

/// Guarded Legacy 32-bit `#PF`: enters fault mode, resolves fault, exits fault mode.
pub fn handle_low_pf_e32_guarded<H: LowPfOps32>(
    index: usize,
    error: u64,
    zero_page: u64,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> bool {
    supply.fault_enter();
    let ok = resolve_low_pf_e32_core(index, error, zero_page, supply, input, hw);
    supply.fault_exit();
    ok
}

fn cow_low_e64_pf<H: LowPfOps64>(
    idx: usize,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) {
    let cur = hw.read_entry(idx);
    let old_phys = (cur & ADDR_MASK_64) >> 12;
    let is_foreign = (cur & FOREIGN) != 0;
    let owns = ((cur & PRESENT) != 0 || (cur & BLOCKED) != 0) && !is_foreign;
    if idx < PAGE_TABLE_BASE_IDX {
        if hw.get_ref_count(old_phys) == 1 && !is_foreign {
            hw.write_entry(idx, cur | READ_WRITE);
        } else {
            let new_phys = take_page_core(supply, input, hw)
                .expect("COW has no supplied backing page");
            hw.copy_phys_page(old_phys, new_phys);
            let kept = cur & !ADDR_MASK_64 & !FOREIGN;
            hw.write_entry(idx, kept | (new_phys << 12) | READ_WRITE);
            if owns {
                release_page_core(supply, old_phys, hw);
            }
        }
        hw.invlpg(idx);
        return;
    }

    if hw.get_ref_count(old_phys) == 1 && !is_foreign {
        hw.write_entry(idx, cur | READ_WRITE);
        hw.invalidate_tlb();
        return;
    }

    let new_phys = take_page_core(supply, input, hw)
        .expect("COW has no supplied backing page");
    let kept = cur & !ADDR_MASK_64 & !FOREIGN;
    hw.write_entry(idx, kept | (new_phys << 12) | READ_WRITE);
    hw.invalidate_tlb();
    let child_base = (idx - PAGE_TABLE_BASE_IDX) * 512;
    hw.share_and_copy_from_phys(old_phys, child_base);
    if owns {
        release_page_core(supply, old_phys, hw);
    }
    hw.flush_tlb();
}

fn prep_table_e64_pf<H: LowPfOps64>(
    slot: usize,
    user: bool,
    zero_page: u64,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) {
    if (hw.read_entry(slot) & PRESENT) == 0 {
        hw.replace_mapping(slot, new_entry64(zero_page, false, user, false));
        hw.flush_tlb();
    }
    if (hw.read_entry(slot) & READ_WRITE) == 0 {
        cow_low_e64_pf(slot, supply, input, hw);
    }
}

/// PAE/Compat 64-bit low-4GiB page-fault resolution (`index < 0xC0000`).
/// Consumes at most 3 pages from `supply` (1 PDPT + 1 PD + 1 leaf).
pub fn resolve_low_pf_e64_core<H: LowPfOps64>(
    index: usize,
    error: u64,
    legacy: bool,
    nx_enabled: bool,
    is_pae: bool,
    zero_page: u64,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> bool {
    let pd = PAGE_TABLE_BASE_IDX + index / 512;
    let pdpt = PAGE_TABLE_BASE_IDX + pd / 512;

    // Level 2 (PDPT user slot: 0xC0600..0xC0603) and Level 1 (PD user slot).
    prep_table_e64_pf(pdpt, !is_pae, zero_page, supply, input, hw);
    prep_table_e64_pf(pd, true, zero_page, supply, input, hw);

    // Leaf PTE.
    let mut entry = hw.read_entry(index);
    if (entry & PRESENT) == 0 {
        if entry != 0 {
            return false;
        }
        entry = new_entry64(zero_page, false, true, nx_enabled && !legacy);
        hw.replace_mapping(index, entry);
    }
    if (entry & USER) == 0 || ((error & 16) != 0 && (entry & NO_EXECUTE) != 0) {
        return false;
    }
    if (error & 2) != 0 {
        if (entry & SOFT_RO) != 0 {
            return false;
        }
        if (entry & READ_WRITE) == 0 {
            cow_low_e64_pf(index, supply, input, hw);
        }
    }
    hw.invlpg(index);
    true
}

/// Guarded PAE/Compat 64-bit `#PF`: enters fault mode, resolves fault, exits fault mode.
pub fn handle_low_pf_e64_guarded<H: LowPfOps64>(
    index: usize,
    error: u64,
    legacy: bool,
    nx_enabled: bool,
    is_pae: bool,
    zero_page: u64,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> bool {
    supply.fault_enter();
    let ok = resolve_low_pf_e64_core(
        index, error, legacy, nx_enabled, is_pae, zero_page, supply, input, hw,
    );
    supply.fault_exit();
    ok
}

fn high_privatize_table_pf<H: HighPfOps>(
    entry: &mut u64,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> u64 {
    let cur = *entry;
    if (cur & PRESENT) == 0 {
        let page = take_page_core(supply, input, hw)
            .expect("user access has no supplied table page");
        hw.fill_table(page, cur);
        *entry = (page << 12) | PRESENT | READ_WRITE | USER;
        return page;
    }
    let old_page = (cur & ADDR_MASK_64) >> 12;
    if hw.get_ref_count(old_page) > 1 {
        let page = take_page_core(supply, input, hw)
            .expect("user access has no supplied table page");
        hw.fill_table(page, 0);
        let mut index: usize = 0;
        while index < 512 {
            let mut child = hw.read_table(old_page, index);
            if ((child & PRESENT) != 0 || (child & RESERVED) != 0) && (child & FOREIGN) == 0 {
                child &= !READ_WRITE;
                let child_page = (child & ADDR_MASK_64) >> 12;
                hw.inc_shared_count(child_page);
                hw.write_table(old_page, index, child);
            }
            hw.write_table(page, index, child);
            index += 1;
        }
        release_page_core(supply, old_page, hw);
        *entry = (page << 12) | PRESENT | READ_WRITE | USER;
        return page;
    }
    *entry = cur | READ_WRITE;
    old_page
}

fn cow_high_leaf_pf<H: HighPfOps>(
    mut e0: u64,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> u64 {
    let old_page = (e0 & ADDR_MASK_64) >> 12;
    if (e0 & FOREIGN) != 0 || hw.get_ref_count(old_page) > 1 {
        let page = take_page_core(supply, input, hw)
            .expect("user access has no supplied data page");
        hw.copy_phys_page(old_page, page);
        if (e0 & FOREIGN) == 0 {
            release_page_core(supply, old_page, hw);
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
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> Option<u64> {
    let mut e0 = hw.read_table(pt_frame, i0);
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
        hw.write_table(pt_frame, i0, e0);
        return None;
    }
    if write_access && (e0 & READ_WRITE) == 0 {
        e0 = cow_high_leaf_pf(e0, supply, input, hw);
    }
    hw.write_table(pt_frame, i0, e0);
    Some((e0 & ADDR_MASK_64) >> 12)
}

/// Long-mode high (`[1<<39, 1<<47)`) page-fault resolution.
/// Unrolled 3-level table walk + leaf COW.
/// Consumes at most 4 pages from `supply` (PDPT + PD + PT + leaf).
pub fn resolve_high_pf_core<H: HighPfOps>(
    address: u64,
    write_access: bool,
    execute: bool,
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
    let p3 = high_privatize_table_pf(&mut e3, supply, input, hw);
    hw.write_root(i3, e3);

    // Level 2: PDPT entry -> PD frame.
    let i2 = ((address >> 30) & 511) as usize;
    let mut e2 = hw.read_table(p3, i2);
    if e2 == 0 {
        return None;
    }
    let p2 = high_privatize_table_pf(&mut e2, supply, input, hw);
    hw.write_table(p3, i2, e2);

    // Level 1: PD entry -> PT frame.
    let i1 = ((address >> 21) & 511) as usize;
    let mut e1 = hw.read_table(p2, i1);
    if e1 == 0 {
        return None;
    }
    let p1 = high_privatize_table_pf(&mut e1, supply, input, hw);
    hw.write_table(p2, i1, e1);

    // Level 0: PT leaf entry.
    let i0 = ((address >> 12) & 511) as usize;
    resolve_high_leaf_pf(p1, i0, write_access, execute, supply, input, hw)
}

/// Guarded long-mode high `#PF`: enters fault mode, resolves fault, flushes TLB, exits fault mode.
pub fn handle_high_pf_guarded<H: HighPfOps>(
    address: u64,
    write_access: bool,
    execute: bool,
    supply: &mut SupplyCore,
    input: &mut BatchCore,
    hw: &mut H,
) -> bool {
    supply.fault_enter();
    let res = resolve_high_pf_core(address, write_access, execute, supply, input, hw).is_some();
    hw.flush_tlb();
    supply.fault_exit();
    res
}
