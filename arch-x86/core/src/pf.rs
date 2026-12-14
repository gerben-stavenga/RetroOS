//! Pure, zero-unsafe x86 page-fault resolution core built directly on
//! `crate::paging` (`PagingOps<E>` and `HighTableOps`).
//!
//! Covers all three hardware page-fault paths:
//!   - Legacy 32-bit low-4GiB `#PF` (`≤ 2` reserve pages: 1 PD + 1 leaf)
//!   - PAE/Compat 64-bit low-4GiB `#PF` (`≤ 3` reserve pages: 1 PDPT + 1 PD + 1 leaf)
//!   - Long-mode high 47-bit `#PF` (`≤ 4` reserve pages: 3 tables + 1 leaf)

use arch_abi::backend::PageSupplyOps;
use arch_abi::page_supply::PageInput;
use crate::paging::{
    CoreCpuMode, CpuPaging, Entry, Entry64, HighTableOps, PAGE_TABLE_BASE_IDX, PagingOps,
    cow_entry_core, flags, high_copy_phys_page, high_read_table, high_table_core,
    high_write_table, release_page_high, write_entry,
};

const BLOCKED: u64 = 1 << 8;
const RESERVED: u64 = flags::NO_ACCESS;
const HIGH_START: u64 = 1 << 39;
const HIGH_END: u64 = 1 << 47;

fn new_entry<E: Entry>(ppage: u64, rw: bool, user: bool, nx: bool) -> E {
    let mut raw = (ppage << 12) | flags::PRESENT;
    if rw { raw |= flags::READ_WRITE; }
    if user { raw |= flags::USER; }
    if nx { raw |= flags::NO_EXECUTE; }
    E::from_raw(raw)
}

fn prep_table<E: Entry, S: PageSupplyOps, H: PagingOps<E>>(
    cpu: &mut CpuPaging,
    entries: &mut [E],
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
    slot: usize,
    user: bool,
    zero_page: u64,
) {
    if !entries[slot].present() {
        let _ = write_entry(entries, hw, slot, new_entry(zero_page, false, user, false));
        hw.flush_tlb(cpu, entries);
    }
    if !entries[slot].hw_writable() {
        cow_entry_core(cpu, entries, supply, input, hw, slot);
    }
}

/// Low-4GiB page-fault resolution (`index < 0xC0000`), generic over `Entry32` (Legacy)
/// and `Entry64` (PAE/Compat).
pub(crate) fn resolve_low_pf_core<E: Entry, S: PageSupplyOps, H: PagingOps<E>>(
    cpu: &mut CpuPaging,
    entries: &mut [E],
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
    index: usize,
    error: u64,
    legacy: bool,
    zero_page: u64,
) -> bool {
    let epp = E::epp();
    let pd = PAGE_TABLE_BASE_IDX + index / epp;
    if E::is_pae() {
        let pdpt = PAGE_TABLE_BASE_IDX + pd / epp;
        prep_table(cpu, entries, supply, input, hw, pdpt, cpu.mode != CoreCpuMode::Pae, zero_page);
    }
    prep_table(cpu, entries, supply, input, hw, pd, true, zero_page);

    let mut entry = entries[index];
    if !entry.present() {
        if entry.raw() != 0 {
            return false;
        }
        let nx = E::is_pae() && cpu.nx_enabled && !legacy;
        entry = new_entry(zero_page, false, true, nx);
        let _ = write_entry(entries, hw, index, entry);
    }
    let raw = entry.raw();
    if (raw & flags::USER) == 0 || (E::is_pae() && (error & 16) != 0 && (raw & flags::NO_EXECUTE) != 0) {
        return false;
    }
    if (error & 2) != 0 {
        if (raw & flags::SOFT_RO) != 0 {
            return false;
        }
        if !entry.hw_writable() {
            cow_entry_core(cpu, entries, supply, input, hw, index);
        }
    }
    hw.invlpg(index);
    true
}

/// Guarded low-4GiB `#PF`: enters fault mode, resolves fault, exits fault mode.
pub(crate) fn handle_low_pf_guarded<E: Entry, S: PageSupplyOps, H: PagingOps<E>>(
    cpu: &mut CpuPaging,
    entries: &mut [E],
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
    index: usize,
    error: u64,
    legacy: bool,
    zero_page: u64,
) -> bool {
    supply.fault_enter();
    let ok = resolve_low_pf_core(cpu, entries, supply, input, hw, index, error, legacy, zero_page);
    supply.fault_exit();
    ok
}

fn cow_high_leaf_pf<S: PageSupplyOps, H: HighTableOps>(
    mut e0: Entry64,
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
) -> Entry64 {
    let old_page = e0.page_num();
    if e0.is_foreign() || supply.references(old_page) > 1 {
        let page = supply.take_page(input)
            .expect("user access has no supplied data page");
        high_copy_phys_page(hw, old_page, page);
        if !e0.is_foreign() {
            release_page_high(supply, hw, old_page);
        }
        e0 = e0.remap_writable_entry(page);
    }
    e0.with_hw_writable()
}

fn resolve_high_leaf_pf<S: PageSupplyOps, H: HighTableOps>(
    pt_frame: u64,
    i0: usize,
    write_access: bool,
    execute: bool,
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
) -> Option<u64> {
    let mut e0 = high_read_table(hw, pt_frame, i0);
    if e0.0 == 0 {
        return None;
    }
    if !e0.is_present() {
        if (e0.0 & RESERVED) == 0 || (e0.0 & BLOCKED) != 0 {
            return None;
        }
        e0 = Entry64((e0.0 & !RESERVED) | flags::PRESENT);
    }
    if (e0.0 & flags::USER) == 0
        || (write_access && (e0.0 & flags::SOFT_RO) != 0)
        || (execute && (e0.0 & flags::NO_EXECUTE) != 0)
    {
        high_write_table(hw, pt_frame, i0, e0);
        return None;
    }
    if write_access && !e0.hw_writable() {
        e0 = cow_high_leaf_pf(e0, supply, input, hw);
    }
    high_write_table(hw, pt_frame, i0, e0);
    Some(e0.page_num())
}

/// Long-mode high (`[1<<39, 1<<47)`) page-fault resolution.
/// Unrolled 3-level table walk + leaf COW.
/// Consumes at most 4 pages from `supply` (PDPT + PD + PT + leaf).
pub(crate) fn resolve_high_pf_core<S: PageSupplyOps, H: HighTableOps>(
    address: u64,
    write_access: bool,
    execute: bool,
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
) -> Option<u64> {
    if address < HIGH_START || address >= HIGH_END {
        return None;
    }

    // Level 3: PML4 entry -> PDPT frame.
    let i3 = (address >> 39) as usize;
    let mut e3 = hw.read_root(i3);
    if e3.0 == 0 {
        return None;
    }
    let p3 = high_table_core(supply, input, &mut e3, hw)
        .expect("user access has no supplied table page");
    hw.write_root(i3, e3);

    // Level 2: PDPT entry -> PD frame.
    let i2 = ((address >> 30) & 511) as usize;
    let mut e2 = high_read_table(hw, p3, i2);
    if e2.0 == 0 {
        return None;
    }
    let p2 = high_table_core(supply, input, &mut e2, hw)
        .expect("user access has no supplied table page");
    high_write_table(hw, p3, i2, e2);

    // Level 1: PD entry -> PT frame.
    let i1 = ((address >> 21) & 511) as usize;
    let mut e1 = high_read_table(hw, p2, i1);
    if e1.0 == 0 {
        return None;
    }
    let p1 = high_table_core(supply, input, &mut e1, hw)
        .expect("user access has no supplied table page");
    high_write_table(hw, p2, i1, e1);

    // Level 0: PT leaf entry.
    let i0 = ((address >> 12) & 511) as usize;
    resolve_high_leaf_pf(p1, i0, write_access, execute, supply, input, hw)
}

/// Guarded long-mode high `#PF`: enters fault mode, resolves fault, flushes TLB, exits fault mode.
pub(crate) fn handle_high_pf_guarded<S: PageSupplyOps, H: HighTableOps>(
    address: u64,
    write_access: bool,
    execute: bool,
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
) -> bool {
    supply.fault_enter();
    let res = resolve_high_pf_core(address, write_access, execute, supply, input, hw).is_some();
    hw.invalidate_tlb();
    supply.fault_exit();
    res
}
