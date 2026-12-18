//! Pure, zero-unsafe x86 page-fault resolution core built directly on
//! `crate::paging`, over the live page-table window.
//!
//! Covers all three hardware page-fault paths:
//!   - Legacy 32-bit low-4GiB `#PF` (`≤ 2` reserve pages: 1 PD + 1 leaf)
//!   - PAE/Compat 64-bit low-4GiB `#PF` (`≤ 3` reserve pages: 1 PDPT + 1 PD + 1 leaf)
//!   - Long-mode high 47-bit `#PF` (`≤ 4` reserve pages: 3 tables + 1 leaf)

use crate::core_state::Core;
use arch_abi::PAGE_SIZE;
use crate::hardware::Hardware;
use crate::live_paging::reload_cr3;
use crate::paging::{
    Entry, Entry64, cow_entry_core, flags,
    high_read_table, high_table_core, high_write_table, prepare_tables, release_page, write_entry,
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

/// Low-4GiB page-fault resolution (`index < 0xC0000`), generic over `Entry32` (Legacy)
/// and `Entry64` (PAE/Compat).
pub(crate) fn resolve_low_pf_core<E: Entry, H: Hardware<Slot = E>>(
    ctx: &mut Core<H>,
    index: usize,
    error: u64,
    legacy: bool,
    zero_page: u64,
) -> bool {
    if !prepare_tables(ctx, index, zero_page) {
        return false;
    }

    let mut entry = crate::live_paging::load_entry(&ctx.hw, index);
    if !entry.present() {
        if entry.raw() != 0 {
            return false;
        }
        let nx = E::is_pae() && ctx.state.paging.nx_enabled && !legacy;
        entry = new_entry(zero_page, false, true, nx);
        let _ = write_entry(&mut ctx.hw, index, entry);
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
            // Same guard as `prepare_table`: a nested caller (fault context
            // write) may run with the reserve already spent.
            if !ctx.state.supply.page_available(&mut ctx.state.input) {
                return false;
            }
            cow_entry_core(ctx, index);
        }
    }
    ctx.hw.invlpg(index * PAGE_SIZE);
    true
}

/// Guarded low-4GiB `#PF`: enters fault mode, resolves fault, exits fault mode.
pub(crate) fn handle_low_pf_guarded<E: Entry, H: Hardware<Slot = E>>(
    ctx: &mut Core<H>,
    index: usize,
    error: u64,
    legacy: bool,
    zero_page: u64,
) -> bool {
    ctx.state.supply.core.fault_enter();
    let ok = resolve_low_pf_core(ctx, index, error, legacy, zero_page);
    ctx.state.supply.core.fault_exit();
    ok
}

fn cow_high_leaf_pf<H: Hardware>(
    mut e0: Entry64,
    ctx: &mut Core<H>,
) -> Entry64 {
    let old_page = e0.page_num();
    if e0.is_foreign() || ctx.hw.references(old_page) > 1 {
        let page = ctx.state.supply.take_page(&mut ctx.state.input)
            .expect("user access has no supplied data page");
        crate::live_paging::copy_frame(&mut ctx.hw, old_page, page);
        if !e0.is_foreign() {
            release_page(ctx, old_page);
        }
        e0 = e0.remap_writable_entry(page);
    }
    e0.with_hw_writable()
}

fn resolve_high_leaf_pf<H: Hardware>(
    pt_frame: u64,
    i0: usize,
    write_access: bool,
    execute: bool,
    ctx: &mut Core<H>,
) -> Option<u64> {
    let mut e0 = high_read_table(&mut ctx.hw, pt_frame, i0);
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
        high_write_table(&mut ctx.hw, pt_frame, i0, e0);
        return None;
    }
    if write_access && !e0.hw_writable() {
        e0 = cow_high_leaf_pf(e0, ctx);
    }
    high_write_table(&mut ctx.hw, pt_frame, i0, e0);
    Some(e0.page_num())
}

/// Long-mode high (`[1<<39, 1<<47)`) page-fault resolution.
/// Unrolled 3-level table walk + leaf COW.
/// Consumes at most 4 pages from `supply` (PDPT + PD + PT + leaf).
pub(crate) fn resolve_high_pf_core<H: Hardware>(
    address: u64,
    write_access: bool,
    execute: bool,
    ctx: &mut Core<H>,
) -> Option<u64> {
    if address < HIGH_START || address >= HIGH_END {
        return None;
    }

    // Level 3: PML4 entry -> PDPT frame.
    let i3 = (address >> 39) as usize;
    let mut e3 = crate::live_paging::pml4_entry(&mut ctx.hw, i3);
    if e3.0 == 0 {
        return None;
    }
    let p3 = high_table_core(ctx, &mut e3)
        .expect("user access has no supplied table page");
    crate::live_paging::set_pml4_entry(&mut ctx.hw, i3, e3);

    // Level 2: PDPT entry -> PD frame.
    let i2 = ((address >> 30) & 511) as usize;
    let mut e2 = high_read_table(&mut ctx.hw, p3, i2);
    if e2.0 == 0 {
        return None;
    }
    let p2 = high_table_core(ctx, &mut e2)
        .expect("user access has no supplied table page");
    high_write_table(&mut ctx.hw, p3, i2, e2);

    // Level 1: PD entry -> PT frame.
    let i1 = ((address >> 21) & 511) as usize;
    let mut e1 = high_read_table(&mut ctx.hw, p2, i1);
    if e1.0 == 0 {
        return None;
    }
    let p1 = high_table_core(ctx, &mut e1)
        .expect("user access has no supplied table page");
    high_write_table(&mut ctx.hw, p2, i1, e1);

    // Level 0: PT leaf entry.
    let i0 = ((address >> 12) & 511) as usize;
    resolve_high_leaf_pf(p1, i0, write_access, execute, ctx)
}

/// Guarded long-mode high `#PF`: enters fault mode, resolves fault, flushes TLB, exits fault mode.
pub(crate) fn handle_high_pf_guarded<H: Hardware>(
    address: u64,
    write_access: bool,
    execute: bool,
    ctx: &mut Core<H>,
) -> bool {
    ctx.state.supply.core.fault_enter();
    let res = resolve_high_pf_core(address, write_access, execute, ctx).is_some();
    reload_cr3(&mut ctx.hw);
    ctx.state.supply.core.fault_exit();
    res
}
