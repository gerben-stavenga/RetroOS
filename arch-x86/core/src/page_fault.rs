//! Pure, zero-unsafe x86 page-fault resolution over the live page-table window.

use crate::core_state::Core;
use crate::hardware::Hardware;
use crate::live_paging::{self, reload_cr3};
use crate::paging::{
    Entry, Entry64, cow_entry_core, flags, high_read_table, high_table_core, high_write_table,
    prepare_tables, release_page, write_entry,
};
use arch_abi::PAGE_SIZE;

const BLOCKED: u64 = 1 << 8;
const RESERVED: u64 = flags::NO_ACCESS;

pub(crate) fn resolve_low_pf_core<E: Entry, H: Hardware<Slot = E>>(
    ctx: &mut Core<H>,
    index: usize,
    error: u64,
    legacy: bool,
    zero_page: u64,
) -> bool {
    if !prepare_tables(ctx, index, zero_page) { return false; }
    let mut entry = live_paging::load_entry(&ctx.hw, index);
    if !entry.present() {
        if entry.raw() != 0 { return false; }
        let mut raw = (zero_page << 12) | flags::PRESENT | flags::USER;
        if E::is_pae() && ctx.state.paging.nx_enabled && !legacy { raw |= flags::NO_EXECUTE; }
        entry = E::from_raw(raw);
        let _ = write_entry(&mut ctx.hw, index, entry);
    }
    let raw = entry.raw();
    if raw & flags::USER == 0 || (E::is_pae() && error & 16 != 0 && raw & flags::NO_EXECUTE != 0) {
        return false;
    }
    if error & 2 != 0 {
        if raw & flags::SOFT_RO != 0 { return false; }
        if !entry.hw_writable() {
            if !ctx.state.supply.page_available(&ctx.state.input) { return false; }
            cow_entry_core(ctx, index);
        }
    }
    ctx.hw.invlpg(index * PAGE_SIZE);
    true
}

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

pub(crate) fn resolve_high_pf_core<H: Hardware>(
    address: u64,
    write_access: bool,
    execute: bool,
    ctx: &mut Core<H>,
) -> Option<u64> {
    if !(crate::high_paging::START..crate::high_paging::END).contains(&address) { return None; }
    let i3 = (address >> 39) as usize;
    let mut e3 = live_paging::pml4_entry(&ctx.hw, i3);
    if e3.0 == 0 { return None; }
    let mut table = high_table_core(ctx, &mut e3).expect("user access has no supplied table page");
    live_paging::set_pml4_entry(&mut ctx.hw, i3, e3);
    let mut found = true;
    for shift in [30u32, 21] {
        let idx = ((address >> shift) & 511) as usize;
        let mut entry = high_read_table(&mut ctx.hw, table, idx);
        if entry.0 == 0 { found = false; break; }
        let next = high_table_core(ctx, &mut entry).expect("user access has no supplied table page");
        high_write_table(&mut ctx.hw, table, idx, entry);
        table = next;
    }
    if !found { return None; }
    let i0 = ((address >> 12) & 511) as usize;
    let mut e0 = high_read_table(&mut ctx.hw, table, i0);
    if e0.0 == 0 { return None; }
    if !e0.is_present() {
        if e0.0 & RESERVED == 0 || e0.0 & BLOCKED != 0 { return None; }
        e0 = Entry64((e0.0 & !RESERVED) | flags::PRESENT);
    }
    if e0.0 & flags::USER == 0 || (write_access && e0.0 & flags::SOFT_RO != 0) || (execute && e0.0 & flags::NO_EXECUTE != 0) {
        high_write_table(&mut ctx.hw, table, i0, e0);
        return None;
    }
    if write_access && !e0.hw_writable() {
        let old_page = e0.page_num();
        if e0.is_foreign() || ctx.hw.references(old_page) > 1 {
            let page = ctx.state.supply.take_page(&mut ctx.state.input).expect("user access has no supplied data page");
            live_paging::copy_frame(&mut ctx.hw, old_page, page);
            if !e0.is_foreign() { release_page(ctx, old_page); }
            e0 = e0.remap_writable_entry(page);
        }
        e0 = e0.with_hw_writable();
    }
    high_write_table(&mut ctx.hw, table, i0, e0);
    Some(e0.page_num())
}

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
