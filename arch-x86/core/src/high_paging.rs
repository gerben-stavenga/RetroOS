//! Sparse long-mode user mappings outside the compatibility kernel's PML4 slot.
//! Nonpresent reservation entries describe a uniform subtree without allocating
//! its lower tables. Fork shares tables; mutations and write faults deshare them.
#![forbid(unsafe_code)]

use crate::core_state::Core;
use crate::hardware::Hardware;
use crate::live_paging::{self as paging, Entry, Entry64, flags::*};
use arch_abi::{MappingError, UserPage};
use arch_ring0::MappingFailure;
use arch_ring0::page_entry::{Backing, PageEntry, PhysicalFrame};

pub const START: u64 = 1 << 39;
pub const END: u64 = 1 << 47;
const RESERVED: u64 = 1 << 10;
const BLOCKED: u64 = 1 << 8; // software: uniform NoAccess mapping

fn supported(cpu: &paging::CpuPaging) -> bool {
    cpu.mode == paging::CpuMode::Compat
}

pub(crate) fn swap<H: Hardware>(ctx: &mut Core<H>, high: &mut [Entry64]) {
    let _paging = ctx.hw.lock();
    if !ctx.state.paging.is_pae() { return; }
    for offset in 0..high.len() {
        let index = offset + 1;
        let old = paging::pml4_entry(&ctx.hw, index);
        paging::set_pml4_entry(&mut ctx.hw, index, high[offset]);
        high[offset] = old;
    }
}

pub(crate) fn fork<H: Hardware<Slot = E>, E: Entry>(ctx: &mut Core<H>, high: &mut [Entry64]) {
    let _paging = ctx.hw.lock();
    if ctx.state.paging.is_pae() {
        crate::paging::high_fork_core(high, &mut ctx.hw);
    }
}

pub(crate) fn clean<H: Hardware<Slot = E>, E: Entry>(ctx: &mut Core<H>) {
    let _paging = ctx.hw.lock();
    if ctx.state.paging.is_pae() {
        crate::paging::high_clean_core(ctx);
    }
}

pub(crate) fn resolve<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    address: u64,
    write_access: bool,
    execute: bool,
) -> Option<u64> {
    crate::page_fault::resolve_high_pf_core(address, write_access, execute, ctx)
}

pub(crate) fn fault<H: Hardware<Slot = E>, E: Entry>(ctx: &mut Core<H>, address: u64, error: u64) -> bool {
    let _paging = ctx.hw.lock();
    if !supported(&ctx.state.paging) || error & 8 != 0 { return false; }
    crate::page_fault::handle_high_pf_guarded(address, error & 2 != 0, error & 16 != 0, ctx)
}

fn decode_uniform(zero: PhysicalFrame, entry: Entry64) -> Result<PageEntry, MappingError> {
    if entry.raw() == 0 { return Ok(PageEntry::Absent); }
    if entry.raw() & RESERVED == 0 { return Ok(PageEntry::Intercepted); }
    let decoded = crate::mapping::decode(zero, Entry64((entry.raw() & !RESERVED & !BLOCKED) | PRESENT), false)?;
    if entry.raw() & BLOCKED != 0 {
        match decoded {
            PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => Ok(PageEntry::NoAccess(m)),
            _ => Err(MappingError::InvalidFrame),
        }
    } else {
        Ok(decoded)
    }
}

fn encode_uniform<H: Hardware>(ctx: &Core<H>, page: UserPage, entry: PageEntry) -> Result<Entry64, MappingError> {
    let mut encoded = crate::mapping::encode::<H, Entry64>(ctx, page, entry)?;
    match entry {
        PageEntry::Absent => encoded.0 = 0,
        PageEntry::Intercepted => (),
        _ => {
            encoded.set_present(false);
            encoded.set_flag(RESERVED, true);
            encoded.set_flag(BLOCKED, matches!(entry, PageEntry::NoAccess(_)));
        }
    }
    Ok(encoded)
}

pub(crate) fn read_run<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    zero: PhysicalFrame,
    page: UserPage,
    maximum: usize,
) -> Result<(PageEntry, usize), MappingError> {
    let _paging = ctx.hw.lock();
    if !supported(&ctx.state.paging) { return Err(MappingError::Unsupported); }
    let address = page.address();
    let mut entry = paging::pml4_entry(&ctx.hw, (address >> 39) as usize);
    let mut inherited_cow = false;
    let mut level: u32 = 3;
    loop {
        if !entry.present() {
            let span = 1u64 << (12 + 9 * level);
            let remaining = ((span - (address & (span - 1))) / 4096).min(maximum as u64) as usize;
            let mut decoded = decode_uniform(zero, entry)?;
            if inherited_cow
                && let PageEntry::Writable(m) = decoded
                && matches!(m.backing, Backing::Owned(_))
            {
                decoded = PageEntry::CopyOnWrite(m);
            }
            return Ok((decoded, remaining));
        }
        if level == 0 {
            return Ok((crate::mapping::decode(zero, entry, inherited_cow)?, 1));
        }
        inherited_cow |= !entry.hw_writable();
        let index = ((address >> (12 + 9 * (level - 1))) & 511) as usize;
        entry = paging::read_slot_in(&mut ctx.hw, entry.page(), index);
        level -= 1;
    }
}

struct Run {
    start: u64,
    end: u64,
    encoded: Entry64,
    owned: Option<u64>,
}

fn write_entry<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    run: &Run,
    entry: &mut Entry64,
    level: u32,
    base: u64,
    completed: &mut usize,
) -> Result<(), MappingError> {
    let span = 1u64 << (12 + 9 * level);
    if let Some(frame) = run.owned && !ctx.hw.retain(frame) {
        return Err(MappingError::InvalidFrame);
    }
    let old = core::mem::replace(entry, run.encoded);
    crate::paging::high_release_core(ctx, old, level);
    *completed = ((run.end.min(base + span) - run.start) / 4096) as usize;
    Ok(())
}

fn update_level<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    run: &Run,
    entry: &mut Entry64,
    level: u32,
    base: u64,
    completed: &mut usize,
) -> Result<(), MappingError> {
    let span = 1u64 << (12 + 9 * level);
    if level == 0 || (run.owned.is_none() && run.start <= base && run.end >= base + span) {
        return write_entry(ctx, run, entry, level, base, completed);
    }
    let table_page = crate::paging::high_table_core(ctx, entry).ok_or(MappingError::NeedPages)?;
    let child_span = 1u64 << (12 + 9 * (level - 1));
    let first = ((run.start.max(base) - base) / child_span) as usize;
    let last = ((run.end.min(base + span) - base).div_ceil(child_span)) as usize;
    for index in first..last {
        let mut child = paging::read_slot_in(&mut ctx.hw, table_page, index);
        let result = update_level(ctx, run, &mut child, level - 1, base + index as u64 * child_span, completed);
        paging::write_slot_in(&mut ctx.hw, table_page, index, child);
        result?;
    }
    Ok(())
}

pub(crate) fn fill<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    page: UserPage,
    count: usize,
    incoming: PageEntry,
) -> Result<(), MappingFailure> {
    let _paging = ctx.hw.lock();
    let fail = |error| MappingFailure { completed: 0, error };
    if !supported(&ctx.state.paging) { return Err(fail(MappingError::Unsupported)); }
    let encoded = encode_uniform(ctx, page, incoming).map_err(fail)?;
    let owned = match incoming {
        PageEntry::NoAccess(m) | PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => {
            match m.backing { Backing::Owned(f) => Some(f.number()), Backing::Borrowed(_) => None }
        }
        _ => None,
    };
    let run = Run { start: page.address(), end: page.address() + count as u64 * 4096, encoded, owned };
    let mut completed = 0;
    for index in (run.start >> 39) as usize..run.end.div_ceil(1 << 39) as usize {
        let mut entry = paging::pml4_entry(&ctx.hw, index);
        let result = update_level(ctx, &run, &mut entry, 3, (index as u64) << 39, &mut completed);
        paging::set_pml4_entry(&mut ctx.hw, index, entry);
        result.map_err(|error| MappingFailure { completed, error })?;
    }
    Ok(())
}
