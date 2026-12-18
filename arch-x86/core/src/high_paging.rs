//! Sparse long-mode user mappings outside the compatibility kernel's PML4 slot.
//! Rust remains 32-bit: table and data access uses a temporary physical window.
//! Nonpresent reservation entries describe a uniform subtree without allocating
//! its lower tables. Fork shares tables; mutations and write faults deshare them.
#![forbid(unsafe_code)]
use crate::hardware::Hardware;
use crate::live_paging::flags::*;
use crate::live_paging::{self as paging, Entry, Entry64};

pub const START: u64 = 1 << 39;
pub const END: u64 = 1 << 47;
const RESERVED: u64 = 1 << 10;
const BLOCKED: u64 = 1 << 8; // software: uniform NoAccess mapping

#[repr(C)]
pub struct Request {
    pub address: u64,
    pub length: u64,
    pub to_user: bool,
    pub buffer: usize,
    pub result: i32,
}

fn supported(cpu: &paging::CpuPaging) -> bool {
    cpu.mode == paging::CpuMode::Compat
}

// The save area still fits in the union's legacy 768-dword storage.
pub(crate) fn swap<H: Hardware>(
    ctx: &mut Core<H>,
    high: &mut [Entry64],
) {
    let _paging = ctx.hw.lock();
    if !ctx.state.paging.is_pae() {
        return;
    }
    let mut offset = 0usize;
    while offset < high.len() {
        let index = offset + 1;
        let old = crate::live_paging::pml4_entry(&mut ctx.hw, index);
        crate::live_paging::set_pml4_entry(&mut ctx.hw, index, high[offset]);
        high[offset] = old;
        offset += 1;
    }
}

pub(crate) fn fork<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    high: &mut [Entry64],
) {
    let _paging = ctx.hw.lock();
    if !ctx.state.paging.is_pae() {
        return;
    }
    crate::paging::high_fork_core(high, &mut ctx.hw);
}

pub(crate) fn clean<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
) {
    let _paging = ctx.hw.lock();
    if !ctx.state.paging.is_pae() {
        return;
    }
    crate::paging::high_clean_core(ctx);
}

pub(crate) fn resolve<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    address: u64,
    write_access: bool,
    execute: bool,
) -> Option<u64> {
    crate::pf::resolve_high_pf_core(address, write_access, execute, ctx)
}

pub(crate) fn fault<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    address: u64,
    error: u64,
) -> bool {
    let _paging = ctx.hw.lock();
    if !supported(&ctx.state.paging) || error & 8 != 0 {
        return false;
    }
    crate::pf::handle_high_pf_guarded(address, error & 2 != 0, error & 16 != 0, ctx)
}

/// Byte access is independent of mapping policy.
pub(crate) fn request<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    request: &Request,
) -> i32 {
    let _paging = ctx.hw.lock();
    let result = copy_request(ctx, request);
    // A failed copy can still have privatized and written its initial pages.
    if request.to_user {
        paging::flush_tlb_for(ctx);
    }
    result
}

fn resolve_high_read<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    zero: PhysicalFrame,
    address: u64,
) -> Option<u64> {
    let Ok(page) = UserPage::new(address & !4095) else {
        panic!("unaligned high page");
    };
    match read_run(ctx, zero, page, 1) {
        Ok((PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m), _)) => {
            Some(m.backing.frame().number())
        }
        _ => None,
    }
}

fn copy_request<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    request: &Request,
) -> i32 {
    let Some(end) = request.address.checked_add(request.length) else {
        return -22;
    };
    let low = end <= 0xc0000000;
    if !low && (request.address < START || end > END || !supported(&ctx.state.paging)) {
        return -22;
    }
    let Ok(zero) = PhysicalFrame::new(paging::physical_page_in(&mut ctx.hw, H::zero_page())) else {
        panic!("invalid zero frame");
    };
    let mut offset = 0;
    let mut err = 0;
    while offset < request.length {
        let address = request.address + offset;
        let page = if low {
            crate::mapping::resolve(ctx, address, request.to_user)
        } else if request.to_user {
            resolve(ctx, address, true, false)
        } else {
            resolve_high_read(ctx, zero, address)
        };
        let Some(page) = page else {
            err = -14;
            break;
        };
        let at = (address & 4095) as usize;
        let count = (request.length - offset).min((4096 - at) as u64) as usize;
        let Some(buffer) = request.buffer.checked_add(offset as usize) else {
            err = -22;
            break;
        };
        if !paging::transfer(&mut ctx.hw, page, at, buffer, count, request.to_user) {
            err = -22;
            break;
        }
        offset += count as u64;
    }
    err
}

use crate::core_state::Core;
use arch_abi::{
    MappingError, MappingFailure, UserPage,
    page_entry::{Backing, PageEntry, PhysicalFrame},
};

fn decode_uniform(zero: PhysicalFrame, entry: Entry64) -> Result<PageEntry, MappingError> {
    if entry.raw() == 0 {
        return Ok(PageEntry::Absent);
    }
    if entry.raw() & RESERVED == 0 {
        return Ok(PageEntry::Intercepted);
    }
    let decoded = crate::mapping::decode(zero, Entry64((entry.raw() & !RESERVED & !BLOCKED) | PRESENT), false)?;
    if entry.raw() & BLOCKED != 0 {
        match decoded {
            PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => {
                Ok(PageEntry::NoAccess(m))
            }
            _ => Err(MappingError::InvalidFrame),
        }
    } else {
        Ok(decoded)
    }
}

fn encode_uniform<H: Hardware>(
    ctx: &Core<H>,
    page: UserPage,
    entry: PageEntry,
) -> Result<Entry64, MappingError> {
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
    if !supported(&mut ctx.state.paging) {
        return Err(MappingError::Unsupported);
    }
    let address = page.address();
    let mut entry = crate::live_paging::pml4_entry(&mut ctx.hw, (address >> 39) as usize);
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

/// Repeated borrowed leaves can be represented by a nonpresent uniform subtree.
/// Owned leaves retain one reference per occurrence, so they expand to leaves.
/// The mapping trap invalidates translations after the entire operation,
/// including any committed prefix on failure.
pub(crate) fn fill<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    page: UserPage,
    count: usize,
    incoming: PageEntry,
) -> Result<(), MappingFailure> {
    let _paging = ctx.hw.lock();
    let fail = |error| MappingFailure { completed: 0, error };
    if !supported(&ctx.state.paging) {
        return Err(fail(MappingError::Unsupported));
    }
    let encoded = encode_uniform(ctx, page, incoming).map_err(fail)?;
    let owned = match incoming {
        PageEntry::NoAccess(m) | PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => {
            if let Backing::Owned(frame) = m.backing {
                Some(frame.number())
            } else {
                None
            }
        }
        _ => None,
    };
    let run = Run { start: page.address(), end: page.address() + count as u64 * 4096, encoded, owned };
    let mut completed = 0;
    let mut index = (run.start >> 39) as usize;
    let end_index = run.end.div_ceil(1 << 39) as usize;
    while index < end_index {
        let mut entry = crate::live_paging::pml4_entry(&ctx.hw, index);
        let result = update_l3(ctx, &run, &mut entry, (index as u64) << 39, &mut completed);
        crate::live_paging::set_pml4_entry(&mut ctx.hw, index, entry);
        result.map_err(|error| MappingFailure { completed, error })?;
        index += 1;
    }
    Ok(())
}

/// One `fill`: the page range and the uniform entry written across it.
struct Run {
    start: u64,
    end: u64,
    encoded: Entry64,
    owned: Option<u64>,
}

/// Write the run's entry into `entry`, a slot at `level` covering `base`.
fn write_entry<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    run: &Run,
    entry: &mut Entry64,
    level: u32,
    base: u64,
    completed: &mut usize,
) -> Result<(), MappingError> {
    let span = 1u64 << (12 + 9 * level);
    if let Some(frame) = run.owned
        && !ctx.hw.retain(frame)
    {
        return Err(MappingError::InvalidFrame);
    }
    let old = *entry;
    *entry = run.encoded;
    crate::paging::high_release_core(ctx, old, level);
    *completed = ((run.end.min(base + span) - run.start) / 4096) as usize;
    Ok(())
}

/// Return a private child table of `entry`. A reserved parent expands into 512
/// identical reservation markers. A shared table retains its children before being copied.
fn table<H: Hardware<Slot = E>, E: Entry>(ctx: &mut Core<H>, entry: &mut Entry64) -> Result<u64, MappingError> {
    crate::paging::high_table_core(ctx, entry)
        .ok_or(MappingError::NeedPages)
}

/// The run's children of a 2 MiB slot: 4 KiB leaves.
fn update_l1<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    run: &Run,
    entry: &mut Entry64,
    base: u64,
    completed: &mut usize,
) -> Result<(), MappingError> {
    let span = 1u64 << 21;
    if run.owned.is_none() && run.start <= base && run.end >= base + span {
        return write_entry(ctx, run, entry, 1, base, completed);
    }
    let table_page = table(ctx, entry)?;
    let child_span = 1u64 << 12;
    let first = ((run.start.max(base) - base) / child_span) as usize;
    let last = ((run.end.min(base + span) - base).div_ceil(child_span)) as usize;
    let mut index = first;
    while index < last {
        let mut child = paging::read_slot_in(&mut ctx.hw, table_page, index);
        let result = write_entry(ctx, run, &mut child, 0, base + index as u64 * child_span, completed);
        paging::write_slot_in(&mut ctx.hw, table_page, index, child);
        result?;
        index += 1;
    }
    Ok(())
}

/// The run's children of a 1 GiB slot: 2 MiB slots.
fn update_l2<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    run: &Run,
    entry: &mut Entry64,
    base: u64,
    completed: &mut usize,
) -> Result<(), MappingError> {
    let span = 1u64 << 30;
    if run.owned.is_none() && run.start <= base && run.end >= base + span {
        return write_entry(ctx, run, entry, 2, base, completed);
    }
    let table_page = table(ctx, entry)?;
    let child_span = 1u64 << 21;
    let first = ((run.start.max(base) - base) / child_span) as usize;
    let last = ((run.end.min(base + span) - base).div_ceil(child_span)) as usize;
    let mut index = first;
    while index < last {
        let mut child = paging::read_slot_in(&mut ctx.hw, table_page, index);
        let result = update_l1(ctx, run, &mut child, base + index as u64 * child_span, completed);
        paging::write_slot_in(&mut ctx.hw, table_page, index, child);
        result?;
        index += 1;
    }
    Ok(())
}

/// The run's children of a 512 GiB PML4 slot: 1 GiB slots.
fn update_l3<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    run: &Run,
    entry: &mut Entry64,
    base: u64,
    completed: &mut usize,
) -> Result<(), MappingError> {
    let span = 1u64 << 39;
    if run.owned.is_none() && run.start <= base && run.end >= base + span {
        return write_entry(ctx, run, entry, 3, base, completed);
    }
    let table_page = table(ctx, entry)?;
    let child_span = 1u64 << 30;
    let first = ((run.start.max(base) - base) / child_span) as usize;
    let last = ((run.end.min(base + span) - base).div_ceil(child_span)) as usize;
    let mut index = first;
    while index < last {
        let mut child = paging::read_slot_in(&mut ctx.hw, table_page, index);
        let result = update_l2(ctx, run, &mut child, base + index as u64 * child_span, completed);
        paging::write_slot_in(&mut ctx.hw, table_page, index, child);
        result?;
        index += 1;
    }
    Ok(())
}
