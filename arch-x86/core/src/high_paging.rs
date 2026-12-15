//! Sparse long-mode user mappings outside the compatibility kernel's PML4 slot.
//! Rust remains 32-bit: table and data access uses a temporary physical window.
//! Nonpresent reservation entries describe a uniform subtree without allocating
//! its lower tables. Fork shares tables; mutations and write faults deshare them.
#![forbid(unsafe_code)]
use crate::hardware::PageHardware;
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
pub(crate) fn swap<H: PageHardware>(hw: &mut H, cpu: &paging::CpuPaging, high: &mut [Entry64]) {
    let _paging = hw.lock();
    if !cpu.is_pae() {
        return;
    }
    let mut offset = 0usize;
    while offset < high.len() {
        let index = offset + 1;
        let old = hw.root(index);
        hw.set_root(index, high[offset]);
        high[offset] = old;
        offset += 1;
    }
}

impl<H: PageHardware> crate::paging::HighTableOps for H {
    #[inline]
    fn read_root(&self, index: usize) -> Entry64 {
        PageHardware::root(self, index)
    }
    #[inline]
    fn write_root(&mut self, index: usize, entry: Entry64) {
        PageHardware::set_root(self, index, entry);
    }
    #[inline]
    fn temp_swap_in(&mut self, page: u64) -> (u64, &mut [u8; paging::PAGE_SIZE]) {
        let saved = PageHardware::swap_temp_entry(self, Entry64::new(page, true, false)).page();
        let temp = PageHardware::temp_address(self);
        PageHardware::invlpg(self, temp);
        (saved, PageHardware::temp_buffer(self))
    }
    #[inline]
    fn invalidate_tlb(&mut self) {
        PageHardware::flush_tlb(self);
    }
}

pub(crate) fn fork<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    _entries: &mut [E],
    high: &mut [Entry64],
) {
    let _paging = hw.lock();
    if !state.paging.is_pae() {
        return;
    }
    crate::paging::high_fork_core(&mut state.supply, high, hw);
}

fn release<H: PageHardware, E: Entry>(
    hw: &mut H,
    _cpu: &mut paging::CpuPaging,
    supply: &mut arch_abi::backend::PageSupply,
    _entries: &mut [E],
    entry: Entry64,
    level: u32,
) {
    crate::paging::high_release_core(supply, entry, level, hw);
}

pub(crate) fn clean<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    _entries: &mut [E],
) {
    let _paging = hw.lock();
    if !state.paging.is_pae() {
        return;
    }
    crate::paging::high_clean_core(&mut state.supply, hw);
}

// Return a private child table. A reserved parent expands into 512 identical
// reservation markers. A shared table retains its children before being copied.
fn table<H: PageHardware, E: Entry>(
    hw: &mut H,
    _cpu: &mut paging::CpuPaging,
    supply: &mut arch_abi::backend::PageSupply,
    input: &mut arch_abi::page_supply::PageInput,
    _entries: &mut [E],
    entry: &mut Entry64,
) -> Result<u64, i32> {
    crate::paging::high_table_core(supply, input, entry, hw).ok_or(-11)
}

pub(crate) fn resolve<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    _entries: &mut [E; paging::NUM_PAGES],
    address: u64,
    write_access: bool,
    execute: bool,
) -> Option<u64> {
    crate::pf::resolve_high_pf_core(address, write_access, execute, &mut state.supply, &mut state.input, hw)
}

pub(crate) fn fault<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    _entries: &mut [E; paging::NUM_PAGES],
    address: u64,
    error: u64,
) -> bool {
    let _paging = hw.lock();
    if !supported(&state.paging) || error & 8 != 0 {
        return false;
    }
    crate::pf::handle_high_pf_guarded(
        address,
        error & 2 != 0,
        error & 16 != 0,
        &mut state.supply,
        &mut state.input,
        hw,
    )
}

/// Byte access is independent of mapping policy.
pub(crate) fn request<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    request: &Request,
) -> i32 {
    let _paging = hw.lock();
    let result = copy_request(hw, state, entries, request);
    // A failed copy can still have privatized and written its initial pages.
    if request.to_user {
        paging::flush_tlb_for(hw, &mut state.paging, entries);
    }
    result
}

fn resolve_high_read<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    zero: PhysicalFrame,
    address: u64,
) -> Option<u64> {
    let Ok(page) = UserPage::new(address & !4095) else {
        panic!("unaligned high page");
    };
    match read_run(hw, &state.paging, entries, zero, page, 1).ok().map(|(entry, _)| entry) {
        Some(PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m)) => {
            Some(m.backing.frame().number())
        }
        _ => None,
    }
}

fn copy_request<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    request: &Request,
) -> i32 {
    let Some(end) = request.address.checked_add(request.length) else {
        return -22;
    };
    let low = end <= 0xc0000000;
    if !low && (request.address < START || end > END || !supported(&state.paging)) {
        return -22;
    }
    let Ok(zero) = PhysicalFrame::new(paging::physical_page_in(entries, hw.zero_address())) else {
        panic!("invalid zero frame");
    };
    let mut offset = 0;
    let mut err = 0;
    while offset < request.length {
        let address = request.address + offset;
        let page = if low {
            crate::mapping::resolve(hw, state, entries, address, request.to_user)
        } else if request.to_user {
            resolve(hw, state, entries, address, true, false)
        } else {
            resolve_high_read(hw, state, entries, zero, address)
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
        if !paging::transfer(hw, entries, page, at, buffer, count, request.to_user) {
            err = -22;
            break;
        }
        offset += count as u64;
    }
    err
}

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

fn encode_uniform<H: PageHardware>(
    hw: &H,
    cpu: &paging::CpuPaging,
    page: UserPage,
    entry: PageEntry,
) -> Result<Entry64, MappingError> {
    let mut encoded = crate::mapping::encode::<H, Entry64>(hw, cpu, page, entry)?;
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

pub(crate) fn read_run<H: PageHardware, E: Entry>(
    hw: &mut H,
    cpu: &paging::CpuPaging,
    entries: &mut [E],
    zero: PhysicalFrame,
    page: UserPage,
    maximum: usize,
) -> Result<(PageEntry, usize), MappingError> {
    let _paging = hw.lock();
    if !supported(cpu) {
        return Err(MappingError::Unsupported);
    }
    let address = page.address();
    let mut entry = hw.root((address >> 39) as usize);
    let mut inherited_cow = false;
    for level in (0..=3).rev() {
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
        entry = paging::read_slot_in(hw, entries, entry.page(), index);
    }
    unreachable!()
}

/// Repeated borrowed leaves can be represented by a nonpresent uniform subtree.
/// Owned leaves retain one reference per occurrence, so they expand to leaves.
/// The mapping trap invalidates translations after the entire operation,
/// including any committed prefix on failure.
pub(crate) fn fill<H: PageHardware, E: Entry>(
    hw: &mut H,
    cpu: &mut paging::CpuPaging,
    supply: &mut arch_abi::backend::PageSupply,
    input: &mut arch_abi::page_supply::PageInput,
    entries: &mut [E],
    page: UserPage,
    count: usize,
    incoming: PageEntry,
) -> Result<(), MappingFailure> {
    let _paging = hw.lock();
    let fail = |error| MappingFailure { completed: 0, error };
    if !supported(cpu) {
        return Err(fail(MappingError::Unsupported));
    }
    let encoded = encode_uniform(hw, cpu, page, incoming).map_err(fail)?;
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
    #[allow(clippy::too_many_arguments)]
    fn write_entry<H: PageHardware, E: Entry>(
        hw: &mut H,
        cpu: &mut paging::CpuPaging,
        supply: &mut arch_abi::backend::PageSupply,
        entries: &mut [E],
        entry: &mut Entry64,
        level: u32,
        base: u64,
        start: u64,
        end: u64,
        encoded: Entry64,
        owned: Option<u64>,
        completed: &mut usize,
    ) -> Result<(), MappingError> {
        let span = 1u64 << (12 + 9 * level);
        if let Some(frame) = owned
            && !supply.ownership.retain(frame)
        {
            return Err(MappingError::InvalidFrame);
        }
        let old = *entry;
        *entry = encoded;
        release(hw, cpu, supply, entries, old, level);
        *completed = ((end.min(base + span) - start) / 4096) as usize;
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    fn update_l1<H: PageHardware, E: Entry>(
        hw: &mut H,
        cpu: &mut paging::CpuPaging,
        supply: &mut arch_abi::backend::PageSupply,
        input: &mut arch_abi::page_supply::PageInput,
        entries: &mut [E],
        entry: &mut Entry64,
        base: u64,
        start: u64,
        end: u64,
        encoded: Entry64,
        owned: Option<u64>,
        completed: &mut usize,
    ) -> Result<(), MappingError> {
        let span = 1u64 << 21;
        if owned.is_none() && start <= base && end >= base + span {
            return write_entry(hw, cpu, supply, entries, entry, 1, base, start, end, encoded, owned, completed);
        }
        let table_page = table(hw, cpu, supply, input, entries, entry).map_err(|_| MappingError::NeedPages)?;
        let child_span = 1u64 << 12;
        let first = ((start.max(base) - base) / child_span) as usize;
        let last = ((end.min(base + span) - base).div_ceil(child_span)) as usize;
        let mut err = Ok(());
        let mut index = first;
        while index < last {
            let mut child = paging::read_slot_in(hw, entries, table_page, index);
            let result = write_entry(
                hw,
                cpu,
                supply,
                entries,
                &mut child,
                0,
                base + index as u64 * child_span,
                start,
                end,
                encoded,
                owned,
                completed,
            );
            paging::write_slot_in(hw, entries, table_page, index, child);
            if let Err(e) = result {
                err = Err(e);
                break;
            }
            index += 1;
        }
        err
    }
    #[allow(clippy::too_many_arguments)]
    fn update_l2<H: PageHardware, E: Entry>(
        hw: &mut H,
        cpu: &mut paging::CpuPaging,
        supply: &mut arch_abi::backend::PageSupply,
        input: &mut arch_abi::page_supply::PageInput,
        entries: &mut [E],
        entry: &mut Entry64,
        base: u64,
        start: u64,
        end: u64,
        encoded: Entry64,
        owned: Option<u64>,
        completed: &mut usize,
    ) -> Result<(), MappingError> {
        let span = 1u64 << 30;
        if owned.is_none() && start <= base && end >= base + span {
            return write_entry(hw, cpu, supply, entries, entry, 2, base, start, end, encoded, owned, completed);
        }
        let table_page = table(hw, cpu, supply, input, entries, entry).map_err(|_| MappingError::NeedPages)?;
        let child_span = 1u64 << 21;
        let first = ((start.max(base) - base) / child_span) as usize;
        let last = ((end.min(base + span) - base).div_ceil(child_span)) as usize;
        let mut err = Ok(());
        let mut index = first;
        while index < last {
            let mut child = paging::read_slot_in(hw, entries, table_page, index);
            let result = update_l1(
                hw,
                cpu,
                supply,
                input,
                entries,
                &mut child,
                base + index as u64 * child_span,
                start,
                end,
                encoded,
                owned,
                completed,
            );
            paging::write_slot_in(hw, entries, table_page, index, child);
            if let Err(e) = result {
                err = Err(e);
                break;
            }
            index += 1;
        }
        err
    }
    #[allow(clippy::too_many_arguments)]
    fn update_l3<H: PageHardware, E: Entry>(
        hw: &mut H,
        cpu: &mut paging::CpuPaging,
        supply: &mut arch_abi::backend::PageSupply,
        input: &mut arch_abi::page_supply::PageInput,
        entries: &mut [E],
        entry: &mut Entry64,
        base: u64,
        start: u64,
        end: u64,
        encoded: Entry64,
        owned: Option<u64>,
        completed: &mut usize,
    ) -> Result<(), MappingError> {
        let span = 1u64 << 39;
        if owned.is_none() && start <= base && end >= base + span {
            return write_entry(hw, cpu, supply, entries, entry, 3, base, start, end, encoded, owned, completed);
        }
        let table_page = table(hw, cpu, supply, input, entries, entry).map_err(|_| MappingError::NeedPages)?;
        let child_span = 1u64 << 30;
        let first = ((start.max(base) - base) / child_span) as usize;
        let last = ((end.min(base + span) - base).div_ceil(child_span)) as usize;
        let mut err = Ok(());
        let mut index = first;
        while index < last {
            let mut child = paging::read_slot_in(hw, entries, table_page, index);
            let result = update_l2(
                hw,
                cpu,
                supply,
                input,
                entries,
                &mut child,
                base + index as u64 * child_span,
                start,
                end,
                encoded,
                owned,
                completed,
            );
            paging::write_slot_in(hw, entries, table_page, index, child);
            if let Err(e) = result {
                err = Err(e);
                break;
            }
            index += 1;
        }
        err
    }
    let start = page.address();
    let end = start + count as u64 * 4096;
    let mut completed = 0;
    let mut index = (start >> 39) as usize;
    let end_index = end.div_ceil(1 << 39) as usize;
    while index < end_index {
        let mut entry = hw.root(index);
        let result = update_l3(
            hw,
            cpu,
            supply,
            input,
            entries,
            &mut entry,
            (index as u64) << 39,
            start,
            end,
            encoded,
            owned,
            &mut completed,
        );
        hw.set_root(index, entry);
        result.map_err(|error| MappingFailure { completed, error })?;
        index += 1;
    }
    Ok(())
}
