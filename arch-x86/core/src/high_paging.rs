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
pub(crate) fn swap<H: PageHardware>(cpu: &paging::CpuPaging, high: &mut [Entry64]) {
    let _paging = H::lock();
    if !cpu.is_pae() {
        return;
    }
    for (offset, slot) in high.iter_mut().enumerate() {
        let index = offset + 1;
        let old = H::root(index);
        H::set_root(index, *slot);
        *slot = old;
    }
}

struct HighPagingHw<'a, H: PageHardware, E: Entry> {
    io: paging::PageIo<H>,
    cpu: &'a mut paging::CpuPaging,
    entries: &'a mut [E],
}

impl<E: Entry, H: PageHardware> crate::paging::HighTableOps for HighPagingHw<'_, H, E> {
    #[inline]
    fn read_root(&self, index: usize) -> Entry64 {
        H::root(index)
    }
    #[inline]
    fn write_root(&mut self, index: usize, entry: Entry64) {
        H::set_root(index, entry);
    }
    #[inline]
    fn temp_swap_in<'a>(&'a mut self, page: u64) -> (u64, &'a mut [u8; paging::PAGE_SIZE]) {
        self.io.map(self.entries, page)
    }
    #[inline]
    fn invalidate_tlb(&mut self) {
        paging::flush_tlb_for::<H, _>(self.cpu, self.entries);
    }
}

pub(crate) fn fork<H: PageHardware, E: Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E],
    high: &mut [Entry64],
) {
    let _paging = H::lock();
    if !core.paging.is_pae() {
        return;
    }
    let mut hw = HighPagingHw { io: paging::PageIo::<H>::new(), cpu: &mut core.paging, entries };
    crate::paging::high_fork_core(&mut core.supply, high, &mut hw);
}

fn release<H: PageHardware, E: Entry>(
    cpu: &mut paging::CpuPaging,
    supply: &mut arch_abi::backend::PageSupply,
    entries: &mut [E],
    entry: Entry64,
    level: u32,
) {
    let mut hw = HighPagingHw { io: paging::PageIo::<H>::new(), cpu, entries };
    crate::paging::high_release_core(supply, entry, level, &mut hw);
}
pub(crate) fn clean<H: PageHardware, E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E]) {
    let _paging = H::lock();
    if !core.paging.is_pae() {
        return;
    }
    let mut hw = HighPagingHw { io: paging::PageIo::<H>::new(), cpu: &mut core.paging, entries };
    crate::paging::high_clean_core(&mut core.supply, &mut hw);
}

// Return a private child table. A reserved parent expands into 512 identical
// reservation markers. A shared table retains its children before being copied.
fn table<H: PageHardware, E: Entry>(
    cpu: &mut paging::CpuPaging,
    supply: &mut arch_abi::backend::PageSupply,
    input: &mut arch_abi::page_supply::PageInput,
    entries: &mut [E],
    entry: &mut Entry64,
) -> Result<u64, i32> {
    let mut hw = HighPagingHw { io: paging::PageIo::<H>::new(), cpu, entries };
    crate::paging::high_table_core(supply, input, entry, &mut hw).ok_or(-11)
}

pub(crate) fn resolve<H: PageHardware, E: Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    address: u64,
    write_access: bool,
    execute: bool,
) -> Option<u64> {
    let mut hw = HighPagingHw { io: paging::PageIo::<H>::new(), cpu: &mut core.paging, entries };
    crate::pf::resolve_high_pf_core(address, write_access, execute, &mut core.supply, &mut core.input, &mut hw)
}
pub(crate) fn fault<H: PageHardware, E: Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    address: u64,
    error: u64,
) -> bool {
    let _paging = H::lock();
    if !supported(&core.paging) || error & 8 != 0 {
        return false;
    }
    let mut hw = HighPagingHw { io: paging::PageIo::<H>::new(), cpu: &mut core.paging, entries };
    crate::pf::handle_high_pf_guarded(
        address,
        error & 2 != 0,
        error & 16 != 0,
        &mut core.supply,
        &mut core.input,
        &mut hw,
    )
}
/// Byte access is independent of mapping policy.
pub(crate) fn request<H: PageHardware, E: Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    request: &Request,
) -> i32 {
    let _paging = H::lock();
    let result = copy_request::<H, _>(core, entries, request);
    // A failed copy can still have privatized and written its initial pages.
    if request.to_user {
        paging::flush_tlb_for::<H, _>(&mut core.paging, entries);
    }
    result
}
fn copy_request<H: PageHardware, E: Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    request: &Request,
) -> i32 {
    let Some(end) = request.address.checked_add(request.length) else {
        return -22;
    };
    let low = end <= 0xc0000000;
    if !low && (request.address < START || end > END || !supported(&core.paging)) {
        return -22;
    }
    let zero = PhysicalFrame::new(paging::physical_page_in(entries, H::zero_address())).unwrap();
    let mut offset = 0;
    while offset < request.length {
        let address = request.address + offset;
        let page = if low {
            crate::mapping::resolve::<H, _>(core, entries, address, request.to_user)
        } else if request.to_user {
            resolve::<H, _>(core, entries, address, true, false)
        } else {
            let page = UserPage::new(address & !4095).unwrap();
            match read_run::<H, _>(&core.paging, entries, zero, page, 1).ok().map(|(entry, _)| entry) {
                Some(PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m)) => {
                    Some(m.backing.frame().number())
                }
                _ => None,
            }
        };
        let Some(page) = page else {
            return -14;
        };
        let at = (address & 4095) as usize;
        let count = (request.length - offset).min((4096 - at) as u64) as usize;
        let Some(buffer) = request.buffer.checked_add(offset as usize) else {
            return -22;
        };
        if !paging::transfer::<H, _>(entries, page, at, buffer, count, request.to_user) {
            return -22;
        }
        offset += count as u64;
    }
    0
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
    cpu: &paging::CpuPaging,
    page: UserPage,
    entry: PageEntry,
) -> Result<Entry64, MappingError> {
    let mut encoded = crate::mapping::encode::<H, Entry64>(cpu, page, entry)?;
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
    cpu: &paging::CpuPaging,
    entries: &mut [E],
    zero: PhysicalFrame,
    page: UserPage,
    maximum: usize,
) -> Result<(PageEntry, usize), MappingError> {
    let _paging = H::lock();
    if !supported(cpu) {
        return Err(MappingError::Unsupported);
    }
    let address = page.address();
    let mut entry = H::root((address >> 39) as usize);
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
        entry = paging::with_frame::<H, _, _>(entries, entry.page(), || H::read_slot(index));
    }
    unreachable!()
}

/// Repeated borrowed leaves can be represented by a nonpresent uniform subtree.
/// Owned leaves retain one reference per occurrence, so they expand to leaves.
/// The mapping trap invalidates translations after the entire operation,
/// including any committed prefix on failure.
pub(crate) fn fill<H: PageHardware, E: Entry>(
    cpu: &mut paging::CpuPaging,
    supply: &mut arch_abi::backend::PageSupply,
    input: &mut arch_abi::page_supply::PageInput,
    entries: &mut [E],
    page: UserPage,
    count: usize,
    incoming: PageEntry,
) -> Result<(), MappingFailure> {
    let _paging = H::lock();
    let fail = |error| MappingFailure { completed: 0, error };
    if !supported(cpu) {
        return Err(fail(MappingError::Unsupported));
    }
    let encoded = encode_uniform::<H>(cpu, page, incoming).map_err(fail)?;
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
    fn update<H: PageHardware, E: Entry>(
        cpu: &mut paging::CpuPaging,
        supply: &mut arch_abi::backend::PageSupply,
        input: &mut arch_abi::page_supply::PageInput,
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
        if level == 0 || owned.is_none() && start <= base && end >= base + span {
            if let Some(frame) = owned
                && !supply.ownership.retain(frame)
            {
                return Err(MappingError::InvalidFrame);
            }
            let old = *entry;
            *entry = encoded;
            release::<H, _>(cpu, supply, entries, old, level);
            *completed = ((end.min(base + span) - start) / 4096) as usize;
            return Ok(());
        }
        let table_page = table::<H, _>(cpu, supply, input, entries, entry).map_err(|_| MappingError::NeedPages)?;
        let child_span = span / 512;
        let first = ((start.max(base) - base) / child_span) as usize;
        let last = ((end.min(base + span) - base).div_ceil(child_span)) as usize;
        for index in first..last {
            let mut child = paging::with_frame::<H, _, _>(entries, table_page, || H::read_slot(index));
            let result = update::<H, _>(
                cpu,
                supply,
                input,
                entries,
                &mut child,
                level - 1,
                base + index as u64 * child_span,
                start,
                end,
                encoded,
                owned,
                completed,
            );
            paging::with_frame::<H, _, _>(entries, table_page, || H::write_slot(index, child));
            result?;
        }
        Ok(())
    }
    let start = page.address();
    let end = start + count as u64 * 4096;
    let mut completed = 0;
    for index in (start >> 39) as usize..end.div_ceil(1 << 39) as usize {
        let mut entry = H::root(index);
        let result = update::<H, _>(
            cpu,
            supply,
            input,
            entries,
            &mut entry,
            3,
            (index as u64) << 39,
            start,
            end,
            encoded,
            owned,
            &mut completed,
        );
        H::set_root(index, entry);
        result.map_err(|error| MappingFailure { completed, error })?;
    }
    Ok(())
}
