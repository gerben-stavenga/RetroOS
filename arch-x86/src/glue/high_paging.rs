//! Sparse long-mode user mappings outside the compatibility kernel's PML4 slot.
//! Rust remains 32-bit: table and data access uses a temporary physical window.
//! Nonpresent reservation entries describe a uniform subtree without allocating
//! its lower tables. Fork shares tables; mutations and write faults deshare them.
use crate::glue::paging::{self, Entry, Entry64, AddressSpace};
use crate::glue::paging::flags::*;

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

fn supported(cpu: &paging::CpuPaging) -> bool { cpu.mode == paging::CpuMode::Compat }
fn root(index: usize) -> Entry64 {
    unsafe { paging::PML4.get().cast::<Entry64>().add(index).read_volatile() }
}
fn set_root(index: usize, entry: Entry64) {
    unsafe { paging::PML4.get().cast::<Entry64>().add(index).write_volatile(entry); }
}

// The save area still fits in the union's legacy 768-dword storage.
const _: () = assert!(core::mem::size_of::<AddressSpace>() == 768 * 4);
pub(crate) fn swap(cpu: &paging::CpuPaging, space: &mut AddressSpace) {
    let _paging = paging::PagingGuard::lock();
    if !cpu.is_pae() { return; }
    for index in 1..256 {
        let old = root(index);
        set_root(index, unsafe { space.e64[index + 3] });
        unsafe { space.e64[index + 3] = old; }
    }
}
struct HighPagingHw<'a, E: Entry> {
    core: &'a mut crate::core_state::CoreState,
    entries: &'a mut [E],
}

impl<E: Entry> crate::paging::HighTableOps for HighPagingHw<'_, E> {
    #[inline]
    fn read_root(&self, index: usize) -> Entry64 { root(index) }
    #[inline]
    fn write_root(&mut self, index: usize, entry: Entry64) { set_root(index, entry); }
    #[inline]
    fn read_table(&mut self, frame: u64, index: usize) -> Entry64 { read(self.entries, frame, index) }
    #[inline]
    fn write_table(&mut self, frame: u64, index: usize, entry: Entry64) { write(self.entries, frame, index, entry); }
    #[inline]
    fn alloc_filled_table(&mut self, fill: Entry64) -> Option<u64> { allocate(self.core, self.entries, fill).ok() }
    #[inline]
    fn get_ref_count(&self, frame: u64) -> crate::paging::RefCount { crate::memory::get_ref_count(&self.core.supply, frame) }
    #[inline]
    fn inc_shared_count(&mut self, frame: u64) { crate::memory::inc_shared_count(&self.core.supply, frame); }
    #[inline]
    fn release_page(&mut self, frame: u64) { crate::memory::release_page_in(&mut self.core.supply, self.entries, frame); }
    #[inline]
    fn invalidate_tlb(&mut self) { paging::flush_tlb_for(&mut self.core.paging, self.entries); }
}

pub(crate) fn fork<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E], space: &mut AddressSpace) {
    let _paging = paging::PagingGuard::lock();
    if !core.paging.is_pae() { return; }
    let mut hw = HighPagingHw { core, entries };
    unsafe { crate::paging::high_fork_core(&mut space.e64[4..259], &mut hw); }
}

fn with_frame<E: Entry, T>(entries: &mut [E], page: u64, f: impl FnOnce(*mut u8) -> T) -> T {
    let saved = paging::temp_swap_in(entries, page);
    let result = f(paging::TEMP_PAGE.get().cast::<u8>());
    let _ = paging::temp_swap_in(entries, saved);
    result
}
fn read<E: Entry>(entries: &mut [E], page: u64, index: usize) -> Entry64 {
    with_frame(entries, page, |p| unsafe { p.cast::<Entry64>().add(index).read_volatile() })
}
fn write<E: Entry>(entries: &mut [E], page: u64, index: usize, entry: Entry64) {
    with_frame(entries, page, |p| unsafe { p.cast::<Entry64>().add(index).write_volatile(entry); });
}
fn allocate<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E], fill: Entry64) -> Result<u64, i32> {
    let page = crate::memory::take_page_in(&mut core.supply, &mut core.input, entries).ok_or(-11)?;
    with_frame(entries, page, |p| {
        for index in 0..512 { unsafe { p.cast::<Entry64>().add(index).write(fill); } }
    });
    Ok(page)
}
fn release<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E], entry: Entry64, level: u32) {
    let mut hw = HighPagingHw { core, entries };
    crate::paging::high_release_core(entry, level, &mut hw);
}
pub(crate) fn clean<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E]) {
    let _paging = paging::PagingGuard::lock();
    if !core.paging.is_pae() { return; }
    let mut hw = HighPagingHw { core, entries };
    crate::paging::high_clean_core(&mut hw);
}

// Return a private child table. A reserved parent expands into 512 identical
// reservation markers. A shared table retains its children before being copied.
fn table<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E], entry: &mut Entry64) -> Result<u64, i32> {
    let mut hw = HighPagingHw { core, entries };
    crate::paging::high_table_core(entry, &mut hw).ok_or(-11)
}



struct HighPfHw<'a, E: Entry> {
    cpu: &'a mut paging::CpuPaging,
    entries: &'a mut [E; paging::NUM_PAGES],
    ownership: arch_abi::page_supply::FrameOwnership,
}

impl<E: Entry> arch_abi::backend::SupplyMemOps for HighPfHw<'_, E> {
    fn read_link(&mut self, page: u64) -> u64 {
        let saved = paging::temp_swap_in(self.entries, page);
        let next = unsafe { paging::TEMP_PAGE.get().cast::<u64>().read() };
        let _ = paging::temp_swap_in(self.entries, saved);
        next
    }
    fn write_link(&mut self, page: u64, next: u64) {
        let saved = paging::temp_swap_in(self.entries, page);
        unsafe { paging::TEMP_PAGE.get().cast::<u64>().write(next); }
        let _ = paging::temp_swap_in(self.entries, saved);
    }
    fn release_shared(&mut self, page: u64) -> bool { self.ownership.release_unless_unique(page) }
}

impl<E: Entry> crate::pf::HighPfOps for HighPfHw<'_, E> {
    fn read_root(&self, index: usize) -> u64 { root(index).0 }
    fn write_root(&mut self, index: usize, raw: u64) { set_root(index, Entry64(raw)); }
    fn read_table(&mut self, frame: u64, index: usize) -> u64 { read(self.entries, frame, index).0 }
    fn write_table(&mut self, frame: u64, index: usize, raw: u64) { write(self.entries, frame, index, Entry64(raw)); }
    fn fill_table(&mut self, frame: u64, fill: u64) {
        with_frame(self.entries, frame, |p| {
            for index in 0..512 { unsafe { p.cast::<Entry64>().add(index).write(Entry64(fill)); } }
        });
    }
    fn copy_phys_page(&mut self, src_page: u64, dst_page: u64) {
        paging::copy_phys_page_in(self.entries, src_page, dst_page);
    }
    fn get_ref_count(&self, page: u64) -> crate::memory::RefCount {
        self.ownership.references(page)
    }
    fn inc_shared_count(&mut self, page: u64) {
        self.ownership.retain(page);
    }
    fn flush_tlb(&mut self) { paging::flush_tlb_for(self.cpu, self.entries); }
}

fn resolve<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], address: u64, write_access: bool, execute: bool) -> Option<u64> {
    let mut hw = HighPfHw { cpu: &mut core.paging, entries, ownership: core.supply.ownership };
    crate::pf::resolve_high_pf_core(address, write_access, execute, &mut core.supply.core, &mut core.input.0, &mut hw)
}
pub(crate) fn fault<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], address: u64, error: u64) -> bool {
    let _paging = paging::PagingGuard::lock();
    if !supported(&core.paging) || error & 8 != 0 { return false; }
    let mut hw = HighPfHw { cpu: &mut core.paging, entries, ownership: core.supply.ownership };
    crate::pf::handle_high_pf_guarded(
        address, error & 2 != 0, error & 16 != 0, &mut core.supply.core, &mut core.input.0, &mut hw,
    )
}
/// Fast single-page copy for an already-writable low (< 3 GiB) user page.
/// Avoids `flush_tlb()` (and the expensive KVM `MOV CR3` exit) when no PTE
/// changes are needed. Falls back to `invoke` if the page needs COW/faulting.
/// Safe single-page Ring-0 ↔ Ring-3 copy using the donated execution reserve.
pub(crate) fn copy_user_bytes<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], address: u64, buffer: *mut u8, len: usize, to_user: bool) -> bool {
    core.supply.core.fault_enter();
    let ok = copy_writable_low(core, entries, address, buffer, len, to_user);
    core.supply.core.fault_exit();
    ok
}

pub(crate) fn copy_writable_low<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], address: u64, buffer: *mut u8, len: usize, to_user: bool) -> bool {
    if len == 0 {
        return true;
    }
    let at = (address & 4095) as usize;
    if address >= 0xc000_0000 || at + len > 4096 {
        return request(core, entries, &Request { address, length: len as u64, to_user, buffer: buffer as usize, result: 0 }) == 0;
    }
    let Ok(page) = UserPage::new(address & !4095) else {
        return false;
    };
    let _paging = paging::PagingGuard::lock();
    if let Ok((PageEntry::Writable(_), _)) = crate::mapping::read_run(core, entries, page, 1) {
        let user_ptr = address as usize as *mut u8;
        unsafe {
            if to_user {
                core::ptr::copy_nonoverlapping(buffer, user_ptr, len);
            } else {
                core::ptr::copy_nonoverlapping(user_ptr, buffer, len);
            }
        }
        return true;
    }
    drop(_paging);
    request(core, entries, &Request { address, length: len as u64, to_user, buffer: buffer as usize, result: 0 }) == 0
}

/// Byte access is independent of mapping policy.
pub(crate) fn request<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], request: &Request) -> i32 {
    let _paging = paging::PagingGuard::lock();
    let result = copy_request(core, entries, request);
    // A failed copy can still have privatized and written its initial pages.
    if request.to_user { paging::flush_tlb_for(&mut core.paging, entries); }
    result
}
fn copy_request<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], request: &Request) -> i32 {
    let Some(end) = request.address.checked_add(request.length) else { return -22; };
    let low = end <= 0xc0000000;
    if !low && (request.address < START || end > END || !supported(&core.paging)) { return -22; }
    let zero = PhysicalFrame::new(paging::physical_page_in(entries, (&raw const crate::ZERO_PAGE) as usize)).unwrap();
    let mut offset = 0;
    while offset < request.length {
        let address = request.address + offset;
        let page = if low { crate::mapping::resolve(core, entries, address, request.to_user) }
        else if request.to_user { resolve(core, entries, address, true, false) }
        else {
            let page = UserPage::new(address & !4095).unwrap();
            match read_run(&core.paging, entries, zero, page, 1).ok().map(|(entry, _)| entry) {
                Some(PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m)) => Some(m.backing.frame().number()),
                _ => None,
            }
        };
        let Some(page) = page else { return -14; };
        let at = (address & 4095) as usize;
        let count = (request.length - offset).min((4096 - at) as u64) as usize;
        let saved = paging::temp_swap_in(entries, page);
        unsafe {
            let p = paging::TEMP_PAGE.get().cast::<u8>();
            let buffer = (request.buffer as *mut u8).add(offset as usize);
            if request.to_user { core::ptr::copy_nonoverlapping(buffer, p.add(at), count); }
            else { core::ptr::copy_nonoverlapping(p.add(at), buffer, count); }
        }
        let _ = paging::temp_swap_in(entries, saved);
        offset += count as u64;
    }
    0
}

use arch_abi::{MappingError, MappingFailure, UserPage, page_entry::{Backing, PageEntry, PhysicalFrame}};
fn decode_uniform(zero: PhysicalFrame, entry: Entry64) -> Result<PageEntry, MappingError> {
    if entry.raw() == 0 { return Ok(PageEntry::Absent); }
    if entry.raw() & RESERVED == 0 { return Ok(PageEntry::Intercepted); }
    let decoded = crate::mapping::decode(zero, Entry64((entry.raw() & !RESERVED & !BLOCKED) | PRESENT), false)?;
    if entry.raw() & BLOCKED != 0 {
        match decoded {
            PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => Ok(PageEntry::NoAccess(m)),
            _ => Err(MappingError::InvalidFrame),
        }
    } else { Ok(decoded) }
}
fn encode_uniform(cpu: &paging::CpuPaging, page: UserPage, entry: PageEntry) -> Result<Entry64, MappingError> {
    let mut encoded = crate::mapping::encode::<Entry64>(cpu, page, entry)?;
    match entry {
        PageEntry::Absent => encoded.0 = 0,
        PageEntry::Intercepted => (),
        _ => {
            encoded.set_present(false); encoded.set_flag(RESERVED, true);
            encoded.set_flag(BLOCKED, matches!(entry, PageEntry::NoAccess(_)));
        }
    }
    Ok(encoded)
}

pub(crate) fn read_run<E: Entry>(cpu: &paging::CpuPaging, entries: &mut [E], zero: PhysicalFrame, page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
    let _paging = paging::PagingGuard::lock();
    if !supported(cpu) { return Err(MappingError::Unsupported); }
    let address = page.address();
    let mut entry = root((address >> 39) as usize);
    let mut inherited_cow = false;
    for level in (0..=3).rev() {
        if !entry.present() {
            let span = 1u64 << (12 + 9 * level);
            let remaining = ((span - (address & (span - 1))) / 4096).min(maximum as u64) as usize;
            let mut decoded = decode_uniform(zero, entry)?;
            if inherited_cow && let PageEntry::Writable(m) = decoded
                && matches!(m.backing, Backing::Owned(_))
            {
                decoded = PageEntry::CopyOnWrite(m);
            }
            return Ok((decoded, remaining));
        }
        if level == 0 { return Ok((crate::mapping::decode(zero, entry, inherited_cow)?, 1)); }
        inherited_cow |= !entry.hw_writable();
        let index = ((address >> (12 + 9 * (level - 1))) & 511) as usize;
        entry = read(entries, entry.page(), index);
    }
    unreachable!()
}

/// Repeated borrowed leaves can be represented by a nonpresent uniform subtree.
/// Owned leaves retain one reference per occurrence, so they expand to leaves.
/// The mapping trap invalidates translations after the entire operation,
/// including any committed prefix on failure.
pub(crate) fn fill<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E], page: UserPage, count: usize, incoming: PageEntry) -> Result<(), MappingFailure> {
    let _paging = paging::PagingGuard::lock();
    let fail = |error| MappingFailure { completed: 0, error };
    if !supported(&core.paging) { return Err(fail(MappingError::Unsupported)); }
    let encoded = encode_uniform(&core.paging, page, incoming).map_err(fail)?;
    let owned = match incoming {
        PageEntry::NoAccess(m) | PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) =>
            if let Backing::Owned(frame) = m.backing { Some(frame.number()) } else { None },
        _ => None,
    };
    #[allow(clippy::too_many_arguments)]
    fn update<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E], entry: &mut Entry64, level: u32, base: u64, start: u64, end: u64,
        encoded: Entry64, owned: Option<u64>, completed: &mut usize) -> Result<(), MappingError>
    {
        let span = 1u64 << (12 + 9 * level);
        if level == 0 || owned.is_none() && start <= base && end >= base + span {
            if let Some(frame) = owned && !crate::memory::inc_shared_count(&core.supply, frame) {
                return Err(MappingError::InvalidFrame);
            }
            let old = *entry; *entry = encoded; release(core, entries, old, level);
            *completed = ((end.min(base + span) - start) / 4096) as usize;
            return Ok(());
        }
        let table_page = table(core, entries, entry).map_err(|_| MappingError::NeedPages)?;
        let child_span = span / 512;
        let first = ((start.max(base) - base) / child_span) as usize;
        let last = ((end.min(base + span) - base).div_ceil(child_span)) as usize;
        for index in first..last {
            let mut child = read(entries, table_page, index);
            let result = update(core, entries, &mut child, level - 1, base + index as u64 * child_span,
                start, end, encoded, owned, completed);
            write(entries, table_page, index, child); result?;
        }
        Ok(())
    }
    let start = page.address(); let end = start + count as u64 * 4096;
    let mut completed = 0;
    for index in (start >> 39) as usize..end.div_ceil(1 << 39) as usize {
        let mut entry = root(index);
        let result = update(core, entries, &mut entry, 3, (index as u64) << 39, start, end, encoded, owned, &mut completed);
        set_root(index, entry);
        result.map_err(|error| MappingFailure { completed, error })?;
    }
    Ok(())
}
