//! Thin Ring-0 hardware glue for typed user mapping operations.
//!
//! All pure PTE encode/decode, ownership, table-walk, `EditMappings`, and
//! `Rearrange` logic lives in [`crate::mapping_core`] (extracted to Lean).
use arch_abi::{MappingError, MappingFailure, UserPage};
use arch_abi::page_entry::{PageEntry, PhysicalFrame};
use crate::glue::paging::{self, Entry, Entries};
use crate::mapping_core::{
    self, LowMappingOps, X86Mappings,
    decode_pte_raw, encode_pte_raw, fill_core, prepare_tables_core,
    read_low_page_core, read_run_core, replace_page_core, validate_range_core,
};

// Each arch call borrows its own typed arguments until the trap returns.
pub struct Read<'a> {
    pub page: UserPage,
    pub entries: &'a mut [PageEntry],
    pub result: Result<(), MappingFailure>,
}
pub struct Replace<'a> {
    pub page: UserPage,
    pub entries: &'a [PageEntry],
    pub result: Result<(), MappingFailure>,
}
pub struct Fill {
    pub page: UserPage,
    pub entry: PageEntry,
    pub count: usize,
    pub result: Result<(), MappingFailure>,
}
pub struct Edit {
    pub page: UserPage,
    pub count: usize,
    pub operation: arch_abi::mapping::Edit,
    pub result: Result<(), MappingFailure>,
}

pub struct ReadRun {
    pub page: UserPage,
    pub maximum: usize,
    pub result: Result<(PageEntry, usize), MappingError>,
}

pub struct Rearrange {
    pub a: UserPage,
    pub b: UserPage,
    pub count: usize,
    pub swap: bool,
    pub result: Result<(), MappingError>,
}

// Safety: the call number must name the handler for T.
pub unsafe fn invoke<T>(call: u64, arguments: &mut T) {
    unsafe { crate::calls::trap(call as u32, arguments as *mut T as u32, 0, 0, 0); }
}

fn zero_frame() -> PhysicalFrame {
    PhysicalFrame::new(paging::physical_page(&crate::ZERO_PAGE as *const _ as usize)).unwrap()
}

#[inline(never)]
fn copy_frame(source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
    let frame = PhysicalFrame::new(crate::memory::take_page().ok_or(MappingError::NeedPages)?).unwrap();
    let mut bytes = [0; 4096];
    // The paging lock protects the temporary window; this runs at ring 0.
    let saved = paging::temp_swap(source.number());
    unsafe { core::ptr::copy_nonoverlapping(paging::TEMP_PAGE.get().cast::<u8>(), bytes.as_mut_ptr(), 4096); }
    let _ = paging::temp_swap(frame.number());
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), paging::TEMP_PAGE.get().cast::<u8>(), 4096); }
    let _ = paging::temp_swap(saved);
    Ok(frame)
}

/// Live hardware `LowMappingOps` bound to a borrowed recursive page-table slice.
struct SliceHw<'a, E: Entry> {
    entries: &'a mut [E],
}

impl<E: Entry> LowMappingOps for SliceHw<'_, E> {
    fn is_pae(&self) -> bool { paging::is_pae() }
    fn is_pae_mode(&self) -> bool { paging::cpu_mode() == paging::CpuMode::Pae }
    fn nx_enabled(&self) -> bool { paging::nx_enabled() }
    fn phys_limit(&self) -> u64 { crate::memory::physical_page_limit() }
    fn zero_frame(&self) -> PhysicalFrame { zero_frame() }
    fn recursive_idx(&self) -> usize { paging::recursive_idx() }
    fn root_base(&self) -> usize { paging::root_base() }
    fn read_slot(&self, idx: usize) -> u64 { self.entries[idx].raw() }
    fn replace_raw_slot(&mut self, idx: usize, incoming: u64) -> u64 {
        let mut e = E::default();
        e.set_raw(incoming);
        paging::replace_entry(&mut self.entries[idx], e).raw()
    }
    fn flush_tlb(&mut self) { paging::flush_tlb(); }
    fn page_available(&self) -> bool { crate::memory::page_available() }
    fn cow_slot(&mut self, idx: usize) { paging::cow_entry(self.entries, idx); }
    fn inc_shared_count(&mut self, page: u64) -> bool { crate::memory::inc_shared_count(page) }
    fn release_page(&mut self, page: u64) { crate::memory::release_page(page); }
    fn copy_frame(&mut self, source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
        copy_frame(source)
    }
    fn high_read_run(&mut self, page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
        crate::high_paging::read_run(page, maximum)
    }
    fn high_fill(&mut self, page: UserPage, count: usize, entry: PageEntry) -> Result<(), MappingFailure> {
        crate::high_paging::fill(page, count, entry)
    }
}

/// Live hardware `LowMappingOps` dispatching via `paging::entries()`.
struct LiveHw;

impl LowMappingOps for LiveHw {
    fn is_pae(&self) -> bool { paging::is_pae() }
    fn is_pae_mode(&self) -> bool { paging::cpu_mode() == paging::CpuMode::Pae }
    fn nx_enabled(&self) -> bool { paging::nx_enabled() }
    fn phys_limit(&self) -> u64 { crate::memory::physical_page_limit() }
    fn zero_frame(&self) -> PhysicalFrame { zero_frame() }
    fn recursive_idx(&self) -> usize { paging::recursive_idx() }
    fn root_base(&self) -> usize { paging::root_base() }
    fn read_slot(&self, idx: usize) -> u64 {
        match paging::entries() {
            Entries::E32(e) => e[idx].raw(),
            Entries::E64(e) => e[idx].raw(),
        }
    }
    fn replace_raw_slot(&mut self, idx: usize, incoming: u64) -> u64 {
        match paging::entries() {
            Entries::E32(e) => SliceHw { entries: e }.replace_raw_slot(idx, incoming),
            Entries::E64(e) => SliceHw { entries: e }.replace_raw_slot(idx, incoming),
        }
    }
    fn flush_tlb(&mut self) { paging::flush_tlb(); }
    fn page_available(&self) -> bool { crate::memory::page_available() }
    fn cow_slot(&mut self, idx: usize) {
        match paging::entries() {
            Entries::E32(e) => paging::cow_entry(e, idx),
            Entries::E64(e) => paging::cow_entry(e, idx),
        }
    }
    fn inc_shared_count(&mut self, page: u64) -> bool { crate::memory::inc_shared_count(page) }
    fn release_page(&mut self, page: u64) { crate::memory::release_page(page); }
    fn copy_frame(&mut self, source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
        copy_frame(source)
    }
    fn high_read_run(&mut self, page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
        crate::high_paging::read_run(page, maximum)
    }
    fn high_fill(&mut self, page: UserPage, count: usize, entry: PageEntry) -> Result<(), MappingFailure> {
        crate::high_paging::fill(page, count, entry)
    }
}

pub(crate) fn read_run(page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
    read_run_core(&mut LiveHw, page, maximum)
}

pub(crate) fn decode<E: Entry>(entry: E, inherited_cow: bool) -> Result<PageEntry, MappingError> {
    decode_pte_raw(entry.raw(), core::mem::size_of::<E>() == 8, inherited_cow, zero_frame())
}

pub(crate) fn encode<E: Entry>(page: UserPage, entry: PageEntry) -> Result<E, MappingError> {
    let raw = encode_pte_raw(
        page,
        entry,
        paging::is_pae(),
        paging::nx_enabled(),
        crate::memory::physical_page_limit(),
    )?;
    let mut e = E::default();
    e.set_raw(raw);
    Ok(e)
}

pub(crate) fn prepare_tables<E: Entry>(entries: &mut [E], index: usize) -> Result<(), MappingError> {
    prepare_tables_core(&mut SliceHw { entries }, index)
}

fn batch(
    page: UserPage,
    count: usize,
    mut apply: impl FnMut(UserPage, usize) -> Result<(), MappingError>,
) -> Result<(), MappingFailure> {
    validate_range_core(page, count)?;
    for completed in 0..count {
        apply(page.offset(completed).unwrap(), completed)
            .map_err(|error| MappingFailure { completed, error })?;
    }
    Ok(())
}

pub(crate) fn read_mappings(arguments: &mut Read<'_>) {
    let _paging = paging::PagingGuard::lock();
    arguments.result = batch(arguments.page, arguments.entries.len(), |page, index| {
        arguments.entries[index] = read_run(page, 1)?.0;
        Ok(())
    });
}

pub(crate) fn replace_mappings(arguments: &mut Replace<'_>) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.entries.len());
    let _paging = paging::PagingGuard::lock();
    arguments.result = batch(arguments.page, arguments.entries.len(), |page, index| {
        replace_page_core(&mut LiveHw, page, arguments.entries[index])
    });
    // Invalidate successful prefixes even when a later replacement failed.
    paging::flush_tlb();
}

pub(crate) fn fill_mappings(arguments: &mut Fill) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.count);
    let _paging = paging::PagingGuard::lock();
    arguments.result = fill_core(&mut LiveHw, arguments.page, arguments.count, arguments.entry);
    paging::flush_tlb();
}

pub(crate) fn edit_mappings(arguments: &mut Edit) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.count);
    let _paging = paging::PagingGuard::lock();
    let mut mappings = X86Mappings { hw: LiveHw };
    arguments.result = arch_abi::backend::edit_range(
        &mut mappings,
        arguments.page,
        arguments.count,
        arguments.operation,
        mapping_core::zero_mapping_with(zero_frame()).backing.frame(),
    );
    paging::flush_tlb();
}

pub(crate) fn read_mapping_run(arguments: &mut ReadRun) {
    let _paging = paging::PagingGuard::lock();
    arguments.result = if arguments.maximum == 0 {
        Err(MappingError::InvalidAddress)
    } else {
        arguments.page.offset(arguments.maximum - 1)
            .and_then(|_| read_run(arguments.page, arguments.maximum))
    };
}

pub(crate) fn rearrange_mappings(args: &mut Rearrange) {
    arch_abi::landing::assert_not_fixed(args.a, args.count);
    arch_abi::landing::assert_not_fixed(args.b, args.count);
    let _paging = paging::PagingGuard::lock();
    let mut mappings = X86Mappings { hw: LiveHw };
    args.result = arch_abi::backend::rearrange(&mut mappings, args.a, args.b, args.count, args.swap);
    paging::flush_tlb();
}

/// Resolve a user buffer without touching its virtual address. Reads need no
/// materialized tables; writes explicitly privatize tables and COW backing.
pub(crate) fn resolve(address: u64, write: bool) -> Option<u64> {
    let page = UserPage::new(address & !4095).ok()?;
    fn access<E: Entry>(entries: &mut [E], page: UserPage, write: bool) -> Option<u64> {
        if (arch_abi::landing::FIXED_FIRST..arch_abi::landing::FIXED_END).contains(&page.address())
            && crate::fixed_pages::ensure_in(entries)
        {
            paging::flush_tlb();
        }
        let mut hw = SliceHw { entries };
        let entry = read_low_page_core(&hw, page).ok()?;
        let mapping = match entry {
            PageEntry::ReadOnly(m) if !write => m,
            PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => m,
            _ => return None,
        };
        if !write { return Some(mapping.backing.frame().number()); }
        let index = page.address() as usize / 4096;
        prepare_tables_core(&mut hw, index).expect("guest copy has insufficient supplied table pages");
        if hw.entries[index].raw() == 0 {
            let incoming = encode::<E>(page, PageEntry::CopyOnWrite(mapping)).unwrap();
            paging::replace_mapping(&mut hw.entries[index], incoming);
        }
        if !hw.entries[index].hw_writable() { paging::cow_entry(hw.entries, index); }
        Some(hw.entries[index].page())
    }
    match paging::entries() {
        Entries::E32(e) => access(e, page, write),
        Entries::E64(e) => access(e, page, write),
    }
}
