//! Thin Ring-0 hardware glue for typed user mapping operations.
//!
//! All pure PTE encode/decode, ownership, table-walk, `EditMappings`, and
//! `Rearrange` logic lives in [`crate::mapping_core`] directly over `&mut [E]`.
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

fn zero_frame(cpu: &paging::CpuPaging) -> PhysicalFrame {
    PhysicalFrame::new(paging::physical_page_for(cpu, &crate::ZERO_PAGE as *const _ as usize)).unwrap()
}

#[inline(never)]
fn copy_frame<E: Entry>(cpu: &paging::CpuPaging, source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
    let frame = PhysicalFrame::new(crate::memory::take_page_e::<E>().ok_or(MappingError::NeedPages)?).unwrap();
    let mut bytes = [0; 4096];
    // The paging lock protects the temporary window; this runs at ring 0.
    let saved = paging::temp_swap_for(cpu, source.number());
    unsafe { core::ptr::copy_nonoverlapping(paging::TEMP_PAGE.get().cast::<u8>(), bytes.as_mut_ptr(), 4096); }
    let _ = paging::temp_swap_for(cpu, frame.number());
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), paging::TEMP_PAGE.get().cast::<u8>(), 4096); }
    let _ = paging::temp_swap_for(cpu, saved);
    Ok(frame)
}

/// Zero-sized live hardware hooks (non-table operations only), generic over `E: Entry`.
struct LiveHw<'a>(&'a mut paging::CpuPaging);

impl<E: Entry> LowMappingOps<E> for LiveHw<'_> {
    fn is_pae_mode(&self) -> bool { self.0.mode == paging::CpuMode::Pae }
    fn nx_enabled(&self) -> bool { self.0.nx_enabled }
    fn phys_limit(&self) -> u64 { crate::memory::physical_page_limit_for(self.0) }
    fn zero_frame(&self) -> PhysicalFrame { zero_frame(self.0) }
    fn recursive_idx(&self) -> usize { self.0.recursive_idx() }
    fn root_base(&self) -> usize { self.0.root_base() }
    fn flush_tlb(&mut self) { paging::flush_tlb_for(self.0); }
    fn page_available(&self) -> bool { crate::memory::page_available() }
    fn cow_slot(&mut self, entries: &mut [E], idx: usize) { paging::cow_entry(self.0, entries, idx); }
    fn inc_shared_count(&mut self, page: u64) -> bool { crate::memory::inc_shared_count(page) }
    fn release_page(&mut self, page: u64) { crate::memory::release_page_e::<E>(page); }
    fn copy_frame(&mut self, source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
        copy_frame::<E>(self.0, source)
    }
    fn high_read_run(&mut self, page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
        crate::high_paging::read_run(self.0, page, maximum)
    }
    fn high_fill(&mut self, page: UserPage, count: usize, entry: PageEntry) -> Result<(), MappingFailure> {
        crate::high_paging::fill(self.0, page, count, entry)
    }
}

pub(crate) fn read_run(cpu: &mut paging::CpuPaging, page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
    match paging::entries(cpu) {
        Entries::E32(e) => read_run_core(e, &mut LiveHw(cpu), page, maximum),
        Entries::E64(e) => read_run_core(e, &mut LiveHw(cpu), page, maximum),
    }
}

pub(crate) fn decode<E: Entry>(cpu: &paging::CpuPaging, entry: E, inherited_cow: bool) -> Result<PageEntry, MappingError> {
    decode_pte_raw(entry.raw(), E::is_pae(), inherited_cow, zero_frame(cpu))
}

pub(crate) fn encode<E: Entry>(cpu: &paging::CpuPaging, page: UserPage, entry: PageEntry) -> Result<E, MappingError> {
    let raw = encode_pte_raw(
        page,
        entry,
        cpu.is_pae(),
        cpu.nx_enabled(),
        crate::memory::physical_page_limit_for(cpu),
    )?;
    let mut e = E::default();
    e.set_raw(raw);
    Ok(e)
}

pub(crate) fn prepare_tables<E: Entry>(cpu: &mut paging::CpuPaging, entries: &mut [E], index: usize) -> Result<(), MappingError> {
    prepare_tables_core(entries, &mut LiveHw(cpu), index)
}

pub(crate) fn replace_mapping_in<E: Entry>(cpu: &mut paging::CpuPaging, entries: &mut [E], index: usize, raw: u64) {
    crate::mapping_core::replace_mapping_core(entries, &mut LiveHw(cpu), index, raw);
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

pub(crate) fn read_mappings(cpu: &mut paging::CpuPaging, arguments: &mut Read<'_>) {
    let _paging = paging::PagingGuard::lock();
    arguments.result = batch(arguments.page, arguments.entries.len(), |page, index| {
        arguments.entries[index] = read_run(cpu, page, 1)?.0;
        Ok(())
    });
}

pub(crate) fn replace_mappings(cpu: &mut paging::CpuPaging, arguments: &mut Replace<'_>) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.entries.len());
    let _paging = paging::PagingGuard::lock();
    arguments.result = match paging::entries(cpu) {
        Entries::E32(e) => {
            let mut hw = LiveHw(cpu);
            batch(arguments.page, arguments.entries.len(), |page, index| {
                replace_page_core(e, &mut hw, page, arguments.entries[index])
            })
        }
        Entries::E64(e) => {
            let mut hw = LiveHw(cpu);
            batch(arguments.page, arguments.entries.len(), |page, index| {
                replace_page_core(e, &mut hw, page, arguments.entries[index])
            })
        }
    };
    // Invalidate successful prefixes even when a later replacement failed.
    paging::flush_tlb_for(cpu);
}

pub(crate) fn fill_mappings(cpu: &mut paging::CpuPaging, arguments: &mut Fill) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.count);
    let _paging = paging::PagingGuard::lock();
    arguments.result = match paging::entries(cpu) {
        Entries::E32(e) => fill_core(e, &mut LiveHw(cpu), arguments.page, arguments.count, arguments.entry),
        Entries::E64(e) => fill_core(e, &mut LiveHw(cpu), arguments.page, arguments.count, arguments.entry),
    };
    paging::flush_tlb_for(cpu);
}

pub(crate) fn edit_mappings(cpu: &mut paging::CpuPaging, arguments: &mut Edit) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.count);
    let _paging = paging::PagingGuard::lock();
    let zero = mapping_core::zero_mapping_with(zero_frame(cpu)).backing.frame();
    arguments.result = match paging::entries(cpu) {
        Entries::E32(e) => {
            let mut m = X86Mappings { entries: e, hw: LiveHw(cpu) };
            arch_abi::backend::edit_range(&mut m, arguments.page, arguments.count, arguments.operation, zero)
        }
        Entries::E64(e) => {
            let mut m = X86Mappings { entries: e, hw: LiveHw(cpu) };
            arch_abi::backend::edit_range(&mut m, arguments.page, arguments.count, arguments.operation, zero)
        }
    };
    paging::flush_tlb_for(cpu);
}

pub(crate) fn read_mapping_run(cpu: &mut paging::CpuPaging, arguments: &mut ReadRun) {
    let _paging = paging::PagingGuard::lock();
    arguments.result = if arguments.maximum == 0 {
        Err(MappingError::InvalidAddress)
    } else {
        arguments.page.offset(arguments.maximum - 1)
            .and_then(|_| read_run(cpu, arguments.page, arguments.maximum))
    };
}

pub(crate) fn rearrange_mappings(cpu: &mut paging::CpuPaging, args: &mut Rearrange) {
    arch_abi::landing::assert_not_fixed(args.a, args.count);
    arch_abi::landing::assert_not_fixed(args.b, args.count);
    let _paging = paging::PagingGuard::lock();
    args.result = match paging::entries(cpu) {
        Entries::E32(e) => {
            let mut m = X86Mappings { entries: e, hw: LiveHw(cpu) };
            arch_abi::backend::rearrange(&mut m, args.a, args.b, args.count, args.swap)
        }
        Entries::E64(e) => {
            let mut m = X86Mappings { entries: e, hw: LiveHw(cpu) };
            arch_abi::backend::rearrange(&mut m, args.a, args.b, args.count, args.swap)
        }
    };
    paging::flush_tlb_for(cpu);
}

/// Resolve a user buffer without touching its virtual address. Reads need no
/// materialized tables; writes explicitly privatize tables and COW backing.
pub(crate) fn resolve(cpu: &mut paging::CpuPaging, address: u64, write: bool) -> Option<u64> {
    let page = UserPage::new(address & !4095).ok()?;
    fn access<E: Entry>(cpu: &mut paging::CpuPaging, entries: &mut [E], page: UserPage, write: bool) -> Option<u64> {
        if (arch_abi::landing::FIXED_FIRST..arch_abi::landing::FIXED_END).contains(&page.address())
            && crate::fixed_pages::ensure_in(cpu, entries)
        {
            paging::flush_tlb_for(cpu);
        }
        let mut hw = LiveHw(cpu);
        let entry = read_low_page_core(entries, &hw, page).ok()?;
        let mapping = match entry {
            PageEntry::ReadOnly(m) if !write => m,
            PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => m,
            _ => return None,
        };
        if !write { return Some(mapping.backing.frame().number()); }
        let index = page.address() as usize / 4096;
        prepare_tables_core(entries, &mut hw, index)
            .expect("guest copy has insufficient supplied table pages");
        if entries[index].raw() == 0 {
            let incoming = encode::<E>(hw.0, page, PageEntry::CopyOnWrite(mapping)).unwrap();
            replace_mapping_in(hw.0, entries, index, incoming.raw());
        }
        if !entries[index].hw_writable() { paging::cow_entry(hw.0, entries, index); }
        Some(entries[index].page())
    }
    match paging::entries(cpu) {
        Entries::E32(e) => access(cpu, e, page, write),
        Entries::E64(e) => access(cpu, e, page, write),
    }
}
