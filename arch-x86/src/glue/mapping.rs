//! Thin Ring-0 hardware glue for typed user mapping operations.
//!
//! All pure PTE encode/decode, ownership, table-walk, `EditMappings`, and
//! `Rearrange` logic lives in [`crate::mapping_core`] directly over `&mut [E]`.
use arch_abi::{MappingError, MappingFailure, UserPage};
use arch_abi::page_entry::{PageEntry, PhysicalFrame};
use crate::glue::paging::{self, Entry};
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

fn zero_frame<E: Entry>(entries: &[E; paging::NUM_PAGES]) -> PhysicalFrame {
    PhysicalFrame::new(paging::physical_page_in(entries, &crate::ZERO_PAGE as *const _ as usize)).unwrap()
}

#[inline(never)]
fn copy_frame<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E], source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
    let frame = PhysicalFrame::new(crate::memory::take_page_in(&mut core.supply, &mut core.input, entries).ok_or(MappingError::NeedPages)?).unwrap();
    let mut bytes = [0; 4096];
    // The paging lock protects the temporary window; this runs at ring 0.
    let saved = paging::temp_swap_in(entries, source.number());
    unsafe { core::ptr::copy_nonoverlapping(paging::TEMP_PAGE.get().cast::<u8>(), bytes.as_mut_ptr(), 4096); }
    let _ = paging::temp_swap_in(entries, frame.number());
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), paging::TEMP_PAGE.get().cast::<u8>(), 4096); }
    let _ = paging::temp_swap_in(entries, saved);
    Ok(frame)
}

/// Live hardware hooks (non-table operations only), generic over `E: Entry`.
struct LiveHw<'a> {
    core: &'a mut crate::core_state::CoreState,
    zero: PhysicalFrame,
}

impl<E: Entry> LowMappingOps<E> for LiveHw<'_> {
    fn is_pae_mode(&self) -> bool { self.core.paging.mode == paging::CpuMode::Pae }
    fn nx_enabled(&self) -> bool { self.core.paging.nx_enabled }
    fn phys_limit(&self) -> u64 { crate::memory::physical_page_limit_for(&self.core.paging) }
    fn zero_frame(&self) -> PhysicalFrame { self.zero }
    fn recursive_idx(&self) -> usize { self.core.paging.recursive_idx() }
    fn root_base(&self) -> usize { self.core.paging.root_base() }
    fn flush_tlb(&mut self, entries: &mut [E]) { paging::flush_tlb_for(&mut self.core.paging, entries); }
    fn page_available(&self) -> bool { crate::memory::page_available(&self.core.supply, &self.core.input) }
    fn cow_slot(&mut self, entries: &mut [E], idx: usize) { paging::cow_entry(&self.core.paging, &mut self.core.supply, &mut self.core.input, entries, idx); }
    fn release_page(&mut self, entries: &mut [E], page: u64) { crate::memory::release_page_in(&mut self.core.supply, entries, page); }
    fn copy_frame(&mut self, entries: &mut [E], source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
        copy_frame(self.core, entries, source)
    }
    fn high_read_run(&mut self, entries: &mut [E], page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
        crate::high_paging::read_run(&self.core.paging, entries, self.zero, page, maximum)
    }
    fn high_fill(&mut self, entries: &mut [E], page: UserPage, count: usize, entry: PageEntry) -> Result<(), MappingFailure> {
        crate::high_paging::fill(self.core, entries, page, count, entry)
    }
}

pub(crate) fn read_run<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
    let zero = zero_frame(entries);
    read_run_core(entries, &mut LiveHw { core, zero }, page, maximum)
}

pub(crate) fn decode<E: Entry>(zero: PhysicalFrame, entry: E, inherited_cow: bool) -> Result<PageEntry, MappingError> {
    decode_pte_raw(entry.raw(), E::is_pae(), inherited_cow, zero)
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

pub(crate) fn prepare_tables<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], index: usize) -> Result<(), MappingError> {
    let zero = zero_frame(entries);
    prepare_tables_core(entries, &mut LiveHw { core, zero }, index)
}

pub(crate) fn replace_mapping_in<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], index: usize, raw: u64) {
    let zero = zero_frame(entries);
    crate::mapping_core::replace_mapping_core(entries, &mut LiveHw { core, zero }, index, raw);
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

pub(crate) fn read_mappings<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], arguments: &mut Read<'_>) {
    let _paging = paging::PagingGuard::lock();
    arguments.result = batch(arguments.page, arguments.entries.len(), |page, index| {
        arguments.entries[index] = read_run(core, entries, page, 1)?.0;
        Ok(())
    });
}

pub(crate) fn replace_mappings<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], arguments: &mut Replace<'_>) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.entries.len());
    let _paging = paging::PagingGuard::lock();
    let zero = zero_frame(entries);
    let ownership = core.supply.ownership;
    let mut hw = LiveHw { core, zero };
    arguments.result = batch(arguments.page, arguments.entries.len(), |page, index| {
        replace_page_core(entries, ownership, &mut hw, page, arguments.entries[index])
    });
    // Invalidate successful prefixes even when a later replacement failed.
    paging::flush_tlb_for(&mut hw.core.paging, entries);
}

pub(crate) fn fill_mappings<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], arguments: &mut Fill) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.count);
    let _paging = paging::PagingGuard::lock();
    let zero = zero_frame(entries);
    let ownership = core.supply.ownership;
    arguments.result = fill_core(entries, ownership, &mut LiveHw { core, zero }, arguments.page, arguments.count, arguments.entry);
    paging::flush_tlb_for(&mut core.paging, entries);
}

pub(crate) fn edit_mappings<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], arguments: &mut Edit) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.count);
    let _paging = paging::PagingGuard::lock();
    let zero = zero_frame(entries);
    let zero_frame_num = mapping_core::zero_mapping_with(zero).backing.frame();
    let ownership = core.supply.ownership;
    let mut m = X86Mappings { entries: entries.as_mut_slice(), ownership, hw: LiveHw { core, zero } };
    arguments.result = arch_abi::backend::edit_range(&mut m, arguments.page, arguments.count, arguments.operation, zero_frame_num);
    paging::flush_tlb_for(&mut m.hw.core.paging, entries);
}

pub(crate) fn read_mapping_run<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], arguments: &mut ReadRun) {
    let _paging = paging::PagingGuard::lock();
    arguments.result = if arguments.maximum == 0 {
        Err(MappingError::InvalidAddress)
    } else {
        arguments.page.offset(arguments.maximum - 1)
            .and_then(|_| read_run(core, entries, arguments.page, arguments.maximum))
    };
}

pub(crate) fn rearrange_mappings<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], args: &mut Rearrange) {
    arch_abi::landing::assert_not_fixed(args.a, args.count);
    arch_abi::landing::assert_not_fixed(args.b, args.count);
    let _paging = paging::PagingGuard::lock();
    let zero = zero_frame(entries);
    let ownership = core.supply.ownership;
    let mut m = X86Mappings { entries: entries.as_mut_slice(), ownership, hw: LiveHw { core, zero } };
    args.result = arch_abi::backend::rearrange(&mut m, args.a, args.b, args.count, args.swap);
    paging::flush_tlb_for(&mut m.hw.core.paging, entries);
}

/// Resolve a user buffer without touching its virtual address. Reads need no
/// materialized tables; writes explicitly privatize tables and COW backing.
pub(crate) fn resolve<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], address: u64, write: bool) -> Option<u64> {
    let page = UserPage::new(address & !4095).ok()?;
    if (arch_abi::landing::FIXED_FIRST..arch_abi::landing::FIXED_END).contains(&page.address())
        && crate::fixed_pages::ensure_in(core, entries)
    {
        paging::flush_tlb_for(&mut core.paging, entries);
    }
    let zero = zero_frame(entries);
    let mut hw = LiveHw { core, zero };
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
        let incoming = encode::<E>(&hw.core.paging, page, PageEntry::CopyOnWrite(mapping)).unwrap();
        replace_mapping_in(hw.core, entries, index, incoming.raw());
    }
    if !entries[index].hw_writable() { paging::cow_entry(&hw.core.paging, &mut hw.core.supply, &mut hw.core.input, entries, index); }
    Some(entries[index].page())
}
