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

// Safety: the call number must name the handler for T.
pub unsafe fn invoke<T>(call: u64, arguments: &mut T) {
    unsafe { crate::calls::trap(call as u32, arguments as *mut T as u32, 0, 0, 0); }
}

fn zero_frame<E: Entry>(cpu: &paging::TypedPaging<E>) -> PhysicalFrame {
    PhysicalFrame::new(paging::physical_page_in(cpu, &crate::ZERO_PAGE as *const _ as usize)).unwrap()
}

#[inline(never)]
fn copy_frame<E: Entry>(source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
    let frame = PhysicalFrame::new(crate::memory::take_page_e::<E>().ok_or(MappingError::NeedPages)?).unwrap();
    let mut bytes = [0; 4096];
    // The paging lock protects the temporary window; this runs at ring 0.
    let saved = paging::temp_swap_slot::<E>(source.number());
    unsafe { core::ptr::copy_nonoverlapping(paging::TEMP_PAGE.get().cast::<u8>(), bytes.as_mut_ptr(), 4096); }
    let _ = paging::temp_swap_slot::<E>(frame.number());
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), paging::TEMP_PAGE.get().cast::<u8>(), 4096); }
    let _ = paging::temp_swap_slot::<E>(saved);
    Ok(frame)
}

/// Zero-sized live hardware hooks (non-table operations only), generic over `E: Entry`.
struct LiveHw<'a> {
    cpu: &'a mut paging::CpuPaging,
    zero: PhysicalFrame,
}

impl<E: Entry> LowMappingOps<E> for LiveHw<'_> {
    fn is_pae_mode(&self) -> bool { self.cpu.mode == paging::CpuMode::Pae }
    fn nx_enabled(&self) -> bool { self.cpu.nx_enabled }
    fn phys_limit(&self) -> u64 { crate::memory::physical_page_limit_for(self.cpu) }
    fn zero_frame(&self) -> PhysicalFrame { self.zero }
    fn recursive_idx(&self) -> usize { self.cpu.recursive_idx() }
    fn root_base(&self) -> usize { self.cpu.root_base() }
    fn flush_tlb(&mut self) { paging::flush_tlb_pae_root(self.cpu); }
    fn page_available(&self) -> bool { crate::memory::page_available() }
    fn cow_slot(&mut self, entries: &mut [E], idx: usize) { paging::cow_entry(self.cpu, entries, idx); }
    fn inc_shared_count(&mut self, page: u64) -> bool { crate::memory::inc_shared_count(page) }
    fn release_page(&mut self, page: u64) { crate::memory::release_page_e::<E>(page); }
    fn copy_frame(&mut self, source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
        copy_frame::<E>(source)
    }
    fn high_read_run(&mut self, page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
        crate::high_paging::read_run(self.cpu, self.zero, page, maximum)
    }
    fn high_fill(&mut self, page: UserPage, count: usize, entry: PageEntry) -> Result<(), MappingFailure> {
        crate::high_paging::fill(self.cpu, page, count, entry)
    }
}

pub(crate) fn read_run<E: Entry>(cpu: &mut paging::TypedPaging<E>, page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
    let zero = zero_frame(cpu);
    let (raw_cpu, entries) = cpu.split_mut();
    read_run_core(entries, &mut LiveHw { cpu: raw_cpu, zero }, page, maximum)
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

pub(crate) fn prepare_tables<E: Entry>(cpu: &mut paging::TypedPaging<E>, index: usize) -> Result<(), MappingError> {
    let zero = zero_frame(cpu);
    let (raw_cpu, entries) = cpu.split_mut();
    prepare_tables_core(entries, &mut LiveHw { cpu: raw_cpu, zero }, index)
}

pub(crate) fn replace_mapping_in<E: Entry>(cpu: &mut paging::TypedPaging<E>, index: usize, raw: u64) {
    let zero = zero_frame(cpu);
    let (raw_cpu, entries) = cpu.split_mut();
    crate::mapping_core::replace_mapping_core(entries, &mut LiveHw { cpu: raw_cpu, zero }, index, raw);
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

pub(crate) fn read_mappings<E: Entry>(cpu: &mut paging::TypedPaging<E>, arguments: &mut Read<'_>) {
    let _paging = paging::PagingGuard::lock();
    arguments.result = batch(arguments.page, arguments.entries.len(), |page, index| {
        arguments.entries[index] = read_run(cpu, page, 1)?.0;
        Ok(())
    });
}

pub(crate) fn replace_mappings<E: Entry>(cpu: &mut paging::TypedPaging<E>, arguments: &mut Replace<'_>) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.entries.len());
    let _paging = paging::PagingGuard::lock();
    let zero = zero_frame(cpu);
    {
        let (raw_cpu, entries) = cpu.split_mut();
        let mut hw = LiveHw { cpu: raw_cpu, zero };
        arguments.result = batch(arguments.page, arguments.entries.len(), |page, index| {
            replace_page_core(entries, &mut hw, page, arguments.entries[index])
        });
    }
    // Invalidate successful prefixes even when a later replacement failed.
    paging::flush_tlb_for(cpu);
}

pub(crate) fn fill_mappings<E: Entry>(cpu: &mut paging::TypedPaging<E>, arguments: &mut Fill) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.count);
    let _paging = paging::PagingGuard::lock();
    let zero = zero_frame(cpu);
    {
        let (raw_cpu, entries) = cpu.split_mut();
        arguments.result = fill_core(entries, &mut LiveHw { cpu: raw_cpu, zero }, arguments.page, arguments.count, arguments.entry);
    }
    paging::flush_tlb_for(cpu);
}

pub(crate) fn edit_mappings<E: Entry>(cpu: &mut paging::TypedPaging<E>, arguments: &mut Edit) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.count);
    let _paging = paging::PagingGuard::lock();
    let zero = zero_frame(cpu);
    let zero_frame_num = mapping_core::zero_mapping_with(zero).backing.frame();
    {
        let (raw_cpu, entries) = cpu.split_mut();
        let mut m = X86Mappings { entries, hw: LiveHw { cpu: raw_cpu, zero } };
        arguments.result = arch_abi::backend::edit_range(&mut m, arguments.page, arguments.count, arguments.operation, zero_frame_num);
    }
    paging::flush_tlb_for(cpu);
}

pub(crate) fn read_mapping_run<E: Entry>(cpu: &mut paging::TypedPaging<E>, arguments: &mut ReadRun) {
    let _paging = paging::PagingGuard::lock();
    arguments.result = if arguments.maximum == 0 {
        Err(MappingError::InvalidAddress)
    } else {
        arguments.page.offset(arguments.maximum - 1)
            .and_then(|_| read_run(cpu, arguments.page, arguments.maximum))
    };
}

pub(crate) fn rearrange_mappings<E: Entry>(cpu: &mut paging::TypedPaging<E>, args: &mut Rearrange) {
    arch_abi::landing::assert_not_fixed(args.a, args.count);
    arch_abi::landing::assert_not_fixed(args.b, args.count);
    let _paging = paging::PagingGuard::lock();
    let zero = zero_frame(cpu);
    {
        let (raw_cpu, entries) = cpu.split_mut();
        let mut m = X86Mappings { entries, hw: LiveHw { cpu: raw_cpu, zero } };
        args.result = arch_abi::backend::rearrange(&mut m, args.a, args.b, args.count, args.swap);
    }
    paging::flush_tlb_for(cpu);
}

/// Resolve a user buffer without touching its virtual address. Reads need no
/// materialized tables; writes explicitly privatize tables and COW backing.
pub(crate) fn resolve<E: Entry>(cpu: &mut paging::TypedPaging<E>, address: u64, write: bool) -> Option<u64> {
    let page = UserPage::new(address & !4095).ok()?;
    if (arch_abi::landing::FIXED_FIRST..arch_abi::landing::FIXED_END).contains(&page.address())
        && crate::fixed_pages::ensure_in(cpu)
    {
        paging::flush_tlb_for(cpu);
    }
    let zero = zero_frame(cpu);
    let entry = {
        let (raw_cpu, entries) = cpu.split_mut();
        let hw = LiveHw { cpu: raw_cpu, zero };
        read_low_page_core(entries, &hw, page).ok()?
    };
    let mapping = match entry {
        PageEntry::ReadOnly(m) if !write => m,
        PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => m,
        _ => return None,
    };
    if !write { return Some(mapping.backing.frame().number()); }
    let index = page.address() as usize / 4096;
    prepare_tables(cpu, index)
        .expect("guest copy has insufficient supplied table pages");
    if cpu.entries()[index].raw() == 0 {
        let incoming = encode::<E>(cpu, page, PageEntry::CopyOnWrite(mapping)).unwrap();
        replace_mapping_in(cpu, index, incoming.raw());
    }
    if !cpu.entries()[index].hw_writable() {
        let (raw_cpu, entries) = cpu.split_mut();
        paging::cow_entry(raw_cpu, entries, index);
    }
    Some(cpu.entries()[index].page())
}
