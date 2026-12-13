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

pub struct ResolveUserPage {
    pub page: UserPage,
    pub write: bool,
    pub result: Result<usize, MappingError>,
}

fn zero_frame<E: Entry>(entries: &[E; paging::NUM_PAGES]) -> PhysicalFrame {
    PhysicalFrame::new(paging::physical_page_in(entries, &crate::ZERO_PAGE as *const _ as usize)).unwrap()
}

/// Live hardware hooks (non-table operations only), generic over `E: Entry`.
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
    fn flush_tlb(&mut self, entries: &mut [E]) { paging::flush_tlb_for(self.cpu, entries); }
    fn cow_slot(&mut self, entries: &mut [E], supply: &mut arch_abi::backend::PageSupply, input: &mut arch_abi::page_supply::PageInput, idx: usize) {
        paging::cow_entry(self.cpu, supply, input, entries, idx);
    }
    fn temp_swap_in<'a>(&'a mut self, entries: &mut [E], page: u64) -> (u64, &'a mut [u8; 4096]) {
        paging::temp_swap_in_buf(entries, page)
    }
    fn high_read_run(&mut self, entries: &mut [E], page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
        crate::high_paging::read_run(self.cpu, entries, self.zero, page, maximum)
    }
    fn high_fill(&mut self, entries: &mut [E], supply: &mut arch_abi::backend::PageSupply, input: &mut arch_abi::page_supply::PageInput, page: UserPage, count: usize, entry: PageEntry) -> Result<(), MappingFailure> {
        crate::high_paging::fill(self.cpu, supply, input, entries, page, count, entry)
    }
}

pub(crate) fn read_run<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
    let zero = zero_frame(entries);
    read_run_core(entries, &mut LiveHw { cpu: &mut core.paging, zero }, page, maximum)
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
    prepare_tables_core(entries, &mut core.supply, &mut core.input, &mut LiveHw { cpu: &mut core.paging, zero }, index)
}

pub(crate) fn replace_mapping_in<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], index: usize, raw: u64) {
    let zero = zero_frame(entries);
    crate::mapping_core::replace_mapping_core(entries, &mut core.supply, &mut LiveHw { cpu: &mut core.paging, zero }, index, raw);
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
    let mut hw = LiveHw { cpu: &mut core.paging, zero };
    arguments.result = batch(arguments.page, arguments.entries.len(), |page, index| {
        replace_page_core(entries, &mut core.supply, &mut core.input, &mut hw, page, arguments.entries[index])
    });
    // Invalidate successful prefixes even when a later replacement failed.
    paging::flush_tlb_for(hw.cpu, entries);
}

pub(crate) fn fill_mappings<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], arguments: &mut Fill) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.count);
    let _paging = paging::PagingGuard::lock();
    let zero = zero_frame(entries);
    arguments.result = fill_core(entries, &mut core.supply, &mut core.input, &mut LiveHw { cpu: &mut core.paging, zero }, arguments.page, arguments.count, arguments.entry);
    paging::flush_tlb_for(&mut core.paging, entries);
}

pub(crate) fn edit_mappings<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], arguments: &mut Edit) {
    arch_abi::landing::assert_not_fixed(arguments.page, arguments.count);
    let _paging = paging::PagingGuard::lock();
    let zero = zero_frame(entries);
    let zero_frame_num = mapping_core::zero_mapping_with(zero).backing.frame();
    let mut m = X86Mappings { entries: entries.as_mut_slice(), supply: &mut core.supply, input: &mut core.input, hw: LiveHw { cpu: &mut core.paging, zero } };
    arguments.result = arch_abi::backend::edit_range(&mut m, arguments.page, arguments.count, arguments.operation, zero_frame_num);
    paging::flush_tlb_for(m.hw.cpu, entries);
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
    let mut m = X86Mappings { entries: entries.as_mut_slice(), supply: &mut core.supply, input: &mut core.input, hw: LiveHw { cpu: &mut core.paging, zero } };
    args.result = arch_abi::backend::rearrange(&mut m, args.a, args.b, args.count, args.swap);
    paging::flush_tlb_for(m.hw.cpu, entries);
}

/// Resolve `req.page` for direct kernel slice access (`user_page` / `user_page_mut`):
/// - Checks permissions (`ReadOnly`/`Writable`/`CopyOnWrite` for read; `Writable`/`CopyOnWrite` for write).
/// - For writes, privatizes ancestor tables and COW leaf using only `core.input` (or `FaultGuard` reserve),
///   returning `Err(MappingError::NeedPages)` if insufficient pages were supplied.
/// - For low `< 3 GiB` pages, returns the direct user VA (or `&ZERO_PAGE` on unmapped read) with no alias.
/// - For high `>= 512 GiB` pages (unreachable by 32-bit pointers), aliases the resolved frame into the
///   per-core high-page alias slot.
pub(crate) fn resolve_user_page<E: Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    req: &mut ResolveUserPage,
) {
    let _paging = paging::PagingGuard::lock();
    let page = req.page;
    let write = req.write;
    let zero = zero_frame(entries);

    if page.address() >= crate::high_paging::START {
        let entry = match crate::high_paging::read_run(&core.paging, entries, zero, page, 1) {
            Ok((entry, _)) => entry,
            Err(err) => { req.result = Err(err); return; }
        };
        let frame = match entry {
            PageEntry::ReadOnly(m) if !write => m.backing.frame().number(),
            PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => {
                if !write {
                    m.backing.frame().number()
                } else {
                    match crate::high_paging::resolve(core, entries, page.address(), true, false) {
                        Some(f) => {
                            paging::flush_tlb_for(&mut core.paging, entries);
                            f
                        }
                        None => { req.result = Err(MappingError::InvalidAddress); return; }
                    }
                }
            }
            _ => { req.result = Err(MappingError::InvalidAddress); return; }
        };
        let alias = crate::fixed_pages::sync_high_user_alias_in(entries, frame);
        req.result = Ok(alias);
        return;
    }

    if (arch_abi::landing::FIXED_FIRST..arch_abi::landing::FIXED_END).contains(&page.address())
        && page.address() != arch_abi::landing::IPC_VA
        && crate::fixed_pages::ensure_in(core, entries)
    {
        paging::flush_tlb_for(&mut core.paging, entries);
    }

    let mut hw = LiveHw { cpu: &mut core.paging, zero };
    let entry = match read_low_page_core(entries, &hw, page) {
        Ok(e) => e,
        Err(err) => { req.result = Err(err); return; }
    };
    let mapping = match entry {
        PageEntry::ReadOnly(m) if !write => m,
        PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => m,
        _ => { req.result = Err(MappingError::InvalidAddress); return; }
    };
    if !write {
        if mapping.backing.frame() == zero {
            req.result = Ok((&raw const crate::ZERO_PAGE) as usize);
        } else {
            req.result = Ok(page.address() as usize);
        }
        return;
    }

    let index = page.address() as usize / 4096;
    if let Err(err) = prepare_tables_core(entries, &mut core.supply, &mut core.input, &mut hw, index) {
        req.result = Err(err);
        return;
    }
    if entries[index].raw() == 0 {
        let incoming = match encode::<E>(hw.cpu, page, PageEntry::CopyOnWrite(mapping)) {
            Ok(e) => e,
            Err(err) => { req.result = Err(err); return; }
        };
        crate::mapping_core::replace_mapping_core(entries, &mut core.supply, &mut hw, index, incoming.raw());
    }
    if !entries[index].hw_writable() {
        let cur = entries[index];
        let needs_copy = cur.is_foreign_entry() || core.supply.ownership.references(cur.page()) != 1;
        if needs_copy && !core.supply.page_available(&core.input) {
            paging::flush_tlb_for(hw.cpu, entries);
            req.result = Err(MappingError::NeedPages);
            return;
        }
        paging::cow_entry(hw.cpu, &mut core.supply, &mut core.input, entries, index);
    }
    paging::flush_tlb_for(hw.cpu, entries);
    req.result = Ok(page.address() as usize);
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
    let mut hw = LiveHw { cpu: &mut core.paging, zero };
    let entry = read_low_page_core(entries, &hw, page).ok()?;
    let mapping = match entry {
        PageEntry::ReadOnly(m) if !write => m,
        PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => m,
        _ => return None,
    };
    if !write { return Some(mapping.backing.frame().number()); }
    let index = page.address() as usize / 4096;
    prepare_tables_core(entries, &mut core.supply, &mut core.input, &mut hw, index)
        .expect("guest copy has insufficient supplied table pages");
    if entries[index].raw() == 0 {
        let incoming = encode::<E>(hw.cpu, page, PageEntry::CopyOnWrite(mapping)).unwrap();
        crate::mapping_core::replace_mapping_core(entries, &mut core.supply, &mut hw, index, incoming.raw());
    }
    if !entries[index].hw_writable() { paging::cow_entry(hw.cpu, &mut core.supply, &mut core.input, entries, index); }
    Some(entries[index].page())
}
