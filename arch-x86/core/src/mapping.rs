//! Typed user mapping operations over the active tables.
//!
//! Adapts the mapping algorithms in `mapping_core` to live tables and the ABI.
#![forbid(unsafe_code)]
use crate::hardware::PageHardware;
use crate::live_paging::{self as paging, Entry};
use crate::mapping_core::{
    self, LowMappingOps, decode_pte_raw, encode_pte_raw, fill_core, prepare_tables_core, read_low_page_core,
    read_run_core, replace_page_core, validate_range_core,
};
use arch_abi::page_entry::{PageEntry, PhysicalFrame};
use arch_abi::{MappingError, MappingFailure, UserPage};

use crate::mapping_core::{
    copy_frame_core, owned_backing, prepare_slot_core, private_alias_core, release_page_map,
};
use arch_abi::backend::{EditMappings, PageSupplyOps, Rearrange as RearrangeOps};
use arch_abi::page_supply::PageInput;

impl<E: Entry> mapping_core::Entry for E {
    fn is_pae() -> bool {
        E::is_pae()
    }
    fn load(&self) -> u64 {
        Entry::load(self)
    }
    fn swap(&mut self, value: u64) -> u64 {
        Entry::swap(self, value)
    }
}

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

fn zero_frame<H: PageHardware, E: Entry>(hw: &H, entries: &[E; paging::NUM_PAGES]) -> PhysicalFrame {
    let Ok(frame) = PhysicalFrame::new(paging::physical_page_in(entries, hw.zero_address())) else {
        panic!("invalid zero frame");
    };
    frame
}

/// Live paging context (lifetime-free) passed alongside `&mut H: PageHardware`.
pub struct LiveCtx {
    cpu: paging::CpuPaging,
    zero: PhysicalFrame,
}

impl<E: Entry, H: PageHardware> LowMappingOps<E, arch_abi::backend::PageSupply, LiveCtx> for H {
    fn is_pae_mode(&self, ctx: &LiveCtx) -> bool {
        ctx.cpu.mode == paging::CpuMode::Pae
    }
    fn nx_enabled(&self, ctx: &LiveCtx) -> bool {
        ctx.cpu.nx_enabled
    }
    fn phys_limit(&self, ctx: &LiveCtx) -> u64 {
        crate::memory::physical_page_limit_for(self, &ctx.cpu)
    }
    fn zero_frame(&self, ctx: &LiveCtx) -> PhysicalFrame {
        ctx.zero
    }
    fn recursive_idx(&self, ctx: &LiveCtx) -> usize {
        ctx.cpu.recursive_idx()
    }
    fn root_base(&self, ctx: &LiveCtx) -> usize {
        ctx.cpu.root_base()
    }
    fn flush_tlb(&mut self, ctx: &mut LiveCtx, entries: &mut [E]) {
        paging::flush_tlb_for(self, &mut ctx.cpu, entries);
    }
    fn cow_slot(
        &mut self,
        ctx: &mut LiveCtx,
        entries: &mut [E],
        supply: &mut arch_abi::backend::PageSupply,
        input: &mut arch_abi::page_supply::PageInput,
        idx: usize,
    ) {
        paging::cow_entry(self, &mut ctx.cpu, supply, input, entries, idx);
    }
    fn write_link_page(&mut self, entries: &mut [E], page: u64, next: u64) {
        let saved = paging::temp_swap_in(self, entries, page);
        let buf = self.temp_buffer();
        buf[0] = next as u8;
        buf[1] = (next >> 8) as u8;
        buf[2] = (next >> 16) as u8;
        buf[3] = (next >> 24) as u8;
        buf[4] = (next >> 32) as u8;
        buf[5] = (next >> 40) as u8;
        buf[6] = (next >> 48) as u8;
        buf[7] = (next >> 56) as u8;
        let _ = paging::temp_swap_in(self, entries, saved);
    }
    fn copy_phys_page(&mut self, entries: &mut [E], src: u64, dst: u64) {
        let mut tmp = [0u8; 4096];
        let saved = paging::temp_swap_in(self, entries, src);
        tmp.copy_from_slice(self.temp_buffer());
        let _ = paging::temp_swap_in(self, entries, dst);
        self.temp_buffer().copy_from_slice(&tmp);
        let _ = paging::temp_swap_in(self, entries, saved);
    }
    fn high_read_run(
        &mut self,
        ctx: &LiveCtx,
        entries: &mut [E],
        page: UserPage,
        maximum: usize,
    ) -> Result<(PageEntry, usize), MappingError> {
        crate::high_paging::read_run(self, &ctx.cpu, entries, ctx.zero, page, maximum)
    }
    fn high_fill(
        &mut self,
        ctx: &mut LiveCtx,
        entries: &mut [E],
        supply: &mut arch_abi::backend::PageSupply,
        input: &mut arch_abi::page_supply::PageInput,
        page: UserPage,
        count: usize,
        entry: PageEntry,
    ) -> Result<(), MappingFailure> {
        crate::high_paging::fill(self, &mut ctx.cpu, supply, input, entries, page, count, entry)
    }
}

pub(crate) fn read_run<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    page: UserPage,
    maximum: usize,
) -> Result<(PageEntry, usize), MappingError> {
    let zero = zero_frame(hw, entries);
    let ctx = LiveCtx { cpu: state.paging, zero };
    let res = read_run_core(entries, hw, &ctx, page, maximum);
    state.paging = ctx.cpu;
    res
}

pub(crate) fn decode<E: Entry>(
    zero: PhysicalFrame,
    entry: E,
    inherited_cow: bool,
) -> Result<PageEntry, MappingError> {
    decode_pte_raw(entry.raw(), E::is_pae(), inherited_cow, zero)
}

pub(crate) fn encode<H: PageHardware, E: Entry>(
    hw: &H,
    cpu: &paging::CpuPaging,
    page: UserPage,
    entry: PageEntry,
) -> Result<E, MappingError> {
    let raw = encode_pte_raw(
        page,
        entry,
        cpu.is_pae(),
        cpu.nx_enabled(),
        crate::memory::physical_page_limit_for(hw, cpu),
    )?;
    let mut e = E::default();
    e.set_raw(raw);
    Ok(e)
}

pub(crate) fn read_mappings<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    base_page: UserPage,
    out: &mut [PageEntry],
) -> Result<(), MappingFailure> {
    let _paging = hw.lock();
    let count = out.len();
    match validate_range_core(base_page, count) {
        Err(failure) => Err(failure),
        Ok(()) => {
            let mut result = Ok(());
            let mut completed = 0usize;
            while completed < count {
                let Ok(page) = base_page.offset(completed) else {
                    panic!("validated page offset out of range");
                };
                match read_run(hw, state, entries, page, 1) {
                    Ok((entry, _)) => out[completed] = entry,
                    Err(error) => {
                        result = Err(MappingFailure { completed, error });
                        break;
                    }
                }
                completed += 1;
            }
            result
        }
    }
}

pub(crate) fn replace_mappings<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    base_page: UserPage,
    incoming: &[PageEntry],
) -> Result<(), MappingFailure> {
    let _paging = hw.lock();
    let zero = zero_frame(hw, entries);
    let mut ctx = LiveCtx { cpu: state.paging, zero };
    let count = incoming.len();
    let result = match validate_range_core(base_page, count) {
        Err(failure) => Err(failure),
        Ok(()) => {
            let mut result = Ok(());
            let mut completed = 0usize;
            let mut failed = false;
            while !failed && completed < count {
                let Ok(page) = base_page.offset(completed) else {
                    panic!("validated page offset out of range");
                };
                if let Err(error) = replace_page_core(
                    entries,
                    &mut state.supply,
                    &mut state.input,
                    hw,
                    &mut ctx,
                    page,
                    incoming[completed],
                ) {
                    result = Err(MappingFailure { completed, error });
                    failed = true;
                } else {
                    completed += 1;
                }
            }
            result
        }
    };
    // Invalidate successful prefixes even when a later replacement failed.
    state.paging = ctx.cpu;
    paging::flush_tlb_for(hw, &mut state.paging, entries);
    result
}

pub(crate) fn fill_mappings<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    arguments: &mut Fill,
) {
    let _paging = hw.lock();
    let zero = zero_frame(hw, entries);
    let mut ctx = LiveCtx { cpu: state.paging, zero };
    arguments.result = fill_core(
        entries,
        &mut state.supply,
        &mut state.input,
        hw,
        &mut ctx,
        arguments.page,
        arguments.count,
        arguments.entry,
    );
    state.paging = ctx.cpu;
    paging::flush_tlb_for(hw, &mut state.paging, entries);
}

pub(crate) fn edit_mappings<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    arguments: &mut Edit,
) {
    let _paging = hw.lock();
    let zero = zero_frame(hw, entries);
    let zero_frame_num = mapping_core::zero_mapping_with(zero).backing.frame();
    let mut m = X86Mappings {
        entries: entries.as_mut_slice(),
        supply: &mut state.supply,
        input: &mut state.input,
        hw,
        ctx: LiveCtx { cpu: state.paging, zero },
    };
    arguments.result =
        arch_abi::backend::edit_range(&mut m, arguments.page, arguments.count, arguments.operation, zero_frame_num);
    state.paging = m.ctx.cpu;
    paging::flush_tlb_for(hw, &mut state.paging, entries);
}

pub(crate) fn read_mapping_run<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    arguments: &mut ReadRun,
) {
    let _paging = hw.lock();
    arguments.result = if arguments.maximum == 0 {
        Err(MappingError::InvalidAddress)
    } else {
        match arguments.page.offset(arguments.maximum - 1) {
            Ok(_) => read_run(hw, state, entries, arguments.page, arguments.maximum),
            Err(e) => Err(e),
        }
    };
}

pub(crate) fn rearrange_mappings<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    args: &mut Rearrange,
) {
    let _paging = hw.lock();
    let zero = zero_frame(hw, entries);
    let mut m = X86Mappings {
        entries: entries.as_mut_slice(),
        supply: &mut state.supply,
        input: &mut state.input,
        hw,
        ctx: LiveCtx { cpu: state.paging, zero },
    };
    args.result = arch_abi::backend::rearrange(&mut m, args.a, args.b, args.count, args.swap);
    state.paging = m.ctx.cpu;
    paging::flush_tlb_for(hw, &mut state.paging, entries);
}

/// A single access to a resident page, constructed and consumed here while
/// the translation is valid. Only the actual memory instructions live in glue.
pub struct UserAccess(usize);
impl UserAccess {
    pub fn address(&self) -> usize {
        self.0
    }
}

/// The lock-free path only covers actual low user addresses. Check the
/// full address before narrowing to a 32-bit index into the recursive map.
fn direct_page<E: Entry>(entries: &[E; paging::NUM_PAGES], page: UserPage, write: bool) -> bool {
    if page.address() >= paging::KERNEL_BASE as u64 {
        return false;
    }
    let idx = page.address() as usize / paging::PAGE_SIZE;
    match paging::leaf_entry_fast(entries, idx, write) {
        Some(leaf) => leaf.present() && leaf.raw() & paging::flags::USER != 0 && (!write || leaf.hw_writable()),
        None => false,
    }
}

/// A volatile VCPU word must be aligned and wholly inside one low page.
pub(crate) fn load_user_vcpu_in<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    va: u32,
) -> u32 {
    if va & 3 != 0 {
        return 0;
    }
    let Ok(page) = UserPage::new(u64::from(va & !4095)) else {
        return 0;
    };
    if direct_page(entries, page, false) {
        return hw.load(UserAccess(va as usize));
    }
    let _guard = hw.lock();
    let Ok(base) = resolve_user_page_in(hw, state, entries, page, false) else {
        return 0;
    };
    hw.load(UserAccess(base + (va as usize & 4095)))
}

pub(crate) fn store_user_vcpu_in<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    va: u32,
    value: u32,
) {
    if va & 3 != 0 {
        return;
    }
    let Ok(page) = UserPage::new(u64::from(va & !4095)) else {
        return;
    };
    if direct_page(entries, page, true) {
        hw.store(UserAccess(va as usize), value);
        return;
    }
    let _guard = hw.lock();
    let Ok(base) = resolve_user_page_in(hw, state, entries, page, true) else {
        return;
    };
    hw.store(UserAccess(base + (va as usize & 4095)), value);
}

/// Avoid flushing the TLB when a low context page is already writable.
pub(crate) fn write_fault_context<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    address: u64,
    bytes: &[u8],
) -> bool {
    if address < paging::KERNEL_BASE as u64 && bytes.len() <= 4096 - (address as usize & 4095) {
        let Ok(page) = UserPage::new(address & !4095) else {
            return false;
        };
        // Same check as every other direct user access: the store goes through
        // the live hardware entry, so that entry must be present, USER and writable.
        if direct_page(entries, page, true) {
            hw.copy_from(UserAccess(address as usize), bytes);
            return true;
        }
    }
    state.supply.core.fault_enter();
    let buf = hw.buffer_address(bytes);
    let ok = crate::high_paging::request(
        hw,
        state,
        entries,
        &crate::high_paging::Request {
            address,
            length: bytes.len() as u64,
            to_user: true,
            buffer: buf,
            result: 0,
        },
    ) == 0;
    state.supply.core.fault_exit();
    ok
}

/// Trap delivery may cross pages. Keep the lock across the whole slow path
/// and retire each temporary high alias before resolving the next page.
pub(crate) fn write_user_bytes<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    mut va: u64,
    mut bytes: &[u8],
) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let Ok(first) = UserPage::new(va & !4095) else {
        return false;
    };
    if bytes.len() <= 4096 - (va as usize & 4095) && direct_page(entries, first, true) {
        hw.copy_from(UserAccess(va as usize), bytes);
        return true;
    }
    let _guard = hw.lock();
    while !bytes.is_empty() {
        let Ok(page) = UserPage::new(va & !4095) else {
            return false;
        };
        let Ok(base) = resolve_user_page_in(hw, state, entries, page, true) else {
            return false;
        };
        let offset = va as usize & 4095;
        let count = (4096 - offset).min(bytes.len());
        hw.copy_from(UserAccess(base + offset), &bytes[..count]);
        if va >= crate::high_paging::START {
            paging::clear_high_user_alias_in(hw, entries);
        }
        bytes = &bytes[count..];
        va += count as u64;
    }
    true
}

// Both copy paths materialize the same low mapping. Publish the new paging
// state only after table preparation and leaf encoding have succeeded.
fn prepare_low_write<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    page: UserPage,
    leaf: arch_abi::page_entry::Mapping,
    mut ctx: LiveCtx,
) -> Result<usize, MappingError> {
    let index = page.address() as usize / 4096;
    prepare_tables_core(entries, &mut state.supply, &mut state.input, hw, &mut ctx, index)?;
    if entries[index].raw() == 0 {
        let incoming = encode::<H, E>(hw, &ctx.cpu, page, PageEntry::CopyOnWrite(leaf))?;
        crate::mapping_core::replace_mapping_core(entries, &mut state.supply, hw, index, incoming.raw());
    }
    state.paging = ctx.cpu;
    Ok(index)
}

fn make_low_writable<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    index: usize,
) -> bool {
    if !entries[index].hw_writable() {
        let cur = entries[index];
        let needs_copy = if cur.is_foreign_entry() {
            true
        } else {
            hw.references(cur.page()) != 1
        };
        if needs_copy && !state.supply.page_available(&state.input) {
            return false;
        }
        paging::cow_entry(hw, &mut state.paging, &mut state.supply, &mut state.input, entries, index);
    }
    true
}

/// Resolve a user page in the active address space (low `< 3 GiB` direct VA or
/// high `>= 512 GiB` transient per-core alias), privatizing COW tables/frames
/// when `write == true`. Caller must hold [`paging::PagingGuard`].
pub(crate) fn resolve_user_page_in<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    page: UserPage,
    write: bool,
) -> Result<usize, MappingError> {
    let zero = zero_frame(hw, entries);

    if page.address() >= crate::high_paging::START {
        let (entry, _) = crate::high_paging::read_run(hw, &state.paging, entries, zero, page, 1)?;
        let frame = match entry {
            PageEntry::ReadOnly(m) if !write => m.backing.frame().number(),
            PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => {
                if !write {
                    m.backing.frame().number()
                } else {
                    if !state.supply.core.can_fault() {
                        return Err(MappingError::NeedPages);
                    }
                    state.supply.core.fault_enter();
                    let resolved = crate::high_paging::resolve(hw, state, entries, page.address(), true, false);
                    state.supply.core.fault_exit();
                    match resolved {
                        Some(f) => {
                            paging::flush_tlb_for(hw, &mut state.paging, entries);
                            f
                        }
                        None => return Err(MappingError::InvalidAddress),
                    }
                }
            }
            _ => return Err(MappingError::InvalidAddress),
        };
        return Ok(paging::sync_high_user_alias_in(hw, entries, frame));
    }

    if direct_page(entries, page, write) {
        return Ok(page.address() as usize);
    }

    let ctx = LiveCtx { cpu: state.paging, zero };
    let entry = read_low_page_core(entries, hw, &ctx, page)?;
    let mapping = match entry {
        PageEntry::ReadOnly(m) if !write => m,
        PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => m,
        _ => return Err(MappingError::InvalidAddress),
    };
    if !write {
        if mapping.backing.frame() == zero {
            return Ok(hw.zero_address());
        } else {
            return Ok(page.address() as usize);
        }
    }

    let index = prepare_low_write(hw, state, entries, page, mapping, ctx)?;
    let writable = make_low_writable(hw, state, entries, index);
    paging::flush_tlb_for(hw, &mut state.paging, entries);
    if !writable {
        return Err(MappingError::NeedPages);
    }
    // The caller stores through `page` directly, so hand it out only once the
    // live entry passes the same USER/writable check as the lock-free path.
    if !direct_page(entries, page, true) {
        return Err(MappingError::InvalidAddress);
    }
    Ok(page.address() as usize)
}

pub(crate) fn resolve_user_page<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    req: &mut ResolveUserPage,
) {
    let _paging = hw.lock();
    req.result = resolve_user_page_in(hw, state, entries, req.page, req.write);
}

/// Resolve a user buffer without touching its virtual address. Reads need no
/// materialized tables; writes explicitly privatize tables and COW backing.
pub(crate) fn resolve<H: PageHardware, E: Entry>(
    hw: &mut H,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    address: u64,
    write: bool,
) -> Option<u64> {
    let Ok(page) = UserPage::new(address & !4095) else {
        return None;
    };
    let zero = zero_frame(hw, entries);
    let ctx = LiveCtx { cpu: state.paging, zero };
    let Ok(entry) = read_low_page_core(entries, hw, &ctx, page) else {
        return None;
    };
    let mapping = match entry {
        PageEntry::ReadOnly(m) if !write => m,
        PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => m,
        _ => return None,
    };
    if !write {
        return Some(mapping.backing.frame().number());
    }
    let Ok(index) = prepare_low_write(hw, state, entries, page, mapping, ctx) else {
        return None;
    };
    if !make_low_writable(hw, state, entries, index) {
        return None;
    }
    Some(entries[index].page())
}

/// Pure `EditMappings` + `Rearrange` backend directly borrowing `&mut [E]`.
struct X86Mappings<'a, E: Entry, S: PageSupplyOps, C, H: LowMappingOps<E, S, C>> {
    pub entries: &'a mut [E],
    pub supply: &'a mut S,
    pub input: &'a mut PageInput,
    pub hw: &'a mut H,
    pub ctx: C,
}

impl<E: Entry, S: PageSupplyOps, C, H: LowMappingOps<E, S, C>> EditMappings for X86Mappings<'_, E, S, C, H> {
    fn read_run(&mut self, start: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
        read_run_core(self.entries, self.hw, &self.ctx, start, maximum)
    }

    fn fill(&mut self, start: UserPage, count: usize, entry: PageEntry) -> Result<(), MappingFailure> {
        fill_core(self.entries, self.supply, self.input, self.hw, &mut self.ctx, start, count, entry)
    }

    fn copy(&mut self, source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
        copy_frame_core(self.entries, self.supply, self.input, self.hw, source)
    }

    fn release(&mut self, frame: PhysicalFrame) {
        release_page_map(self.entries, self.supply, self.hw, frame.number());
    }
}

impl<E: Entry, S: PageSupplyOps, C, H: LowMappingOps<E, S, C>> RearrangeOps for X86Mappings<'_, E, S, C, H> {
    fn read(&mut self, page: UserPage) -> Result<PageEntry, MappingError> {
        let (entry, _) = read_run_core(self.entries, self.hw, &self.ctx, page, 1)?;
        Ok(entry)
    }

    fn prepare(&mut self, page: UserPage) -> Result<(), MappingError> {
        prepare_slot_core(self.entries, self.supply, self.input, self.hw, &mut self.ctx, page)
    }

    fn private_alias(&mut self, page: UserPage) -> Result<(), MappingError> {
        private_alias_core(self.entries, self.supply, self.input, self.hw, &mut self.ctx, page)
    }

    fn replace(&mut self, page: UserPage, entry: PageEntry) -> Result<(), MappingError> {
        replace_page_core(self.entries, self.supply, self.input, self.hw, &mut self.ctx, page, entry)
    }

    fn retain(&mut self, entry: PageEntry) {
        if let Some(frame) = owned_backing(entry) {
            assert!(self.hw.retain(frame.number()));
        }
    }

    fn release(&mut self, entry: PageEntry) {
        if let Some(frame) = owned_backing(entry) {
            release_page_map(self.entries, self.supply, self.hw, frame.number());
        }
    }
}
