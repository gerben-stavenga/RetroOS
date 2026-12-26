//! Typed user mapping operations over the active page tables.
#![forbid(unsafe_code)]

use crate::core_state::Core;
use crate::hardware::Hardware;
use crate::live_paging::{self as paging, Entry, flags};
use arch_abi::{MappingError, UserPage};
use arch_ring0::page_entry::{Attributes, Backing, Mapping, PageEntry, PhysicalFrame};
use arch_ring0::{EditMappings, MappingFailure};

pub struct Replace<'a> {
    pub page: UserPage,
    pub entries: &'a [PageEntry],
    pub result: Result<(), MappingFailure>,
}

pub struct Edit {
    pub page: UserPage,
    pub count: usize,
    pub operation: arch_abi::mapping::Edit,
    pub result: Result<(), MappingFailure>,
}

pub struct ResolveUserPage {
    pub page: UserPage,
    pub write: bool,
    pub result: Result<usize, MappingError>,
}

fn zero_frame<H: Hardware>(hw: &H) -> PhysicalFrame {
    PhysicalFrame::new(paging::physical_page_in(hw, H::zero_page())).expect("invalid zero frame")
}

fn zero_mapping(zero: PhysicalFrame) -> Mapping {
    Mapping { backing: Backing::Borrowed(zero), attributes: Attributes::EXECUTABLE }
}

pub(crate) fn decode<E: Entry>(zero: PhysicalFrame, entry: E, inherited_cow: bool) -> Result<PageEntry, MappingError> {
    let raw = entry.raw();
    if raw == 0 {
        return Ok(PageEntry::CopyOnWrite(zero_mapping(zero)));
    }
    let present = raw & flags::PRESENT != 0;
    if !present && raw & flags::NO_ACCESS == 0 {
        return Ok(if raw & flags::SOFT_RO != 0 { PageEntry::Absent } else { PageEntry::Intercepted });
    }
    let frame = PhysicalFrame::new(entry.page())?;
    let is_foreign = raw & flags::FOREIGN != 0;
    let backing = if is_foreign { Backing::Borrowed(frame) } else { Backing::Owned(frame) };
    let mut attributes = Attributes::default();
    if raw & flags::NO_EXECUTE == 0 { attributes = attributes | Attributes::EXECUTABLE; }
    if raw & flags::WRITE_THROUGH != 0 { attributes = attributes | Attributes::WRITE_THROUGH; }
    if raw & flags::CACHE_DISABLE != 0 { attributes = attributes | Attributes::CACHE_DISABLE; }
    if raw & flags::WRITE_COMBINE != 0 { attributes = attributes | Attributes::PAT; }
    let mapping = Mapping { backing, attributes };
    if !present {
        Ok(PageEntry::NoAccess(mapping))
    } else if raw & flags::SOFT_RO != 0 {
        Ok(PageEntry::ReadOnly(mapping))
    } else if raw & flags::READ_WRITE == 0 || (inherited_cow && !is_foreign) {
        Ok(PageEntry::CopyOnWrite(mapping))
    } else {
        Ok(PageEntry::Writable(mapping))
    }
}

pub(crate) fn encode<H: Hardware, E: Entry>(ctx: &Core<H>, page: UserPage, entry: PageEntry) -> Result<E, MappingError> {
    let is_pae = E::is_pae();
    if !is_pae && page.address() >= (1u64 << 32) {
        return Err(MappingError::InvalidAddress);
    }
    let (m, writable, sem_writable, no_access) = match entry {
        PageEntry::Absent => return Ok(E::from_raw(flags::SOFT_RO)),
        PageEntry::Intercepted => return Ok(E::from_raw(flags::CACHE_DISABLE)),
        PageEntry::NoAccess(m) => (m, false, false, true),
        PageEntry::ReadOnly(m) => (m, false, false, false),
        PageEntry::CopyOnWrite(m) => (m, false, true, false),
        PageEntry::Writable(m) => (m, true, true, false),
    };
    let frame = m.backing.frame().number();
    let max_frame = if is_pae { crate::paging::ADDR_MASK_64 >> 12 } else { crate::paging::ADDR_MASK_32 >> 12 };
    if frame > max_frame || frame >= crate::core_state::physical_page_limit_for(ctx) {
        return Err(MappingError::InvalidFrame);
    }
    let mut raw = (frame << 12) | flags::PRESENT | flags::USER;
    if writable { raw |= flags::READ_WRITE; }
    if !sem_writable { raw |= flags::SOFT_RO; }
    if ctx.state.paging.nx_enabled() && !m.attributes.contains(Attributes::EXECUTABLE) { raw |= flags::NO_EXECUTE; }
    if matches!(m.backing, Backing::Borrowed(_)) { raw |= flags::FOREIGN; }
    if m.attributes.contains(Attributes::WRITE_THROUGH) { raw |= flags::WRITE_THROUGH; }
    if m.attributes.contains(Attributes::CACHE_DISABLE) { raw |= flags::CACHE_DISABLE; }
    if m.attributes.contains(Attributes::PAT) { raw |= flags::WRITE_COMBINE; }
    if no_access { raw = (raw & !flags::PRESENT) | flags::NO_ACCESS; }
    Ok(E::from_raw(raw))
}

fn owned_backing(entry: PageEntry) -> Option<PhysicalFrame> {
    let m = match entry {
        PageEntry::NoAccess(m) | PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => m,
        PageEntry::Absent | PageEntry::Intercepted => return None,
    };
    match m.backing { Backing::Owned(f) => Some(f), Backing::Borrowed(_) => None }
}

fn read_low_page<E: Entry, H: Hardware<Slot = E>>(hw: &H, zero: PhysicalFrame, page: UserPage) -> Result<PageEntry, MappingError> {
    let epp = E::epp();
    let idx = (page.address() / 4096) as usize;
    let mut chain = [0usize; 4];
    let mut count = 0;
    let mut p = crate::paging::parent_index_for_epp(idx, epp);
    while count < 4 {
        chain[count] = p;
        count += 1;
        let next = crate::paging::parent_index_for_epp(p, epp);
        if next == p { break; }
        p = next;
    }
    let mut cow = false;
    let mut i = count;
    while i > 0 {
        i -= 1;
        let e = paging::load_entry(hw, chain[i]);
        if !e.present() {
            return Ok(PageEntry::CopyOnWrite(zero_mapping(zero)));
        }
        if !e.hw_writable() { cow = true; }
    }
    decode(zero, paging::load_entry(hw, idx), cow)
}

fn replace_low_page<E: Entry, H: Hardware<Slot = E>>(ctx: &mut Core<H>, page: UserPage, entry: PageEntry) -> Result<(), MappingError> {
    let incoming: E = encode(ctx, page, entry)?;
    let idx = (page.address() / 4096) as usize;
    if !crate::paging::prepare_tables(ctx, idx, zero_frame(&ctx.hw).number()) {
        return Err(MappingError::NeedPages);
    }
    if let Some(frame) = owned_backing(entry) {
        if !ctx.hw.retain(frame.number()) {
            return Err(MappingError::InvalidFrame);
        }
    }
    let outgoing = paging::swap_entry(&mut ctx.hw, idx, incoming);
    if outgoing.owns_frame_entry() {
        crate::paging::release_page(ctx, outgoing.page());
    }
    Ok(())
}

fn replace_user_page<H: Hardware<Slot = E>, E: Entry>(ctx: &mut Core<H>, page: UserPage, entry: PageEntry) -> Result<(), MappingError> {
    if page.address() >= crate::high_paging::START {
        crate::high_paging::fill(ctx, page, 1, entry).map_err(|f| f.error)
    } else {
        replace_low_page(ctx, page, entry)
    }
}

pub(crate) fn replace_mappings<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    base_page: UserPage,
    incoming: &[PageEntry],
) -> Result<(), MappingFailure> {
    let _paging = ctx.hw.lock();
    arch_ring0::assert_user_range(base_page, incoming.len());
    let mut result = Ok(());
    for completed in 0..incoming.len() {
        let page = base_page.offset(completed).unwrap();
        if let Err(error) = replace_user_page(ctx, page, incoming[completed]) {
            result = Err(MappingFailure { completed, error });
            break;
        }
    }
    paging::flush_tlb_for(ctx);
    result
}

pub(crate) fn edit_mappings<H: Hardware<Slot = E>, E: Entry>(ctx: &mut Core<H>, arguments: &mut Edit) {
    let _paging = ctx.hw.lock();
    let zero = zero_frame(&ctx.hw);
    arguments.result = arch_ring0::edit_range(ctx, arguments.page, arguments.count, arguments.operation, zero);
    paging::flush_tlb_for(ctx);
}

impl<H: Hardware> EditMappings for Core<H> {
    fn read_run(&mut self, page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
        let zero = zero_frame(&self.hw);
        if page.address() >= crate::high_paging::START {
            return crate::high_paging::read_run(self, zero, page, maximum);
        }
        let entry = read_low_page(&self.hw, zero, page)?;
        let epp = H::Slot::epp();
        let limit = maximum.min(epp - ((page.address() / 4096) as usize % epp));
        let mut count = 1;
        while count < limit && read_low_page(&self.hw, zero, page.offset(count)?)? == entry {
            count += 1;
        }
        Ok((entry, count))
    }

    fn fill(&mut self, page: UserPage, count: usize, entry: PageEntry) -> Result<(), MappingFailure> {
        arch_ring0::assert_user_range(page, count);
        if count == 0 { return Ok(()); }
        if page.address() >= crate::high_paging::START {
            return crate::high_paging::fill(self, page, count, entry);
        }
        for completed in 0..count {
            let cur = page.offset(completed).map_err(|error| MappingFailure { completed, error })?;
            replace_low_page(self, cur, entry).map_err(|error| MappingFailure { completed, error })?;
        }
        Ok(())
    }

    fn copy(&mut self, source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
        let dst = self.state.supply.take_page(&mut self.state.input).ok_or(MappingError::NeedPages)?;
        paging::copy_frame(&mut self.hw, source.number(), dst);
        PhysicalFrame::new(dst).map_err(|_| MappingError::InvalidAddress)
    }

    fn release(&mut self, frame: PhysicalFrame) {
        crate::paging::release_page(self, frame.number());
    }
}

fn direct_page<E: Entry>(hw: &impl Hardware<Slot = E>, page: UserPage, write: bool) -> bool {
    if page.address() >= paging::KERNEL_BASE as u64 { return false; }
    match paging::leaf_entry_fast(hw, page.address() as usize / paging::PAGE_SIZE, write) {
        Some(leaf) => leaf.present() && leaf.raw() & flags::USER != 0 && (!write || leaf.hw_writable()),
        None => false,
    }
}

pub(crate) fn write_user_bytes<H: Hardware<Slot = E>, E: Entry>(ctx: &mut Core<H>, mut va: u64, mut bytes: &[u8]) -> bool {
    if bytes.is_empty() { return true; }
    let Ok(first) = UserPage::new(va & !4095) else { return false; };
    if bytes.len() <= 4096 - (va as usize & 4095) && direct_page(&ctx.hw, first, true) {
        ctx.hw.write_bytes(va as usize, bytes);
        return true;
    }
    let _guard = ctx.hw.lock();
    if !ctx.state.supply.core.can_fault() { return false; }
    ctx.state.supply.core.fault_enter();
    let mut ok = true;
    while !bytes.is_empty() {
        let Ok(page) = UserPage::new(va & !4095) else { ok = false; break; };
        let Ok(base) = resolve_user_page_in(ctx, page, true) else { ok = false; break; };
        let offset = va as usize & 4095;
        let count = (4096 - offset).min(bytes.len());
        ctx.hw.write_bytes(base + offset, &bytes[..count]);
        if va >= crate::high_paging::START { paging::clear_high_user_alias_in(&mut ctx.hw); }
        bytes = &bytes[count..];
        va += count as u64;
    }
    ctx.state.supply.core.fault_exit();
    ok
}

pub(crate) fn resolve_user_page_in<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    page: UserPage,
    write: bool,
) -> Result<usize, MappingError> {
    let zero = zero_frame(&ctx.hw);
    if page.address() >= crate::high_paging::START {
        let (entry, _) = crate::high_paging::read_run(ctx, zero, page, 1)?;
        let frame = match entry {
            PageEntry::ReadOnly(m) if !write => m.backing.frame().number(),
            PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) if !write => m.backing.frame().number(),
            PageEntry::Writable(_) | PageEntry::CopyOnWrite(_) => {
                if !ctx.state.supply.core.can_fault() { return Err(MappingError::NeedPages); }
                ctx.state.supply.core.fault_enter();
                let resolved = crate::high_paging::resolve(ctx, page.address(), true, false);
                ctx.state.supply.core.fault_exit();
                let f = resolved.ok_or(MappingError::InvalidAddress)?;
                paging::flush_tlb_for(ctx);
                f
            }
            _ => return Err(MappingError::InvalidAddress),
        };
        return Ok(paging::sync_high_user_alias_in(&mut ctx.hw, frame));
    }

    if direct_page(&ctx.hw, page, write) {
        return Ok(page.address() as usize);
    }
    let mapping = match read_low_page(&ctx.hw, zero, page)? {
        PageEntry::ReadOnly(m) if !write => m,
        PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => m,
        _ => return Err(MappingError::InvalidAddress),
    };
    if !write {
        return Ok(if mapping.backing.frame() == zero { H::zero_page() } else { page.address() as usize });
    }
    let idx = page.address() as usize / 4096;
    if !crate::page_fault::resolve_low_pf_core(ctx, idx, 6, true, zero.number()) {
        return Err(if ctx.state.supply.page_available(&ctx.state.input) {
            MappingError::InvalidAddress
        } else {
            MappingError::NeedPages
        });
    }
    if !direct_page(&ctx.hw, page, true) { return Err(MappingError::InvalidAddress); }
    Ok(page.address() as usize)
}

pub(crate) fn resolve_user_page<H: Hardware<Slot = E>, E: Entry>(ctx: &mut Core<H>, req: &mut ResolveUserPage) {
    let _paging = ctx.hw.lock();
    req.result = resolve_user_page_in(ctx, req.page, req.write);
}
