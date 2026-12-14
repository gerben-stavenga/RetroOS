//! Pure, safe x86 user-mapping core: PTE encode/decode, frame ownership,
//! `replace_mapping`, recursive table walk/privatization, and `EditMappings` /
//! `Rearrange` backend implementations directly over `&mut [E]` (`E: Entry`).
//!
//! Zero `unsafe`, zero raw pointers, zero global statics. Compiled into
//! `arch-x86` and extracted to Lean 4 by Charon + Aeneas (`X86.X86MappingCore`).

#![forbid(unsafe_code)]

use arch_abi::{MappingError, MappingFailure, UserPage};
use arch_abi::backend::{EditMappings, PageSupplyOps, Rearrange};
use arch_abi::page_entry::{Attributes, Backing, Mapping, PageEntry, PhysicalFrame};
use arch_abi::page_supply::PageInput;
#[cfg(not(charon_extract))]
use crate::paging::Entry;

/// Under standalone Charon extraction (`--cfg charon_extract`), `Entry` is the
/// identical 3-method trait implemented by `Entry32` and `Entry64` in `paging.rs`.
#[cfg(charon_extract)]
pub trait Entry: Copy + Default {
    fn is_pae() -> bool;
    fn load(&self) -> u64;
    fn swap(&mut self, incoming: u64) -> u64;
}

pub const PRESENT: u64 = 1 << 0;
pub const READ_WRITE: u64 = 1 << 1;
pub const USER: u64 = 1 << 2;
pub const WRITE_THROUGH: u64 = 1 << 3;
pub const CACHE_DISABLE: u64 = 1 << 4;
pub const WRITE_COMBINE: u64 = 1 << 7;
pub const SOFT_RO: u64 = 1 << 9;
pub const NO_ACCESS: u64 = 1 << 10;
pub const FOREIGN: u64 = 1 << 11;
pub const NO_EXECUTE: u64 = 1 << 63;

pub const ADDR_MASK_32: u64 = 0xFFFF_F000;
pub const ADDR_MASK_64: u64 = 0x000F_FFFF_FFFF_F000;

/// Recursive mapping base page index (`0xC000_0000 / 4096`).
pub const PAGE_TABLE_BASE_IDX: usize = 0xC0000;

/// Start of the 64-bit sparse high user region (`512 GiB`).
pub const HIGH_START: u64 = 1u64 << 39;

/// Does a raw PTE own a refcounted physical frame?
pub fn owns_frame_raw(raw: u64) -> bool {
    ((raw & PRESENT) != 0 || (raw & NO_ACCESS) != 0) && (raw & FOREIGN) == 0
}

/// Extract the physical frame number from a raw PTE for the active entry width.
pub fn pte_page_num(raw: u64, is_pae: bool) -> u64 {
    let mask = if is_pae { ADDR_MASK_64 } else { ADDR_MASK_32 };
    (raw & mask) >> 12
}

/// Extract the `Owned` physical frame from a typed `PageEntry`, if any.
pub fn owned_backing(entry: PageEntry) -> Option<PhysicalFrame> {
    let mapping = match entry {
        PageEntry::NoAccess(m) => m,
        PageEntry::ReadOnly(m) => m,
        PageEntry::Writable(m) => m,
        PageEntry::CopyOnWrite(m) => m,
        PageEntry::Absent | PageEntry::Intercepted => return None,
    };
    match mapping.backing {
        Backing::Owned(frame) => Some(frame),
        Backing::Borrowed(_) => None,
    }
}

/// Construct the canonical demand-zero `Mapping` backed by `zero_frame`.
pub fn zero_mapping_with(zero_frame: PhysicalFrame) -> Mapping {
    Mapping {
        backing: Backing::Borrowed(zero_frame),
        attributes: Attributes::EXECUTABLE,
    }
}

/// Decode a raw hardware PTE into a typed `PageEntry`.
pub fn decode_pte_raw(
    raw: u64,
    is_pae: bool,
    inherited_cow: bool,
    zero_frame: PhysicalFrame,
) -> Result<PageEntry, MappingError> {
    if raw == 0 {
        return Ok(PageEntry::CopyOnWrite(zero_mapping_with(zero_frame)));
    }
    let present = (raw & PRESENT) != 0;
    if !present && (raw & NO_ACCESS) == 0 {
        return Ok(if (raw & SOFT_RO) != 0 {
            PageEntry::Absent
        } else {
            PageEntry::Intercepted
        });
    }
    let frame = PhysicalFrame::new(pte_page_num(raw, is_pae))?;
    let is_foreign = (raw & FOREIGN) != 0;
    let backing = if is_foreign {
        Backing::Borrowed(frame)
    } else {
        Backing::Owned(frame)
    };
    let mut attributes = Attributes::default();
    if (raw & NO_EXECUTE) == 0 {
        attributes = attributes | Attributes::EXECUTABLE;
    }
    if (raw & WRITE_THROUGH) != 0 {
        attributes = attributes | Attributes::WRITE_THROUGH;
    }
    if (raw & CACHE_DISABLE) != 0 {
        attributes = attributes | Attributes::CACHE_DISABLE;
    }
    if (raw & WRITE_COMBINE) != 0 {
        attributes = attributes | Attributes::PAT;
    }
    let mapping = Mapping { backing, attributes };
    let writable = (raw & SOFT_RO) == 0;
    let hw_writable = (raw & READ_WRITE) != 0;
    if !present {
        Ok(PageEntry::NoAccess(mapping))
    } else if !writable {
        Ok(PageEntry::ReadOnly(mapping))
    } else if !hw_writable || (inherited_cow && !is_foreign) {
        Ok(PageEntry::CopyOnWrite(mapping))
    } else {
        Ok(PageEntry::Writable(mapping))
    }
}

/// Encode a typed `PageEntry` into raw hardware PTE bits, validating width,
/// permissions, and physical-frame bounds.
pub fn encode_pte_raw(
    page: UserPage,
    entry: PageEntry,
    is_pae: bool,
    nx_enabled: bool,
    phys_limit: u64,
) -> Result<u64, MappingError> {
    if !is_pae && page.address() >= (1u64 << 32) {
        return Err(MappingError::InvalidAddress);
    }
    let (mapping, is_writable, is_sem_writable, is_no_access) = match entry {
        PageEntry::Absent => return Ok(SOFT_RO),
        PageEntry::Intercepted => return Ok(CACHE_DISABLE),
        PageEntry::NoAccess(m) => (m, false, false, true),
        PageEntry::ReadOnly(m) => (m, false, false, false),
        PageEntry::CopyOnWrite(m) => (m, false, true, false),
        PageEntry::Writable(m) => (m, true, true, false),
    };
    let frame_num = mapping.backing.frame().number();
    let max_frame = if is_pae {
        ADDR_MASK_64 >> 12
    } else {
        ADDR_MASK_32 >> 12
    };
    if frame_num > max_frame || frame_num >= phys_limit {
        return Err(MappingError::InvalidFrame);
    }
    let mut raw = (frame_num << 12) | PRESENT | USER;
    if is_writable {
        raw |= READ_WRITE;
    }
    if !is_sem_writable {
        raw |= SOFT_RO;
    }
    if nx_enabled && !mapping.attributes.contains(Attributes::EXECUTABLE) {
        raw |= NO_EXECUTE;
    }
    match mapping.backing {
        Backing::Borrowed(_) => {
            raw |= FOREIGN;
        }
        Backing::Owned(_) => {}
    }
    if mapping.attributes.contains(Attributes::WRITE_THROUGH) {
        raw |= WRITE_THROUGH;
    }
    if mapping.attributes.contains(Attributes::CACHE_DISABLE) {
        raw |= CACHE_DISABLE;
    }
    if mapping.attributes.contains(Attributes::PAT) {
        raw |= WRITE_COMBINE;
    }
    if is_no_access {
        raw &= !PRESENT;
        raw |= NO_ACCESS;
    }
    Ok(raw)
}

/// Non-table hardware primitives required by the pure x86 mapping engine.
/// The page table itself is passed directly as `&mut [E]` (`E: Entry`).
pub trait LowMappingOps<E: Entry, S: PageSupplyOps> {
    fn is_pae_mode(&self) -> bool;
    fn nx_enabled(&self) -> bool;
    fn phys_limit(&self) -> u64;
    fn zero_frame(&self) -> PhysicalFrame;
    fn recursive_idx(&self) -> usize;
    fn root_base(&self) -> usize;
    fn flush_tlb(&mut self, entries: &mut [E]);
    fn cow_slot(&mut self, entries: &mut [E], supply: &mut S, input: &mut PageInput, idx: usize);
    fn temp_swap_in<'a>(&'a mut self, entries: &mut [E], page: u64) -> (u64, &'a mut [u8; 4096]);
    fn high_read_run(
        &mut self,
        entries: &mut [E],
        page: UserPage,
        maximum: usize,
    ) -> Result<(PageEntry, usize), MappingError>;
    fn high_fill(
        &mut self,
        entries: &mut [E],
        supply: &mut S,
        input: &mut PageInput,
        page: UserPage,
        count: usize,
        entry: PageEntry,
    ) -> Result<(), MappingFailure>;
}

#[inline]
fn release_page_map<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>>(entries: &mut [E], supply: &mut S, hw: &mut H, page: u64) {
    if let Some(next) = supply.release_page_link(page) {
        let (saved, buf) = hw.temp_swap_in(entries, page);
        buf[0] = next as u8;
        buf[1] = (next >> 8) as u8;
        buf[2] = (next >> 16) as u8;
        buf[3] = (next >> 24) as u8;
        buf[4] = (next >> 32) as u8;
        buf[5] = (next >> 40) as u8;
        buf[6] = (next >> 48) as u8;
        buf[7] = (next >> 56) as u8;
        let _ = hw.temp_swap_in(entries, saved);
    }
}

#[inline(never)]
fn copy_frame_core<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>>(
    entries: &mut [E],
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
    source: PhysicalFrame,
) -> Result<PhysicalFrame, MappingError> {
    let dst = supply.take_page(input).ok_or(MappingError::NeedPages)?;
    let mut tmp = [0u8; 4096];
    let (saved, buf) = hw.temp_swap_in(entries, source.number());
    tmp.copy_from_slice(buf);
    let (_, buf) = hw.temp_swap_in(entries, dst);
    buf.copy_from_slice(&tmp);
    let _ = hw.temp_swap_in(entries, saved);
    PhysicalFrame::new(dst).map_err(|_| MappingError::InvalidAddress)
}

/// Install an already-owned raw PTE into `entries[idx]` and release the
/// displaced frame if it was owned.
pub fn replace_mapping_core<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>>(
    entries: &mut [E],
    supply: &mut S,
    hw: &mut H,
    idx: usize,
    incoming: u64,
) {
    let outgoing = entries[idx].swap(incoming);
    if owns_frame_raw(outgoing) {
        release_page_map(entries, supply, hw, pte_page_num(outgoing, E::is_pae()));
    }
}

fn parent_idx(idx: usize, is_pae: bool) -> usize {
    let epp = if is_pae { 512 } else { 1024 };
    PAGE_TABLE_BASE_IDX + idx / epp
}

/// Collect the ancestor chain of `idx` up to the recursive self-map fixed point
/// (at most 4 levels). Returns `(chain, count)` ordered bottom-up.
fn collect_parents(idx: usize, is_pae: bool) -> ([usize; 4], usize) {
    let mut chain = [0usize; 4];
    let mut count = 0usize;
    let mut parent = parent_idx(idx, is_pae);
    while count < 4 {
        chain[count] = parent;
        count += 1;
        let next = parent_idx(parent, is_pae);
        if next == parent {
            break;
        }
        parent = next;
    }
    (chain, count)
}

/// Read the logical `PageEntry` for a low (<512 GiB) user page from `entries`.
pub fn read_low_page_core<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>>(
    entries: &[E],
    hw: &H,
    page: UserPage,
) -> Result<PageEntry, MappingError> {
    let is_pae = E::is_pae();
    let zero_frame = hw.zero_frame();
    let idx = (page.address() / 4096) as usize;
    let (chain, count) = collect_parents(idx, is_pae);
    let mut cow = false;
    let mut i = count;
    while i > 0 {
        i -= 1;
        let p = entries[chain[i]].load();
        if (p & PRESENT) == 0 {
            return Ok(PageEntry::CopyOnWrite(zero_mapping_with(zero_frame)));
        }
        if (p & READ_WRITE) == 0 {
            cow = true;
        }
    }
    let leaf = entries[idx].load();
    decode_pte_raw(leaf, is_pae, cow, zero_frame)
}

/// Make every ancestor table above `idx` present and privately writable, top-down.
pub fn prepare_tables_core<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>>(
    entries: &mut [E],
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
    idx: usize,
) -> Result<(), MappingError> {
    let is_pae = E::is_pae();
    let is_pae_mode = hw.is_pae_mode();
    let rec_idx = hw.recursive_idx();
    let rbase = hw.root_base();
    let zero_num = hw.zero_frame().number();
    let (chain, count) = collect_parents(idx, is_pae);
    let mut i = count;
    while i > 0 {
        i -= 1;
        let parent = chain[i];
        if parent >= rec_idx {
            continue;
        }
        let cur = entries[parent].load();
        if (cur & PRESENT) == 0 {
            let user = !(is_pae_mode && parent >= rbase);
            let mut raw = (zero_num << 12) | PRESENT;
            if user {
                raw |= USER;
            }
            replace_mapping_core(entries, supply, hw, parent, raw);
            hw.flush_tlb(entries);
        }
        let after = entries[parent].load();
        if (after & READ_WRITE) == 0 {
            if !supply.page_available(input) {
                return Err(MappingError::NeedPages);
            }
            hw.cow_slot(entries, supply, input, parent);
        }
    }
    Ok(())
}

/// Replace a single low (<512 GiB) user page in `entries` with `entry`.
pub fn replace_low_page_core<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>>(
    entries: &mut [E],
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
    page: UserPage,
    entry: PageEntry,
) -> Result<(), MappingError> {
    let incoming = encode_pte_raw(page, entry, E::is_pae(), hw.nx_enabled(), hw.phys_limit())?;
    let idx = (page.address() / 4096) as usize;
    prepare_tables_core(entries, supply, input, hw, idx)?;
    if let Some(frame) = owned_backing(entry) {
        if !supply.retain(frame.number()) {
            return Err(MappingError::InvalidFrame);
        }
    }
    replace_mapping_core(entries, supply, hw, idx, incoming);
    Ok(())
}

/// Read a homogeneous run of at most `maximum` pages starting at `page`.
pub fn read_run_core<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>>(
    entries: &mut [E],
    hw: &mut H,
    page: UserPage,
    maximum: usize,
) -> Result<(PageEntry, usize), MappingError> {
    if page.address() >= HIGH_START {
        return hw.high_read_run(entries, page, maximum);
    }
    let entry = read_low_page_core(entries, hw, page)?;
    let per_table: usize = if E::is_pae() { 512 } else { 1024 };
    let page_idx = (page.address() / 4096) as usize;
    let rem_in_table = per_table - (page_idx % per_table);
    let limit = if maximum < rem_in_table {
        maximum
    } else {
        rem_in_table
    };
    let mut count = 1usize;
    while count < limit {
        let next_page = page.offset(count)?;
        let next_entry = read_low_page_core(entries, hw, next_page)?;
        if next_entry != entry {
            break;
        }
        count += 1;
    }
    Ok((entry, count))
}

/// Replace a single user page (low or high).
pub fn replace_page_core<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>>(
    entries: &mut [E],
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
    page: UserPage,
    entry: PageEntry,
) -> Result<(), MappingError> {
    if page.address() >= HIGH_START {
        match hw.high_fill(entries, supply, input, page, 1, entry) {
            Ok(()) => Ok(()),
            Err(failure) => Err(failure.error),
        }
    } else {
        replace_low_page_core(entries, supply, input, hw, page, entry)
    }
}

/// Validate a `[page, page + count)` user-page range.
pub fn validate_range_core(page: UserPage, count: usize) -> Result<(), MappingFailure> {
    if count != 0 {
        if let Err(error) = page.offset(count - 1) {
            return Err(MappingFailure { completed: 0, error });
        }
    }
    Ok(())
}

/// Fill `[page, page + count)` with `entry` (low or high).
pub fn fill_core<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>>(
    entries: &mut [E],
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
    page: UserPage,
    count: usize,
    entry: PageEntry,
) -> Result<(), MappingFailure> {
    validate_range_core(page, count)?;
    if count == 0 {
        return Ok(());
    }
    if page.address() >= HIGH_START {
        return hw.high_fill(entries, supply, input, page, count, entry);
    }
    let mut completed = 0usize;
    while completed < count {
        let cur = match page.offset(completed) {
            Ok(p) => p,
            Err(error) => return Err(MappingFailure { completed, error }),
        };
        if let Err(error) = replace_low_page_core(entries, supply, input, hw, cur, entry) {
            return Err(MappingFailure { completed, error });
        }
        completed += 1;
    }
    Ok(())
}

/// Prepare a single user page slot for rearrangement (`read` + `replace`).
pub fn prepare_slot_core<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>>(
    entries: &mut [E],
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
    page: UserPage,
) -> Result<(), MappingError> {
    let (entry, _) = read_run_core(entries, hw, page, 1)?;
    replace_page_core(entries, supply, input, hw, page, entry)
}

/// Privatize a COW page before aliasing (`copy_frame` + `replace_page_core` +
/// release temporary owned reference).
pub fn private_alias_core<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>>(
    entries: &mut [E],
    supply: &mut S,
    input: &mut PageInput,
    hw: &mut H,
    page: UserPage,
) -> Result<(), MappingError> {
    let (cur, _) = read_run_core(entries, hw, page, 1)?;
    let mut mapping = match cur {
        PageEntry::CopyOnWrite(m) => m,
        _ => return Ok(()),
    };
    let frame = copy_frame_core(entries, supply, input, hw, mapping.backing.frame())?;
    mapping.backing = Backing::Owned(frame);
    let entry = PageEntry::Writable(mapping);
    let result = replace_page_core(entries, supply, input, hw, page, entry);
    // replace_page_core retained the mapping; release our temporary owned ref.
    release_page_map(entries, supply, hw, frame.number());
    result
}

/// Pure `EditMappings` + `Rearrange` backend directly borrowing `&mut [E]`.
#[cfg(not(charon_extract))]
pub struct X86Mappings<'a, E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>> {
    pub entries: &'a mut [E],
    pub supply: &'a mut S,
    pub input: &'a mut PageInput,
    pub hw: H,
}

#[cfg(not(charon_extract))]
impl<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>> EditMappings for X86Mappings<'_, E, S, H> {
    fn read_run(
        &mut self,
        start: UserPage,
        maximum: usize,
    ) -> Result<(PageEntry, usize), MappingError> {
        read_run_core(self.entries, &mut self.hw, start, maximum)
    }

    fn fill(
        &mut self,
        start: UserPage,
        count: usize,
        entry: PageEntry,
    ) -> Result<(), MappingFailure> {
        fill_core(self.entries, self.supply, self.input, &mut self.hw, start, count, entry)
    }

    fn copy(&mut self, source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
        copy_frame_core(self.entries, self.supply, self.input, &mut self.hw, source)
    }

    fn release(&mut self, frame: PhysicalFrame) {
        release_page_map(self.entries, self.supply, &mut self.hw, frame.number());
    }
}

#[cfg(not(charon_extract))]
impl<E: Entry, S: PageSupplyOps, H: LowMappingOps<E, S>> Rearrange for X86Mappings<'_, E, S, H> {
    fn read(&mut self, page: UserPage) -> Result<PageEntry, MappingError> {
        let (entry, _) = read_run_core(self.entries, &mut self.hw, page, 1)?;
        Ok(entry)
    }

    fn prepare(&mut self, page: UserPage) -> Result<(), MappingError> {
        prepare_slot_core(self.entries, self.supply, self.input, &mut self.hw, page)
    }

    fn private_alias(&mut self, page: UserPage) -> Result<(), MappingError> {
        private_alias_core(self.entries, self.supply, self.input, &mut self.hw, page)
    }

    fn replace(&mut self, page: UserPage, entry: PageEntry) -> Result<(), MappingError> {
        replace_page_core(self.entries, self.supply, self.input, &mut self.hw, page, entry)
    }

    fn retain(&mut self, entry: PageEntry) {
        if let Some(frame) = owned_backing(entry) {
            assert!(self.supply.retain(frame.number()));
        }
    }

    fn release(&mut self, entry: PageEntry) {
        if let Some(frame) = owned_backing(entry) {
            release_page_map(self.entries, self.supply, &mut self.hw, frame.number());
        }
    }
}
