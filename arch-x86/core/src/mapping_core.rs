//! Pure, safe x86 user-mapping core: PTE encode/decode, frame ownership,
//! `replace_mapping`, recursive table walk/privatization, and `EditMappings` /
//! `Rearrange` backend implementations over the recursive hardware window.
//!
//! Zero `unsafe`, zero raw pointers, zero global statics. Compiled into
//! `arch-x86` and extracted to Lean 4 by Charon + Aeneas (`X86.X86MappingCore`).

#![forbid(unsafe_code)]

use crate::core_state::Core;
use arch_abi::backend::{EditMappings, Rearrange};
use arch_abi::{MappingError, MappingFailure, UserPage};
use crate::hardware::Hardware;
use arch_abi::page_entry::{Attributes, Backing, Mapping, PageEntry, PhysicalFrame};
use crate::paging::Entry;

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

/// The shared zero page's frame (one load from the live tables).
pub(crate) fn zero_frame<H: Hardware>(hw: &H) -> PhysicalFrame {
    let Ok(frame) = PhysicalFrame::new(crate::live_paging::physical_page_in(hw, H::zero_page())) else {
        panic!("invalid zero frame");
    };
    frame
}

/// Install an already-owned raw PTE into `entries[idx]` and release the
/// displaced frame if it was owned.
pub fn replace_mapping_core<E: Entry, H: Hardware<Slot = E>>(ctx: &mut Core<H>, idx: usize, incoming: u64) {
    let outgoing = crate::live_paging::swap_entry(&mut ctx.hw, idx, E::from_raw(incoming)).raw();
    if owns_frame_raw(outgoing) {
        crate::paging::release_page(ctx, pte_page_num(outgoing, E::is_pae()));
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
pub fn read_low_page_core<E: Entry, H: Hardware<Slot = E>>(
    hw: &H,
    zero_frame: PhysicalFrame,
    page: UserPage,
) -> Result<PageEntry, MappingError> {
    let is_pae = E::is_pae();
    let idx = (page.address() / 4096) as usize;
    let (chain, count) = collect_parents(idx, is_pae);
    let mut cow = false;
    let mut i = count;
    while i > 0 {
        i -= 1;
        let p = crate::live_paging::load_entry(hw, chain[i]).raw();
        if (p & PRESENT) == 0 {
            return Ok(PageEntry::CopyOnWrite(zero_mapping_with(zero_frame)));
        }
        if (p & READ_WRITE) == 0 {
            cow = true;
        }
    }
    let leaf = crate::live_paging::load_entry(hw, idx).raw();
    decode_pte_raw(leaf, is_pae, cow, zero_frame)
}

/// Replace a single low (<512 GiB) user page in `entries` with `entry`.
pub fn replace_low_page_core<E: Entry, H: Hardware<Slot = E>>(
    ctx: &mut Core<H>,
    page: UserPage,
    entry: PageEntry,
) -> Result<(), MappingError> {
    let limit = crate::memory::physical_page_limit_for(ctx);
    let incoming = encode_pte_raw(page, entry, E::is_pae(), ctx.state.paging.nx_enabled, limit)?;
    let idx = (page.address() / 4096) as usize;
    let zero = zero_frame(&ctx.hw).number();
    if !crate::paging::prepare_tables(ctx, idx, zero) {
        return Err(MappingError::NeedPages);
    }
    if let Some(frame) = owned_backing(entry) {
        if !ctx.hw.retain(frame.number()) {
            return Err(MappingError::InvalidFrame);
        }
    }
    replace_mapping_core(ctx, idx, incoming);
    Ok(())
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

// The x86 primitives the shared range algorithms in `arch_abi::backend` run on.
impl<H: Hardware> EditMappings for Core<H> {
    /// Read a homogeneous run of at most `maximum` pages starting at `page`.
    fn read_run(&mut self, page: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError> {
        let zero = zero_frame(&self.hw);
        if page.address() >= HIGH_START {
            return crate::high_paging::read_run(self, zero, page, maximum);
        }
        let hw = &self.hw;
        let entry = read_low_page_core(hw, zero, page)?;
        let per_table: usize = if H::Slot::is_pae() { 512 } else { 1024 };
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
            let next_entry = read_low_page_core(hw, zero, next_page)?;
            if next_entry != entry {
                break;
            }
            count += 1;
        }
        Ok((entry, count))
    }

    /// Fill `[page, page + count)` with `entry` (low or high).
    fn fill(&mut self, page: UserPage, count: usize, entry: PageEntry) -> Result<(), MappingFailure> {
        validate_range_core(page, count)?;
        if count == 0 {
            return Ok(());
        }
        if page.address() >= HIGH_START {
            return crate::high_paging::fill(self, page, count, entry);
        }
        let mut completed = 0usize;
        while completed < count {
            let cur = match page.offset(completed) {
                Ok(p) => p,
                Err(error) => return Err(MappingFailure { completed, error }),
            };
            if let Err(error) = replace_low_page_core(self, cur, entry) {
                return Err(MappingFailure { completed, error });
            }
            completed += 1;
        }
        Ok(())
    }

    fn copy(&mut self, source: PhysicalFrame) -> Result<PhysicalFrame, MappingError> {
        let dst = self.state.supply.take_page(&mut self.state.input).ok_or(MappingError::NeedPages)?;
        crate::live_paging::copy_frame(&mut self.hw, source.number(), dst);
        PhysicalFrame::new(dst).map_err(|_| MappingError::InvalidAddress)
    }

    fn release(&mut self, frame: PhysicalFrame) {
        crate::paging::release_page(self, frame.number());
    }
}

impl<H: Hardware> Rearrange for Core<H> {
    fn read(&mut self, page: UserPage) -> Result<PageEntry, MappingError> {
        let (entry, _) = self.read_run(page, 1)?;
        Ok(entry)
    }

    /// Prepare a single user page slot for rearrangement (`read` + `replace`).
    fn prepare(&mut self, page: UserPage) -> Result<(), MappingError> {
        let (entry, _) = self.read_run(page, 1)?;
        self.replace(page, entry)
    }

    /// Privatize a COW page before aliasing (`copy` + `replace` +
    /// release the temporary owned reference).
    fn private_alias(&mut self, page: UserPage) -> Result<(), MappingError> {
        let (cur, _) = self.read_run(page, 1)?;
        let mut mapping = match cur {
            PageEntry::CopyOnWrite(m) => m,
            _ => return Ok(()),
        };
        let frame = self.copy(mapping.backing.frame())?;
        mapping.backing = Backing::Owned(frame);
        let entry = PageEntry::Writable(mapping);
        let result = self.replace(page, entry);
        // replace retained the mapping; release our temporary owned ref.
        crate::paging::release_page(self, frame.number());
        result
    }

    /// Replace a single user page (low or high).
    fn replace(&mut self, page: UserPage, entry: PageEntry) -> Result<(), MappingError> {
        if page.address() >= HIGH_START {
            match crate::high_paging::fill(self, page, 1, entry) {
                Ok(()) => Ok(()),
                Err(failure) => Err(failure.error),
            }
        } else {
            replace_low_page_core(self, page, entry)
        }
    }

    fn retain(&mut self, entry: PageEntry) {
        if let Some(frame) = owned_backing(entry) {
            assert!(self.hw.retain(frame.number()));
        }
    }

    fn release(&mut self, entry: PageEntry) {
        if let Some(frame) = owned_backing(entry) {
            crate::paging::release_page(self, frame.number());
        }
    }
}
