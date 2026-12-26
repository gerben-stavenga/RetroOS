//! Shared ring-0 / arch-backend helpers (`arch-x86`, `arch-metal`, `arch-interp`).
//! Separate target (`//arch-abi:ring0`) so `kernel/` cannot depend on backend internals.

#![no_std]
#![forbid(unsafe_code)]

pub mod mapping;
pub mod page_entry;

pub use mapping::{EditMappings, MappingFailure, assert_user_range, edit_range};
pub use arch_abi::page_supply::{
    AtomicRefCount, FrameRegion, PERMANENT_SHARED, RefCount,
};
pub use arch_abi::raw::{
    IO_POLICY_BYTES, fx_bytes, fx_bytes_mut, fx_is_initialized, fx_set_initialized,
    io_policy_bitmap, owned_frame, owned_page, page_input, page_number, page_numbers,
};

/// Bridge a bounded `&mut [Option<OwnedPage>]` budget into an internal `PageInput` call.
pub fn with_budget<R>(
    budget: &mut [Option<OwnedPage>],
    f: impl FnOnce(PageInput) -> (R, PageInput),
) -> R {
    let mut input = PageInput::new();
    for slot in budget.iter_mut() {
        if let Some(page) = slot.take() {
            input.push(page);
        }
    }
    let (result, mut unused) = f(input);
    for slot in budget.iter_mut() {
        *slot = unused.take();
    }
    debug_assert!(unused.is_empty());
    result
}

/// Convert an ABI `PageMapping` request into a backend `PageEntry`.
pub fn to_page_entry(m: arch_abi::mapping::PageMapping<'_>) -> page_entry::PageEntry {
    let backing = match m.backing {
        arch_abi::mapping::MapBacking::Owned(page) => {
            page_entry::Backing::Owned(arch_abi::mapping::PhysicalFrame::new(owned_frame(page)).expect("valid owned frame"))
        }
        arch_abi::mapping::MapBacking::Borrowed(frame) => page_entry::Backing::Borrowed(frame),
    };
    let page_map = page_entry::Mapping { backing, attributes: m.attributes };
    match m.access {
        arch_abi::mapping::Access::None => page_entry::PageEntry::NoAccess(page_map),
        arch_abi::mapping::Access::ReadOnly => page_entry::PageEntry::ReadOnly(page_map),
        arch_abi::mapping::Access::ReadWrite => page_entry::PageEntry::Writable(page_map),
        arch_abi::mapping::Access::CopyOnWrite => page_entry::PageEntry::CopyOnWrite(page_map),
    }
}

use arch_abi::page_supply::{
    FAULT_PAGES, FrameOwnership, OwnedPage, PageInput, SUPPLY_CAPACITY, SupplyStatus,
};

/// Fixed-width donated-page stack (per-CPU fault reserve).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct ReserveCore {
    pub pages: [u64; SUPPLY_CAPACITY],
    pub count: u64,
}

impl ReserveCore {
    pub const fn new() -> Self {
        Self { pages: [0; SUPPLY_CAPACITY], count: 0 }
    }
    pub fn len(&self) -> usize { self.count as usize }
    pub fn is_empty(&self) -> bool { self.count == 0 }
    pub fn pop(&mut self) -> Option<u64> {
        if self.count == 0 { return None; }
        self.count -= 1;
        Some(self.pages[self.count as usize])
    }
    pub fn push(&mut self, page: u64) {
        assert!((self.count as usize) < SUPPLY_CAPACITY);
        self.pages[self.count as usize] = page;
        self.count += 1;
    }
}

#[repr(transparent)]
pub struct PageReserve(pub ReserveCore);
impl Default for PageReserve { fn default() -> Self { Self::new() } }
impl PageReserve {
    pub const fn new() -> Self { Self(ReserveCore::new()) }
    pub fn len(&self) -> usize { self.0.len() }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
    pub fn donate(&mut self, page: OwnedPage) { self.0.push(page_number(page)); }
}

/// Per-CPU page-supply accounting and reserve/freelist state.
#[derive(Clone, Copy)]
pub struct SupplyCore {
    pub reserve: ReserveCore,
    pub returned_head: u64,
    pub returned_count: usize,
    pub fault_depth: usize,
    pub fault_pages_used: usize,
    pub fault_pages_current: usize,
    pub fault_pages_peak: usize,
}

impl SupplyCore {
    pub const fn new() -> Self {
        Self {
            reserve: ReserveCore::new(),
            returned_head: 0,
            returned_count: 0,
            fault_depth: 0,
            fault_pages_used: 0,
            fault_pages_current: 0,
            fault_pages_peak: 0,
        }
    }
    pub fn can_fault(&self) -> bool {
        self.fault_depth != 0 || self.reserve.len() >= FAULT_PAGES
    }
    pub fn fault_enter(&mut self) {
        if self.fault_depth == 0 { self.fault_pages_current = 0; }
        self.fault_depth += 1;
    }
    pub fn fault_exit(&mut self) {
        self.fault_depth -= 1;
        if self.fault_depth == 0 {
            if self.fault_pages_current > self.fault_pages_peak {
                self.fault_pages_peak = self.fault_pages_current;
            }
            assert!(self.fault_pages_current <= FAULT_PAGES);
        }
    }
}

/// Platform callbacks for intrusive freelist link access in physical frames.
pub trait SupplyMemOps {
    fn read_link(&mut self, page: u64) -> u64;
    fn write_link(&mut self, page: u64, next: u64);
}

pub struct PageSupply {
    pub core: SupplyCore,
}
impl PageSupply {
    pub fn status(&self) -> SupplyStatus {
        SupplyStatus { needed: SUPPLY_CAPACITY - self.core.reserve.len(), returned: self.core.returned_count }
    }
    pub const fn new() -> Self { Self { core: SupplyCore::new() } }
    pub fn donate(&mut self, page: OwnedPage) { self.core.reserve.push(page_number(page)); }
    pub fn page_available(&self, input: &PageInput) -> bool {
        if self.core.fault_depth != 0 { !self.core.reserve.is_empty() } else { !input.is_empty() }
    }
    pub fn supply<O: SupplyMemOps>(&mut self, pages: &mut PageInput, ops: &mut O) -> usize {
        assert!(self.core.fault_depth == 0);
        while self.core.reserve.len() < SUPPLY_CAPACITY {
            match pages.take() {
                Some(page) => self.core.reserve.push(page_number(page)),
                None => break,
            }
        }
        while pages.len() < SUPPLY_CAPACITY && self.core.returned_head != 0 {
            let page = self.core.returned_head;
            self.core.returned_head = ops.read_link(page);
            self.core.returned_count -= 1;
            pages.push(owned_page(page));
        }
        SUPPLY_CAPACITY - self.core.reserve.len()
    }
    pub fn take_page(&mut self, input: &mut PageInput) -> Option<u64> {
        if self.core.fault_depth != 0 {
            let page = self.core.reserve.pop()?;
            self.core.fault_pages_current += 1;
            self.core.fault_pages_used += 1;
            Some(page)
        } else {
            match input.take() {
                Some(p) => Some(page_number(p)),
                None => None,
            }
        }
    }
    pub fn release_page<O: SupplyMemOps>(&mut self, page: u64, unique: bool, ops: &mut O) {
        if !unique { return; }
        if self.core.reserve.len() < SUPPLY_CAPACITY {
            self.core.reserve.push(page);
            return;
        }
        ops.write_link(page, self.core.returned_head);
        self.core.returned_head = page;
        self.core.returned_count += 1;
    }
    pub fn retire(&mut self, page: u64) -> u64 {
        let prev = self.core.returned_head;
        self.core.returned_head = page;
        self.core.returned_count = self.core.returned_count.wrapping_add(1);
        prev
    }
}
impl Default for PageSupply { fn default() -> Self { Self::new() } }

pub trait FrameRefs {
    fn references(&self, frame: u64) -> u32;
    fn retain(&mut self, frame: u64) -> bool;
    fn release_unless_unique(&mut self, frame: u64) -> bool;
}

impl FrameRefs for FrameOwnership {
    #[inline] fn references(&self, frame: u64) -> u32 { FrameOwnership::references(self, frame) }
    #[inline] fn retain(&mut self, frame: u64) -> bool { FrameOwnership::retain(self, frame) }
    #[inline] fn release_unless_unique(&mut self, frame: u64) -> bool { FrameOwnership::release_unless_unique(self, frame) }
}

pub struct PageBootstrap {
    pub ownership: FrameOwnership,
    pages: Option<[OwnedPage; FAULT_PAGES]>,
}
impl PageBootstrap {
    pub fn new(ownership: FrameOwnership, pages: [OwnedPage; FAULT_PAGES]) -> Self {
        Self { ownership, pages: Some(pages) }
    }
    pub fn take_pages(&mut self) -> [OwnedPage; FAULT_PAGES] {
        self.pages.take().expect("AP reserve already donated")
    }
}
