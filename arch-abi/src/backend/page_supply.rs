//! Backend-only page-supply state machines and bootstrap exchange types.

pub use crate::backend::page_supply_core::{
    BatchCore, FrameRegion, PERMANENT_SHARED, RefCount, ReserveCore, SupplyCore, SupplyMemOps,
};
use crate::backend::page_supply_core::{release_page_core, supply_pages_core, take_page_core};
use crate::page_supply::{
    FAULT_PAGES, FrameOwnership, OwnedPage, PageInput, SUPPLY_CAPACITY, SupplyStatus,
};

/// Reference count width for physical frames.
/// Keep `RefCount` and `AtomicRefCount` the same width.
pub type AtomicRefCount = core::sync::atomic::AtomicU32;

/// Fixed-width donated-page stack shared by the hosted arch and its supervisor.
/// Access is exclusive to the owning CPU while it is stopped in the host.
#[repr(transparent)]
pub struct PageReserve(pub ReserveCore);
impl Default for PageReserve {
    fn default() -> Self { Self::new() }
}

impl PageReserve {
    pub const fn new() -> Self { Self(ReserveCore::new()) }
    pub fn len(&self) -> usize { self.0.len() }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
    pub fn donate(&mut self, page: OwnedPage) {
        self.0.push(page.into_number());
    }
}

/// Owner-core-only exchange state. Kernel supplies owned pages; arch consumes
/// them without allocating. Retired pages remain owned until returned to kernel.
/// Plain per-CPU data: the shared frame reference counts are not part of it,
/// they are reached through [`FrameRefs`] on the hardware handle.
pub struct PageSupply {
    pub core: SupplyCore,
}
impl PageSupply {
    pub fn status(&self) -> SupplyStatus {
        SupplyStatus { needed: SUPPLY_CAPACITY - self.core.reserve.len(), returned: self.core.returned_count }
    }
    pub const fn new() -> Self {
        Self { core: SupplyCore::new() }
    }
    pub fn donate(&mut self, page: OwnedPage) { self.core.reserve.push(page.into_number()); }
    pub fn page_available(&self, input: &PageInput) -> bool {
        if self.core.fault_depth != 0 { !self.core.reserve.is_empty() } else { !input.is_empty() }
    }
    /// Refill the fault reserve from `pages` and hand back retired pages in it.
    /// Returns how many pages the reserve still lacks.
    pub fn supply<O: SupplyMemOps>(&mut self, pages: &mut PageInput, ops: &mut O) -> usize {
        supply_pages_core(&mut self.core, &mut pages.0, ops)
    }
    pub fn take_page(&mut self, input: &mut PageInput) -> Option<u64> {
        take_page_core(&mut self.core, &mut input.0)
    }
    /// Recycle `page` after [`FrameRefs::release_unless_unique`] reported it
    /// `unique` (this CPU held the last reference).
    pub fn release_page<O: SupplyMemOps>(&mut self, page: u64, unique: bool, ops: &mut O) {
        release_page_core(&mut self.core, page, unique, ops);
    }
    /// Push a uniquely owned `page` onto the retired freelist and return the
    /// previous head for the caller to write as the intrusive link into `page`.
    pub fn retire(&mut self, page: u64) -> u64 {
        let prev = self.core.returned_head;
        self.core.returned_head = page;
        self.core.returned_count = self.core.returned_count.wrapping_add(1);
        prev
    }
}

/// The shared per-frame reference counts ([`FrameOwnership`]). They are
/// resident memory every CPU updates atomically, so cores reach them through
/// the hardware handle like any other shared memory, never as per-CPU state.
pub trait FrameRefs {
    fn references(&self, frame: u64) -> u32;
    fn retain(&mut self, frame: u64) -> bool;
    /// Drop one shared reference; `true` iff this was the last one (count stays 1,
    /// the caller now owns the frame and must retire it).
    fn release_unless_unique(&mut self, frame: u64) -> bool;
}

impl FrameRefs for FrameOwnership {
    #[inline] fn references(&self, frame: u64) -> u32 { FrameOwnership::references(self, frame) }
    #[inline] fn retain(&mut self, frame: u64) -> bool { FrameOwnership::retain(self, frame) }
    #[inline] fn release_unless_unique(&mut self, frame: u64) -> bool { FrameOwnership::release_unless_unique(self, frame) }
}

impl Default for PageSupply { fn default() -> Self { Self::new() } }

/// Initial AP donation, prepared by the BSP before the AP can fault.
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

/// The owned-page token for frame `number`, whose reference the backend holds.
pub fn owned_page(number: u64) -> OwnedPage {
    OwnedPage::new(number)
}

/// The frame number of an owned page, keeping the token.
pub fn owned_frame(page: &OwnedPage) -> u64 {
    page.number()
}

/// Give up the token, keeping its reference under frame number `number`.
pub fn page_number(page: OwnedPage) -> u64 {
    page.into_number()
}

/// The frame numbers a batch carries.
pub fn page_numbers(pages: &PageInput) -> &[u64] {
    pages.numbers()
}

/// A batch carrying the owned references in the first `count` entries of `pages`.
pub fn page_input(pages: [u64; SUPPLY_CAPACITY], count: usize) -> PageInput {
    assert!(count <= SUPPLY_CAPACITY);
    PageInput(BatchCore { pages, count })
}

/// Authorize `entry` as given, for backend tests and handoffs.
pub fn install<'a>(entry: crate::page_entry::PageEntry) -> crate::mapping::Install<'a> {
    crate::mapping::Install::new(entry)
}
