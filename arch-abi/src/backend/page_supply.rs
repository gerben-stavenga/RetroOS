//! Backend-only page-supply state machines and bootstrap exchange types.

pub use crate::backend::page_supply_core::{
    BatchCore, FrameRegion, PERMANENT_SHARED, RefCount, ReserveCore, SupplyCore, SupplyMemOps,
};
use crate::backend::page_supply_core::{release_page_core, take_page_core};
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
    pub fn take(&mut self) -> Option<OwnedPage> {
        // Only donate() puts an owned reference in a live slot.
        self.0.pop().map(|num| unsafe { OwnedPage::from_number(num) })
    }
    pub fn donate(&mut self, page: OwnedPage) {
        self.0.push(page.into_number());
    }
}

/// Owner-core-only exchange state. Kernel supplies owned pages; arch consumes
/// them without allocating. Retired pages remain owned until returned to kernel.
pub struct PageSupply {
    pub core: SupplyCore,
    pub ownership: FrameOwnership,
}
impl PageSupply {
    pub fn status(&self) -> SupplyStatus {
        SupplyStatus { needed: SUPPLY_CAPACITY - self.core.reserve.len(), returned: self.core.returned_count }
    }
    pub const fn new() -> Self {
        Self { core: SupplyCore::new(), ownership: FrameOwnership::EMPTY }
    }
    pub fn take(&mut self) -> Option<OwnedPage> {
        self.core.reserve.pop().map(|num| unsafe { OwnedPage::from_number(num) })
    }
    pub fn donate(&mut self, page: OwnedPage) { self.core.reserve.push(page.into_number()); }
    pub fn page_available(&self, input: &PageInput) -> bool {
        if self.core.fault_depth != 0 { !self.core.reserve.is_empty() } else { !input.is_empty() }
    }
    pub fn take_page(&mut self, input: &mut PageInput) -> Option<u64> {
        take_page_core(&mut self.core, &mut input.0)
    }
    pub fn release_page<O: SupplyMemOps>(&mut self, page: u64, ops: &mut O) {
        let unique = self.ownership.release_unless_unique(page);
        release_page_core(&mut self.core, page, unique, ops);
    }
    /// Decrement refcount on `page`; if it was the last owner, push `page` onto
    /// the retired freelist and return `Some(prev_head)` for the caller to write
    /// as the intrusive link into `page`.
    pub fn release_page_link(&mut self, page: u64) -> Option<u64> {
        if !self.ownership.release_unless_unique(page) {
            return None;
        }
        let prev = self.core.returned_head;
        self.core.returned_head = page;
        self.core.returned_count = self.core.returned_count.wrapping_add(1);
        Some(prev)
    }
}

/// Safe abstract per-core page supply & refcount interface for pure `arch-x86`
/// cores (`paging`, `pf`, `mapping_core`). Implemented directly by [`PageSupply`].
pub trait PageSupplyOps {
    fn references(&self, frame: u64) -> u32;
    fn retain(&mut self, frame: u64) -> bool;
    fn page_available(&self, input: &PageInput) -> bool;
    fn take_page(&mut self, input: &mut PageInput) -> Option<u64>;
    fn release_page_link(&mut self, frame: u64) -> Option<u64>;
    fn fault_enter(&mut self);
    fn fault_exit(&mut self);
}

impl PageSupplyOps for PageSupply {
    #[inline] fn references(&self, frame: u64) -> u32 { self.ownership.references(frame) }
    #[inline] fn retain(&mut self, frame: u64) -> bool { self.ownership.retain(frame) }
    #[inline] fn page_available(&self, input: &PageInput) -> bool { PageSupply::page_available(self, input) }
    #[inline] fn take_page(&mut self, input: &mut PageInput) -> Option<u64> { PageSupply::take_page(self, input) }
    #[inline] fn release_page_link(&mut self, frame: u64) -> Option<u64> { PageSupply::release_page_link(self, frame) }
    #[inline] fn fault_enter(&mut self) { self.core.fault_enter(); }
    #[inline] fn fault_exit(&mut self) { self.core.fault_exit(); }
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
