//! Shared ring-0 / arch-backend helpers (`arch-x86`, `arch-metal`, `arch-interp`).
//! Separate target (`//arch-abi:ring0`) so `kernel/` cannot depend on backend internals.

#![no_std]
#![forbid(unsafe_code)]

pub mod mapping;

pub use mapping::{EditMappings, Rearrange, assert_user_range, edit_range, rearrange};
pub use arch_abi::page_supply::AtomicRefCount;
pub use arch_abi::page_supply_core::{
    BatchCore, FrameRegion, PERMANENT_SHARED, RefCount, ReserveCore, SupplyCore, SupplyMemOps,
};
pub use arch_abi::raw::{
    IO_POLICY_BYTES, install, io_policy_bitmap, owned_frame, owned_page, page_input, page_number,
    page_numbers,
};

use arch_abi::page_supply::{
    FAULT_PAGES, FrameOwnership, OwnedPage, PageInput, SUPPLY_CAPACITY, SupplyStatus,
};
use arch_abi::page_supply_core::{release_page_core, supply_pages_core, take_page_core};

#[repr(transparent)]
pub struct PageReserve(pub ReserveCore);
impl Default for PageReserve { fn default() -> Self { Self::new() } }
impl PageReserve {
    pub const fn new() -> Self { Self(ReserveCore::new()) }
    pub fn len(&self) -> usize { self.0.len() }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
    pub fn donate(&mut self, page: OwnedPage) { self.0.push(page_number(page)); }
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
        supply_pages_core(&mut self.core, pages.batch_mut(), ops)
    }
    pub fn take_page(&mut self, input: &mut PageInput) -> Option<u64> {
        take_page_core(&mut self.core, input.batch_mut())
    }
    pub fn release_page<O: SupplyMemOps>(&mut self, page: u64, unique: bool, ops: &mut O) {
        release_page_core(&mut self.core, page, unique, ops);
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
