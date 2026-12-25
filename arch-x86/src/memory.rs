//! Donated pages, Ring-1 page-supply helpers, and physical address limits.
#![forbid(unsafe_code)]
use crate::glue::memory as local;
use arch_abi::page_supply::{PageInput, SupplyStatus};
use arch_ring0::PageBootstrap;

pub use crate::glue::memory::{configure, reserve_address};
pub use arch_ring0::{PERMANENT_SHARED, RefCount};

pub fn bootstrap(boot: &mut PageBootstrap) {
    configure(boot.ownership);
    for page in boot.take_pages() {
        local::donate(page);
    }
}

pub fn physical_page_limit() -> u64 {
    core!(ctx => arch_x86_core::core_state::physical_page_limit_for(ctx))
}

pub fn supply_status() -> SupplyStatus {
    local::status()
}

/// Only owned page numbers enter the operation; no caller storage is retained.
pub fn with_input<R>(pages: PageInput, operation: impl FnOnce() -> R) -> (R, PageInput) {
    struct Restore(PageInput);
    impl Drop for Restore {
        fn drop(&mut self) {
            local::swap_input(&mut self.0);
        }
    }
    let mut restore = Restore(pages);
    local::swap_input(&mut restore.0);
    let result = operation();
    let mut unused = PageInput::new();
    local::swap_input(&mut unused);
    (result, unused)
}

pub fn supply_pages(pages: PageInput) -> (usize, PageInput) {
    if crate::x86::cpl() == 0 {
        return core!(ctx => arch_x86_core::core_state::supply_pages_in(ctx, pages));
    }
    crate::calls::supply_pages(pages)
}

pub fn fault_pages_used() -> usize {
    local::fault_pages_used()
}

pub struct FaultGuard;
impl FaultGuard {
    pub fn enter() -> Self {
        local::fault_enter();
        Self
    }
}
impl Drop for FaultGuard {
    fn drop(&mut self) {
        local::fault_exit();
    }
}
