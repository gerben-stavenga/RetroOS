//! Donated pages and physical address limits.
#![forbid(unsafe_code)]
pub use crate::glue::memory::{configure, reserve_address};
pub use crate::ring1::memory::{FaultGuard, fault_pages_used, supply_pages, supply_status, with_input};
use arch_abi::backend::PageBootstrap;

pub fn bootstrap(boot: &mut PageBootstrap) {
    configure(boot.ownership);
    for page in boot.take_pages() {
        crate::glue::memory::donate(page);
    }
}

pub use arch_abi::backend::{PERMANENT_SHARED, RefCount};

pub fn physical_page_limit() -> u64 {
    arch_x86_core::memory::physical_page_limit_for(&crate::glue::Native::native(), &crate::glue::paging::cpu())
}
