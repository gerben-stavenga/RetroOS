//! Ring-1 page-supply helpers sharing per-core TLS (`SUPPLY` / `INPUT`) with Ring 0.

use crate::glue::{memory as local, paging};
use arch_x86_core::memory::supply_pages_in;
use arch_abi::page_supply::{PageInput, SupplyStatus};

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
        let mut hw = crate::glue::Native::native();
        return paging::with_current_mut(|core, tables| match tables {
            paging::EntriesMut::E32(e) => supply_pages_in(&mut hw, &mut core.supply, e, pages),
            paging::EntriesMut::E64(e) => supply_pages_in(&mut hw, &mut core.supply, e, pages),
        });
    }
    // Returning frames may require a physical read. Keep the entire operation
    // in Ring 0 so no borrow of TLS survives a nested arch call.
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
