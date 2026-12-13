//! Ring-1 page-supply helpers sharing per-core TLS (`SUPPLY` / `INPUT`) with Ring 0.

use arch_abi::backend::SupplyMemOps;
use arch_abi::backend::page_supply_core::supply_pages_core;
use arch_abi::page_supply::{FrameOwnership, PageInput, SupplyStatus};
use crate::glue::{core_ptr, memory::{input_ptr, supply, supply_pages_in}, paging};

struct Ring1SupplyOps(FrameOwnership);

impl SupplyMemOps for Ring1SupplyOps {
    fn read_link(&mut self, page: u64) -> u64 {
        let mut bytes = [0; 8];
        assert!(crate::calls::copy_from_physical(page * 4096, &mut bytes));
        u64::from_ne_bytes(bytes)
    }

    fn write_link(&mut self, _page: u64, _next: u64) {
        unreachable!("Ring 1 never runs write_link")
    }

    fn release_shared(&mut self, page: u64) -> bool {
        self.0.release_unless_unique(page)
    }
}

pub fn supply_status() -> SupplyStatus {
    unsafe { (*supply()).status() }
}

/// Only owned page numbers enter the operation; no caller storage is retained.
pub fn with_input<R>(pages: PageInput, operation: impl FnOnce() -> R) -> (R, PageInput) {
    struct Restore(PageInput);
    impl Drop for Restore {
        fn drop(&mut self) { unsafe { *input_ptr() = core::mem::take(&mut self.0); } }
    }
    let input = input_ptr();
    let _restore = Restore(unsafe { core::mem::replace(&mut *input, pages) });
    let result = operation();
    let unused = unsafe { core::mem::take(&mut *input) };
    (result, unused)
}

pub fn supply_pages(mut pages: PageInput) -> (usize, PageInput) {
    if crate::x86::cpl() == 0 {
        let core = unsafe { &mut *core_ptr() };
        return match unsafe { paging::entries_mut(core.paging.is_pae()) } {
            paging::EntriesMut::E32(e) => supply_pages_in(&mut core.supply, e, pages),
            paging::EntriesMut::E64(e) => supply_pages_in(&mut core.supply, e, pages),
        };
    }
    let state = unsafe { &mut *supply() };
    let mut ops = Ring1SupplyOps(state.ownership);
    let needed = supply_pages_core(&mut state.core, &mut pages.0, &mut ops);
    (needed, pages)
}

pub fn fault_pages_used() -> usize {
    unsafe { (*supply()).core.fault_pages_used }
}

pub struct FaultGuard;
impl FaultGuard {
    pub fn enter() -> Self {
        unsafe { (*supply()).core.fault_enter(); }
        Self
    }
}
impl Drop for FaultGuard {
    fn drop(&mut self) {
        unsafe { (*supply()).core.fault_exit(); }
    }
}
