//! Donated pages and physical address limits.
#![forbid(unsafe_code)]
pub use crate::glue::memory::{configure, reserve_address};
use crate::live_paging as paging;
pub use crate::ring1::memory::{FaultGuard, fault_pages_used, supply_pages, supply_status, with_input};
use arch_abi::backend::page_supply_core::supply_pages_core;
use arch_abi::backend::{PageBootstrap, PageSupply, SupplyMemOps};
use arch_abi::page_supply::PageInput;

pub(crate) struct EntrySupplyOps<'a, E: paging::Entry>(pub &'a mut [E]);

impl<E: paging::Entry> SupplyMemOps for EntrySupplyOps<'_, E> {
    fn read_link(&mut self, page: u64) -> u64 {
        let saved = paging::temp_swap_in(self.0, page);
        let next = crate::glue::memory::read_link();
        let _ = paging::temp_swap_in(self.0, saved);
        next
    }

    fn write_link(&mut self, page: u64, next: u64) {
        let saved = paging::temp_swap_in(self.0, page);
        crate::glue::memory::write_link(next);
        let _ = paging::temp_swap_in(self.0, saved);
    }
}

pub fn bootstrap(boot: &mut PageBootstrap) {
    configure(boot.ownership);
    for page in boot.take_pages() {
        crate::glue::memory::donate(page);
    }
}

pub(crate) fn supply_pages_in<E: paging::Entry>(
    supply: &mut PageSupply,
    entries: &mut [E],
    mut pages: PageInput,
) -> (usize, PageInput) {
    let mut ops = EntrySupplyOps(entries);
    let needed = supply_pages_core(&mut supply.core, &mut pages.0, &mut ops);
    (needed, pages)
}

pub use arch_abi::backend::{PERMANENT_SHARED, RefCount};

/// Physical page-number ceiling imposed by the active x86 paging mode/CPU.
pub(crate) fn physical_page_limit_for(cpu: &paging::CpuPaging) -> u64 {
    if cpu.mode == paging::CpuMode::Legacy {
        return (1u64 << 32) / paging::PAGE_SIZE as u64;
    }
    (1u64 << crate::x86::cpu_capabilities().physical_address_bits()) / paging::PAGE_SIZE as u64
}

pub fn physical_page_limit() -> u64 {
    physical_page_limit_for(&paging::cpu())
}
