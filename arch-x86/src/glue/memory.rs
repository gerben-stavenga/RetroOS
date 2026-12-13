//! CPU-local donated pages, with no allocator dependency or allocation callbacks.
use arch_abi::backend::{PageBootstrap, PageSupply, SupplyMemOps};
use arch_abi::page_supply::{FrameOwnership, PageInput};
use arch_abi::backend::page_supply_core::supply_pages_core;
use crate::glue::{core_ptr, paging};

/// Raw pointer to `CoreState.supply` (for Ring-1 / boot callers outside `isr_handler`).
#[inline]
pub(crate) fn supply() -> *mut PageSupply { unsafe { &raw mut (*core_ptr()).supply } }
/// Raw pointer to `CoreState.input` (for Ring-1 / boot callers outside `isr_handler`).
#[inline]
pub(crate) fn input_ptr() -> *mut PageInput { unsafe { &raw mut (*core_ptr()).input } }

pub use crate::ring1::memory::{FaultGuard, fault_pages_used, supply_pages, supply_status, with_input};

pub(crate) struct EntrySupplyOps<'a, E: paging::Entry>(pub &'a mut [E]);

impl<E: paging::Entry> SupplyMemOps for EntrySupplyOps<'_, E> {
    fn read_link(&mut self, page: u64) -> u64 {
        let saved = paging::temp_swap_in(self.0, page);
        let next = unsafe { paging::TEMP_PAGE.get().cast::<u64>().read() };
        let _ = paging::temp_swap_in(self.0, saved);
        next
    }

    fn write_link(&mut self, page: u64, next: u64) {
        let saved = paging::temp_swap_in(self.0, page);
        unsafe { paging::TEMP_PAGE.get().cast::<u64>().write(next); }
        let _ = paging::temp_swap_in(self.0, saved);
    }
}

pub fn reserve_address() -> usize { unsafe { &raw mut (*supply()).core.reserve as usize } }
/// Kernel supplies resident ownership metadata, never executable callbacks.
pub fn configure(ownership: FrameOwnership) {
    unsafe { (*supply()).ownership = ownership; }
}
pub fn bootstrap(boot: &mut PageBootstrap) {
    configure(boot.ownership);
    for page in boot.take_pages() { unsafe { (*supply()).donate(page); } }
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

pub(crate) fn write_link_in<E: paging::Entry>(entries: &mut [E], page: u64, next: u64) {
    let saved = paging::temp_swap_in(entries, page);
    unsafe { paging::TEMP_PAGE.get().cast::<u64>().write(next); }
    let _ = paging::temp_swap_in(entries, saved);
}

/// Physical page-number ceiling imposed by the active x86 paging mode/CPU.
pub(crate) fn physical_page_limit_for(cpu: &paging::CpuPaging) -> u64 {
    if cpu.mode == paging::CpuMode::Legacy { return (1u64 << 32) / paging::PAGE_SIZE as u64; }
    (1u64 << crate::x86::cpu_capabilities().physical_address_bits()) / paging::PAGE_SIZE as u64
}

pub fn physical_page_limit() -> u64 {
    let cpu = unsafe { &(*core_ptr()).paging };
    physical_page_limit_for(cpu)
}
