//! CPU-local donated pages, with no allocator dependency or allocation callbacks.
use arch_abi::backend::{PageBootstrap, PageSupply, SupplyMemOps};
use arch_abi::page_supply::{FrameOwnership, PageInput};
use arch_abi::backend::page_supply_core::{release_page_core, supply_pages_core, take_page_core};
use crate::glue::{core_ptr, paging};

/// Raw pointer to `CoreState.supply` (for Ring-1 / boot callers outside `isr_handler`).
#[inline]
pub(crate) fn supply() -> *mut PageSupply { unsafe { &raw mut (*core_ptr()).supply } }
/// Raw pointer to `CoreState.input` (for Ring-1 / boot callers outside `isr_handler`).
#[inline]
pub(crate) fn input_ptr() -> *mut PageInput { unsafe { &raw mut (*core_ptr()).input } }

pub use crate::ring1::memory::{FaultGuard, fault_pages_used, supply_pages, supply_status, with_input};

pub(crate) struct EntrySupplyOps<'a, E: paging::Entry>(pub FrameOwnership, pub &'a mut [E]);

impl<E: paging::Entry> SupplyMemOps for EntrySupplyOps<'_, E> {
    fn read_link(&mut self, page: u64) -> u64 {
        let saved = paging::temp_swap_in(self.1, page);
        let next = unsafe { paging::TEMP_PAGE.get().cast::<u64>().read() };
        let _ = paging::temp_swap_in(self.1, saved);
        next
    }

    fn write_link(&mut self, page: u64, next: u64) {
        let saved = paging::temp_swap_in(self.1, page);
        unsafe { paging::TEMP_PAGE.get().cast::<u64>().write(next); }
        let _ = paging::temp_swap_in(self.1, saved);
    }

    fn release_shared(&mut self, page: u64) -> bool {
        self.0.release_unless_unique(page)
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
    let mut ops = EntrySupplyOps(supply.ownership, entries);
    let needed = supply_pages_core(&mut supply.core, &mut pages.0, &mut ops);
    (needed, pages)
}

/// Whether this operation's explicit input or guest fault reserve has backing.
pub(crate) fn page_available(supply: &PageSupply, input: &PageInput) -> bool {
    if supply.core.fault_depth != 0 { !supply.core.reserve.is_empty() }
    else { !input.is_empty() }
}

/// Consume a donated page and claim exclusive ownership (`0 -> 1`).
/// Faults use their guaranteed per-core reserve; ordinary operations must
/// receive a PageInput from their kernel caller.
pub(crate) fn take_page_in<E: paging::Entry>(
    supply: &mut PageSupply,
    input: &mut PageInput,
    entries: &mut [E],
) -> Option<u64> {
    let mut ops = EntrySupplyOps(supply.ownership, entries);
    take_page_core(&mut supply.core, &mut input.0, &mut ops)
}
pub use arch_abi::backend::{PERMANENT_SHARED, RefCount};

pub(crate) fn get_ref_count(supply: &PageSupply, page: u64) -> RefCount {
    supply.ownership.references(page)
}
pub(crate) fn inc_shared_count(supply: &PageSupply, page: u64) -> bool {
    supply.ownership.retain(page)
}
pub(crate) fn release_page_in<E: paging::Entry>(
    supply: &mut PageSupply,
    entries: &mut [E],
    page: u64,
) {
    let mut ops = EntrySupplyOps(supply.ownership, entries);
    release_page_core(&mut supply.core, page, &mut ops);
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
