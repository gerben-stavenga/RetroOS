//! CPU-local donated pages, with no allocator dependency or allocation callbacks.
use core::cell::UnsafeCell;
use arch_abi::backend::{PageBootstrap, PageSupply, SupplyMemOps};
use arch_abi::page_supply::{FrameOwnership, PageInput};
use arch_abi::backend::page_supply_core::{release_page_core, supply_pages_core, take_page_core};
use crate::glue::{core_ptr, paging};

#[thread_local]
static SUPPLY: UnsafeCell<PageSupply> = UnsafeCell::new(PageSupply::new());
#[thread_local]
static INPUT: UnsafeCell<PageInput> = UnsafeCell::new(PageInput::new());

#[inline]
pub(crate) fn supply() -> *mut PageSupply { SUPPLY.get() }
#[inline]
pub(crate) fn input_ptr() -> *mut PageInput { INPUT.get() }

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
        unsafe { self.0.release_unless_unique(page) }
    }
}

pub(crate) fn with_supply_mut<R>(
    f: impl FnOnce(&mut arch_abi::backend::SupplyCore, &mut arch_abi::backend::BatchCore, FrameOwnership) -> R,
) -> R {
    unsafe {
        let state = &mut *supply();
        let input = &mut *input_ptr();
        f(&mut state.core, &mut input.0, state.ownership)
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
pub(crate) fn supply_pages_in<E: paging::Entry>(entries: &mut [E], mut pages: PageInput) -> (usize, PageInput) {
    let state = unsafe { &mut *supply() };
    let mut ops = EntrySupplyOps(state.ownership, entries);
    let needed = supply_pages_core(&mut state.core, &mut pages.0, &mut ops);
    (needed, pages)
}

pub(crate) fn can_fault() -> bool {
    unsafe { (*supply()).core.can_fault() }
}
/// Whether this operation's explicit input or guest fault reserve has backing.
pub(crate) fn page_available() -> bool {
    unsafe {
        if (*supply()).core.fault_depth != 0 { !(*supply()).core.reserve.is_empty() }
        else { !(*input_ptr()).is_empty() }
    }
}
/// Consume a donated page and claim exclusive ownership (`0 -> 1`).
/// Faults use their guaranteed per-core reserve; ordinary operations must
/// receive a PageInput from their kernel caller.
pub(crate) fn take_page_in<E: paging::Entry>(entries: &mut [E]) -> Option<u64> {
    unsafe {
        let state = &mut *supply();
        let input = &mut *input_ptr();
        let mut ops = EntrySupplyOps(state.ownership, entries);
        take_page_core(&mut state.core, &mut input.0, &mut ops)
    }
}
pub use arch_abi::backend::{PERMANENT_SHARED, RefCount};

pub(crate) fn get_ref_count(page: u64) -> RefCount {
    unsafe { (*supply()).ownership.references(page) }
}
pub(crate) fn inc_shared_count(page: u64) -> bool {
    unsafe { (*supply()).ownership.retain(page) }
}
pub(crate) fn release_page_in<E: paging::Entry>(entries: &mut [E], page: u64) {
    unsafe {
        let state = &mut *supply();
        let mut ops = EntrySupplyOps(state.ownership, entries);
        release_page_core(&mut state.core, page, &mut ops);
    }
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
