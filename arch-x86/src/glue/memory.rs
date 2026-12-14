//! Boot and Ring-1 access to the CPU-local supply and the mapped link word.
use crate::glue::{core_ptr, paging};
use arch_abi::backend::PageSupply;
use arch_abi::page_supply::{FrameOwnership, PageInput};

/// Raw pointer to `CoreState.supply` (for Ring-1 / boot callers outside `isr_handler`).
#[inline]
pub(crate) fn supply() -> *mut PageSupply {
    unsafe { &raw mut (*core_ptr()).supply }
}
/// Raw pointer to `CoreState.input` (for Ring-1 / boot callers outside `isr_handler`).
#[inline]
pub(crate) fn input_ptr() -> *mut PageInput {
    unsafe { &raw mut (*core_ptr()).input }
}

pub fn reserve_address() -> usize {
    unsafe { &raw mut (*supply()).core.reserve as usize }
}
/// Kernel supplies resident ownership metadata, never executable callbacks.
pub fn configure(ownership: FrameOwnership) {
    unsafe {
        (*supply()).ownership = ownership;
    }
}

pub(crate) fn donate(page: arch_abi::page_supply::OwnedPage) {
    unsafe {
        (*supply()).donate(page);
    }
}
pub(crate) fn read_link() -> u64 {
    unsafe { paging::TEMP_PAGE.get().cast::<u64>().read() }
}
pub(crate) fn write_link(next: u64) {
    unsafe {
        paging::TEMP_PAGE.get().cast::<u64>().write(next);
    }
}

// No borrow of either TLS field survives a Ring-1 call into the supervisor.
pub(crate) fn swap_input(input: &mut PageInput) {
    unsafe {
        core::mem::swap(&mut *input_ptr(), input);
    }
}
pub(crate) fn status() -> arch_abi::page_supply::SupplyStatus {
    unsafe { (*supply()).status() }
}
pub(crate) fn fault_pages_used() -> usize {
    unsafe { (*supply()).core.fault_pages_used }
}
pub(crate) fn fault_enter() {
    unsafe {
        (*supply()).core.fault_enter();
    }
}
pub(crate) fn fault_exit() {
    unsafe {
        (*supply()).core.fault_exit();
    }
}
