//! CPU-local donated pages, with no allocator dependency or allocation callbacks.
use core::cell::UnsafeCell;
use arch_abi::backend::{PageBootstrap, PageSupply, SupplyMemOps};
use arch_abi::page_supply::{FrameOwnership, PageInput};
use arch_abi::backend::page_supply_core::{release_page_core, supply_pages_core, take_page_core};
use crate::glue::paging;
#[thread_local]
static SUPPLY: UnsafeCell<PageSupply> = UnsafeCell::new(PageSupply::new());
#[thread_local]
static INPUT: UnsafeCell<PageInput> = UnsafeCell::new(PageInput::new());

pub(crate) struct MetalSupplyOps(pub FrameOwnership);

impl SupplyMemOps for MetalSupplyOps {
    fn read_link(&self, page: u64) -> u64 {
        if crate::x86::cpl() == 0 {
            let saved = paging::temp_swap(page);
            let next = unsafe { paging::TEMP_PAGE.get().cast::<u64>().read() };
            let _ = paging::temp_swap(saved);
            next
        } else {
            let mut bytes = [0; 8];
            crate::frames::read(page, 0, &mut bytes);
            u64::from_ne_bytes(bytes)
        }
    }

    fn write_link(&mut self, page: u64, next: u64) {
        // The last reference becomes a returned-page list link. Preserve the
        // temporary window even when a COW operation already owns its mapping.
        let saved = paging::temp_swap(page);
        unsafe { paging::TEMP_PAGE.get().cast::<u64>().write(next); }
        let _ = paging::temp_swap(saved);
    }

    fn acquire(&mut self, page: u64) {
        unsafe { self.0.acquire(page); }
    }

    fn release_shared(&mut self, page: u64) -> bool {
        unsafe { self.0.release_shared(page) }
    }
}

pub(crate) fn with_supply_mut<R>(
    f: impl FnOnce(&mut arch_abi::backend::SupplyCore, &mut arch_abi::backend::BatchCore, FrameOwnership) -> R,
) -> R {
    unsafe {
        let state = &mut *SUPPLY.get();
        let input = &mut *INPUT.get();
        f(&mut state.core, &mut input.0, state.ownership)
    }
}

fn supply() -> *mut PageSupply { SUPPLY.get() }
pub fn supply_status() -> arch_abi::page_supply::SupplyStatus {
    unsafe { (*supply()).status() }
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
/// Only owned page numbers enter the operation; no caller storage is retained.
pub fn with_input<R>(pages: PageInput, operation: impl FnOnce() -> R) -> (R, PageInput) {
    struct Restore(PageInput);
    impl Drop for Restore {
        fn drop(&mut self) { unsafe { *INPUT.get() = core::mem::take(&mut self.0); } }
    }
    let input = INPUT.get();
    let _restore = Restore(unsafe { core::mem::replace(&mut *input, pages) });
    let result = operation();
    let unused = unsafe { core::mem::take(&mut *input) };
    (result, unused)
}
pub fn supply_pages(mut pages: PageInput) -> (usize, PageInput) {
    let state = unsafe { &mut *supply() };
    let ops = MetalSupplyOps(state.ownership);
    let needed = supply_pages_core(&mut state.core, &mut pages.0, &ops);
    (needed, pages)
}
pub fn fault_pages_used() -> usize { unsafe { (*supply()).core.fault_pages_used } }
pub fn can_fault() -> bool {
    unsafe { (*supply()).core.can_fault() }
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
/// Whether this operation's explicit input or guest fault reserve has backing.
pub(crate) fn page_available() -> bool {
    unsafe {
        if (*supply()).core.fault_depth != 0 { !(*supply()).core.reserve.is_empty() }
        else { !(*INPUT.get()).is_empty() }
    }
}
/// Consume a donated page and claim exclusive ownership (`0 -> 1`).
/// Faults use their guaranteed per-core reserve; ordinary operations must
/// receive a PageInput from their kernel caller.
pub fn take_page() -> Option<u64> {
    unsafe {
        let state = &mut *supply();
        let input = &mut *INPUT.get();
        let mut ops = MetalSupplyOps(state.ownership);
        take_page_core(&mut state.core, &mut input.0, &mut ops)
    }
}
pub use arch_abi::backend::{PERMANENT_SHARED, RefCount};

pub fn get_ref_count(page: u64) -> RefCount {
    unsafe { (*supply()).ownership.references(page) }
}
pub fn inc_shared_count(page: u64) -> bool {
    unsafe { (*supply()).ownership.retain(page) }
}
pub fn release_page(page: u64) {
    unsafe {
        let state = &mut *supply();
        let mut ops = MetalSupplyOps(state.ownership);
        release_page_core(&mut state.core, page, &mut ops);
    }
}

/// Physical page-number ceiling imposed by the active x86 paging mode/CPU.
pub fn physical_page_limit() -> u64 {
    use crate::glue::paging::{self, CpuMode, PAGE_SIZE};
    if paging::cpu_mode() == CpuMode::Legacy { return (1u64 << 32) / PAGE_SIZE as u64; }
    (1u64 << crate::x86::cpu_capabilities().physical_address_bits()) / PAGE_SIZE as u64
}
