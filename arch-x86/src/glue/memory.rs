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
fn supply() -> *mut PageSupply { SUPPLY.get() }
#[inline]
fn input_ptr() -> *mut PageInput { INPUT.get() }

pub(crate) struct SupplyOps<'a>(pub FrameOwnership, pub Option<&'a paging::CpuPaging>);

impl SupplyMemOps for SupplyOps<'_> {
    fn read_link(&self, page: u64) -> u64 {
        if let Some(cpu) = self.1 {
            let saved = paging::temp_swap_for(cpu, page);
            let next = unsafe { paging::TEMP_PAGE.get().cast::<u64>().read() };
            let _ = paging::temp_swap_for(cpu, saved);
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
        let cpu = self.1.expect("write_link requires Ring-0 CpuPaging");
        let saved = paging::temp_swap_for(cpu, page);
        unsafe { paging::TEMP_PAGE.get().cast::<u64>().write(next); }
        let _ = paging::temp_swap_for(cpu, saved);
    }

    fn release_shared(&mut self, page: u64) -> bool {
        unsafe { self.0.release_unless_unique(page) }
    }
}

struct EntrySupplyOps<E: paging::Entry>(FrameOwnership, core::marker::PhantomData<E>);

impl<E: paging::Entry> SupplyMemOps for EntrySupplyOps<E> {
    fn read_link(&self, page: u64) -> u64 {
        let saved = paging::temp_swap_e::<E>(page);
        let next = unsafe { paging::TEMP_PAGE.get().cast::<u64>().read() };
        let _ = paging::temp_swap_e::<E>(saved);
        next
    }

    fn write_link(&mut self, page: u64, next: u64) {
        let saved = paging::temp_swap_e::<E>(page);
        unsafe { paging::TEMP_PAGE.get().cast::<u64>().write(next); }
        let _ = paging::temp_swap_e::<E>(saved);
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
        fn drop(&mut self) { unsafe { *input_ptr() = core::mem::take(&mut self.0); } }
    }
    let input = input_ptr();
    let _restore = Restore(unsafe { core::mem::replace(&mut *input, pages) });
    let result = operation();
    let unused = unsafe { core::mem::take(&mut *input) };
    (result, unused)
}
pub(crate) fn supply_pages_for(cpu: &paging::CpuPaging, mut pages: PageInput) -> (usize, PageInput) {
    let state = unsafe { &mut *supply() };
    let ops = SupplyOps(state.ownership, Some(cpu));
    let needed = supply_pages_core(&mut state.core, &mut pages.0, &ops);
    (needed, pages)
}

pub fn supply_pages(mut pages: PageInput) -> (usize, PageInput) {
    if crate::x86::cpl() == 0 {
        let cpu = unsafe { &(*core_ptr()).paging };
        return supply_pages_for(cpu, pages);
    }
    let state = unsafe { &mut *supply() };
    let ops = SupplyOps(state.ownership, None);
    let needed = supply_pages_core(&mut state.core, &mut pages.0, &ops);
    (needed, pages)
}
pub fn fault_pages_used() -> usize { unsafe { (*supply()).core.fault_pages_used } }
pub(crate) fn can_fault() -> bool {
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
        else { !(*input_ptr()).is_empty() }
    }
}
/// Consume a donated page and claim exclusive ownership (`0 -> 1`).
/// Faults use their guaranteed per-core reserve; ordinary operations must
/// receive a PageInput from their kernel caller.
pub(crate) fn take_page_e<E: paging::Entry>() -> Option<u64> {
    unsafe {
        let state = &mut *supply();
        let input = &mut *input_ptr();
        let mut ops = EntrySupplyOps::<E>(state.ownership, core::marker::PhantomData);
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
pub(crate) fn release_page_e<E: paging::Entry>(page: u64) {
    unsafe {
        let state = &mut *supply();
        let mut ops = EntrySupplyOps::<E>(state.ownership, core::marker::PhantomData);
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
