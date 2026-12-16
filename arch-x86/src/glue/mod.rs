//! Unsafe Ring-0 hardware, assembly, MMIO, and pointer glue.
//! Entry borrows CPU-local state once. Nested interrupts only share the
//! atomic IRQ bitmap. Hardware-visible tables and alias windows stay here.

pub mod descriptors;
pub(crate) mod entry;
pub mod exec_profile;
pub(crate) mod mem;
pub mod memory;
pub mod paging;
pub mod traps;

pub mod x86;

pub(crate) struct X86<'a, T = crate::paging::Entry32> {
    slot: core::marker::PhantomData<T>,
    pending: &'a core::sync::atomic::AtomicU32,
    controller: crate::trap::IrqController,
}

#[thread_local]
static CORE: core::cell::UnsafeCell<crate::core_state::CoreState> =
    core::cell::UnsafeCell::new(crate::core_state::CoreState::new());

/// Entry owns the whole state until return. Standalone boot and Ring-1
/// accesses must finish before a trap, including a synchronous INT3.
#[inline]
pub(crate) fn core_ptr() -> *mut crate::core_state::CoreState {
    CORE.get()
}

use crate::MAX_CORES;
#[thread_local]
static CORE_ID: core::cell::UnsafeCell<u32> = core::cell::UnsafeCell::new(0);

/// Dense, caller-assigned identity. The ELF boot CPU is always zero.
#[inline]
pub fn current_core_id() -> u32 {
    unsafe { *CORE_ID.get() }
}

/// Set the current CPU's dense core id during early bring-up.
///
/// # Safety
/// Must be called once per core before any concurrent access.
#[inline]
pub unsafe fn set_core_id(core_id: u32) {
    assert!((core_id as usize) < MAX_CORES);
    unsafe {
        *CORE_ID.get() = core_id;
    }
}

#[thread_local]
pub(crate) static SCRATCH: core::cell::UnsafeCell<paging::RawPage> =
    core::cell::UnsafeCell::new(paging::RawPage([0; paging::PAGE_SIZE]));

mod platform;
pub(crate) type Native = X86<'static>;

static NATIVE_PENDING: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

impl<T> X86<'static, T> {
    #[inline]
    pub(crate) fn native() -> Self {
        Self { slot: core::marker::PhantomData, pending: &NATIVE_PENDING, controller: crate::trap::IrqController::Pic }
    }
}
