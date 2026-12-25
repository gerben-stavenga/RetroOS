//! Unsafe Ring-0 hardware, assembly, MMIO, and pointer glue.
//! Entry borrows CPU-local state once. Nested interrupts only share the
//! atomic IRQ bitmap. Hardware-visible tables and alias windows stay here.

/// `core!(ctx => body)`: run `body` with `ctx` bound to this CPU's `Core`,
/// viewed with its live entry format. The two views are different types, so
/// the body is written out once per format.
macro_rules! core {
    ($ctx:ident => $body:expr) => {
        if crate::glue::paging::live_is_pae() {
            let $ctx = crate::glue::live_core::<crate::paging::Entry64>();
            $body
        } else {
            let $ctx = crate::glue::live_core::<crate::paging::Entry32>();
            $body
        }
    };
}

pub mod descriptors;
pub(crate) mod entry;
pub(crate) mod mem;
pub mod memory;
pub mod paging;
pub mod traps;

pub mod x86;

/// The glue's one hardware type: zero-sized, so `Core<Cpu<T>>` has exactly
/// `CoreState`'s layout. `T` picks the live page-table entry width.
pub(crate) struct Cpu<T = crate::paging::Entry32>(core::marker::PhantomData<T>);

impl<T> Cpu<T> {
    #[inline]
    pub(crate) const fn native() -> Self {
        Self(core::marker::PhantomData)
    }
}

/// Everything this CPU owns. Its GDT, TSSs, ESPFIX slot and SYSCALL pair
/// are fields, so their addresses are this CPU's own.
#[thread_local]
static CORE: core::cell::UnsafeCell<crate::core_state::CoreState> =
    core::cell::UnsafeCell::new(crate::core_state::CoreState::new());

const _: () = {
    use crate::core_state::{Core, CoreState};
    assert!(core::mem::size_of::<Core<Cpu>>() == core::mem::size_of::<CoreState>());
    assert!(core::mem::offset_of!(Core<Cpu>, state) == 0);
};

/// This CPU's state, viewed with the glue injected as `hw`.
///
/// # Safety
/// One live borrow at a time: the outer entry until it returns, or a boot /
/// Ring-1 path that finishes before any trap (including a synchronous INT3).
/// Nested Ring-0 interrupts never take it.
#[inline]
pub(crate) unsafe fn core<T>() -> &'static mut crate::core_state::Core<Cpu<T>> {
    unsafe { &mut *CORE.get().cast() }
}

/// This CPU's `Core`, viewed with entry format `E`. Callers pick `E` from the
/// live paging mode (see `core!`) and hold one view at a time, as with the
/// scoped `with_current_mut` borrows this replaces.
pub(crate) fn live_core<E>() -> &'static mut crate::core_state::Core<Cpu<E>> {
    unsafe { core::<E>() }
}

/// Raw access for the glue paths that only need `CoreState`.
#[inline]
pub(crate) fn core_ptr() -> *mut crate::core_state::CoreState {
    CORE.get()
}

/// Written by the BSP during boot, before any AP starts; read-only after.
static MACHINE: core::cell::SyncUnsafeCell<crate::core_state::Machine> =
    core::cell::SyncUnsafeCell::new(crate::core_state::Machine::empty());

/// # Safety
/// BSP only, during boot, before any AP starts and before any `machine()` read.
pub(crate) unsafe fn machine_mut() -> &'static mut crate::core_state::Machine {
    unsafe { &mut *MACHINE.get() }
}

#[inline]
pub(crate) fn machine() -> &'static crate::core_state::Machine {
    unsafe { &*MACHINE.get() }
}

use crate::MAX_CORES;
#[thread_local]
static CORE_ID: core::cell::Cell<u32> = core::cell::Cell::new(0);
/// Dense, caller-assigned identity. The ELF boot CPU is always zero.
#[inline]
pub fn current_core_id() -> u32 {
    CORE_ID.get()
}

/// Set the current CPU's dense core id during early bring-up.
///
/// # Safety
/// Must be called once per core before any concurrent access.
#[inline]
pub unsafe fn set_core_id(core_id: u32) {
    assert!((core_id as usize) < MAX_CORES);
    CORE_ID.set(core_id);
}

#[thread_local]
pub(crate) static SCRATCH: core::cell::UnsafeCell<paging::RawPage> =
    core::cell::UnsafeCell::new(paging::RawPage([0; paging::PAGE_SIZE]));

pub mod exec_profile {
    use crate::exec_profile::ProfileCounters;
    use arch_abi::ExecutionProfile;
    use core::cell::UnsafeCell;

    #[thread_local]
    static PROFILE: UnsafeCell<ProfileCounters> = UnsafeCell::new(ProfileCounters::new());

    #[inline]
    pub(crate) fn with_profile<R>(f: impl FnOnce(&mut ProfileCounters) -> R) -> R {
        unsafe { f(&mut *PROFILE.get()) }
    }

    pub fn snapshot() -> ExecutionProfile {
        with_profile(|p| p.snapshot())
    }
}

impl<T: crate::paging::Entry> arch_ring0::FrameRefs for Cpu<T> {
    fn references(&self, frame: u64) -> u32 {
        self::memory::frame_refs().references(frame)
    }
    fn retain(&mut self, frame: u64) -> bool {
        self::memory::frame_refs().retain(frame)
    }
    fn release_unless_unique(&mut self, frame: u64) -> bool {
        self::memory::frame_refs().release_unless_unique(frame)
    }
}

impl<T: crate::paging::Entry> arch_ring0::SupplyMemOps for Cpu<T> {
    fn read_link(&mut self, page: u64) -> u64 {
        crate::live_paging::read_link(self, page)
    }
    fn write_link(&mut self, page: u64, next: u64) {
        crate::live_paging::write_link(self, page, next)
    }
}

pub(crate) type Native = Cpu;
