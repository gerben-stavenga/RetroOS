//! Unsafe Ring-0 hardware, assembly, MMIO, and pointer glue.
//!
//! Everything in this directory is the thin imperative shell around the pure,
//! Lean-verified `*_core` modules at the crate root (`descriptors`,
//! `paging`, `pf`, `trap`).

pub mod calls;
pub mod descriptors;
pub(crate) mod entry;
pub mod exec_profile;
pub mod fixed_pages;
pub mod frames;
pub(crate) mod high_paging;
pub mod mapping;
pub(crate) mod mem;
pub mod memory;
pub mod paging;
pub mod traps;
pub mod x86;

#[thread_local]
static CORE: core::cell::UnsafeCell<crate::core_state::CoreState> =
    core::cell::UnsafeCell::new(crate::core_state::CoreState::new());

/// Raw pointer to the current core's `CoreState`. Callers must project to
/// disjoint fields (`&raw mut (*core_ptr()).field`) and never create overlapping `&mut`.
#[inline]
pub(crate) fn core_ptr() -> *mut crate::core_state::CoreState {
    CORE.get()
}
