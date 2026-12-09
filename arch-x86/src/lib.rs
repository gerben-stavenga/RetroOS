//! Shared Ring-0 x86 supervisor core (paging, traps, descriptors, CPU primitives).
//!
//! Top-level `*_core` modules are pure, `unsafe`-free logic extracted to Lean.
//! All `unsafe` hardware/assembly/MMIO wrapper shells live in [`glue`].

#![no_std]
#![feature(sync_unsafe_cell)]
#![feature(thread_local)]

// --- Pure, Lean-verified modules ---
pub mod descriptors;
#[allow(dead_code)]
pub mod paging;
pub mod pf;
pub mod trap;

// --- One-time boot bring-up (Ax1/Ax2) ---
pub mod boot;

// --- Runtime Ring-0 hardware / assembly / MMIO glue (Ax3a/Ax3b) ---
pub mod glue;

pub use boot::{boot_mem, init_bsp};
pub use glue::{
    calls, exec_profile, fixed_pages, frames,
    high_paging, mapping, memory, traps, x86,
};
pub(crate) use glue::entry;
pub use traps::arch_call;

/// Capacity of the fixed per-core arch storage.
pub const MAX_CORES: usize = 64;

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
    unsafe { *CORE_ID.get() = core_id; }
}

/// Scratch / zero page frames the paging bring-up uses.
pub static ZERO_PAGE: glue::paging::RawPage = glue::paging::RawPage([0; glue::paging::PAGE_SIZE]);
#[thread_local]
pub static SCRATCH: core::cell::UnsafeCell<glue::paging::RawPage> =
    core::cell::UnsafeCell::new(glue::paging::RawPage([0; glue::paging::PAGE_SIZE]));

/// Disable interrupts and halt forever. Callable from Ring 0 or Ring 1.
pub fn halt_forever() -> ! {
    if x86::cpl() == 0 {
        x86::cli();
        loop { x86::hlt(); }
    }
    unsafe { calls::trap_noreturn(traps::arch_call::HALT as u32) }
}
