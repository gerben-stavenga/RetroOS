//! Shared Ring-0 x86 supervisor core (paging, traps, descriptors, CPU primitives).
//!
//! Top-level pure modules (`descriptors`, `paging`, `pf`, `trap`) are `unsafe`-free
//! logic extracted to Lean. All `unsafe` hardware/assembly/MMIO wrapper shells
//! live in [`glue`].

#![no_std]
#![feature(sync_unsafe_cell)]
#![feature(thread_local)]

// --- Pure, Lean-verified modules (internal) ---
mod core_state;
mod descriptors;
mod mapping_core;
mod paging;
mod pf;
mod trap;

// --- One-time boot bring-up (Ax1/Ax2) ---
mod boot;

// --- Ring-1 client `int3` stubs ---
mod ring1;

// --- Runtime Ring-0 hardware / assembly / MMIO glue (Ax3a/Ax3b) ---
mod glue;

pub use boot::{boot_mem, init_bsp};
pub use ring1::calls;
pub use glue::{
    descriptors as glue_descriptors, exec_profile, fixed_pages,
    mapping, memory, paging as glue_paging, traps, x86,
};
pub(crate) use glue::{entry, frames, high_paging};
pub use glue::high_paging::Request as HighPagingRequest;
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

/// Zero page frame the paging bring-up uses.
pub static ZERO_PAGE: glue::paging::RawPage = glue::paging::RawPage([0; glue::paging::PAGE_SIZE]);
#[thread_local]
pub(crate) static SCRATCH: core::cell::UnsafeCell<glue::paging::RawPage> =
    core::cell::UnsafeCell::new(glue::paging::RawPage([0; glue::paging::PAGE_SIZE]));

/// Disable interrupts and halt forever. Callable from Ring 0 or Ring 1.
pub fn halt_forever() -> ! {
    if x86::cpl() == 0 {
        x86::cli();
        loop { x86::hlt(); }
    }
    unsafe { calls::trap_noreturn(traps::arch_call::HALT as u32) }
}
