//! Shared Ring-0 x86 supervisor core (paging, traps, descriptors, CPU primitives).
//!
//! Compiled once with zero platform/KVM `cfg`s and zero upward platform hooks.
//! Hardware IRQs (`0xE0..=0xFE`) are reflected to Ring 1 rather than handled
//! inside Ring 0.

#![no_std]
#![feature(thread_local)]

pub mod aperture;
pub mod boot_mem;
pub mod calls;
pub mod descriptors;
pub mod descriptors_core;
mod entry;
mod entry_frame;
pub mod exec_profile;
pub mod fixed_pages;
pub mod frames;
pub mod high_paging;
pub mod mapping;
mod mem;
pub mod memory;
#[allow(dead_code)]
pub mod paging_core;
pub mod paging;
pub mod pf_core;
pub mod trap_core;
pub mod traps;
pub mod x86;

pub use traps::arch_call;

/// Capacity of the fixed per-core arch storage.
pub const MAX_CORES: usize = 64;

#[thread_local]
static mut CORE_ID: u32 = 0;

/// Dense, caller-assigned identity. The ELF boot CPU is always zero.
#[inline]
pub fn current_core_id() -> u32 {
    unsafe { CORE_ID }
}

/// Set the current CPU's dense core id during early bring-up.
///
/// # Safety
/// Must be called once per core before any concurrent access.
#[inline]
pub unsafe fn set_core_id(core_id: u32) {
    assert!((core_id as usize) < MAX_CORES);
    unsafe { CORE_ID = core_id; }
}

/// Scratch / zero page frames the paging bring-up uses.
pub static ZERO_PAGE: paging::RawPage = unsafe { core::mem::zeroed() };
#[thread_local]
pub static mut SCRATCH: paging::RawPage = unsafe { core::mem::zeroed() };

/// Initialize BSP CPU capabilities, paging, descriptors, and SYSCALL MSRs.
///
/// `kernel_phys` is the physical load address of the linked image (`KERNEL_PHYS`).
/// `boot_pool` is the `[start, end)` virtual range of the `.boot_pool` section.
///
/// # Safety
/// Must be called once on core 0 with paging off and boot offset segments active.
pub unsafe fn init_bsp(kernel_phys: usize, boot_pool: (usize, usize)) {
    unsafe extern "C" {
        static _kernel_start: u8;
        static ARCH_STACK_TOP: u8;
    }
    paging::set_kernel_phys(kernel_phys);
    boot_mem::set_pool(boot_pool.0, boot_pool.1);
    unsafe {
        set_core_id(0);
        x86::init_cpu_capabilities(true);
    }
    assert!(
        boot_mem::pool_start() - paging::KERNEL_BASE + kernel_phys <= paging::BOOT_IDENTITY_END,
        "boot storage exceeds the physical 4 MiB identity window"
    );
    let pages = (boot_mem::end() - (&raw const _kernel_start) as usize).div_ceil(4096);
    paging::enable_paging(&raw mut SCRATCH, kernel_phys, pages);
    let stack = (&raw const ARCH_STACK_TOP) as u32 - 16;
    descriptors::setup_descriptor_tables(stack);
    descriptors::setup_syscall();
}

/// Disable interrupts and halt forever. Callable from Ring 0 or Ring 1.
pub fn halt_forever() -> ! {
    if x86::cpl() == 0 {
        x86::cli();
        loop { x86::hlt(); }
    }
    unsafe { calls::trap_noreturn(traps::arch_call::HALT as u32) }
}
