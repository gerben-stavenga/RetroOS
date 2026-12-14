//! One-time Ring-0 boot and bring-up code (produces the initialized system
//! assumed by Lean's `Ax1`/`Ax2` boot axioms).
//!
//! Includes the pre-paging bump allocator (`boot_mem.rs`), one-shot paging
//! bring-up (`paging.rs`), and BSP hardware initialization (`init_bsp`).

#[allow(unsafe_code)]
pub mod boot_mem;

use crate::set_core_id;
use crate::glue::{descriptors, paging, x86};

/// Initialize BSP CPU capabilities, paging, descriptors, and SYSCALL MSRs.
///
/// `kernel_phys` is the physical load address of the linked image (`KERNEL_PHYS`).
/// `boot_pool` is the `[start, end)` virtual range of the `.boot_pool` section.
///
/// # Safety
/// Must be called once on core 0 with paging off and boot offset segments active.
#[allow(unsafe_code)]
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
    paging::enable_paging(kernel_phys, pages);
    let stack = (&raw const ARCH_STACK_TOP) as u32 - 16;
    descriptors::setup_descriptor_tables(stack);
    descriptors::setup_syscall();
}
