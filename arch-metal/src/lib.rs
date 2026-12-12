//! `arch-metal` — the bare-metal x86 `arch_abi::Core` backend.
//!
//! Built on top of the shared Ring-0 core (`arch-x86`), adding real hardware
//! bring-up (`boot`, `boot_irq`, `irq`, `acpi`, `smp`) and the Ring-1 kernel
//! runtime (`ring1::{alloc, backend, clock, phys_mm, platform}`).
//!
//! Only the `ring1/` surface is public; all Ring-0 modules stay private.

#![no_std]
#![feature(sync_unsafe_cell)]
#![feature(thread_local)]
#![feature(linkage)]

mod ring1;
mod boot;
mod boot_irq;
mod irq;
mod acpi;
#[cfg(not(feature = "ring0_test"))]
mod smp;
#[cfg(feature = "ring0_test")]
pub mod smp;
#[cfg(feature = "ring0_test")]
pub use boot::MultibootMmapEntry;

/// Boot-pool capacity (2 MiB, placed last in kernel BSS via `.boot_pool`).
const BOOT_POOL_CAPACITY: usize = 2 * 1024 * 1024;
#[allow(dead_code)]
#[repr(align(4096))]
struct BootPool([u8; BOOT_POOL_CAPACITY]);
#[used]
#[unsafe(link_section = ".boot_pool")]
static BOOT_POOL: core::cell::SyncUnsafeCell<BootPool> =
    core::cell::SyncUnsafeCell::new(BootPool([0; BOOT_POOL_CAPACITY]));

pub(crate) fn boot_pool() -> (usize, usize) {
    let start = BOOT_POOL.get() as usize;
    (start, start + BOOT_POOL_CAPACITY)
}

/// Boot GDT referenced by `arch-x86/src/glue/entry.asm` (`extern BOOT_GDT`).
#[unsafe(no_mangle)]
static BOOT_GDT: [arch_x86::glue_descriptors::GdtEntry; arch_x86::glue_descriptors::GDT_ENTRIES] =
    arch_x86::glue_descriptors::boot_gdt(KERNEL_PHYS);

// Internal Ring-0 aliases used by arch-metal's private modules.
use arch_x86::{boot_mem, calls, exec_profile, mapping, memory, traps, x86};
use arch_x86::{glue_descriptors as descriptors, glue_paging as paging};
use arch_x86::ZERO_PAGE;
use ring1::clock;
pub(crate) use arch_x86::arch_call;

// Kernel-stack guard linker symbol (defined in `kernel.ld`).
unsafe extern "C" {
    pub(crate) static KERNEL_STACK_GUARD: u8;
}

// --- Public surface: strictly Ring-1 APIs ---
pub use ring1::alloc;
pub use ring1::backend::Metal;
pub use ring1::phys_mm;
pub use ring1::platform::*;
