//! `arch-metal` — the bare-metal x86 `arch_abi::Core` backend.
//!
//! Built on top of the shared Ring-0 core (`arch-x86`), adding real hardware
//! bring-up (`boot`, `boot_irq`, `irq`, `acpi`, `smp`) and the Ring-1 kernel
//! runtime (`ring1::{alloc, backend, clock}`).

#![no_std]
#![feature(sync_unsafe_cell)]
#![feature(thread_local)]
#![feature(linkage)]

mod ring1;
pub mod boot;
mod boot_irq;
pub mod irq;
mod acpi;
pub mod smp;

pub use ring1::alloc;
pub use ring1::phys_mm;
use ring1::clock;

/// Bare-metal kernel physical load address (must match `KERNEL_PHYS` in `kernel.ld`).
pub const KERNEL_PHYS: usize = 0x0010_0000;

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
static BOOT_GDT: [arch_x86::glue::descriptors::GdtEntry; arch_x86::glue::descriptors::GDT_ENTRIES] =
    arch_x86::glue::descriptors::boot_gdt(KERNEL_PHYS);

// Re-export the shared Ring-0 core modules that kernel bring-up / smp_example use.
pub use arch_x86::{boot_mem, frames, memory, x86};
pub use arch_x86::glue::paging;
pub use arch_x86::{ZERO_PAGE, halt_forever};
use arch_x86::{calls, exec_profile, mapping, traps};
use arch_x86::glue::descriptors;
pub(crate) use arch_x86::arch_call;

// Kernel-stack guard linker symbol (defined in `kernel.ld`).
unsafe extern "C" {
    pub(crate) static KERNEL_STACK_GUARD: u8;
}

// --- Public surface for the ring-1 kernel & bare-metal bring-up ---
pub use ring1::backend::Metal;
pub use paging::{PAGE_SIZE, LOW_MEM_BASE, heap_base};
pub use boot::{MultibootInfo, MultibootMmapEntry, MULTIBOOT_INFO_FRAMEBUFFER};
pub use calls::{
    arch_map_kernel_physical, arch_refresh_kernel_mappings, arch_unmap_kernel_image_pages,
};
pub use arch_x86::frames::{
    map_heap_page, physical as kernel_frame, read as read_physical_frame,
    write as write_physical_frame,
};
pub use x86::{inb, outb, inw, outw, inl, outl, insw, outsw};
pub use irq::now;
