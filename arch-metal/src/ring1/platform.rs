//! Ring-1 bare-metal platform facade exposed by `arch-metal` to `kernel`.
//!
//! Every item in this module is part of the Ring-1 kernel-facing surface;
//! Ring-0 internals (`boot`, `irq`, `smp`, `acpi`, `arch_x86`) remain private
//! to `arch-metal`.

/// Bare-metal kernel physical load address (must match `KERNEL_PHYS` in `kernel.ld`).
pub const KERNEL_PHYS: usize = 0x0010_0000;

pub use crate::boot::{BootHandoff, MultibootInfo, MULTIBOOT_INFO_FRAMEBUFFER};
pub use crate::boot_irq::timer_delivery_selftest;
pub use crate::irq::{MSI_SOURCE_COUNT, drain_pending_irqs, isa_unmask_irq, msi_target, now};
pub use crate::smp::{MAX_CORES, current_core_id, stack_return_addresses};
pub use arch_x86::boot_mem::allocate_permanent;
pub use arch_x86::calls::{
    arch_map_kernel_physical as map_kernel_physical,
    arch_refresh_kernel_mappings as refresh_kernel_mappings,
    arch_unmap_kernel_image_pages as unmap_kernel_image_pages,
    copy_from_physical, copy_to_physical, physical as kernel_frame,
};
pub use arch_x86::glue_paging::{
    FB_WINDOW_BASE, FB_WINDOW_END, KERNEL_BASE, LOW_MEM_BASE, PAGE_SIZE,
};
#[inline]
pub fn wc_pat_enabled() -> bool {
    arch_x86::glue_paging::cpu().wc_pat_enabled()
}
/// Halt forever from either Ring-0 boot or Ring-1 runtime (used by `#[panic_handler]`).
pub fn halt_forever() -> ! {
    if arch_x86::x86::cpl() == 0 {
        arch_x86::x86::halt_forever()
    } else {
        arch_x86::calls::halt_forever()
    }
}
pub use arch_x86::x86::{
    cpu_capabilities, frame_pointer, inb, inl, insw, interrupts_enabled, inw, outb, outl, outsw,
    outw, rdtsc,
};
