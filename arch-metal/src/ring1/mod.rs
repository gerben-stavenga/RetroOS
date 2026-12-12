//! Ring-1 runtime inside `arch-metal`: the bare-metal `Core` backend (`Metal`),
//! kernel heap allocator, physical page allocator, clock, and Ring-1 platform
//! facade. All Ring-0 bring-up (`boot`, `boot_irq`, `irq`, `acpi`, `smp`) stays
//! private to `arch-metal`.

pub mod alloc;
pub mod backend;
pub(crate) mod clock;
pub mod phys_mm;
pub mod platform;
