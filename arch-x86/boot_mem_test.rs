#![feature(sync_unsafe_cell)]

mod glue {
    pub mod paging {
        pub const KERNEL_BASE: usize = 0;
        pub const BOOT_IDENTITY_END: usize = usize::MAX;
        pub fn kernel_phys() -> usize { 0 }
    }
}
#[allow(dead_code)]
#[path = "src/boot/boot_mem.rs"]
mod boot_mem;
