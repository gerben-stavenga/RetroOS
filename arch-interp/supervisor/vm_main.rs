#![no_std]
#![no_main]

mod vm;

use arch_x86::x86::X86 as _;
use core::alloc::{GlobalAlloc, Layout};
struct NoAllocation;
unsafe impl GlobalAlloc for NoAllocation {
    unsafe fn alloc(&self, _: Layout) -> *mut u8 { panic!("arch attempted allocation") }
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) { panic!("arch attempted deallocation") }
}
#[global_allocator]
static ALLOCATOR: NoAllocation = NoAllocation;

/// KVM supervisor boot-pool (64 KiB, placed last in BSS via `.boot_pool`).
const BOOT_POOL_CAPACITY: usize = 64 * 1024;
#[repr(align(4096))]
struct BootPool([u8; BOOT_POOL_CAPACITY]);
#[used]
#[unsafe(link_section = ".boot_pool")]
static mut BOOT_POOL: BootPool = BootPool([0; BOOT_POOL_CAPACITY]);

pub(crate) fn boot_pool() -> (usize, usize) {
    let start = unsafe { (&raw mut BOOT_POOL.0) as usize };
    (start, start + BOOT_POOL_CAPACITY)
}

/// Boot GDT referenced by `arch-x86/src/entry.asm` (`extern BOOT_GDT`).
#[unsafe(no_mangle)]
static mut BOOT_GDT: [arch_x86::glue_descriptors::GdtEntry; arch_x86::glue_descriptors::GDT_ENTRIES] =
    arch_x86::glue_descriptors::boot_gdt();

#[unsafe(no_mangle)]
pub unsafe extern "C" fn boot_kernel(_: u32, _: u32, _: u32) -> ! {
    unsafe { vm::boot() }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    use core::fmt::Write;
    struct Output;
    impl core::fmt::Write for Output {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            for byte in text.bytes() { arch_x86::x86::cpu().outb(0xe9, byte); }
            Ok(())
        }
    }
    let _ = writeln!(Output, "arch supervisor panic: {info}");
    arch_x86::x86::cpu().outl(vm_abi::PANIC_PORT, 1);
    loop { arch_x86::x86::cpu().hlt(); }
}
