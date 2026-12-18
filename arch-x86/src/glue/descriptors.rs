//! CPU-visible descriptor storage and privileged instructions.
pub use crate::descriptors::{
    GDT_ENTRIES, KERNEL_CS, KERNEL_CS64, KERNEL_DS, RING1_CS, RING1_DS, TSS32_SEL, TSS64_SEL,
};
pub use crate::segments::boot_gdt;

/// This CPU's tables, with the glue injected. Boot and Ring-1 callers finish
/// before any trap, so this borrow never overlaps an entry's.
fn ctx() -> &'static mut crate::core_state::Core<super::Cpu> {
    unsafe { super::core() }
}

pub fn install_io_policy(policy: &arch_abi::IoPolicy) {
    crate::segments::install_io_policy(ctx(), policy)
}
pub fn setup_descriptor_tables(stack: u32) {
    crate::segments::setup_descriptor_tables(ctx(), stack);
}
pub fn set_tls_entry(index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
    crate::segments::set_tls_entry(ctx(), index, base, limit, limit_in_pages)
}
pub fn load_ldt(base: u32, limit: u32) {
    crate::segments::load_ldt(ctx(), base, limit)
}
pub fn seg_base(sel: u16) -> u32 {
    crate::segments::seg_base(ctx(), sel)
}
pub fn seg_is_32(sel: u16) -> bool {
    crate::segments::seg_is_32(ctx(), sel)
}
pub fn setup_syscall() {
    crate::segments::setup_syscall(ctx());
    if crate::current_core_id() == 0 && x86::cpu_capabilities().long_mode() {
        lib::compact_println!("SYSCALL enabled");
    }
}

use crate::x86;
pub use crate::x86_defs::GdtEntry;
pub(crate) use crate::x86_defs::KERNEL_TLS_SEL;
pub use arch_abi::USER_CS;

// External: unified interrupt vector table from entry.asm.
// Mode-agnostic encoding: the same table serves both IDT32 and IDT64.

/// The BSP's one write of the machine-wide facts: capabilities and both IDTs.
///
/// # Safety
/// BSP only, during boot, before any AP starts.
pub(crate) unsafe fn build_machine(caps: crate::cpu::CpuCapabilities) {
    crate::segments::build_machine(unsafe { super::machine_mut() }, caps, {
        unsafe extern "C" { static int_vector: u8; }
        (&raw const int_vector) as u32
    });
}

/// Drop from ring 0 to ring 1 in place.
///
/// IRETDs to the next instruction with ring-1 CS/SS selectors and IOPL=1.
pub fn enter_ring1() {
    unsafe {
        x86::enter_ring1(RING1_CS, RING1_DS, KERNEL_TLS_SEL);
    }
}
