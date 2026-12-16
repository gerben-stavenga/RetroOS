//! CPU-visible descriptor storage and privileged instructions.
use crate::descriptors::IOPB_SIZE;
pub use crate::descriptors::{
    GDT_ENTRIES, KERNEL_CS, KERNEL_CS64, KERNEL_DS, RING1_CS, RING1_DS, TSS32_SEL, TSS64_SEL,
};
pub use crate::segments::boot_gdt;
pub fn install_io_policy(policy: &arch_abi::IoPolicy) {
    crate::segments::install_io_policy(&mut super::Native::native(), policy)
}
pub fn setup_descriptor_tables(stack: u32) {
    crate::segments::setup_descriptor_tables(&mut super::Native::native(), stack)
}
pub fn set_tls_entry(index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
    crate::segments::set_tls_entry(&mut super::Native::native(), index, base, limit, limit_in_pages)
}
pub fn load_ldt(base: u32, limit: u32) {
    crate::segments::load_ldt(&mut super::Native::native(), base, limit)
}
pub fn set_landing_cs(base: Option<u32>) {
    crate::segments::set_landing_cs(&mut super::Native::native(), base)
}
pub fn seg_base(sel: u16) -> u32 {
    crate::segments::seg_base(&super::Native::native(), sel)
}
pub fn seg_is_32(sel: u16) -> bool {
    crate::segments::seg_is_32(&super::Native::native(), sel)
}
pub fn setup_syscall() {
    crate::segments::setup_syscall(&mut super::Native::native());
    if crate::current_core_id() == 0 && x86::cpu_capabilities().long_mode() {
        lib::compact_println!("SYSCALL enabled");
    }
}

use crate::x86::{self, GdtPtr, IdtPtr};
pub use crate::x86_defs::GdtEntry;
pub(crate) use crate::x86_defs::{KERNEL_TLS_SEL, LDT_SEL, Tss};
pub use arch_abi::USER_CS;
use core::cell::{SyncUnsafeCell, UnsafeCell};

#[repr(C, align(8))]
struct Idt32([u64; 256]);
#[repr(C, align(8))]
struct Idt64([[u64; 2]; 256]);

static IDT32: SyncUnsafeCell<Idt32> = SyncUnsafeCell::new(Idt32([0; 256]));
static IDT64: SyncUnsafeCell<Idt64> = SyncUnsafeCell::new(Idt64([[0; 2]; 256]));
#[thread_local]
static GDT: UnsafeCell<[u64; GDT_ENTRIES]> = UnsafeCell::new([0; GDT_ENTRIES]);

#[thread_local]
pub(crate) static TSS32: UnsafeCell<Tss> = UnsafeCell::new(Tss::new());
#[thread_local]
pub(crate) static TSS64: UnsafeCell<Tss> = UnsafeCell::new(Tss::new());

// External: unified interrupt vector table from entry.asm.
// Mode-agnostic encoding: the same table serves both IDT32 and IDT64.
unsafe extern "C" {
    static int_vector: [u64; 256];
    // Briefly enters 64-bit mode to zero RSP[63:32], then returns to compat.
    // Called from toggle_mode after the switch — see the comment there.
    fn zero_rsp_high();
}

/// SYSCALL enters without switching stacks. IA32_KERNEL_GS_BASE points at
/// this CPU's pair, reached briefly by SWAPGS before ordinary entry saves the
/// guest GS base. Offsets 0/8 are part of the entry.asm contract.
#[repr(C)]
struct SyscallStack {
    kernel_rsp: u64,
    user_rsp: u64,
}
#[thread_local]
static SYSCALL_STACK: UnsafeCell<SyscallStack> = UnsafeCell::new(SyscallStack { kernel_rsp: 0, user_rsp: 0 });
const _: () = {
    assert!(core::mem::offset_of!(SyscallStack, kernel_rsp) == 0);
    assert!(core::mem::offset_of!(SyscallStack, user_rsp) == 8);
};

// External: mode toggle function from entry.asm
unsafe extern "fastcall" {
    fn toggle_prot_compat(new_cr3: u32);
}

/// Drop from ring 0 to ring 1 in place.
///
/// IRETDs to the next instruction with ring-1 CS/SS selectors and IOPL=1.
pub fn enter_ring1() {
    unsafe {
        x86::enter_ring1(RING1_CS, RING1_DS, KERNEL_TLS_SEL);
    }
}

impl<T: crate::paging::Entry> crate::segments::SegmentHardware for super::X86<'_, T> {
    fn init_tss(&mut self, sp32: u64, sp64: u64, redirect: [u8; 32]) {
        unsafe {
            (*TSS32.get()).sp0 = sp32;
            (*TSS32.get()).int_redir = redirect;
            (*TSS64.get()).sp0 = sp64;
        }
    }
    fn set_io_bitmap(&mut self, bitmap: [u8; IOPB_SIZE]) {
        unsafe {
            (*TSS32.get()).iopb = bitmap;
            (*TSS64.get()).iopb = bitmap;
        }
    }

    fn vector_base(&self) -> u32 {
        (&raw const int_vector) as u32
    }
    fn write_gate(&mut self, index: usize, narrow: u64, wide: u64) {
        // Only the BSP writes these tables, before any CPU loads them.
        unsafe {
            (*IDT32.get()).0[index] = narrow;
            (*IDT64.get()).0[index] = [wide, 0];
        }
    }
    fn install_gdt(&mut self, table: [u64; GDT_ENTRIES]) {
        unsafe {
            *GDT.get() = table;
        }
    }
    fn write_gdt(&mut self, index: usize, entry: u64) {
        unsafe {
            (*GDT.get())[index] = entry;
        }
    }
    fn read_gdt(&self, index: usize) -> u64 {
        unsafe { (*GDT.get())[index] }
    }
    fn read_ldt(&self, address: u32) -> u64 {
        unsafe { core::ptr::read_unaligned(address as *const u64) }
    }

    fn load_gdt(&mut self) {
        unsafe {
            let gdt_ptr = GdtPtr {
                limit: (core::mem::size_of::<[GdtEntry; GDT_ENTRIES]>() - 1) as u16,
                base: GDT.get() as u32,
            };
            x86::lgdt(&gdt_ptr);
            x86::reload_segments(KERNEL_DS, KERNEL_CS);
        }
    }
    fn load_idt32(&mut self) {
        unsafe {
            let idt_ptr = IdtPtr { limit: (core::mem::size_of::<Idt32>() - 1) as u16, base: IDT32.get() as u32 };
            x86::lidt(&idt_ptr);
        }
    }
    fn load_idt64(&mut self) {
        unsafe {
            let idt_ptr = IdtPtr { limit: (core::mem::size_of::<Idt64>() - 1) as u16, base: IDT64.get() as u32 };
            x86::lidt(&idt_ptr);
        }
    }
    fn load_task(&mut self, slot: usize, selector: u16) {
        // LTR requires an available TSS descriptor (busy bit clear).
        unsafe {
            (*GDT.get())[slot] &= !(1 << 41);
            x86::ltr(selector);
        }
    }
    fn load_ldtr(&mut self) {
        unsafe {
            x86::lldt(LDT_SEL);
        }
    }
    fn set_cr0(&mut self, value: u32) {
        unsafe {
            x86::write_cr0(value);
        }
    }
    fn set_cr4(&mut self, value: u32) {
        unsafe {
            x86::write_cr4(value);
        }
    }
    fn init_fpu(&mut self) {
        unsafe {
            x86::fninit();
        }
    }
    fn switch_mode(&mut self, cr3: u32) {
        unsafe {
            toggle_prot_compat(cr3);
        }
    }
    fn clear_rsp_high(&mut self) {
        unsafe {
            zero_rsp_high();
        }
    }
    fn set_msr(&mut self, msr: u32, value: u64) {
        unsafe {
            x86::wrmsr(msr, value);
        }
    }
    fn syscall_entry(&self) -> u64 {
        unsafe extern "C" {
            static syscall_entry_64: u8;
        }
        (&raw const syscall_entry_64) as u64
    }
    fn syscall_stack(&self) -> u64 {
        unsafe {
            (*SYSCALL_STACK.get()).kernel_rsp = (*TSS64.get()).sp0;
        }
        SYSCALL_STACK.get() as u64
    }

    fn interrupts_enabled(&self) -> bool {
        x86::interrupts_enabled()
    }
    fn cli(&mut self) {
        x86::cli()
    }
    fn sti(&mut self) {
        x86::sti()
    }
    fn rdmsr(&self, msr: u32) -> u64 {
        x86::rdmsr(msr)
    }
    fn read_cr4(&self) -> u32 {
        x86::read_cr4()
    }
    fn read_cr0(&self) -> u32 {
        x86::read_cr0()
    }
    fn capture_clean_fx_template(&mut self) {
        x86::capture_clean_fx_template()
    }
    fn thread_pointer(&self) -> u32 {
        x86::thread_pointer()
    }
    fn current_core_id(&self) -> u32 {
        crate::current_core_id()
    }
    fn write_espfix(&mut self, id: usize, slot: [u32; 6]) {
        crate::entry::write_espfix(id, slot)
    }
    fn cpu_capabilities(&self) -> crate::cpu::CpuCapabilities {
        *x86::cpu_capabilities()
    }
    fn tss32(&self) -> u64 {
        TSS32.get() as u64
    }
    fn tss64(&self) -> u64 {
        TSS64.get() as u64
    }
    fn espfix_base(&self) -> u32 {
        crate::entry::ESPFIX.get() as u32
    }
    fn espfix_size(&self) -> usize {
        crate::entry::ESPFIX_BYTES
    }
    fn espfix_return(&self) -> u64 {
        crate::entry::espfix_return as *const () as u64
    }
}
