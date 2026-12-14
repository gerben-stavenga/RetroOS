//! CPU-visible descriptor storage and privileged instructions.
pub use crate::descriptors::{
    GDT_ENTRIES, KERNEL_CS, KERNEL_CS64, KERNEL_DS, RING1_CS, RING1_DS, TSS32_SEL, TSS64_SEL,
};
use crate::descriptors::{GDT_ESPFIX_SS, GDT_KERNEL_TLS, IOPB_SIZE};
pub use crate::segments::*;
use crate::x86::{self, GdtPtr, IdtPtr};
pub use arch_abi::USER_CS;
use core::cell::{SyncUnsafeCell, UnsafeCell};

#[derive(Clone, Copy)]
#[repr(C, packed)]
pub struct GdtEntry(pub(crate) u64);

#[repr(C, align(8))]
struct Idt32([u64; 256]);
#[repr(C, align(8))]
struct Idt64([[u64; 2]; 256]);

static IDT32: SyncUnsafeCell<Idt32> = SyncUnsafeCell::new(Idt32([0; 256]));
static IDT64: SyncUnsafeCell<Idt64> = SyncUnsafeCell::new(Idt64([[0; 2]; 256]));
#[thread_local]
static GDT: UnsafeCell<[u64; GDT_ENTRIES]> = UnsafeCell::new([0; GDT_ENTRIES]);

/// Unified Task State Segment with interrupt redirection bitmap and IOPB.
/// Works for both 32-bit and 64-bit modes:
/// - 32-bit: CPU reads ESP0 from low 32 bits, SS0 from high 32 bits of sp0
/// - 64-bit: CPU reads RSP0 as full 64 bits of sp0
///
/// With CR4.VME=1, the CPU consults the interrupt redirection bitmap (32 bytes
/// before iopb_offset) for INT n in VM86 mode: bit SET = #GP to monitor,
/// bit CLEAR = through IVT directly. CLI/STI/PUSHF/POPF/IRET use hardware VIF.
#[repr(C, packed)]
pub(crate) struct Tss {
    _reserved0: u32,           // offset 0: link (32-bit) / reserved (64-bit)
    pub sp0: u64,              // offset 4: ESP0+SS0 (32-bit) / RSP0 (64-bit)
    pub sp1: u64,              // offset 12: ESP1+SS1 (32-bit) / RSP1 (64-bit)
    pub sp2: u64,              // offset 20: ESP2+SS2 (32-bit) / RSP2 (64-bit)
    _reserved1: u64,           // offset 28
    pub ist: [u64; 7],         // offset 36: IST1-IST7 (64-bit only, zero for 32-bit)
    _reserved2: u64,           // offset 92
    _reserved3: u16,           // offset 100
    iopb_offset: u16,          // offset 102
    int_redir: [u8; 32],       // offset 104: software interrupt redirection bitmap
    pub iopb: [u8; IOPB_SIZE], // offset 136: I/O Permission Bitmap
}

impl Tss {
    const fn new() -> Self {
        Self {
            _reserved0: 0,
            sp0: 0,
            sp1: 0,
            sp2: 0,
            _reserved1: 0,
            ist: [0; 7],
            _reserved2: 0,
            _reserved3: 0,
            iopb_offset: 136,        // Points to iopb field (after 32-byte redirection bitmap)
            int_redir: [0; 32],      // All INTs go through IVT by default
            iopb: [0xFF; IOPB_SIZE], // All ports denied by default
        }
    }
}

pub(crate) const ESPFIX_SS: u16 = (GDT_ESPFIX_SS as u16 * 8) | 1;
/// CPU-local arch TLS, accessible to ring 0 and ring 1, never ring 3.
/// Must match KERNEL_TLS_SEL in entry.asm.
pub(crate) const KERNEL_TLS_SEL: u16 = (GDT_KERNEL_TLS as u16 * 8) | 1;

/// LDT selector (GDT index 12 * 8 = 0x60)
pub(crate) const LDT_SEL: u16 = 0x60;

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

pub(crate) const TSS_LIMIT: u32 = core::mem::size_of::<Tss>() as u32 - 1;
pub(crate) fn init_tss(sp32: u64, sp64: u64, redirect: [u8; 32]) {
    unsafe {
        (*TSS32.get()).sp0 = sp32;
        (*TSS32.get()).int_redir = redirect;
        (*TSS64.get()).sp0 = sp64;
    }
}
pub(crate) fn set_io_bitmap(bitmap: [u8; IOPB_SIZE]) {
    unsafe {
        (*TSS32.get()).iopb = bitmap;
        (*TSS64.get()).iopb = bitmap;
    }
}

pub(crate) fn vector_base() -> u32 {
    (&raw const int_vector) as u32
}
pub(crate) fn write_gate(index: usize, narrow: u64, wide: u64) {
    // Only the BSP writes these tables, before any CPU loads them.
    unsafe {
        (*IDT32.get()).0[index] = narrow;
        (*IDT64.get()).0[index] = [wide, 0];
    }
}
pub(crate) fn install_gdt(table: [u64; GDT_ENTRIES]) {
    unsafe {
        *GDT.get() = table;
    }
}
pub(crate) fn write_gdt(index: usize, entry: u64) {
    unsafe {
        (*GDT.get())[index] = entry;
    }
}
pub(crate) fn read_gdt(index: usize) -> u64 {
    unsafe { (*GDT.get())[index] }
}
pub(crate) fn read_ldt(address: u32) -> u64 {
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

pub(crate) fn load_gdt() {
    unsafe {
        let gdt_ptr =
            GdtPtr { limit: (core::mem::size_of::<[GdtEntry; GDT_ENTRIES]>() - 1) as u16, base: GDT.get() as u32 };
        x86::lgdt(&gdt_ptr);
        x86::reload_segments(KERNEL_DS, KERNEL_CS);
    }
}
pub(crate) fn load_idt32() {
    unsafe {
        let idt_ptr = IdtPtr { limit: (core::mem::size_of::<Idt32>() - 1) as u16, base: IDT32.get() as u32 };
        x86::lidt(&idt_ptr);
    }
}
pub(crate) fn load_idt64() {
    unsafe {
        let idt_ptr = IdtPtr { limit: (core::mem::size_of::<Idt64>() - 1) as u16, base: IDT64.get() as u32 };
        x86::lidt(&idt_ptr);
    }
}
pub(crate) fn load_task(slot: usize, selector: u16) {
    // LTR requires an available TSS descriptor (busy bit clear).
    unsafe {
        (*GDT.get())[slot] &= !(1 << 41);
        x86::ltr(selector);
    }
}
pub(crate) fn load_ldtr() {
    unsafe {
        x86::lldt(LDT_SEL);
    }
}
pub(crate) fn set_cr0(value: u32) {
    unsafe {
        x86::write_cr0(value);
    }
}
pub(crate) fn set_cr4(value: u32) {
    unsafe {
        x86::write_cr4(value);
    }
}
pub(crate) fn init_fpu() {
    unsafe {
        x86::fninit();
    }
}
pub(crate) fn switch_mode(cr3: u32) {
    unsafe {
        toggle_prot_compat(cr3);
    }
}
pub(crate) fn clear_rsp_high() {
    unsafe {
        zero_rsp_high();
    }
}
pub(crate) fn write_msr(msr: u32, value: u64) {
    unsafe {
        x86::wrmsr(msr, value);
    }
}
pub(crate) fn syscall_entry() -> u64 {
    unsafe extern "C" {
        static syscall_entry_64: u8;
    }
    (&raw const syscall_entry_64) as u64
}
pub(crate) fn syscall_stack() -> u64 {
    unsafe {
        (*SYSCALL_STACK.get()).kernel_rsp = (*TSS64.get()).sp0;
    }
    SYSCALL_STACK.get() as u64
}

/// Drop from ring 0 to ring 1 in place.
///
/// IRETDs to the next instruction with ring-1 CS/SS selectors and IOPL=1.
pub fn enter_ring1() {
    unsafe {
        x86::enter_ring1(RING1_CS, RING1_DS, KERNEL_TLS_SEL);
    }
}
