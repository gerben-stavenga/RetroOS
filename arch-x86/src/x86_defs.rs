//! Safe architectural constants, bitfields, and layout types shared across
//! `arch-x86` without depending on `glue/`.
#![forbid(unsafe_code)]

use crate::descriptors::{GDT_ESPFIX_SS, GDT_KERNEL_TLS, IOPB_SIZE};
pub use crate::paging::CpuPaging;
pub(crate) use crate::paging::{CoreCpuMode as CpuMode, Entry, Entry32, Entry64, flags};
pub use arch_abi::{FB_WINDOW_BASE, FB_WINDOW_END, LOW_MEM_BASE, PAGE_SIZE, RawPage};

// =============================================================================
// Paging layout constants & active table views
// =============================================================================

pub(crate) const PAGE_TABLE_BASE: usize = 0xC000_0000;
pub const KERNEL_BASE: usize = 0xC0B0_0000;
pub const HEAP_END: usize = arch_abi::DEVICE_WINDOW_BASE;
pub(crate) const BOOT_IDENTITY_END: usize = 4 * 1024 * 1024;
pub(crate) const NUM_PAGES: usize = 1 << 20;

pub(crate) enum Entries<'a> {
    E32(&'a [Entry32; NUM_PAGES]),
    E64(&'a [Entry64; NUM_PAGES]),
}

pub(crate) enum EntriesMut<'a> {
    E32(&'a mut [Entry32; NUM_PAGES]),
    E64(&'a mut [Entry64; NUM_PAGES]),
}

// =============================================================================
// Control registers, MSRs & FPU state layout
// =============================================================================

pub(crate) const IA32_PAT_MSR: u32 = 0x277;
pub(crate) const EFER_MSR: u32 = 0xC000_0080;

/// CR0 flags.
pub mod cr0 {
    pub const PE: u32 = 1 << 0;  // Protected Mode Enable
    pub const MP: u32 = 1 << 1;  // Monitor Co-Processor
    pub const EM: u32 = 1 << 2;  // Emulation
    pub const TS: u32 = 1 << 3;  // Task Switched
    pub const ET: u32 = 1 << 4;  // Extension Type
    pub const NE: u32 = 1 << 5;  // Numeric Error
    pub const WP: u32 = 1 << 16; // Write Protect
    pub const AM: u32 = 1 << 18; // Alignment Mask
    pub const NW: u32 = 1 << 29; // Not Write-through
    pub const CD: u32 = 1 << 30; // Cache Disable
    pub const PG: u32 = 1 << 31; // Paging
}

/// CR4 flags.
pub(crate) mod cr4 {
    pub const VME: u32 = 1 << 0;         // Virtual 8086 Mode Extensions
    pub const PAE: u32 = 1 << 5;         // Physical Address Extension
    pub const OSFXSR: u32 = 1 << 9;      // OS support for FXSAVE/FXRSTOR
    pub const OSXMMEXCPT: u32 = 1 << 10; // OS support for unmasked SIMD exceptions
}

/// EFER flags.
pub mod efer {
    pub const SCE: u64 = 1 << 0;  // System Call Extensions
    pub const LME: u64 = 1 << 8;  // Long Mode Enable
    pub const LMA: u64 = 1 << 10; // Long Mode Active (read-only)
    pub const NXE: u64 = 1 << 11; // No-Execute Enable
}

/// FPU/SSE state save area (512 bytes, 16-byte aligned for FXSAVE; FSAVE uses 108 bytes).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct FxState(pub [u8; 512]);

impl Default for FxState {
    fn default() -> Self { Self::zeroed() }
}

impl FxState {
    pub const fn zeroed() -> Self { Self([0; 512]) }
}

// =============================================================================
// Descriptor selectors & hardware layouts
// =============================================================================

#[derive(Clone, Copy)]
#[repr(C, packed)]
pub struct GdtEntry(pub(crate) u64);

pub(crate) const ESPFIX_SS: u16 = (GDT_ESPFIX_SS as u16 * 8) | 1;
/// CPU-local arch TLS, accessible to ring 0 and ring 1, never ring 3.
/// Must match KERNEL_TLS_SEL in entry.asm.
pub(crate) const KERNEL_TLS_SEL: u16 = (GDT_KERNEL_TLS as u16 * 8) | 1;
/// LDT selector (GDT index 12 * 8 = 0x60).
pub(crate) const LDT_SEL: u16 = 0x60;

/// Unified Task State Segment with interrupt redirection bitmap and IOPB.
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
    pub int_redir: [u8; 32],   // offset 104: software interrupt redirection bitmap
    pub iopb: [u8; IOPB_SIZE], // offset 136: I/O Permission Bitmap
}

impl Tss {
    pub(crate) const fn new() -> Self {
        Self {
            _reserved0: 0,
            sp0: 0,
            sp1: 0,
            sp2: 0,
            _reserved1: 0,
            ist: [0; 7],
            _reserved2: 0,
            _reserved3: 0,
            iopb_offset: 136,
            int_redir: [0; 32],
            iopb: [0xFF; IOPB_SIZE],
        }
    }
}
