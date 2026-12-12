//! Shared architecture contract for native x86 and hosted backends.
//!
//! `Core` owns execution and lifecycle and combines supporting traits. Register
//! frames, events, mappings and other boundary values remain ordinary data.
//! Backend-specific page-table and FPU representations are associated types.

#![no_std]

mod arch;
pub use arch::{Core, X86, Memory, Vcpu};
pub mod page_entry;
pub mod mapping;
pub mod landing;
pub mod profile;
pub mod backend;
pub use mapping::{MappingError, MappingFailure, UserPage};
pub use profile::{Diagnostics, ExecutionProfile, ExecutionProfileStage};
use backend::page_supply_core;


/// Number of scalar x86 I/O ports covered by the guest TSS bitmap. Ports at
/// and above this limit remain denied permanently.
pub const IO_POLICY_PORTS: usize = 0x3E0;
pub const IO_POLICY_BYTES: usize = IO_POLICY_PORTS / 8;

/// Complete thread-derived scalar-port policy. x86 IOPB semantics are used
/// directly: a set bit denies/traps the port, a clear bit permits it.
#[derive(Clone, PartialEq, Eq)]
pub struct IoPolicy {
    denied: [u8; IO_POLICY_BYTES],
}

impl IoPolicy {
    pub const fn deny_all() -> Self {
        Self { denied: [0xFF; IO_POLICY_BYTES] }
    }

    pub fn allow(&mut self, port: u16, count: usize) {
        let end = usize::from(port).saturating_add(count).min(IO_POLICY_PORTS);
        for p in usize::from(port)..end {
            self.denied[p / 8] &= !(1 << (p % 8));
        }
    }

    pub fn denied_bytes(&self) -> &[u8; IO_POLICY_BYTES] { &self.denied }
}

impl Default for IoPolicy {
    fn default() -> Self { Self::deny_all() }
}

/// Maximum number of RetroOS Multiboot modules accepted by the boot handoff.
pub const MAX_BOOT_MODULES: usize = 4;

// =============================================================================
// Guest-visible selector values (ABI-fixed across backends)
// =============================================================================
//
// These are the ring-3 GDT selector values the guest runs under. The metal
// backend installs a GDT with exactly these selectors; the interpreter presents
// the same values so `Regs::mode()` decodes identically on both. They live here
// (rather than in a backend) because they are part of the guest-visible ABI.

pub const USER_CS: u16 = 0x20 | 3; // Ring 3
pub const USER_DS: u16 = 0x28 | 3; // Ring 3
pub const USER_CS64: u16 = 0x30 | 3; // Ring 3

/// LDT slot and Ring-3 selector (`TI=1, RPL=3`) targeted by the global 32-bit
/// IDT's Ring-3 trap gates for software interrupts `0x14..0xDF` (`v * 8`).
pub const USER_INT_LDT_IDX: usize = 7;
pub const USER_INT_SEL: u16 = ((USER_INT_LDT_IDX as u16) << 3) | 4 | 3;
pub const USER_INT_VEC_START: u8 = 0x14;
pub const USER_INT_VEC_END: u8 = 0xDF;
/// Software interrupt vector used by `BIOS.ROM` to enter/exit VM86 mode.
pub const TOGGLE_VM86_VECTOR: u8 = 0xDF;

/// Architectural EFLAGS bits, also used in the low half of RFLAGS.
pub mod eflags {
    pub const CF_FLAG: u32 = 1 << 0;
    /// Reserved bit 1 reads as one.
    pub const FIXED_ONE: u32 = 1 << 1;
    pub const PF_FLAG: u32 = 1 << 2;
    pub const AF_FLAG: u32 = 1 << 4;
    pub const ZF_FLAG: u32 = 1 << 6;
    pub const SF_FLAG: u32 = 1 << 7;
    pub const TF_FLAG: u32 = 1 << 8;
    pub const IF_FLAG: u32 = 1 << 9;
    pub const DF_FLAG: u32 = 1 << 10;
    pub const OF_FLAG: u32 = 1 << 11;
    pub const IOPL_SHIFT: u32 = 12;
    pub const IOPL_MASK: u32 = 3 << IOPL_SHIFT;
    pub const NT_FLAG: u32 = 1 << 14;
    pub const RF_FLAG: u32 = 1 << 16;
    pub const VM_FLAG: u32 = 1 << 17;
    pub const AC_FLAG: u32 = 1 << 18;
    pub const VIF_FLAG: u32 = 1 << 19;
    pub const VIP_FLAG: u32 = 1 << 20;
    pub const ID_FLAG: u32 = 1 << 21;

    pub const STATUS_MASK: u32 = CF_FLAG | PF_FLAG | AF_FLAG | ZF_FLAG | SF_FLAG | OF_FLAG;
    pub const DEFINED_MASK: u32 = STATUS_MASK | FIXED_ONE | TF_FLAG | IF_FLAG | DF_FLAG
        | IOPL_MASK | NT_FLAG | RF_FLAG | VM_FLAG | AC_FLAG | VIF_FLAG | VIP_FLAG | ID_FLAG;
}

/// Legacy physical-window flag: map the range as an **emulated MMIO aperture** —
/// present=0 with the regular Cache-Disable (PCD) attribute the kernel already
/// uses for device memory (NVMe BARs, AC'97/SB DMA map present+PCD). The
/// present=0 + PCD pair is the *trapped* twin: a guest access faults to the
/// kernel (MMIO apertures) instead of
/// demand-committing RAM — present distinguishes passthrough device memory
/// from an emulated one. No invented software bit. The interp must NOT ignore
/// map flags — that silently diverges from metal the moment a flag carries
/// meaning.
pub const MAP_MMIO: u64 = 1 << 10;

/// Cacheability / presence mode for privileged kernel-window physical mappings.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum KernelMapMode {
    /// Normal cacheable borrowed RAM.
    Cacheable = 0,
    /// Uncached MMIO / DMA (hardware PCD).
    Uncached = 1,
    /// Write-combining linear framebuffer (hardware PAT leaf bit).
    WriteCombine = 2,
    /// Non-present slot (tears down a kernel-window mapping).
    Unmap = 3,
}

impl KernelMapMode {
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Cacheable),
            1 => Some(Self::Uncached),
            2 => Some(Self::WriteCombine),
            3 => Some(Self::Unmap),
            _ => None,
        }
    }
}

/// Legacy physical-window flag: disable caching for a present physical-device
/// mapping. This is the safe baseline for BARs and linear framebuffers.
pub const MAP_PHYS_CACHE_DISABLE: u64 = 1 << 4;

/// Legacy physical-window flag: the mapped physical frames are externally
/// owned and must not be returned to RetroOS's page allocator on unmap,
/// address-space teardown, or replacement.
pub const MAP_PHYS_FOREIGN: u64 = 1 << 11;

// =============================================================================
// Page geometry
// =============================================================================

/// Page size in bytes.
pub const PAGE_SIZE: usize = 4096;

/// Kernel virtual window reserved for physical framebuffer mappings.
pub const FB_WINDOW_BASE: usize = 0xFC00_0000;
pub const FB_WINDOW_END: usize = 0xFFE0_0000;

/// Ring-0-only per-core alias window (4 pages per core × 64 cores = 1 MiB),
/// below the LAPIC/HPET/IOAPIC pages at `0xFFF0_0000`. Outside `ring1_window`,
/// so Ring 1 can never remap it.
pub const PER_CORE_ALIAS_BASE: usize = FB_WINDOW_END;
pub const PER_CORE_ALIAS_PAGES_PER_CORE: usize = 4;
pub const PER_CORE_ALIAS_END: usize = 0xFFF0_0000;

/// Boot-lifetime device mappings, below the 64 KiB physical-copy aperture.
/// Drivers reserve disjoint spans here for MMIO and coherent DMA memory.
pub const DEVICE_WINDOW_END: usize = FB_WINDOW_BASE - 64 * 1024;
// Firmware-loading devices need room for a full staged image in addition to
// their register BAR, transport rings, and other active devices' mappings.
// This reserves virtual addresses; physical RAM is allocated only as needed.
pub const DEVICE_WINDOW_BASE: usize = DEVICE_WINDOW_END - 64 * 1024 * 1024;

/// USB host-controller windows (MMIO, DMA rings, scratchpads), above the
/// LAPIC/HPET/IOAPIC pages at `FB_WINDOW_END`. The ring-1 kernel may remap
/// only this, the device, framebuffer and low-memory windows.
pub const USB_WINDOW_BASE: usize = 0xFFF1_0000;
pub const USB_WINDOW_END: usize = 0xFFFF_0000;

/// Low memory (first 1MB) is mapped here for VGA/BIOS/VM86 on the metal
/// backend; the interpreter reuses the same constant value.
pub const LOW_MEM_BASE: usize = 0xC0A0_0000;

/// A raw 4 KiB, page-aligned blob. Pure data shared by both backends (page
/// tables on metal, scratch frames, etc.). The inner array is public so each
/// backend can build page-table storage out of it.
#[derive(Clone)]
#[repr(C, align(4096))]
pub struct RawPage(pub [u8; PAGE_SIZE]);

// =============================================================================
// Register / interrupt-frame layout
// =============================================================================

/// CPU-pushed interrupt frame for 64-bit mode.
#[repr(C)]
#[derive(Clone, Copy)]
#[cfg_attr(not(charon_extract), derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct Frame64 {
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl core::fmt::Debug for Frame64 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Frame64")
            .field("rip", &format_args!("{:#018x}", self.rip))
            .field("cs", &format_args!("{:#06x}", self.cs))
            .field("rflags", &format_args!("{:#018x}", self.rflags))
            .field("rsp", &format_args!("{:#018x}", self.rsp))
            .field("ss", &format_args!("{:#06x}", self.ss))
            .finish()
    }
}

/// User execution mode, derived from register state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UserMode { VM86, Mode32, Mode64 }

/// CPU register state saved by the interrupt handler.
/// Also used as the saved CPU state in Thread (identical layout).
#[repr(C)]
#[derive(Clone, Copy)]
#[cfg_attr(not(charon_extract), derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct Regs {
    // Segment registers (zero-extended)
    pub gs: u64,
    pub fs: u64,
    pub es: u64,
    pub ds: u64,
    // x86-64 extended registers (zero in 32-bit mode)
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    // General purpose registers
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    /// Faulting linear address (`CR2`) on `#PF` (or encoded trap metadata on
    /// reflected Ring-3 traps). Occupies the ignored `pusha`/`popa` ESP slot.
    pub cr2: u64,
    pub rbx: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
    // Interrupt info (software-pushed, zero-extended to 64-bit)
    pub int_num: u64,
    pub err_code: u64,
    // CPU-pushed interrupt frame normalized to Frame64 before the kernel sees it.
    pub frame: Frame64,
}

impl Regs {
    pub const fn empty() -> Self {
        Regs {
            gs: 0, fs: 0, es: 0, ds: 0,
            r15: 0, r14: 0, r13: 0, r12: 0, r11: 0, r10: 0, r9: 0, r8: 0,
            rdi: 0, rsi: 0, rbp: 0, cr2: 0, rbx: 0, rdx: 0, rcx: 0, rax: 0,
            int_num: 0, err_code: 0,
            frame: Frame64 { rip: 0, cs: 0, rflags: 0, rsp: 0, ss: 0 },
        }
    }

    pub fn ip32(&self) -> u32 {
        self.frame.rip as u32
    }

    pub fn set_ip32(&mut self, ip: u32) {
        self.frame.rip = ip as u64;
    }

    pub fn cs32(&self) -> u32 {
        self.frame.cs as u32
    }

    pub fn set_cs32(&mut self, cs: u32) {
        self.frame.cs = cs as u64;
    }

    pub fn flags32(&self) -> u32 {
        self.frame.rflags as u32
    }

    pub fn set_flags32(&mut self, flags: u32) {
        self.frame.rflags = flags as u64;
    }

    pub fn set_flag32(&mut self, mask: u32) {
        self.set_flags32(self.flags32() | mask);
    }

    pub fn clear_flag32(&mut self, mask: u32) {
        self.set_flags32(self.flags32() & !mask);
    }

    pub fn sp32(&self) -> u32 {
        self.frame.rsp as u32
    }

    pub fn set_sp32(&mut self, sp: u32) {
        self.frame.rsp = sp as u64;
    }

    pub fn ss32(&self) -> u32 {
        self.frame.ss as u32
    }

    pub fn set_ss32(&mut self, ss: u32) {
        self.frame.ss = ss as u64;
    }

    /// Get instruction pointer.
    pub fn ip(&self) -> u64 {
        self.frame.rip
    }

    /// Get code segment
    pub fn code_seg(&self) -> u16 {
        self.frame.cs as u16
    }

    /// Get flags
    pub fn flags(&self) -> u64 {
        self.frame.rflags
    }

    /// Derive execution mode from canonical register state.
    /// Checks CS first (64-bit wins over stale VM flag), then EFLAGS.VM.
    /// Returns Mode32 for kernel regs (ring 1 CS) too.
    pub fn mode(&self) -> UserMode {
        if self.frame.cs == USER_CS64 as u64 {
            UserMode::Mode64
        } else if self.frame.rflags & u64::from(eflags::VM_FLAG) != 0 {
            UserMode::VM86
        } else {
            UserMode::Mode32
        }
    }

    #[inline]
    pub fn is_vm86(&self) -> bool {
        self.mode() == UserMode::VM86
    }

    /// Get stack pointer
    pub fn sp(&self) -> u64 {
        self.frame.rsp
    }

    /// Get stack segment
    pub fn stack_seg(&self) -> u16 {
        self.frame.ss as u16
    }

    /// Initialize for a 32-bit user process (stored as Frame64; arch converts
    /// on exit if needed). Canonical entry state, so it lives with the contract.
    pub fn init_user_process(&mut self, entry: u32, stack: u32) {
        let ds = USER_DS as u64;
        // VIF (bit 19) is the canonical guest interrupt-enable; a fresh Linux
        // process runs with interrupts on. Metal forces real IF=1 regardless,
        // but the interp projects VIF->IF, so without this it would run IF=0.

        *self = Self::empty();
        self.gs = ds;
        self.fs = ds;
        self.es = ds;
        self.ds = ds;
        self.frame = Frame64 {
            rip: entry as u64,
            cs: USER_CS as u64,
            rflags: u64::from(eflags::IF_FLAG | eflags::VIF_FLAG),
            rsp: stack as u64,
            ss: USER_DS as u64,
        };
    }

    /// Initialize for a 64-bit user process.
    pub fn init_user_process_64(&mut self, entry: u64, stack: u64) {
        let ds = USER_DS as u64;
        // VIF (bit 19) is the canonical guest interrupt-enable; a fresh Linux
        // process runs with interrupts on. Metal forces real IF=1 regardless,
        // but the interp projects VIF->IF, so without this it would run IF=0.

        *self = Self::empty();
        self.gs = 0;   // FS/GS are MSR bases in 64-bit mode, 0 = no TLS yet
        self.fs = 0;
        self.es = ds;
        self.ds = ds;
        self.frame = Frame64 {
            rip: entry,
            cs: USER_CS64 as u64,
            rflags: u64::from(eflags::IF_FLAG | eflags::VIF_FLAG),
            rsp: stack,
            ss: USER_DS as u64,
        };
    }
}

impl core::fmt::Debug for Regs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        writeln!(f, "INT: {:#04x}  ERR: {:#010x}", self.int_num, self.err_code)?;
        writeln!(f, "IP:  {:#010x}  CS: {:#06x}  FL: {:#010x}", self.ip(), self.code_seg(), self.flags())?;
        writeln!(f, "SP:  {:#010x}  SS: {:#06x}", self.sp(), self.stack_seg())?;
        writeln!(f, "RAX: {:#018x}  RBX: {:#018x}", self.rax, self.rbx)?;
        writeln!(f, "RCX: {:#018x}  RDX: {:#018x}", self.rcx, self.rdx)?;
        writeln!(f, "RSI: {:#018x}  RDI: {:#018x}", self.rsi, self.rdi)?;
        writeln!(f, "RBP: {:#018x}  R8:  {:#018x}", self.rbp, self.r8)?;
        writeln!(f, "R9:  {:#018x}  R10: {:#018x}", self.r9, self.r10)?;
        writeln!(f, "R11: {:#018x}  R12: {:#018x}", self.r11, self.r12)?;
        writeln!(f, "R13: {:#018x}  R14: {:#018x}", self.r13, self.r14)?;
        writeln!(f, "R15: {:#018x}", self.r15)?;
        write!(f, "DS: {:#06x}  ES: {:#06x}  FS: {:#06x}  GS: {:#06x}",
               self.ds as u16, self.es as u16, self.fs as u16, self.gs as u16)
    }
}

// =============================================================================
// Canonical kernel-visible event
// =============================================================================

/// Canonical arch-to-kernel exit event returned by `Core::execute`.
///
/// All CPU exceptions reflect to Ring 3; only hardware interrupts (`Irq`) and
/// arch syscalls (`int3` / `SYSCALL`) ever return from Ring 0 to Ring 1.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KernelEvent {
    /// Hardware IRQ was ACK'd + queued inline by arch; scheduling point.
    Irq,
    /// User-executed arch syscall (`int3` in 32-bit/VM86/64-bit, or `SYSCALL` in 64-bit).
    Syscall,
}

impl KernelEvent {
    const IRQ:     u32 = 1;
    const SYSCALL: u32 = 2;

    /// Encode an event tag across the Ring-0/Ring-1 or VM boundary.
    #[inline]
    pub fn encode(self) -> (u32, u64) {
        match self {
            KernelEvent::Irq     => (Self::IRQ, 0),
            KernelEvent::Syscall => (Self::SYSCALL, 0),
        }
    }

    /// Decode the `(event, extra)` pair produced by `encode`.
    pub fn decode(event: u32, _extra: u64) -> Self {
        match event & 0xFF {
            Self::IRQ     => KernelEvent::Irq,
            Self::SYSCALL => KernelEvent::Syscall,
            _ => panic!("KernelEvent::decode: unknown tag {:#x}", event),
        }
    }
}

pub mod page_supply;




