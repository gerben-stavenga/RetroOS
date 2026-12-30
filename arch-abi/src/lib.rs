//! Shared architecture contract for native x86 and hosted backends.
//!
//! `Core` owns execution and lifecycle and combines supporting traits. Register
//! frames, events, mappings and other boundary values remain ordinary data.
//! Backend-specific page-table and FPU representations are associated types.

#![no_std]
#![forbid(unsafe_code)]

pub mod mapping;
pub mod page_supply;
pub use mapping::{MappingError, UserPage};
pub use trap_config::UserTrap;


/// Number of scalar x86 I/O ports covered by the guest TSS bitmap. Ports at
/// and above this limit remain denied permanently.
const IO_POLICY_PORTS: usize = 0x3E0;
const IO_POLICY_BYTES_INNER: usize = IO_POLICY_PORTS / 8;

/// Complete thread-derived scalar-port policy. x86 IOPB semantics are used
/// directly: a set bit denies/traps the port, a clear bit permits it.
#[derive(Clone, PartialEq, Eq)]
pub struct IoPolicy {
    denied: [u8; IO_POLICY_BYTES_INNER],
}

impl IoPolicy {
    pub const fn deny_all() -> Self {
        Self { denied: [0xFF; IO_POLICY_BYTES_INNER] }
    }

    pub fn allow(&mut self, port: u16, count: usize) {
        let end = usize::from(port).saturating_add(count).min(IO_POLICY_PORTS);
        for p in usize::from(port)..end {
            self.denied[p / 8] &= !(1 << (p % 8));
        }
    }

    pub(crate) fn denied_bytes(&self) -> &[u8; IO_POLICY_BYTES_INNER] { &self.denied }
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

// =============================================================================
// Page geometry
// =============================================================================

/// Page size in bytes.
pub const PAGE_SIZE: usize = 4096;

/// Kernel virtual window reserved for physical framebuffer mappings.
pub const FB_WINDOW_BASE: usize = 0xFC00_0000;
pub const FB_WINDOW_END: usize = 0xFFE0_0000;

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

/// Opaque per-thread FPU/SSE save area.
///
/// The kernel never inspects its contents; `FxState::default()` represents a
/// fresh FPU state that the backend seeds from its clean hardware template on
/// first execution.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct FxState {
    bytes: [u8; 512],
    initialized: bool,
}

impl Default for FxState {
    fn default() -> Self {
        Self::new()
    }
}

impl FxState {
    pub const fn new() -> Self {
        Self { bytes: [0; 512], initialized: false }
    }

    pub fn fcw(&self) -> u16 {
        if self.initialized { u16::from_le_bytes([self.bytes[0], self.bytes[1]]) } else { 0x037f }
    }

    pub fn fsw(&self) -> u16 {
        if self.initialized { u16::from_le_bytes([self.bytes[2], self.bytes[3]]) } else { 0 }
    }

    pub fn mxcsr(&self) -> u32 {
        if self.initialized {
            u32::from_le_bytes([self.bytes[24], self.bytes[25], self.bytes[26], self.bytes[27]])
        } else {
            0x1f80
        }
    }
}

/// CPU-pushed interrupt frame for 64-bit mode.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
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
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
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
    /// The register image as the bytes arch dumps for a ring-3 handler.
    pub fn as_bytes(&self) -> &[u8] {
        bytemuck::bytes_of(self)
    }
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        bytemuck::bytes_of_mut(self)
    }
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
    /// VM86 uses CS as a segment number, which can equal USER_CS64.
    /// Producers of protected and long-mode frames must clear VM.
    /// Returns Mode32 for kernel regs (ring 1 CS) too.
    pub fn mode(&self) -> UserMode {
        if self.frame.rflags & u64::from(eflags::VM_FLAG) != 0 {
            UserMode::VM86
        } else if self.frame.cs == USER_CS64 as u64 {
            UserMode::Mode64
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
// Core architecture traits (`Core`, `X86`, `Memory`, `Vcpu`)
// =============================================================================

/// Execution and lifecycle of one core. A concrete core handle stays on its
/// owning CPU or host thread. Parked address spaces can move between cores.
pub trait Core: Sized + X86 + Memory + Diagnostics + 'static {
    /// Run the active space with `regs` until an interruption (IRQ, syscall,
    /// exception, or monitored instruction), and return that event with the
    /// post-run registers and page-supply status.
    ///
    /// When Ring-3 trap reflection is active, `trap` supplies the handler
    /// entry/stack-page config together with Ring 1's kernel-aliased `&mut Regs`
    /// slot so Ring 0 can write the reflected frame without touching user memory.
    fn execute(
        &mut self,
        regs: &mut Regs,
        fx: &mut FxState,
        trap: Option<UserTrap<'_>>,
        io: &IoPolicy,
        max_time: core::time::Duration,
    ) -> (KernelEvent, page_supply::SupplyStatus);

    /// Halt this core until an interruption or max_time elapses.
    fn idle(&mut self, max_time: core::time::Duration) -> KernelEvent;

    /// Interrupt one processor to end its current CPU loan.
    fn interrupt_processor(&mut self, _processor: u32) {}

    /// Monotonic time in nanoseconds.
    fn now(&self) -> u64;

    /// Calibrated monotonic TSC clock parameters `(tsc_epoch, tsc_ns_mult)`.
    fn tsc_clock(&self) -> Option<(u64, u64)> { None }

    /// Power off / leave the host.
    fn shutdown(&mut self) -> !;

    /// Disable interrupts and halt forever (panic / shutdown failure).
    fn halt_forever(&mut self) -> !;
}

/// System-critical motherboard I/O ports owned exclusively by the arch layer:
/// - 8259A PIC:     `0x20..=0x21`, `0xA0..=0xA1`
/// - 8254 PIT:      `0x40..=0x43`
/// - 8237A ISA DMA: `0x00..=0x0F`, `0x80..=0x8F`, `0xC0..=0xDF`
/// - PCI config:    `0xCF8..=0xCFF`
pub const fn is_arch_reserved_port(port: u16) -> bool {
    matches!(
        port,
        0x00..=0x0F | 0x20..=0x21 | 0x40..=0x43 | 0x80..=0x8F | 0xA0..=0xA1 | 0xC0..=0xDF | 0xCF8..=0xCFF
    )
}

/// x86 registers, port I/O, descriptor tables and ISA interrupt control.
pub trait X86 {
    fn inb(&mut self, port: u16) -> u8;
    fn inw(&mut self, port: u16) -> u16;
    fn inl(&mut self, port: u16) -> u32;
    fn outb(&mut self, port: u16, val: u8);
    fn outw(&mut self, port: u16, val: u16);
    fn outl(&mut self, port: u16, val: u32);

    /// Program a legacy 8237A ISA DMA channel (owned by `arch-metal`).
    fn isa_dma_program(&mut self, _chan: u8, _phys: u32, _len: u32, _mode: u8, _is16: bool) {}

    /// Mask (stop) a legacy 8237A ISA DMA channel.
    fn isa_dma_mask(&mut self, _chan: u8) {}

    /// Read the remaining transfer count of a legacy 8237A ISA DMA channel.
    fn isa_dma_count(&mut self, _chan: u8) -> u16 { 0 }

    /// Read a 32-bit dword from PCI configuration space (mechanism #1, `0xCF8`/`0xCFC`).
    fn pci_read32(&mut self, _bus: u8, _dev: u8, _func: u8, _off: u8) -> u32 { 0xFFFF_FFFF }

    /// Set/clear bits in the PCI Command register (`0x04`). Cannot set bit 2 (Bus Master).
    fn pci_update_command(&mut self, _bus: u8, _dev: u8, _func: u8, _set: u16, _clear: u16) {}

    /// Enable PCI Bus Mastering (Command register `0x04`, bit 2).
    fn pci_enable_bus_master(&mut self, _bus: u8, _dev: u8, _func: u8) {}

    /// Write a 32-bit dword to extended/capability PCI config space (`off >= 0x40`).
    fn pci_write_ext32(&mut self, _bus: u8, _dev: u8, _func: u8, _off: u8, _val: u32) {}

    /// Cycle a PCI function through D3hot → D0 via its PM capability, restoring BAR0/BAR1/Command.
    fn pci_power_cycle_d3(&mut self, _bus: u8, _dev: u8, _func: u8) -> bool { false }

    /// Load the LDT (write base+limit into the GDT slot and `LLDT`).
    fn load_ldt(&mut self, ldt: &[u64]);

    /// Set a per-thread TLS GDT entry. Returns the GDT index or -1 on error.
    fn set_tls_entry(&mut self, index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32;

    /// Whether this CPU/backend supports executing 64-bit user code.
    fn user_64_supported(&self) -> bool;
}

/// User address spaces, their mappings and supplied backing storage.
pub trait Memory {
    /// An opaque owned, move-only address space.
    type AddressSpace: Default + Send;

    fn edit_mappings(
        &mut self,
        start: UserPage,
        count: usize,
        edit: mapping::Edit,
        tables: &mut [Option<page_supply::OwnedPage>; 3],
    ) -> Result<(), MappingError>;

    fn map_pages(
        &mut self,
        start: UserPage,
        mappings: &[mapping::PageMapping<'_>],
        tables: &mut [Option<page_supply::OwnedPage>; 3],
    ) -> Result<(), MappingError>;

    fn activate(&mut self, incoming: Self::AddressSpace) -> Self::AddressSpace;

    fn user_fork(
        &mut self,
        child: &mut Self::AddressSpace,
        tables: &mut [Option<page_supply::OwnedPage>; 3],
    );

    fn destroy_space(&mut self, root: &mut Self::AddressSpace);

    fn free_user_pages(&mut self);

    fn supply_pages(&mut self, pages: page_supply::PageInput) -> (usize, page_supply::PageInput);
}

/// A thread's saved execution context: its registers plus its owned, inactive address space.
pub struct Vcpu<A: Core> {
    pub regs: Regs,
    pub space: A::AddressSpace,
}

impl<A: Core> core::ops::Deref for Vcpu<A> {
    type Target = Regs;
    fn deref(&self) -> &Regs { &self.regs }
}
impl<A: Core> core::ops::DerefMut for Vcpu<A> {
    fn deref_mut(&mut self) -> &mut Regs { &mut self.regs }
}

impl<A: Core> Vcpu<A> {
    pub const fn new(regs: Regs, space: A::AddressSpace) -> Self { Vcpu { regs, space } }
    pub fn empty() -> Self { Vcpu { regs: Regs::empty(), space: A::AddressSpace::default() } }
}

// =============================================================================
// Canonical kernel-visible event
// =============================================================================

/// Canonical arch-to-kernel exit event returned by `Core::execute`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KernelEvent {
    Irq,
    Syscall,
    Exception(u8),
}

impl KernelEvent {
    const IRQ:       u32 = 1;
    const SYSCALL:   u32 = 2;
    const EXCEPTION: u32 = 3;

    #[inline]
    pub fn encode(self) -> (u32, u64) {
        match self {
            KernelEvent::Irq          => (Self::IRQ, 0),
            KernelEvent::Syscall      => (Self::SYSCALL, 0),
            KernelEvent::Exception(v) => (Self::EXCEPTION | ((v as u32) << 8), 0),
        }
    }

    fn try_decode(event: u32, _extra: u64) -> Option<Self> {
        match event & 0xFF {
            Self::IRQ       => Some(KernelEvent::Irq),
            Self::SYSCALL   => Some(KernelEvent::Syscall),
            Self::EXCEPTION => Some(KernelEvent::Exception(((event >> 8) & 0xFF) as u8)),
            _ => None,
        }
    }

    pub fn decode(event: u32, extra: u64) -> Self {
        Self::try_decode(event, extra).expect("KernelEvent::decode: unknown tag")
    }
}

// =============================================================================
// Ring-3 trap reflection configuration
// =============================================================================

pub mod trap_config {
    use crate::{PAGE_SIZE, Regs};

    /// Optional flat 32-bit Ring-3 trap reflection target and kernel-aliased
    /// `Regs` destination for a single `Core::execute` call.
    #[derive(Debug)]
    pub struct UserTrap<'a> {
        pub entry: u32,
        pub stack_page: u32,
        pub regs: &'a mut Regs,
    }

    impl UserTrap<'_> {
        pub fn assert_well_formed(&mut self) {
            assert!(
                u64::from(self.stack_page) % PAGE_SIZE as u64 == 0,
                "handler stack page {:#x} not page-aligned",
                self.stack_page,
            );
        }
    }

    /// Bytes reserved at the top of a handler's `stack_page` for the [`Regs`] dump.
    pub const REGS_FRAME_STACK_SIZE: u64 = (216 + 15) & !15;

    const _: () = assert!(core::mem::size_of::<Regs>() == 216);

    #[inline]
    pub const fn in_stack_page(rsp: u64, stack_page: u64) -> bool {
        rsp >= stack_page && rsp <= stack_page.saturating_add(PAGE_SIZE as u64)
    }
}

// =============================================================================
// Execution profiling and diagnostics
// =============================================================================

#[derive(Clone, Copy, Default)]
pub struct ExecutionProfile {
    pub calls: u64,
    pub ring1: u64,
    pub policy_lookup: u64,
    pub policy_install: u64,
    pub bridge_in: u64,
    pub ring0_enter_frame_in: u64,
    pub ring0_enter_dispatch: u64,
    pub ring0_enter_frame_out: u64,
    pub guest: u64,
    pub ring0_exit_frame_in: u64,
    pub ring0_exit_dispatch: u64,
    pub ring0_exit_frame_out: u64,
    pub bridge_out: u64,
    pub decode: u64,
    pub user_fault_calls: u64,
    pub user_fault_cycles: u64,
    pub kernel_fault_calls: u64,
    pub kernel_fault_cycles: u64,
}

impl ExecutionProfile {
    pub fn total_cycles(&self) -> u64 {
        self.policy_lookup
            .wrapping_add(self.ring1)
            .wrapping_add(self.policy_install)
            .wrapping_add(self.bridge_in)
            .wrapping_add(self.ring0_enter_frame_in)
            .wrapping_add(self.ring0_enter_dispatch)
            .wrapping_add(self.ring0_enter_frame_out)
            .wrapping_add(self.guest)
            .wrapping_add(self.ring0_exit_frame_in)
            .wrapping_add(self.ring0_exit_dispatch)
            .wrapping_add(self.ring0_exit_frame_out)
            .wrapping_add(self.bridge_out)
            .wrapping_add(self.decode)
    }
}

#[derive(Clone, Copy)]
pub enum ExecutionProfileStage {
    Ring1,
    PolicyLookup,
    PolicyInstall,
    BridgeIn,
    Ring0EnterFrameIn,
    Ring0EnterDispatch,
    Ring0EnterFrameOut,
    Guest,
    Ring0ExitFrameIn,
    Ring0ExitDispatch,
    Ring0ExitFrameOut,
    BridgeOut,
    Decode,
}

pub trait Diagnostics {
    fn execution_profile_set(&mut self, _enabled: bool) {}
    fn execution_profile_reset(&mut self) {}
    fn execution_profile_begin(&mut self) {}
    fn execution_profile_time(&mut self, _stage: ExecutionProfileStage) {}
    fn execution_profile(&self) -> ExecutionProfile { ExecutionProfile::default() }
}

/// Low-level opaque-token bridges consumed by `//arch-abi:ring0`.
#[doc(hidden)]
pub mod raw {
    use crate::page_supply::{OwnedPage, PageInput, SUPPLY_CAPACITY};

    pub const IO_POLICY_BYTES: usize = crate::IO_POLICY_BYTES_INNER;

    pub fn io_policy_bitmap(policy: &crate::IoPolicy) -> &[u8; IO_POLICY_BYTES] {
        policy.denied_bytes()
    }
    pub fn owned_page(number: u64) -> OwnedPage { OwnedPage::new(number) }
    pub fn owned_frame(page: &OwnedPage) -> u64 { page.number() }
    pub fn page_number(page: OwnedPage) -> u64 { page.into_number() }
    pub fn page_numbers(pages: &PageInput) -> &[u64] { pages.numbers() }
    pub fn page_input(pages: [u64; SUPPLY_CAPACITY], count: usize) -> PageInput {
        PageInput::from_raw_parts(pages, count)
    }
    pub fn fx_bytes(fx: &crate::FxState) -> &[u8; 512] { &fx.bytes }
    pub fn fx_bytes_mut(fx: &mut crate::FxState) -> &mut [u8; 512] { &mut fx.bytes }
    pub fn fx_is_initialized(fx: &crate::FxState) -> bool { fx.initialized }
    pub fn fx_set_initialized(fx: &mut crate::FxState) { fx.initialized = true; }
}




