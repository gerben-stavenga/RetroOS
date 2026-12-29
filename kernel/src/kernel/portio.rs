//! Injected raw port I/O and deadline clock for kernel-side drivers (ATA, CMOS,
//! PCI config) that run DEEP below any `machine: &mut A` parameter — the VFS
//! read path reaches the disk from call sites that never see the arch handle.
//!
//! The canonical port surface is `Core::inb/outb/...`; these hooks are the
//! same backend functions, installed once by the ENTRY crate before
//! `startup` (composition-root dependency injection, no `cfg`). Reads
//! before installation return the ISA "no device" pattern; writes drop.

#![forbid(unsafe_code)]

/// The installed hook table.
#[derive(Clone, Copy)]
pub struct PortIo {
    /// Monotonic nanoseconds, advancing even while a driver polls in the kernel.
    pub now_ns: fn() -> u64,
    /// Optional hardware cycle counter for diagnostic measurements.
    pub cycles: fn() -> u64,
    pub inb: fn(u16) -> u8,
    pub inw: fn(u16) -> u16,
    pub inl: fn(u16) -> u32,
    /// Bulk word read — one `rep insw` on metal. A discrete `inw` per word is
    /// a VM exit per word on a virtualized host; the ATA data register is read
    /// 256 times per sector, so the block driver needs the batched form.
    pub insw: fn(u16, &mut [u16]),
    pub outb: fn(u16, u8),
    pub outw: fn(u16, u16),
    pub outl: fn(u16, u32),
    /// Bulk word write — one `rep outsw` on metal. The write-direction twin of
    /// `insw`: the block driver writes the ATA data register 256 times per
    /// sector, so a WRITE needs the batched form for the same reason a READ does.
    pub outsw: fn(u16, &[u16]),
    /// Arch-owned 8237A ISA DMA operations (ports `0x00..=0x0F`, `0x80..=0x8F`, `0xC0..=0xDF`).
    pub isa_dma_program: fn(u8, u32, u32, u8, bool),
    pub isa_dma_mask: fn(u8),
    pub isa_dma_count: fn(u8) -> u16,
    /// Arch-owned PCI configuration space (mechanism #1, ports `0xCF8..=0xCFF`).
    pub pci_read32: fn(u8, u8, u8, u8) -> u32,
    pub pci_update_command: fn(u8, u8, u8, u16, u16),
    pub pci_enable_bus_master: fn(u8, u8, u8),
}

const NONE: PortIo = PortIo {
    now_ns: || 0,
    cycles: || 0,
    inb: |_| 0xFF,
    inw: |_| 0xFFFF,
    inl: |_| 0xFFFF_FFFF,
    insw: |_, buf| buf.fill(0xFFFF),
    outb: |_, _| {},
    outw: |_, _| {},
    outl: |_, _| {},
    outsw: |_, _| {},
    isa_dma_program: |_, _, _, _, _| {},
    isa_dma_mask: |_| {},
    isa_dma_count: |_| 0,
    pci_read32: |_, _, _, _| 0xFFFF_FFFF,
    pci_update_command: |_, _, _, _, _| {},
    pci_enable_bus_master: |_, _, _| {},
};

static HOOKS: spin::Once<PortIo> = spin::Once::new();

/// Install the backend's port accessors before starting device discovery.
pub fn install_portio(hooks: PortIo) {
    HOOKS.call_once(|| hooks);
}

#[inline]
fn hooks() -> PortIo {
    *HOOKS.get().unwrap_or(&NONE)
}

#[inline]
pub fn inb(port: u16) -> u8 {
    assert!(!arch_abi::is_arch_reserved_port(port), "kernel portio blocked arch-reserved port {port:#x}");
    (hooks().inb)(port)
}
#[inline]
pub fn inw(port: u16) -> u16 {
    assert!(!arch_abi::is_arch_reserved_port(port), "kernel portio blocked arch-reserved port {port:#x}");
    (hooks().inw)(port)
}
#[allow(dead_code)]
#[inline]
pub fn inl(port: u16) -> u32 {
    assert!(!arch_abi::is_arch_reserved_port(port), "kernel portio blocked arch-reserved port {port:#x}");
    (hooks().inl)(port)
}
#[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
#[inline]
pub fn insw(port: u16, buf: &mut [u16]) {
    assert!(!arch_abi::is_arch_reserved_port(port), "kernel portio blocked arch-reserved port {port:#x}");
    (hooks().insw)(port, buf)
}
#[inline]
pub fn outb(port: u16, val: u8) {
    assert!(!arch_abi::is_arch_reserved_port(port), "kernel portio blocked arch-reserved port {port:#x}");
    (hooks().outb)(port, val)
}
#[inline]
pub fn outw(port: u16, val: u16) {
    assert!(!arch_abi::is_arch_reserved_port(port), "kernel portio blocked arch-reserved port {port:#x}");
    (hooks().outw)(port, val)
}
#[inline]
pub fn outl(port: u16, val: u32) {
    assert!(!arch_abi::is_arch_reserved_port(port), "kernel portio blocked arch-reserved port {port:#x}");
    (hooks().outl)(port, val)
}
#[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
#[inline]
pub fn outsw(port: u16, buf: &[u16]) {
    assert!(!arch_abi::is_arch_reserved_port(port), "kernel portio blocked arch-reserved port {port:#x}");
    (hooks().outsw)(port, buf)
}

#[inline]
pub fn isa_dma_program(chan: u8, phys: u32, len: u32, mode: u8, is16: bool) {
    (hooks().isa_dma_program)(chan, phys, len, mode, is16)
}
#[inline]
pub fn isa_dma_mask(chan: u8) {
    (hooks().isa_dma_mask)(chan)
}
#[inline]
pub fn isa_dma_count(chan: u8) -> u16 {
    (hooks().isa_dma_count)(chan)
}

#[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
#[inline]
pub fn pci_read32(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
    (hooks().pci_read32)(bus, dev, func, off)
}
#[inline]
pub fn pci_update_command(bus: u8, dev: u8, func: u8, set: u16, clear: u16) {
    assert!(set & 4 == 0, "use pci_enable_bus_master to set PCI Bus Master bit");
    (hooks().pci_update_command)(bus, dev, func, set, clear)
}
#[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
#[inline]
pub fn pci_enable_bus_master(bus: u8, dev: u8, func: u8) {
    (hooks().pci_enable_bus_master)(bus, dev, func)
}

/// Elapsed-time clock for hardware command deadlines (not guest CPU time).
#[inline]
pub fn now_ns() -> u64 { (hooks().now_ns)() }

#[inline]
pub(crate) fn cycles() -> u64 { (hooks().cycles)() }

/// Sparse wall-clock diagnostics for operations which can block interaction.
/// No allocation or per-poll output; nested scopes report the innermost slow
/// operation first. Rate limiting also prevents live log flushes feeding back
/// into a stream of stall reports.
pub(crate) struct StallWatch {
    operation: &'static str,
    start: u64,
}
#[thread_local]
static LAST_STALL_REPORT: core::cell::Cell<Option<u64>> = const { core::cell::Cell::new(None) };
impl StallWatch {
    pub(crate) fn new(operation: &'static str) -> Self {
        Self { operation, start: now_ns() }
    }
}
impl Drop for StallWatch {
    fn drop(&mut self) {
        let now = now_ns();
        let elapsed = now.saturating_sub(self.start);
        if elapsed < 50_000_000 { return; }
        if LAST_STALL_REPORT.get().is_some_and(|last| now.saturating_sub(last) < 1_000_000_000) {
            return;
        }
        LAST_STALL_REPORT.set(Some(now));
        crate::compact_println!("[stall] {} took {} ms at {} ms",
            self.operation, elapsed / 1_000_000, now / 1_000_000);
    }
}
