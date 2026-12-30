//! Ring-1 bare-metal platform facade exposed by `arch-metal` to `kernel`.
//!
//! Every item in this module is part of the Ring-1 kernel-facing surface;
//! Ring-0 internals (`boot`, `irq`, `smp`, `acpi`, `arch_x86`) remain private
//! to `arch-metal`.

pub use arch_x86::KERNEL_PHYS;

pub use crate::boot::{BootHandoff, MultibootInfo, MULTIBOOT_INFO_FRAMEBUFFER};
pub use crate::boot_irq::timer_delivery_selftest;
pub use crate::irq::{MSI_SOURCE_COUNT, drain_pending_irqs, isa_enable_irq, isa_unmask_irq, msi_target, now};
pub use crate::smp::{MAX_CORES, current_core_id, stack_return_addresses};
pub use arch_x86::boot_mem::allocate_permanent;
pub use arch_x86::calls::{
    arch_map_kernel_physical as map_kernel_physical,
    arch_refresh_kernel_mappings as refresh_kernel_mappings,
    arch_unmap_kernel_image_pages as unmap_kernel_image_pages,
    copy_from_physical, copy_to_physical, physical as kernel_frame,
};
pub use arch_x86::glue_paging::{
    FB_WINDOW_BASE, FB_WINDOW_END, KERNEL_BASE, LOW_MEM_BASE, PAGE_SIZE,
};
#[inline]
pub fn wc_pat_enabled() -> bool {
    arch_x86::glue_paging::cpu().wc_pat_enabled()
}
/// Halt forever from either Ring-0 boot or Ring-1 runtime (used by `#[panic_handler]`).
pub fn halt_forever() -> ! {
    if arch_x86::x86::cpl() == 0 {
        arch_x86::x86::halt_forever()
    } else {
        arch_x86::calls::halt_forever()
    }
}
pub use arch_x86::x86::{cpu_capabilities, frame_pointer};
use arch_x86::x86::{X86, cpu};

// Unchecked arch-internal port access for arch-metal's own PIC/PIT/PS2 drivers.
#[inline]
pub(crate) fn raw_inb(port: u16) -> u8 { cpu().inb(port) }
#[inline]
pub(crate) fn raw_outb(port: u16, value: u8) { cpu().outb(port, value) }

// The kernel's port and counter access: blocks arch-owned PIC/PIT/ISA-DMA/PCI ports.
#[inline]
fn check_kernel_port(port: u16) {
    assert!(
        !arch_abi::is_arch_reserved_port(port),
        "kernel attempted port I/O on arch-reserved port {port:#x}"
    );
}
pub fn inb(port: u16) -> u8 { check_kernel_port(port); cpu().inb(port) }
pub fn inw(port: u16) -> u16 { check_kernel_port(port); cpu().inw(port) }
pub fn inl(port: u16) -> u32 { check_kernel_port(port); cpu().inl(port) }
pub fn outb(port: u16, value: u8) { check_kernel_port(port); cpu().outb(port, value) }
pub fn outw(port: u16, value: u16) { check_kernel_port(port); cpu().outw(port, value) }
pub fn outl(port: u16, value: u32) { check_kernel_port(port); cpu().outl(port, value) }
pub fn insw(port: u16, buffer: &mut [u16]) { check_kernel_port(port); cpu().insw(port, buffer) }
pub fn outsw(port: u16, buffer: &[u16]) { check_kernel_port(port); cpu().outsw(port, buffer) }
pub fn rdtsc() -> u64 { cpu().rdtsc() }
pub fn interrupts_enabled() -> bool { cpu().interrupts_enabled() }

/// Program a legacy 8237A ISA DMA channel (owned by `arch-metal`).
/// Validates channel bounds, 24-bit ISA address range, and 64/128 KiB boundary.
pub fn isa_dma_program(chan: u8, phys: u32, len: u32, mode: u8, is16: bool) {
    const PAGE: [u8; 8] = [0x87, 0x83, 0x81, 0x82, 0x8F, 0x8B, 0x89, 0x8A];
    assert!(chan < 8 && chan != 4, "invalid ISA DMA channel {chan}");
    assert!(len > 0, "zero-length ISA DMA transfer");
    let end = phys.checked_add(len - 1).expect("ISA DMA address overflow");
    assert!(end < 0x0100_0000, "ISA DMA target {phys:#x}+{len:#x} exceeds 16 MiB");
    let boundary = if is16 { 0x2_0000 } else { 0x1_0000 };
    assert_eq!(phys / boundary, end / boundary, "ISA DMA crosses {boundary:#x} boundary");
    let mut c = cpu();
    if is16 {
        assert!((5..8).contains(&chan), "16-bit ISA DMA requires channel 5..7");
        let m = (chan - 4) as u16;
        let addr = (phys >> 1) & 0xFFFF;
        let cnt = (len / 2) - 1;
        c.outb(0xD4, 0x04 | (chan - 4));
        c.outb(0xD8, 0);
        c.outb(0xD6, mode);
        c.outb(0xC0 + (m * 4), addr as u8);
        c.outb(0xC0 + (m * 4), (addr >> 8) as u8);
        c.outb(PAGE[chan as usize] as u16, (phys >> 16) as u8);
        c.outb(0xC0 + (m * 4 + 2), cnt as u8);
        c.outb(0xC0 + (m * 4 + 2), (cnt >> 8) as u8);
        c.outb(0xD4, chan - 4);
    } else {
        assert!(chan < 4, "8-bit ISA DMA requires channel 0..3");
        let cnt = len - 1;
        c.outb(0x0A, 0x04 | chan);
        c.outb(0x0C, 0);
        c.outb(0x0B, mode);
        c.outb((chan as u16) * 2, phys as u8);
        c.outb((chan as u16) * 2, (phys >> 8) as u8);
        c.outb(PAGE[chan as usize] as u16, (phys >> 16) as u8);
        c.outb((chan as u16) * 2 + 1, cnt as u8);
        c.outb((chan as u16) * 2 + 1, (cnt >> 8) as u8);
        c.outb(0x0A, chan);
    }
}

/// Mask (stop) a legacy 8237A ISA DMA channel.
pub fn isa_dma_mask(chan: u8) {
    let mut c = cpu();
    if (4..8).contains(&chan) { c.outb(0xD4, 0x04 | (chan - 4)); }
    else if chan < 4 { c.outb(0x0A, 0x04 | chan); }
}

/// Read the remaining transfer count of a legacy 8237A ISA DMA channel.
pub fn isa_dma_count(chan: u8) -> u16 {
    let (clr_ff, cnt) = if chan < 4 {
        (0x0Cu16, (chan as u16) * 2 + 1)
    } else {
        (0xD8u16, 0xC0 + ((chan - 4) as u16) * 4 + 2)
    };
    let mut c = cpu();
    c.outb(clr_ff, 0);
    let lo = c.inb(cnt) as u16;
    let hi = c.inb(cnt) as u16;
    (hi << 8) | lo
}

#[inline]
fn pci_cfg_addr(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
    0x8000_0000
        | ((bus as u32) << 16)
        | ((dev as u32) << 11)
        | ((func as u32) << 8)
        | ((off as u32) & 0xFC)
}

/// Read a 32-bit dword from PCI configuration space (mechanism #1, `0xCF8`/`0xCFC`).
pub fn pci_read32(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
    let mut c = cpu();
    c.outl(0xCF8, pci_cfg_addr(bus, dev, func, off));
    c.inl(0xCFC)
}

#[inline]
fn pci_raw_write32(bus: u8, dev: u8, func: u8, off: u8, val: u32) {
    let mut c = cpu();
    c.outl(0xCF8, pci_cfg_addr(bus, dev, func, off));
    c.outl(0xCFC, val);
}

/// Set/clear bits in the PCI Command register (`0x04`). Rejects setting bit 2 (Bus Master).
pub fn pci_update_command(bus: u8, dev: u8, func: u8, set: u16, clear: u16) {
    assert!(set & 4 == 0, "use pci_enable_bus_master to set PCI Bus Master bit");
    let cmd = (pci_read32(bus, dev, func, 0x04) & 0xFFFF) as u16;
    pci_raw_write32(bus, dev, func, 0x04, u32::from((cmd & !clear) | set));
}

/// Enable PCI Bus Mastering (Command register `0x04`, bit 2).
pub fn pci_enable_bus_master(bus: u8, dev: u8, func: u8) {
    let cmd = pci_read32(bus, dev, func, 0x04) & 0xFFFF;
    pci_raw_write32(bus, dev, func, 0x04, cmd | 4);
}

/// Write a 32-bit dword to extended/capability PCI config space (`off >= 0x40`).
pub fn pci_write_ext32(bus: u8, dev: u8, func: u8, off: u8, val: u32) {
    assert!(off >= 0x40, "PCI standard header {off:#x} cannot be written directly");
    pci_raw_write32(bus, dev, func, off, val);
}

/// Cycle a PCI function through D3hot → D0 via its PM capability, restoring BAR0/BAR1/Command.
pub fn pci_power_cycle_d3(bus: u8, dev: u8, func: u8) -> bool {
    if pci_read32(bus, dev, func, 0x04) & (1 << 20) == 0 {
        return false;
    }
    let mut ptr = (pci_read32(bus, dev, func, 0x34) & 0xFC) as u8;
    let mut pm = 0u8;
    for _ in 0..16 {
        if !(0x40..=0xF8).contains(&ptr) {
            break;
        }
        let hdr = pci_read32(bus, dev, func, ptr);
        if hdr & 0xFF == 0x01 {
            pm = ptr;
            break;
        }
        ptr = ((hdr >> 8) & 0xFC) as u8;
    }
    if pm == 0 {
        return false;
    }
    let cmd = pci_read32(bus, dev, func, 0x04);
    let bar0 = pci_read32(bus, dev, func, 0x10);
    let bar1 = pci_read32(bus, dev, func, 0x14);
    let pmcsr = pci_read32(bus, dev, func, pm + 4);
    pci_raw_write32(bus, dev, func, pm + 4, (pmcsr & !0x3) | 0x3);
    for _ in 0..20_000_000 { core::hint::spin_loop(); }
    pci_raw_write32(bus, dev, func, pm + 4, pmcsr & !0x3);
    for _ in 0..20_000_000 { core::hint::spin_loop(); }
    pci_raw_write32(bus, dev, func, 0x10, bar0);
    pci_raw_write32(bus, dev, func, 0x14, bar1);
    pci_raw_write32(bus, dev, func, 0x04, cmd);
    true
}
