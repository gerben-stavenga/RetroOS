//! PCI configuration-space access (mechanism #1: ports 0xCF8/0xCFC).
//!
//! Shared by the PCI device drivers (AC'97, NVMe). On a backend with no PCI
//! (the interpreter) every config read returns 0xFFFFFFFF, so probes find
//! nothing and callers fall back — the same "absent bus reads all-ones"
//! convention as ISA.

#![deny(unsafe_code)]

use alloc::vec::Vec;

/// Frozen during platform setup. Indexes are the source IDs returned in
/// `Irq::Msi`; missing entries mean that source cannot be routed.
static MSI_TARGETS: spin::Once<Vec<Option<(u64, u32)>>> = spin::Once::new();

/// Install the platform's MSI routes before PCI drivers initialize.
#[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
pub fn init_msi_targets(targets: impl IntoIterator<Item = Option<(u64, u32)>>) {
    MSI_TARGETS.call_once(|| targets.into_iter().collect());
}

/// The address/data pair a PCI device writes to signal `Irq::Msi(source)`.
/// Platforms without MSI routes, including hosted execution, return `None`.
pub fn msi_target(source: u8) -> Option<(u64, u32)> {
    MSI_TARGETS.get()?.get(usize::from(source)).copied().flatten()
}

/// Decoded PCI Base Address Register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bar {
    Mmio(u64),
    Io(u16),
}

/// Handle to one PCI function `(bus, dev, func)`.
///
/// All config-space writes go through typed operations that prevent accidental
/// corruption of the standard PCI header (`0x00..0x3F`). Enabling Bus Master
/// DMA is the single `unsafe` method because, without an IOMMU, the hardware
/// can write arbitrary physical RAM once bit 2 of Command (`0x04`) is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

impl Device {
    pub const fn new(bus: u8, dev: u8, func: u8) -> Self {
        Self { bus, dev, func }
    }

    pub const fn from_address((bus, dev, func): (u8, u8, u8)) -> Self {
        Self { bus, dev, func }
    }

    pub fn read32<A: crate::Core>(self, machine: &mut A, off: u8) -> u32 {
        machine.pci_read32(self.bus, self.dev, self.func, off)
    }

    /// Decode BAR `index` (`0..6`), combining high/low dwords for 64-bit MMIO BARs.
    pub fn bar<A: crate::Core>(self, machine: &mut A, index: u8) -> Option<Bar> {
        if index >= 6 {
            return None;
        }
        let off = 0x10 + index * 4;
        let low = self.read32(machine, off);
        if low & 1 != 0 {
            let port = (low & 0xFFFC) as u16;
            return (port != 0).then_some(Bar::Io(port));
        }
        let is_64 = (low >> 1) & 3 == 2;
        let hi = if is_64 && index < 5 {
            self.read32(machine, off + 4) as u64
        } else {
            0
        };
        let phys = (hi << 32) | u64::from(low & 0xFFFF_FFF0);
        (phys != 0).then_some(Bar::Mmio(phys))
    }

    /// Toggle I/O space decoding (PCI Command bit 0).
    pub fn set_io<A: crate::Core>(self, machine: &mut A, enabled: bool) {
        let (set, clear) = if enabled { (1, 0) } else { (0, 1) };
        machine.pci_update_command(self.bus, self.dev, self.func, set, clear);
    }

    /// Toggle memory-mapped I/O decoding (PCI Command bit 1).
    pub fn set_memory<A: crate::Core>(self, machine: &mut A, enabled: bool) {
        let (set, clear) = if enabled { (2, 0) } else { (0, 2) };
        machine.pci_update_command(self.bus, self.dev, self.func, set, clear);
    }

    /// Toggle legacy wired INTx interrupts (PCI Command bit 10 = Interrupt Disable).
    pub fn set_intx<A: crate::Core>(self, machine: &mut A, enabled: bool) {
        let (set, clear) = if enabled { (0, 1 << 10) } else { (1 << 10, 0) };
        machine.pci_update_command(self.bus, self.dev, self.func, set, clear);
    }

    /// Disable Bus Master DMA (PCI Command bit 2). Always safe.
    pub fn disable_bus_master<A: crate::Core>(self, machine: &mut A) {
        machine.pci_update_command(self.bus, self.dev, self.func, 0, 4);
    }

    /// Enable Bus Master DMA (PCI Command bit 2).
    ///
    /// # Safety
    /// Without an IOMMU, enabling bus mastering grants this PCI device write
    /// access to arbitrary physical memory. The caller must ensure all DMA
    /// descriptors/buffers programmed into this device belong to owned,
    /// resident `dma::Region` allocations.
    #[allow(unsafe_code)]
    pub unsafe fn enable_bus_master<A: crate::Core>(self, machine: &mut A) {
        machine.pci_enable_bus_master(self.bus, self.dev, self.func);
    }

    /// Write a 32-bit dword to extended/capability PCI config space (`off >= 0x40`).
    pub fn write_ext32<A: crate::Core>(self, machine: &mut A, off: u8, val: u32) {
        assert!(off >= 0x40, "PCI standard header {off:#x} cannot be written directly");
        machine.pci_write_ext32(self.bus, self.dev, self.func, off, val);
    }

    /// Cycle this function through D3hot → D0 via its PM capability, restoring BAR0/BAR1/Command.
    pub fn power_cycle_d3<A: crate::Core>(self, machine: &mut A) -> bool {
        machine.pci_power_cycle_d3(self.bus, self.dev, self.func)
    }

    /// Program this device's MSI capability with `(addr, data)` and enable it.
    pub fn enable_msi<A: crate::Core>(self, machine: &mut A, addr: u64, data: u32) -> bool {
        msi_enable(machine, self.bus, self.dev, self.func, addr, data)
    }
}

pub fn read32<A: crate::Core>(machine: &mut A, bus: u8, dev: u8, func: u8, off: u8) -> u32 {
    machine.pci_read32(bus, dev, func, off)
}

/// Stop a failed controller from issuing DMA. The injected port-I/O table
/// also permits this operation from polling paths without a Core borrow.
pub fn disable_bus_master(address: (u8, u8, u8)) {
    let (bus, dev, func) = address;
    super::portio::pci_update_command(bus, dev, func, 0, 4);
}

/// PCI capability IDs we care about.
const CAP_MSI: u8 = 0x05;

/// Program a device's MSI capability with `(addr, data)` (from
/// [`msi_target`]) and enable it, so the device signals interrupts
/// by memory write instead of a wired INTx line. Returns false if the device
/// has no capability list or no MSI capability (caller falls back to INTx /
/// polling). One vector only (Multiple-Message-Enable forced to 0).
///
/// Config layout of the MSI cap at offset `c`: `c+0x00` = [msg-control:16 |
/// next:8 | id:8]; `c+0x04` = message address low; then, if the control's
/// 64-bit-capable bit (7) is set, `c+0x08` = address high and `c+0x0C` = data,
/// else `c+0x08` = data. All accesses are dword-aligned (caps are 4-byte
/// aligned), so `read32`/`write_ext32` suffice.
pub fn msi_enable<A: crate::Core>(
    machine: &mut A, bus: u8, dev: u8, func: u8, addr: u64, data: u32,
) -> bool {
    let device = Device::new(bus, dev, func);
    // Status register (high 16 of dword 0x04), bit 4 = capabilities list present.
    if device.read32(machine, 0x04) >> 16 & (1 << 4) == 0 {
        return false;
    }
    let mut c = (device.read32(machine, 0x34) & 0xFC) as u8; // cap pointer
    for _ in 0..48 {
        if !(0x40..=0xfc).contains(&c) { return false; }
        let head = device.read32(machine, c);
        if (head & 0xFF) as u8 == CAP_MSI {
            let ctrl = (head >> 16) as u16;
            let addr64 = ctrl & (1 << 7) != 0;
            // The address/data fields must remain inside config space.
            if c > if addr64 { 0xf0 } else { 0xf4 } { return false; }
            device.write_ext32(machine, c + 0x04, (addr as u32) & !0x3);
            if addr64 {
                device.write_ext32(machine, c + 0x08, (addr >> 32) as u32);
                device.write_ext32(machine, c + 0x0C, data & 0xFFFF);
            } else {
                device.write_ext32(machine, c + 0x08, data & 0xFFFF);
            }
            // Rewrite message control: force MME=0 (bits 4-6 → one vector) and
            // set MSI-Enable (bit 0), preserving the id/next byte below it.
            let new_ctrl = (ctrl & !0x0070) | 0x0001;
            device.write_ext32(machine, c, (head & 0xFFFF) | ((new_ctrl as u32) << 16));
            return true;
        }
        c = ((head >> 8) & 0xFC) as u8; // next-capability pointer
    }
    false
}

/// Find the first device matching `(class, subclass)`, returning
/// `(bus, dev, func)`. Spec-conformant brute-force enumeration: all 256 buses,
/// all 32 devices, and functions 1-7 on multi-function devices.
///
/// Both matter on real hardware: a controller commonly sits behind a PCIe root
/// port on a high bus (the dev laptop's xHCI is at 65:00.3 — bus 0x65,
/// function 3), so a buses-0-3 / function-0-only scan misses it and the device
/// probes as absent. Empty slots read all-ones (0xFFFF vendor id).
fn scan_class<A: crate::Core>(machine: &mut A, class: u8, subclass: u8,
                             mut found: impl FnMut((u8, u8, u8)) -> bool) {
    for bus in 0..=255u8 {
        for dev in 0..32u8 {
            for func in 0..8u8 {
                if read32(machine, bus, dev, func, 0x00) & 0xFFFF == 0xFFFF {
                    if func == 0 {
                        break; // function 0 absent ⇒ no device in this slot
                    }
                    continue;
                }
                let classes = read32(machine, bus, dev, func, 0x08);
                if (classes >> 24) as u8 == class && (classes >> 16) as u8 == subclass
                    && !found((bus, dev, func)) {
                    return;
                }
                // Probe functions 1-7 only on a multi-function device (header
                // type bit 7, at config offset 0x0C bit 23).
                if func == 0 && read32(machine, bus, dev, 0, 0x0C) & 0x0080_0000 == 0 {
                    break;
                }
            }
        }
    }
}

pub fn find_class<A: crate::Core>(machine: &mut A, class: u8, subclass: u8) -> Option<(u8, u8, u8)> {
    let mut first = None;
    scan_class(machine, class, subclass, |address| { first = Some(address); false });
    first
}

/// Return every matching PCI function in bus/device/function order.
pub fn find_classes<A: crate::Core>(machine: &mut A, class: u8, subclass: u8) -> Vec<(u8, u8, u8)> {
    let mut matches = Vec::new();
    scan_class(machine, class, subclass, |address| { matches.push(address); true });
    matches
}
