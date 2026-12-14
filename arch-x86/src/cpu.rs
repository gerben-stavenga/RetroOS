//! CPU discovery, mode-dependent register access and power management.
#![forbid(unsafe_code)]
use crate::glue::paging::{CpuMode, CpuPaging};
use crate::x86::{self, FxState, cli, hlt, inl, outl, outw, raw_cpuid};

/// Architectural capabilities shared by all cores. Published once by the BSP.
#[derive(Clone, Copy)]
pub struct CpuCapabilities {
    features: u32,
    physical_bits: u32,
    pub family: u32,
    pub vendor: [u8; 12],
    pub tsc_ratio: Option<TscRatio>,
    pub frequency: Option<CpuFrequency>,
}

#[derive(Clone, Copy)]
pub struct TscRatio {
    pub denominator: u32,
    pub numerator: u32,
    pub crystal_hz: u32,
}

#[derive(Clone, Copy)]
pub struct CpuFrequency {
    pub base_mhz: u32,
    pub max_mhz: u32,
    pub bus_mhz: u32,
}

impl CpuCapabilities {
    pub fn cr4(&self) -> bool {
        self.features & 1 != 0
    }
    pub fn pae(&self) -> bool {
        self.features & (1 << 1) != 0
    }
    pub fn long_mode(&self) -> bool {
        self.features & (1 << 2) != 0
    }
    pub fn nx(&self) -> bool {
        self.features & (1 << 3) != 0
    }
    pub fn pat(&self) -> bool {
        self.features & (1 << 4) != 0
    }
    pub fn vme(&self) -> bool {
        self.features & (1 << 5) != 0
    }
    pub fn sse(&self) -> bool {
        self.features & (1 << 6) != 0
    }
    pub fn sse2(&self) -> bool {
        self.features & (1 << 7) != 0
    }
    pub fn tsc(&self) -> bool {
        self.features & (1 << 8) != 0
    }
    pub fn apic(&self) -> bool {
        self.features & (1 << 9) != 0
    }
    pub fn x2apic(&self) -> bool {
        self.features & (1 << 10) != 0
    }
    pub fn tsc_deadline(&self) -> bool {
        self.features & (1 << 11) != 0
    }
    pub fn invariant_tsc(&self) -> bool {
        self.features & (1 << 12) != 0
    }
    pub fn hypervisor(&self) -> bool {
        self.features & (1 << 13) != 0
    }
    pub fn qemu_tcg(&self) -> bool {
        self.features & (1 << 14) != 0
    }
    pub fn physical_address_bits(&self) -> u32 {
        self.physical_bits
    }
}

pub(crate) fn detect(bsp: bool) -> (CpuCapabilities, Option<u32>) {
    let (max, vb, vc, vd) = raw_cpuid(0, 0);
    let basic = if max >= 1 { raw_cpuid(1, 0) } else { (0, 0, 0, 0) };
    let (signature, _, ecx, edx) = basic;
    let max_ext = raw_cpuid(0x8000_0000, 0).0;
    let extended = if max_ext >= 0x8000_0001 { raw_cpuid(0x8000_0001, 0).3 } else { 0 };
    let physical_bits = if max_ext >= 0x8000_0008 { raw_cpuid(0x8000_0008, 0).0 & 255 } else { 36 };
    let invariant_tsc = max_ext >= 0x8000_0007 && raw_cpuid(0x8000_0007, 0).3 & (1 << 8) != 0;
    let hypervisor = ecx & (1 << 31) != 0;
    let qemu_tcg = hypervisor && raw_cpuid(0x4000_0000, 0).1 == 0x5447_4354;
    let family = (signature >> 8) & 15;
    let family = if family == 15 { family + ((signature >> 20) & 255) } else { family };
    let supported = [
        family >= 5,
        edx & (1 << 6) != 0,
        extended & (1 << 29) != 0,
        extended & (1 << 20) != 0,
        edx & (1 << 16) != 0,
        edx & (1 << 1) != 0,
        edx & (1 << 25) != 0,
        edx & (1 << 26) != 0,
        edx & (1 << 4) != 0,
        edx & (1 << 9) != 0,
        ecx & (1 << 21) != 0,
        ecx & (1 << 24) != 0,
        invariant_tsc,
        hypervisor,
        qemu_tcg,
    ];
    let features =
        supported.into_iter().enumerate().fold(0, |bits, (index, present)| bits | (u32::from(present) << index));
    let mut vendor = [0; 12];
    vendor[..4].copy_from_slice(&vb.to_le_bytes());
    vendor[4..8].copy_from_slice(&vd.to_le_bytes());
    vendor[8..].copy_from_slice(&vc.to_le_bytes());
    let tsc_ratio = (max >= 0x15).then(|| {
        let (denominator, numerator, crystal_hz, _) = raw_cpuid(0x15, 0);
        TscRatio { denominator, numerator, crystal_hz }
    });
    let frequency = (max >= 0x16).then(|| {
        let (base, max, bus, _) = raw_cpuid(0x16, 0);
        CpuFrequency { base_mhz: base & 0xffff, max_mhz: max & 0xffff, bus_mhz: bus & 0xffff }
    });
    let detected = CpuCapabilities {
        features,
        physical_bits: physical_bits.clamp(32, 52),
        family,
        vendor,
        tsc_ratio,
        frequency,
    };
    if !bsp {
        assert!(detected.supports(x86::cpu_capabilities()), "AP lacks BSP architectural capabilities");
    }
    (detected, probe_apic_id(max, basic))
}

impl CpuCapabilities {
    pub(crate) fn supports(&self, required: &Self) -> bool {
        self.features & required.features == required.features && self.physical_bits >= required.physical_bits
    }
}

fn probe_apic_id(max: u32, basic: (u32, u32, u32, u32)) -> Option<u32> {
    let (_, legacy_id, _, features) = basic;
    if features & (1 << 9) == 0 {
        return None;
    }
    for leaf in [0x1f, 0x0b] {
        if max >= leaf {
            let (_, count, _, id) = raw_cpuid(leaf, 0);
            // A maximum leaf alone does not establish topology-leaf support.
            if count & 0xffff != 0 {
                return Some(id);
            }
        }
    }
    Some(legacy_id >> 24)
}

// Compatibility-mode FXSAVE omits XMM8..15. Always use the 64-bit
// instruction path when long mode is active, including a compatibility CS.
impl FxState {
    #[inline]
    pub(crate) fn save_for(&mut self, cpu: &CpuPaging) {
        if cpu.mode == CpuMode::Compat {
            self.save_wide();
        } else if read_cr4() & x86::cr4::OSFXSR != 0 {
            self.fxsave();
        } else {
            self.fsave();
        }
    }

    #[inline]
    pub(crate) fn restore_for(&self, cpu: &CpuPaging) {
        if cpu.mode == CpuMode::Compat {
            self.restore_wide();
        } else if read_cr4() & x86::cr4::OSFXSR != 0 {
            self.fxrstor();
        } else {
            self.frstor();
        }
    }
}

#[inline]
pub fn read_cr4() -> u32 {
    // Late 486s can have CPUID without CR4.
    if x86::cpu_capabilities().cr4() { x86::read_cr4_native() } else { 0 }
}

pub(crate) fn read_cr2_full_for(cpu: &CpuPaging) -> u64 {
    fault_address(cpu.mode == CpuMode::Compat)
}

pub(crate) fn fault_address(wide: bool) -> u64 {
    if wide { x86::read_cr2_wide() } else { u64::from(x86::read_cr2()) }
}

/// ACPI soft-off through a PIIX4-class southbridge, whose PM I/O block sits
/// wherever firmware put it — so we ask the chip instead of guessing a port.
///
/// The three hardcoded ports below are each one *emulator's* fixed choice, and
/// a machine that isn't that emulator simply ignores them: 86Box's i430TX
/// boards pair with a PIIX4 whose AMI BIOS programs the PM base somewhere else
/// entirely, so RetroOS could never power one off — it halted with the window
/// still up, which is also why a test's output never reached the disk.
///
/// PIIX4 (Intel 82371AB) exposes power management as function 3 of its
/// multi-function bridge, device 7113. PMBA is config dword 0x40 (base in bits
/// 15:6), PMREGMISC bit 0 enables the I/O decode, and PM1_CNT lives at
/// base+4: SLP_EN (bit 13) with SLP_TYP 0 is soft-off.
fn piix4_soft_off() {
    const CFG_ADDR: u16 = 0xCF8;
    const CFG_DATA: u16 = 0xCFC;
    let cfg_read = |dev: u32, func: u32, off: u32| -> u32 {
        outl(CFG_ADDR, 0x8000_0000 | (dev << 11) | (func << 8) | (off & 0xFC));
        inl(CFG_DATA)
    };
    let cfg_write = |dev: u32, func: u32, off: u32, val: u32| {
        outl(CFG_ADDR, 0x8000_0000 | (dev << 11) | (func << 8) | (off & 0xFC));
        outl(CFG_DATA, val);
    };
    for dev in 0..32u32 {
        // Bus 0 only: the southbridge is never behind a bridge.
        if cfg_read(dev, 3, 0x00) != 0x7113_8086 {
            continue;
        }
        let base = (cfg_read(dev, 3, 0x40) & 0xFFC0) as u16;
        if base == 0 {
            return; // firmware never assigned the block; nothing to poke
        }
        // Enable the PM I/O decode if firmware left it off — harmless when set.
        let misc = cfg_read(dev, 3, 0x80);
        if misc & 1 == 0 {
            cfg_write(dev, 3, 0x80, misc | 1);
        }
        outw(base + 0x04, 0x2000); // PM1_CNT: SLP_TYP=0 (soft off) + SLP_EN
        return;
    }
}

/// Disable interrupts and halt forever at Ring 0.
pub fn halt_forever() -> ! {
    cli();
    loop {
        hlt();
    }
}

/// Shut the machine down. Writes the QEMU/Bochs ACPI shutdown ports —
/// QEMU exits cleanly. On real hardware this is a no-op fallback to a
/// halt loop; the user can power off manually.
pub fn shutdown() -> ! {
    cli();
    piix4_soft_off(); // 86Box (i430TX/PIIX4) and any real PIIX4 board
    outw(0x604, 0x2000); // QEMU PIIX (i440FX) ACPI shutdown
    outw(0xB004, 0x2000); // QEMU pre-1.7 / Bochs
    outw(0x4004, 0x3400); // VirtualBox
    // Fallback halt via Ring-1 arch call: shutdown() is called from the ring-1
    // kernel, where a direct `hlt` would #GP (CPL-0-only instruction).
    crate::calls::halt_forever()
}
