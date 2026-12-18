use crate::x86_defs::FxState;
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
    pub const fn empty() -> Self {
        Self { features: 0, physical_bits: 0, family: 0, vendor: [0; 12], tsc_ratio: None, frequency: None }
    }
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

#[inline]
fn feature_bit(cond: bool, shift: u32) -> u32 {
    if cond { 1u32 << shift } else { 0 }
}

fn cpuid_if(
    cond: bool,
    leaf: u32,
    raw_cpuid: &impl Fn(u32, u32) -> (u32, u32, u32, u32),
) -> (u32, u32, u32, u32) {
    if cond { raw_cpuid(leaf, 0) } else { (0, 0, 0, 0) }
}

fn probe_tsc_ratio(
    max: u32,
    raw_cpuid: &impl Fn(u32, u32) -> (u32, u32, u32, u32),
) -> Option<TscRatio> {
    if max >= 0x15 {
        let (denominator, numerator, crystal_hz, _) = raw_cpuid(0x15, 0);
        Some(TscRatio { denominator, numerator, crystal_hz })
    } else {
        None
    }
}

fn probe_frequency(
    max: u32,
    raw_cpuid: &impl Fn(u32, u32) -> (u32, u32, u32, u32),
) -> Option<CpuFrequency> {
    if max >= 0x16 {
        let (base, max, bus, _) = raw_cpuid(0x16, 0);
        Some(CpuFrequency { base_mhz: base & 0xffff, max_mhz: max & 0xffff, bus_mhz: bus & 0xffff })
    } else {
        None
    }
}

pub fn detect(raw_cpuid: impl Fn(u32, u32) -> (u32, u32, u32, u32)) -> (CpuCapabilities, Option<u32>) {
    let (max, vb, vc, vd) = raw_cpuid(0, 0);
    let basic = cpuid_if(max >= 1, 1, &raw_cpuid);
    let (signature, _, ecx, edx) = basic;
    let max_ext = raw_cpuid(0x8000_0000, 0).0;
    let extended = cpuid_if(max_ext >= 0x8000_0001, 0x8000_0001, &raw_cpuid).3;
    let physical_bits = if max_ext >= 0x8000_0008 { raw_cpuid(0x8000_0008, 0).0 & 255 } else { 36 };
    let invariant_tsc = cpuid_if(max_ext >= 0x8000_0007, 0x8000_0007, &raw_cpuid).3 & (1 << 8) != 0;
    let hypervisor = ecx & (1 << 31) != 0;
    let qemu_tcg = cpuid_if(hypervisor, 0x4000_0000, &raw_cpuid).1 == 0x5447_4354;
    let base_family = (signature >> 8) & 15;
    let family = if base_family == 15 { base_family + ((signature >> 20) & 255) } else { base_family };
    let features = feature_bit(family >= 5, 0)
        | feature_bit(edx & (1 << 6) != 0, 1)
        | feature_bit(extended & (1 << 29) != 0, 2)
        | feature_bit(extended & (1 << 20) != 0, 3)
        | feature_bit(edx & (1 << 16) != 0, 4)
        | feature_bit(edx & (1 << 1) != 0, 5)
        | feature_bit(edx & (1 << 25) != 0, 6)
        | feature_bit(edx & (1 << 26) != 0, 7)
        | feature_bit(edx & (1 << 4) != 0, 8)
        | feature_bit(edx & (1 << 9) != 0, 9)
        | feature_bit(ecx & (1 << 21) != 0, 10)
        | feature_bit(ecx & (1 << 24) != 0, 11)
        | feature_bit(invariant_tsc, 12)
        | feature_bit(hypervisor, 13)
        | feature_bit(qemu_tcg, 14);
    let b = vb.to_le_bytes();
    let d = vd.to_le_bytes();
    let c = vc.to_le_bytes();
    let vendor = [b[0], b[1], b[2], b[3], d[0], d[1], d[2], d[3], c[0], c[1], c[2], c[3]];
    let tsc_ratio = probe_tsc_ratio(max, &raw_cpuid);
    let frequency = probe_frequency(max, &raw_cpuid);
    let detected = CpuCapabilities {
        features,
        physical_bits: physical_bits.clamp(32, 52),
        family,
        vendor,
        tsc_ratio,
        frequency,
    };
    (detected, probe_apic_id(max, basic, raw_cpuid))
}

impl CpuCapabilities {
    pub fn supports(&self, required: &Self) -> bool {
        self.features & required.features == required.features && self.physical_bits >= required.physical_bits
    }
}

fn probe_apic_id(
    max: u32,
    basic: (u32, u32, u32, u32),
    raw_cpuid: impl Fn(u32, u32) -> (u32, u32, u32, u32),
) -> Option<u32> {
    let (_, legacy_id, _, features) = basic;
    if features & (1 << 9) == 0 {
        return None;
    }
    if max >= 0x1f {
        let (_, count, _, id) = raw_cpuid(0x1f, 0);
        // A maximum leaf alone does not establish topology-leaf support.
        if count & 0xffff != 0 {
            return Some(id);
        }
    }
    if max >= 0x0b {
        let (_, count, _, id) = raw_cpuid(0x0b, 0);
        if count & 0xffff != 0 {
            return Some(id);
        }
    }
    Some(legacy_id >> 24)
}

/// Compatibility-mode FXSAVE omits XMM8..15 even for a compatibility CS.
pub enum FxFormat {
    Wide,
    Sse,
    X87,
}
pub fn fx_format(cpu_paging: &crate::paging::CpuPaging, cr4: u32) -> FxFormat {
    if cpu_paging.mode == crate::x86_defs::CpuMode::Compat {
        FxFormat::Wide
    } else if cr4 & crate::x86_defs::cr4::OSFXSR != 0 {
        FxFormat::Sse
    } else {
        FxFormat::X87
    }
}

/// CR2: the faulting linear address. `wide` (compat mode) reads all 64 bits.
pub fn fault_address<C: crate::hardware::X86>(ctx: &C, wide: bool) -> u64 {
    if wide { ctx.read_cr2_wide() } else { u64::from(ctx.read_cr2()) }
}

/// CR4, or 0 on CPUs without it (late 486s can have CPUID but no CR4).
pub fn cr4<H: crate::hardware::Hardware>(hw: &H) -> u32 {
    if hw.machine().caps.cr4() { hw.read_cr4() } else { 0 }
}

/// VME is on: the CPU virtualizes IF for VM86 itself.
pub fn vme_enabled<H: crate::hardware::Hardware>(hw: &H) -> bool {
    cr4(hw) & crate::x86_defs::cr4::VME != 0
}

/// Save the live FPU state in the format the current mode and CR4 allow.
pub fn save_fx<H: crate::hardware::Hardware>(ctx: &mut crate::core_state::Core<H>, area: &mut FxState) {
    match fx_format(&ctx.state.paging, cr4(&ctx.hw)) {
        FxFormat::Wide => ctx.hw.fxsave_wide(area),
        FxFormat::Sse => ctx.hw.fxsave(area),
        FxFormat::X87 => ctx.hw.fsave(area),
    }
}

/// Load FPU state saved by [`save_fx`] under the same mode.
pub fn restore_fx<H: crate::hardware::Hardware>(ctx: &mut crate::core_state::Core<H>, area: &FxState) {
    match fx_format(&ctx.state.paging, cr4(&ctx.hw)) {
        FxFormat::Wide => ctx.hw.fxrstor_wide(area),
        FxFormat::Sse => ctx.hw.fxrstor(area),
        FxFormat::X87 => ctx.hw.frstor(area),
    }
}

/// Swap the live FPU state with `fx`.
pub fn switch_fx<H: crate::hardware::Hardware>(ctx: &mut crate::core_state::Core<H>, fx: &mut FxState) {
    let mut live = FxState::zeroed();
    save_fx(ctx, &mut live);
    restore_fx(ctx, fx);
    *fx = live;
}

/// Capture the just-initialized FPU state as the template for new threads.
pub fn capture_clean_fx<H: crate::hardware::Hardware>(ctx: &mut crate::core_state::Core<H>) {
    let mut clean = FxState::zeroed();
    save_fx(ctx, &mut clean);
    ctx.state.clean_fx = clean;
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
fn piix4_soft_off(inl: impl Fn(u16) -> u32, outl: impl Fn(u16, u32), outw: impl Fn(u16, u16)) {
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

/// Try the firmware-configured PIIX4 before the fixed virtual machine ports.
pub fn power_off(inl: impl Fn(u16) -> u32, outl: impl Fn(u16, u32), outw: impl Fn(u16, u16)) {
    piix4_soft_off(inl, outl, &outw);
    outw(0x604, 0x2000);
    outw(0xB004, 0x2000);
    outw(0x4004, 0x3400);
}
