//! x86 CPU control and I/O routines

use arch_abi::eflags;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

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
    pub fn cr4(&self) -> bool { self.features & 1 != 0 }
    pub fn pae(&self) -> bool { self.features & (1 << 1) != 0 }
    pub fn long_mode(&self) -> bool { self.features & (1 << 2) != 0 }
    pub fn nx(&self) -> bool { self.features & (1 << 3) != 0 }
    pub fn pat(&self) -> bool { self.features & (1 << 4) != 0 }
    pub fn vme(&self) -> bool { self.features & (1 << 5) != 0 }
    pub fn sse(&self) -> bool { self.features & (1 << 6) != 0 }
    pub fn sse2(&self) -> bool { self.features & (1 << 7) != 0 }
    pub fn tsc(&self) -> bool { self.features & (1 << 8) != 0 }
    pub fn apic(&self) -> bool { self.features & (1 << 9) != 0 }
    pub fn x2apic(&self) -> bool { self.features & (1 << 10) != 0 }
    pub fn tsc_deadline(&self) -> bool { self.features & (1 << 11) != 0 }
    pub fn invariant_tsc(&self) -> bool { self.features & (1 << 12) != 0 }
    pub fn hypervisor(&self) -> bool { self.features & (1 << 13) != 0 }
    pub fn qemu_tcg(&self) -> bool { self.features & (1 << 14) != 0 }
    pub fn physical_address_bits(&self) -> u32 { self.physical_bits }
}

static CAPABILITIES_READY: AtomicBool = AtomicBool::new(false);
static mut CPU_CAPABILITIES: Option<CpuCapabilities> = None;

// Processor identity is inherently local, unlike architectural capabilities.
#[thread_local]
static mut APIC_ID: Option<u32> = None;

pub fn cpu_capabilities() -> &'static CpuCapabilities {
    assert!(CAPABILITIES_READY.load(Ordering::Acquire), "CPU capabilities not initialized");
    // The BSP publishes once, before AP startup; no writes follow publication.
    let capabilities = &raw const CPU_CAPABILITIES;
    unsafe { (*capabilities).as_ref().unwrap() }
}

/// Probe only during core initialization. APs must support the BSP's choices.
/// # Safety
/// The BSP must call once, before starting APs. Each AP calls during its startup.
pub(crate) unsafe fn init_cpu_capabilities(bsp: bool) {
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
        family >= 5, edx & (1 << 6) != 0, extended & (1 << 29) != 0,
        extended & (1 << 20) != 0, edx & (1 << 16) != 0,
        edx & (1 << 1) != 0, edx & (1 << 25) != 0, edx & (1 << 26) != 0,
        edx & (1 << 4) != 0, edx & (1 << 9) != 0, ecx & (1 << 21) != 0,
        ecx & (1 << 24) != 0, invariant_tsc, hypervisor, qemu_tcg,
    ];
    let features = supported.into_iter().enumerate()
        .fold(0, |bits, (index, present)| bits | (u32::from(present) << index));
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
    let detected = CpuCapabilities { features, physical_bits: physical_bits.clamp(32, 52), family, vendor, tsc_ratio, frequency };
    unsafe { APIC_ID = probe_apic_id(max, basic); }
    if bsp {
        assert!(!CAPABILITIES_READY.load(Ordering::Relaxed), "CPU capabilities already initialized");
        unsafe { CPU_CAPABILITIES = Some(detected); }
        CAPABILITIES_READY.store(true, Ordering::Release);
    } else {
        let required = cpu_capabilities();
        assert!(detected.features & required.features == required.features
            && detected.physical_bits >= required.physical_bits,
            "AP lacks BSP architectural capabilities");
    }
}

/// FPU/SSE state save area.
/// 512 bytes, 16-byte aligned (required by FXSAVE; FSAVE only uses 108
/// bytes but fits fine).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct FxState(pub [u8; 512]);

impl Default for FxState {
    fn default() -> Self { Self::zeroed() }
}

/// Check if FXSAVE/FXRSTOR is available (CR4.OSFXSR set during boot).
#[inline]
fn has_fxsr() -> bool { read_cr4() & cr4::OSFXSR != 0 }

unsafe extern "C" {
    fn save_fx_long_mode(state: *mut FxState);
    fn restore_fx_long_mode(state: *const FxState);
}

impl FxState {
    pub const fn zeroed() -> Self { Self([0; 512]) }

    /// Save the live FPU/SSE state into this area.
    #[inline]
    pub fn save(&mut self) {
        unsafe {
            if crate::paging2::cpu_mode() == crate::paging2::CpuMode::Compat {
                // Compatibility-mode FXSAVE omits XMM8..15 even when the
                // outgoing application ran in 64-bit mode.
                save_fx_long_mode(self);
            } else if has_fxsr() {
                asm!("fxsave [{}]", in(reg) self as *mut _ as *mut u8, options(nostack));
            } else {
                asm!("fsave [{}]", in(reg) self as *mut _ as *mut u8, options(nostack));
            }
        }
    }

    /// Restore the FPU/SSE state from this area.
    #[inline]
    pub fn restore(&self) {
        unsafe {
            if crate::paging2::cpu_mode() == crate::paging2::CpuMode::Compat {
                restore_fx_long_mode(self);
            } else if has_fxsr() {
                asm!("fxrstor [{}]", in(reg) self as *const _ as *const u8, options(nostack));
            } else {
                asm!("frstor [{}]", in(reg) self as *const _ as *const u8, options(nostack));
            }
        }
    }
}

/// The live x87 ST(0) as its raw 80-bit extended encoding.
///
/// On metal the *guest's* FPU is still live inside a trap handler — the kernel
/// never touches x87 — so ST(0) is read straight off the stack. `fstpt` pops,
/// so it is immediately pushed back: this read is non-destructive.
pub fn fpu_st0() -> [u8; 10] {
    let mut buf = [0u8; 10];
    unsafe {
        asm!(
            "fstp tbyte ptr [{p}]",
            "fld tbyte ptr [{p}]",
            p = in(reg) buf.as_mut_ptr(),
            options(nostack),
        );
    }
    buf
}

/// Discard ST(0), the way a popping x87 store does.
pub fn fpu_pop() {
    unsafe { asm!("fstp st(0)", options(nostack)) };
}

/// Clean FPU template captured at boot after `fninit` — used to seed new
/// threads so they don't inherit stale FPU state from whoever ran before.
#[thread_local]
static mut CLEAN_FX: FxState = FxState::zeroed();

/// Capture the current (just-initialized) FPU state as the template for new
/// threads. Call once, immediately after `fninit`, during host bring-up.
pub fn capture_clean_fx_template() {
    let p = &raw mut CLEAN_FX;
    unsafe { (*p).save(); }
}

/// Return a copy of the clean FPU template for initializing a new thread's
/// save area.
pub fn clean_fx_template() -> FxState {
    unsafe { CLEAN_FX }
}

/// Read CR0 register
#[inline]
pub fn read_cr0() -> u32 {
    let value: u32;
    unsafe {
        asm!("mov {}, cr0", out(reg) value, options(nomem, nostack));
    }
    value
}

/// Write CR0 register
///
/// # Safety
///
/// The caller must ensure `value` is a valid CR0 configuration for the current
/// CPU mode; an invalid control-register write can fault or corrupt execution.
#[inline]
pub unsafe fn write_cr0(value: u32) {
    unsafe { asm!("mov cr0, {}", in(reg) value, options(nostack)); }
}

/// Read CR2 register (page fault linear address)
#[inline]
pub fn read_cr2() -> u32 {
    let value: u32;
    unsafe {
        asm!("mov {}, cr2", out(reg) value, options(nomem, nostack));
    }
    value
}

/// Full fault address, including while Rust runs in compatibility mode.
pub fn read_cr2_full() -> u64 {
    unsafe extern "C" { fn read_cr2_long_mode() -> u64; }
    if crate::paging2::cpu_mode() == crate::paging2::CpuMode::Compat {
        unsafe { read_cr2_long_mode() }
    } else { read_cr2() as u64 }
}

/// Read CR3 register (page directory base)
#[inline]
pub fn read_cr3() -> u32 {
    let value: u32;
    unsafe {
        asm!("mov {}, cr3", out(reg) value, options(nomem, nostack));
    }
    value
}

/// Write CR3 register (page directory base)
///
/// # Safety
///
/// The caller must ensure `value` points at a valid, properly built page
/// directory; loading a bad CR3 makes all subsequent memory accesses fault.
#[inline]
pub unsafe fn write_cr3(value: u32) {
    unsafe { asm!("mov cr3, {}", in(reg) value, options(nostack)); }
}

/// Flush TLB by reloading CR3
#[inline]
pub fn flush_tlb() {
    unsafe {
        write_cr3(read_cr3());
    }
}

/// Write back and invalidate all cache lines (`WBINVD`). Used when changing a
/// memory-type setting (e.g. reprogramming the PAT) so no stale cached line
/// survives the type change.
#[inline]
pub fn wbinvd() {
    unsafe {
        asm!("wbinvd", options(nostack));
    }
}

/// IA32_PAT MSR (Page Attribute Table).
pub const IA32_PAT_MSR: u32 = 0x277;

/// Invalidate TLB entry for specific address
#[inline]
pub fn invlpg(addr: usize) {
    unsafe {
        asm!("invlpg [{}]", in(reg) addr, options(nostack));
    }
}

/// Read CR4 register
#[inline]
pub fn read_cr4() -> u32 {
    // CR4 was introduced with the Pentium. Some late 486s have CPUID, so
    // CPUID availability alone does not establish that CR4 exists.
    if !cpu_capabilities().cr4() { return 0; }
    let value: u32;
    unsafe {
        asm!("mov {}, cr4", out(reg) value, options(nomem, nostack));
    }
    value
}

/// Write CR4 register
///
/// # Safety
///
/// The caller must ensure `value` is a valid CR4 configuration; toggling
/// feature bits the rest of the kernel does not expect can fault or corrupt
/// execution.
#[inline]
pub unsafe fn write_cr4(value: u32) {
    unsafe { asm!("mov cr4, {}", in(reg) value, options(nostack)); }
}

/// The caller's frame pointer, for diagnostics in frame-pointer builds.
#[inline(always)]
pub fn frame_pointer() -> u32 {
    let value: u32;
    unsafe { asm!("mov {}, ebp", out(reg) value, options(nomem, nostack, preserves_flags)); }
    value
}

/// Read the time-stamp counter (RDTSC). Wall-clock-ish in cycles, advances
/// at CPU base frequency. Useful for cheap user/kernel-time accounting.
#[inline(always)]
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Initialization only. Returns zeros on CPUs without CPUID.
fn raw_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    // A 386 and early 486 have no CPUID. The EFLAGS ID bit is writable only
    // when CPUID exists; probing it avoids a #UD before the IDT is installed.
    let id_changed: u32;
    unsafe {
        asm!(
            "pushfd",
            "pop ecx",
            "mov eax, ecx",
            "xor eax, {id_flag}",
            "push eax",
            "popfd",
            "pushfd",
            "pop eax",
            "push ecx",
            "popfd",
            "xor eax, ecx",
            "and eax, {id_flag}",
            id_flag = const eflags::ID_FLAG,
            lateout("eax") id_changed,
            lateout("ecx") _,
        );
    }
    if id_changed == 0 {
        return (0, 0, 0, 0);
    }
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    unsafe {
        asm!(
            "cpuid",
            inout("eax") leaf => eax,
            lateout("ebx") ebx,
            inout("ecx") subleaf => ecx,
            lateout("edx") edx,
            options(nomem, nostack),
        );
    }
    (eax, ebx, ecx, edx)
}

/// Hardware APIC ID captured during this core's initialization.
/// IDs may be sparse; this is neither a dense core index nor a BSP indicator.
pub fn current_apic_id() -> Option<u32> {
    unsafe { APIC_ID }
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

/// CR4 flags
#[allow(dead_code)]
pub mod cr4 {
    pub const VME: u32 = 1 << 0;   // Virtual 8086 Mode Extensions
    pub const PVI: u32 = 1 << 1;   // Protected-mode Virtual Interrupts
    pub const TSD: u32 = 1 << 2;   // Time Stamp Disable
    pub const DE: u32 = 1 << 3;    // Debugging Extensions
    pub const PSE: u32 = 1 << 4;   // Page Size Extension
    pub const PAE: u32 = 1 << 5;   // Physical Address Extension
    pub const MCE: u32 = 1 << 6;   // Machine Check Exception
    pub const PGE: u32 = 1 << 7;   // Page Global Enabled
    pub const PCE: u32 = 1 << 8;   // Performance-Monitoring Counter Enable
    pub const OSFXSR: u32 = 1 << 9;  // OS support for FXSAVE/FXRSTOR
    pub const OSXMMEXCPT: u32 = 1 << 10; // OS support for unmasked SIMD exceptions
}

/// Read byte from I/O port
#[inline]
pub fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack));
    }
    value
}

/// Read word (16-bit) from I/O port
#[inline]
pub fn inw(port: u16) -> u16 {
    let value: u16;
    unsafe {
        asm!("in ax, dx", out("ax") value, in("dx") port, options(nomem, nostack));
    }
    value
}

/// Read `buf.len()` words from an I/O port in one `rep insw`.
///
/// The bulk form is not a micro-optimization: on a virtualized host every
/// discrete `in` is a VM exit, so a 512-byte ATA sector cost 256 of them. A
/// `rep insw` is one instruction the hypervisor services as a single batched
/// transfer — the difference between an 80 ms 8 KB WAD read (which stalls the
/// audio pump and swallows the guest's timer ticks) and a sub-millisecond one.
#[inline]
pub fn insw(port: u16, buf: &mut [u16]) {
    unsafe {
        asm!(
            "rep insw",
            in("dx") port,
            inout("edi") buf.as_mut_ptr() => _,
            inout("ecx") buf.len() => _,
            options(nostack),
        );
    }
}

/// Write `buf.len()` words to an I/O port in one `rep outsw`.
///
/// The write-direction twin of [`insw`]: same VM-exit amortization argument —
/// the ATA data register is written 256 times per sector, so the block driver
/// needs the batched form to keep a WRITE cheap on a virtualized host.
#[inline]
pub fn outsw(port: u16, buf: &[u16]) {
    // `rep outsw` sources from DS:ESI, but LLVM reserves ESI on 32-bit x86 and
    // rejects it as an explicit operand (unlike EDI for `insw`). Load it inside
    // the asm from a scratch register and restore it, so ESI is never bound.
    unsafe {
        asm!(
            "mov {saved}, esi",
            "mov esi, {ptr}",
            "rep outsw",
            "mov esi, {saved}",
            ptr = in(reg) buf.as_ptr(),
            saved = out(reg) _,
            in("dx") port,
            inout("ecx") buf.len() => _,
            options(nostack, readonly),
        );
    }
}

/// Write to I/O port
#[inline]
pub fn outb(port: u16, value: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack));
    }
}

/// Write word (16-bit) to I/O port
#[inline]
pub fn outw(port: u16, value: u16) {
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack));
    }
}

/// Read dword (32-bit) from I/O port (PCI config, AC'97 32-bit registers)
#[inline]
pub fn inl(port: u16) -> u32 {
    let value: u32;
    unsafe {
        asm!("in eax, dx", out("eax") value, in("dx") port, options(nomem, nostack));
    }
    value
}

/// Write dword (32-bit) to I/O port
#[inline]
pub fn outl(port: u16, value: u32) {
    unsafe {
        asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack));
    }
}

#[inline]
pub(super) unsafe fn read_dr6() -> u32 {
    let value: u32;
    unsafe { asm!("mov {}, dr6", out(reg) value, options(nomem, nostack)); }
    value
}

#[inline]
pub(super) unsafe fn write_dr6(value: u32) {
    unsafe { asm!("mov dr6, {}", in(reg) value, options(nomem, nostack)); }
}

#[inline]
pub(super) unsafe fn write_dr0(value: u32) {
    unsafe { asm!("mov dr0, {}", in(reg) value, options(nomem, nostack)); }
}

/// Current privilege level, from CS's low two bits.
#[inline]
pub fn cpl() -> u16 {
    let cs: u16;
    unsafe { asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack)); }
    cs & 3
}

/// # Safety
/// `MOV DR` is CPL=0-only — a ring-1 caller #GPs.
#[inline]
pub(super) unsafe fn write_dr1(value: u32) {
    unsafe { asm!("mov dr1, {}", in(reg) value, options(nomem, nostack)); }
}

#[inline]
pub(super) unsafe fn write_dr7(value: u32) {
    unsafe { asm!("mov dr7, {}", in(reg) value, options(nomem, nostack)); }
}

/// Load Global Descriptor Table
///
/// # Safety
///
/// The caller must ensure `gdt_ptr` describes a valid GDT that stays alive and
/// is consistent with the segment selectors currently in use.
#[inline]
pub unsafe fn lgdt(gdt_ptr: &GdtPtr) {
    unsafe { asm!("lgdt [{}]", in(reg) gdt_ptr, options(nostack)); }
}

/// Load Interrupt Descriptor Table
///
/// # Safety
///
/// The caller must ensure `idt_ptr` describes a valid IDT that stays alive;
/// loading a malformed IDT makes the next interrupt fault.
#[inline]
pub unsafe fn lidt(idt_ptr: &IdtPtr) {
    unsafe { asm!("lidt [{}]", in(reg) idt_ptr, options(nostack)); }
}

/// Load Task Register
///
/// # Safety
///
/// The caller must ensure `selector` references a valid TSS descriptor in the
/// current GDT.
#[inline]
pub unsafe fn ltr(selector: u16) {
    unsafe { asm!("ltr {:x}", in(reg) selector, options(nostack)); }
}

/// Load Local Descriptor Table register
///
/// # Safety
///
/// The caller must ensure `selector` references a valid LDT descriptor in the
/// current GDT.
#[inline]
pub unsafe fn lldt(selector: u16) {
    unsafe { asm!("lldt {:x}", in(reg) selector, options(nostack)); }
}

/// Enable interrupts
#[inline]
#[cfg(not(feature = "kvm"))]
pub(super) fn sti() {
    unsafe {
        asm!("sti", options(nomem, nostack));
    }
}

/// Disable interrupts
#[inline]
pub(super) fn cli() {
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
}

#[inline]
pub fn interrupts_enabled() -> bool {
    let flags: u32;
    unsafe {
        asm!("pushfd", "pop {0:e}", out(reg) flags, options(nomem));
    }
    flags & eflags::IF_FLAG != 0
}

/// Halt CPU until next interrupt
#[inline]
pub fn hlt() {
    unsafe {
        asm!("hlt", options(nomem, nostack));
    }
}

/// Shut the machine down. Writes the QEMU/Bochs ACPI shutdown ports —
/// QEMU exits cleanly. On real hardware this is a no-op fallback to a
/// halt loop; the user can power off manually.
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

pub fn shutdown() -> ! {
    cli();
    piix4_soft_off();      // 86Box (i430TX/PIIX4) and any real PIIX4 board
    outw(0x604, 0x2000);   // QEMU PIIX (i440FX) ACPI shutdown
    outw(0xB004, 0x2000);  // QEMU pre-1.7 / Bochs
    outw(0x4004, 0x3400);  // VirtualBox
    // Fallback halt via halt_forever: shutdown() is called from the ring-1
    // kernel, where a direct `hlt` would #GP (CPL-0-only instruction).
    crate::halt_forever()
}

/// GDT pointer structure
#[repr(C, packed)]
pub struct GdtPtr {
    pub limit: u16,
    pub base: u32,
}

/// IDT pointer structure
#[repr(C, packed)]
pub struct IdtPtr {
    pub limit: u16,
    pub base: u32,
}

/// CR0 flags
#[allow(dead_code)]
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

/// EFER MSR (Extended Feature Enable Register)
pub const EFER_MSR: u32 = 0xC0000080;

/// EFER flags
pub mod efer {
    pub const SCE: u64 = 1 << 0;   // System Call Extensions
    pub const LME: u64 = 1 << 8;   // Long Mode Enable
    pub const LMA: u64 = 1 << 10;  // Long Mode Active (read-only)
    pub const NXE: u64 = 1 << 11;  // No-Execute Enable
}

/// Read Model Specific Register
#[inline]
pub fn rdmsr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack),
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// Write Model Specific Register
///
/// # Safety
///
/// The caller must ensure `msr` is a writable MSR and `value` is valid for it;
/// a bad write can `#GP` or change CPU behaviour globally.
#[inline]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") low,
            in("edx") high,
            options(nomem, nostack),
        );
    }
}

/// Reload all data segment registers
///
/// # Safety
///
/// The caller must ensure both selectors and KERNEL_TLS_SEL reference valid
/// descriptors in the active GDT. All bases must describe the same linked
/// address space before returning to Rust. The far return reloads CS.
#[inline]
pub unsafe fn reload_segments(data_selector: u16, code_selector: u16) {
    unsafe {
        asm!(
            "mov ds, {0:x}",
            "mov es, {0:x}",
            "mov fs, {0:x}",
            "mov gs, {tls:x}",
            "mov ss, {0:x}",
            // Far jump to reload CS
            "push {1:e}",
            "lea {2}, [2f]",
            "push {2}",
            "retf",
            "2:",
            in(reg) data_selector,
            in(reg) code_selector as u32,
            lateout(reg) _,
            tls = in(reg) crate::descriptors::KERNEL_TLS_SEL,
        );
    }
}

/// Linked address of the CPU's TLS thread pointer. Valid from the first Rust
/// instruction: entry.asm initializes GS and its self-pointer before calling us.
#[inline]
pub(crate) fn thread_pointer() -> u32 {
    let pointer: u32;
    unsafe { asm!("mov {0:e}, gs:[0]", out(reg) pointer, options(nostack, readonly, preserves_flags)); }
    pointer
}

/// Read the current code segment selector (`CS`).
#[inline]
pub(crate) fn read_cs() -> u16 {
    let cs: u16;
    unsafe { asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags)); }
    cs
}

/// True when executing at ring 0 (`CS & 3 == 0`).
#[inline]
pub(crate) fn in_ring0() -> bool {
    read_cs() & 3 == 0
}

/// Save EFLAGS and disable maskable interrupts (`pushfd; pop; cli`).
#[inline]
pub(crate) unsafe fn save_flags_and_cli() -> u32 {
    let flags: u32;
    unsafe { asm!("pushfd", "pop {flags:e}", "cli", flags = out(reg) flags); }
    flags
}

/// Restore EFLAGS (`push; popfd`).
#[inline]
pub(crate) unsafe fn restore_flags(flags: u32) {
    unsafe { asm!("push {flags:e}", "popfd", flags = in(reg) flags); }
}

/// Initialize the x87 FPU without checking for pending unmasked exceptions.
#[inline]
pub(crate) unsafe fn fninit() {
    unsafe { asm!("fninit", options(nomem, nostack)); }
}

/// Full memory fence (`mfence`).
#[cfg(not(feature = "kvm"))]
#[inline]
pub(crate) unsafe fn mfence() {
    unsafe { asm!("mfence", options(nostack, preserves_flags)); }
}

/// Atomically enable interrupts, halt until the next IRQ, then disable interrupts.
#[cfg(not(feature = "kvm"))]
#[inline]
pub(crate) unsafe fn sti_hlt_cli() {
    unsafe { asm!("sti", "hlt", "cli", options(nomem, nostack)); }
}

/// Issue a VM-exit hypercall via `out dx, eax`. Unlike `outl`, this clobbers
/// memory because the host may mutate guest RAM while the vCPU is suspended.
#[cfg(feature = "kvm")]
#[inline]
pub(crate) unsafe fn vm_exit(port: u16, exchange: u32) {
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") exchange,
            options(nostack, preserves_flags),
        );
    }
}

/// Read `(next_ebp, return_eip)` from a diagnostic stack frame pointer as raw data.
#[cfg(not(feature = "kvm"))]
#[inline]
pub(crate) unsafe fn read_stack_frame(frame: u32) -> (u32, u32) {
    let next: u32;
    let pc: u32;
    unsafe {
        asm!(
            "mov {next}, [{frame}]",
            "mov {pc}, [{frame} + 4]",
            frame = in(reg) frame,
            next = out(reg) next,
            pc = lateout(reg) pc,
            options(readonly, nostack, preserves_flags),
        );
    }
    (next, pc)
}

/// Atomically swap a 64-bit word using `lock cmpxchg8b` (e.g. live PAE PTE).
#[inline]
pub(crate) unsafe fn atomic_swap_u64(slot: *mut u64, value: u64) -> u64 {
    let old_low: u32;
    let old_high: u32;
    unsafe {
        asm!(
            "mov eax, [edi]", "mov edx, [edi + 4]",
            "2:", "lock cmpxchg8b [edi]", "jnz 2b",
            in("edi") slot,
            in("ebx") value as u32,
            in("ecx") (value >> 32) as u32,
            lateout("eax") old_low,
            lateout("edx") old_high,
            options(nostack),
        );
    }
    u64::from(old_low) | (u64::from(old_high) << 32)
}

/// Fill `n` bytes at `dest` with `val` using `cld; rep stosb`.
#[inline(always)]
pub(crate) unsafe fn rep_stosb(dest: *mut u8, val: u8, n: usize) {
    unsafe {
        asm!(
            "cld",
            "rep stosb",
            inout("edi") dest => _,
            inout("ecx") n => _,
            in("eax") u32::from(val),
            options(nostack, preserves_flags),
        );
    }
}

/// Copy `n` bytes forward from `src` to `dest` using `cld; rep movsb`.
#[inline(always)]
pub(crate) unsafe fn rep_movsb(dest: *mut u8, src: *const u8, n: usize) {
    unsafe {
        asm!(
            "push esi",
            "mov esi, {src}",
            "cld",
            "rep movsb",
            "pop esi",
            src = in(reg) src,
            inout("edi") dest => _,
            inout("ecx") n => _,
            options(preserves_flags),
        );
    }
}

/// Copy `n` bytes backward starting at `dest_last` / `src_last` using `std; rep movsb; cld`.
#[inline(always)]
pub(crate) unsafe fn rep_movsb_backward(dest_last: *mut u8, src_last: *const u8, n: usize) {
    unsafe {
        asm!(
            "push esi",
            "mov esi, {src}",
            "std",
            "rep movsb",
            "cld",
            "pop esi",
            src = in(reg) src_last,
            inout("edi") dest_last => _,
            inout("ecx") n => _,
            options(preserves_flags),
        );
    }
}

/// Drop from ring 0 to ring 1 in place via `iretd`, setting IOPL=1 and IF=1.
#[inline]
pub(crate) unsafe fn enter_ring1(cs: u16, ds: u16, tls: u16) {
    unsafe {
        asm!(
            "mov ds, {ds:e}",
            "mov es, {ds:e}",
            "mov fs, {ds:e}",
            "mov gs, {tls:e}",
            "mov {tmp:e}, esp",
            "push {ss:e}",
            "push {tmp:e}",
            "pushfd",
            "or dword ptr [esp], 0x1200",
            "push {cs:e}",
            "lea {tmp:e}, [2f]",
            "push {tmp:e}",
            "iretd",
            "2:",
            tmp = out(reg) _,
            ss = in(reg) u32::from(ds),
            cs = in(reg) u32::from(cs),
            ds = in(reg) u32::from(ds),
            tls = in(reg) u32::from(tls),
        );
    }
}

/// Ring-1 → ring-0 `int 0x80` trap with 0 arguments.
#[inline(always)]
pub(crate) unsafe fn int80_0(call: u32) {
    unsafe { asm!("int 0x80", in("eax") call); }
}

/// Ring-1 → ring-0 `int 0x80` trap that never returns (e.g. `HALT`).
#[inline(always)]
pub(crate) unsafe fn int80_0_noreturn(call: u32) -> ! {
    unsafe { asm!("int 0x80", in("eax") call, options(noreturn)); }
}

/// Ring-1 → ring-0 `int 0x80` trap with 1 argument (`edx`).
#[inline(always)]
pub(crate) unsafe fn int80_1(call: u32, edx: u32) {
    unsafe { asm!("int 0x80", in("eax") call, in("edx") edx); }
}

/// Ring-1 → ring-0 `int 0x80` trap with 2 arguments (`edx`, `ecx`).
#[inline(always)]
pub(crate) unsafe fn int80_2(call: u32, edx: u32, ecx: u32) {
    unsafe { asm!("int 0x80", in("eax") call, in("edx") edx, in("ecx") ecx); }
}

/// Ring-1 → ring-0 `int 0x80` trap with 2 arguments (`edx`, `ecx`), returning `eax`.
#[inline(always)]
pub(crate) unsafe fn int80_2_ret(call: u32, edx: u32, ecx: u32) -> u32 {
    let result: u32;
    unsafe {
        asm!(
            "int 0x80",
            inlateout("eax") call => result,
            in("edx") edx,
            in("ecx") ecx,
        );
    }
    result
}

/// Ring-1 → ring-0 `int 0x80` trap with 3 arguments (`edx`, `ecx`, `ebx`).
#[inline(always)]
pub(crate) unsafe fn int80_3(call: u32, edx: u32, ecx: u32, ebx: u32) {
    unsafe {
        asm!(
            "int 0x80",
            in("eax") call,
            in("edx") edx,
            in("ecx") ecx,
            in("ebx") ebx,
        );
    }
}

/// Ring-1 → ring-0 `int 0x80` trap with 4 arguments (`edx`, `ecx`, `ebx`, `edi`), returning `eax`.
#[inline(always)]
pub(crate) unsafe fn int80_4_ret(call: u32, edx: u32, ecx: u32, ebx: u32, edi: u32) -> u32 {
    let result: u32;
    unsafe {
        asm!(
            "int 0x80",
            inout("eax") call => result,
            in("edx") edx,
            in("ecx") ecx,
            in("ebx") ebx,
            in("edi") edi,
        );
    }
    result
}

/// Ring-1 → ring-0 `int 0x80` trap with 5 arguments (`edx`, `ecx`, `ebx`, `esi`, `edi`).
#[inline(always)]
pub(crate) unsafe fn int80_5(call: u32, edx: u32, ecx: u32, ebx: u32, esi: u32, edi: u32) {
    unsafe {
        asm!(
            "push esi",
            "mov esi, {hi:e}",
            "int 0x80",
            "pop esi",
            hi = in(reg) esi,
            in("eax") call,
            in("edx") edx,
            in("ecx") ecx,
            in("ebx") ebx,
            in("edi") edi,
        );
    }
}

/// Ring-1 → ring-0 `int 0x80` guest-execution trap returning `(eax, edx, ecx)`.
#[inline(always)]
pub(crate) unsafe fn int80_execute(call: u32, edx: u32, ecx: u32) -> (u32, u32, u32) {
    let event: u32;
    let extra: u32;
    let extra_high: u32;
    unsafe {
        asm!(
            "int 0x80",
            inout("eax") call => event,
            inout("edx") edx => extra,
            inout("ecx") ecx => extra_high,
            out("ebx") _,
            out("edi") _,
        );
    }
    (event, extra, extra_high)
}
