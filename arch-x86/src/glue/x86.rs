//! x86 CPU control and I/O routines

use arch_abi::eflags;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

pub use crate::cpu::*;
pub(crate) use crate::x86_defs::{EFER_MSR, IA32_PAT_MSR, cr4};
pub use crate::x86_defs::{cr0, efer};

static CAPABILITIES_READY: AtomicBool = AtomicBool::new(false);
static CPU_CAPABILITIES: core::cell::SyncUnsafeCell<Option<CpuCapabilities>> =
    core::cell::SyncUnsafeCell::new(None);

pub fn cpu_capabilities() -> &'static CpuCapabilities {
    assert!(CAPABILITIES_READY.load(Ordering::Acquire), "CPU capabilities not initialized");
    // The BSP publishes once, before AP startup; no writes follow publication.
    unsafe { (*CPU_CAPABILITIES.get()).as_ref().unwrap() }
}

/// Probe only during core initialization. APs must support the BSP's choices.
/// # Safety
/// The BSP must call once, before starting APs. Each AP calls during its startup.
pub unsafe fn init_cpu_capabilities(bsp: bool) {
    let (detected, apic_id) = crate::cpu::detect(raw_cpuid);
    if !bsp {
        assert!(detected.supports(cpu_capabilities()), "AP lacks BSP architectural capabilities");
    }
    unsafe {
        let core = &mut *crate::glue::core_ptr();
        core.caps = Some(detected);
        core.apic_id = apic_id;
    }
    if bsp {
        assert!(!CAPABILITIES_READY.load(Ordering::Relaxed), "CPU capabilities already initialized");
        unsafe {
            *CPU_CAPABILITIES.get() = Some(detected);
        }
        CAPABILITIES_READY.store(true, Ordering::Release);
    }
}

/// FPU/SSE state save area (512 bytes, 16-byte aligned for FXSAVE; FSAVE uses 108 bytes).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct FxState(pub [u8; 512]);

impl Default for FxState {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl FxState {
    pub const fn zeroed() -> Self {
        Self([0; 512])
    }
}

unsafe extern "C" {
    fn save_fx_long_mode(state: *mut FxState);
    fn restore_fx_long_mode(state: *const FxState);
}

impl FxState {
    pub(crate) fn save_for(&mut self, cpu: &CpuPaging) {
        match fx_format(cpu, read_cr4()) {
            FxFormat::Wide => save_wide(self),
            FxFormat::Sse => fxsave(self),
            FxFormat::X87 => fsave(self),
        }
    }
    pub(crate) fn restore_for(&self, cpu: &CpuPaging) {
        match fx_format(cpu, read_cr4()) {
            FxFormat::Wide => restore_wide(self),
            FxFormat::Sse => fxrstor(self),
            FxFormat::X87 => frstor(self),
        }
    }
    pub fn save(&mut self) {
        self.save_for(&crate::glue::paging::cpu());
    }

    pub fn restore(&self) {
        self.restore_for(&crate::glue::paging::cpu());
    }
}

fn save_wide(state: &mut FxState) {
    unsafe {
        save_fx_long_mode(state);
    }
}
fn restore_wide(state: &FxState) {
    unsafe {
        restore_fx_long_mode(state);
    }
}
fn fxsave(state: &mut FxState) {
    unsafe {
        asm!("fxsave [{}]", in(reg) state as *mut _ as *mut u8, options(nostack));
    }
}
fn fsave(state: &mut FxState) {
    unsafe {
        asm!("fsave [{}]", in(reg) state as *mut _ as *mut u8, options(nostack));
    }
}
fn fxrstor(state: &FxState) {
    unsafe {
        asm!("fxrstor [{}]", in(reg) state as *const _ as *const u8, options(nostack));
    }
}
fn frstor(state: &FxState) {
    unsafe {
        asm!("frstor [{}]", in(reg) state as *const _ as *const u8, options(nostack));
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

/// Capture the current (just-initialized) FPU state as the template for new
/// threads. Call once, immediately after `fninit`, during host bring-up.
pub(crate) fn capture_clean_fx_template() {
    let core = unsafe { &mut *crate::glue::core_ptr() };
    let mut fx = FxState::zeroed();
    fx.save_for(&core.paging);
    core.clean_fx = fx.0;
}

/// Return a copy of the clean FPU template for initializing a new thread's
/// save area.
pub fn clean_fx_template() -> FxState {
    FxState(unsafe { (*crate::glue::core_ptr()).clean_fx })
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
pub(crate) unsafe fn write_cr0(value: u32) {
    unsafe {
        asm!("mov cr0, {}", in(reg) value, options(nostack));
    }
}

/// Read CR2 register (page fault linear address)
#[inline]
pub(crate) fn read_cr2() -> u32 {
    let value: u32;
    unsafe {
        asm!("mov {}, cr2", out(reg) value, options(nomem, nostack));
    }
    value
}

pub(crate) fn read_cr2_wide() -> u64 {
    unsafe extern "C" {
        fn read_cr2_long_mode() -> u64;
    }
    unsafe { read_cr2_long_mode() }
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
pub(crate) unsafe fn write_cr3(value: u32) {
    unsafe {
        asm!("mov cr3, {}", in(reg) value, options(nostack));
    }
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
pub(crate) fn wbinvd() {
    unsafe {
        asm!("wbinvd", options(nostack));
    }
}

/// IA32_PAT MSR (Page Attribute Table).

/// Invalidate TLB entry for specific address
#[inline]
pub(crate) fn invlpg(addr: usize) {
    unsafe {
        asm!("invlpg [{}]", in(reg) addr, options(nostack));
    }
}

/// Read CR4 register
#[inline]
pub(crate) fn read_cr4_native() -> u32 {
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
pub(crate) unsafe fn write_cr4(value: u32) {
    unsafe {
        asm!("mov cr4, {}", in(reg) value, options(nostack));
    }
}

/// The caller's frame pointer, for diagnostics in frame-pointer builds.
#[inline(always)]
pub fn frame_pointer() -> u32 {
    let value: u32;
    unsafe {
        asm!("mov {}, ebp", out(reg) value, options(nomem, nostack, preserves_flags));
    }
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
pub(crate) fn raw_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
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
    unsafe { (*crate::glue::core_ptr()).apic_id }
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
    unsafe {
        asm!("mov {}, dr6", out(reg) value, options(nomem, nostack));
    }
    value
}

#[inline]
pub(super) unsafe fn write_dr6(value: u32) {
    unsafe {
        asm!("mov dr6, {}", in(reg) value, options(nomem, nostack));
    }
}

/// Current privilege level, from CS's low two bits.
#[inline]
pub fn cpl() -> u16 {
    let cs: u16;
    unsafe {
        asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack));
    }
    cs & 3
}

/// Load Global Descriptor Table
///
/// # Safety
///
/// The caller must ensure `gdt_ptr` describes a valid GDT that stays alive and
/// is consistent with the segment selectors currently in use.
#[inline]
pub(crate) unsafe fn lgdt(gdt_ptr: &GdtPtr) {
    unsafe {
        asm!("lgdt [{}]", in(reg) gdt_ptr, options(nostack));
    }
}

/// Load Interrupt Descriptor Table
///
/// # Safety
///
/// The caller must ensure `idt_ptr` describes a valid IDT that stays alive;
/// loading a malformed IDT makes the next interrupt fault.
#[inline]
pub(crate) unsafe fn lidt(idt_ptr: &IdtPtr) {
    unsafe {
        asm!("lidt [{}]", in(reg) idt_ptr, options(nostack));
    }
}

/// Load Task Register
///
/// # Safety
///
/// The caller must ensure `selector` references a valid TSS descriptor in the
/// current GDT.
#[inline]
pub(crate) unsafe fn ltr(selector: u16) {
    unsafe {
        asm!("ltr {:x}", in(reg) selector, options(nostack));
    }
}

/// Load Local Descriptor Table register
///
/// # Safety
///
/// The caller must ensure `selector` references a valid LDT descriptor in the
/// current GDT.
#[inline]
pub(crate) unsafe fn lldt(selector: u16) {
    unsafe {
        asm!("lldt {:x}", in(reg) selector, options(nostack));
    }
}

/// Enable interrupts
#[inline]
pub fn sti() {
    unsafe {
        asm!("sti", options(nomem, nostack));
    }
}

/// Disable interrupts
#[inline]
pub fn cli() {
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

/// GDT pointer structure
#[repr(C, packed)]
pub(crate) struct GdtPtr {
    pub limit: u16,
    pub base: u32,
}

/// IDT pointer structure
#[repr(C, packed)]
pub(crate) struct IdtPtr {
    pub limit: u16,
    pub base: u32,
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
pub(crate) unsafe fn reload_segments(data_selector: u16, code_selector: u16) {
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
            tls = in(reg) crate::glue::descriptors::KERNEL_TLS_SEL,
        );
    }
}

/// Linked address of the CPU's TLS thread pointer. Valid from the first Rust
/// instruction: entry.asm initializes GS and its self-pointer before calling us.
#[inline]
pub fn thread_pointer() -> u32 {
    let pointer: u32;
    unsafe {
        asm!("mov {0:e}, gs:[0]", out(reg) pointer, options(nostack, readonly, preserves_flags));
    }
    pointer
}

/// Initialize the x87 FPU without checking for pending unmasked exceptions.
#[inline]
pub(crate) unsafe fn fninit() {
    unsafe {
        asm!("fninit", options(nomem, nostack));
    }
}

/// Full memory fence (`mfence`).
#[inline]
pub unsafe fn mfence() {
    unsafe {
        asm!("mfence", options(nostack, preserves_flags));
    }
}

/// Atomically enable interrupts, halt until the next IRQ, then disable interrupts.
#[inline]
pub(crate) unsafe fn sti_hlt_cli() {
    unsafe {
        asm!("sti", "hlt", "cli", options(nomem, nostack));
    }
}

/// Issue a VM-exit hypercall via `out dx, eax`. Unlike `outl`, this clobbers
/// memory because the host may mutate guest RAM while the vCPU is suspended.
#[inline]
pub unsafe fn vm_exit(port: u16, exchange: u32) {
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
#[inline]
pub unsafe fn read_stack_frame(frame: u32) -> (u32, u32) {
    let ptr = frame as *const u32;
    unsafe { (ptr.read_volatile(), ptr.add(1).read_volatile()) }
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

use crate::x86_defs::{CpuMode, CpuPaging};
#[inline]
pub fn read_cr4() -> u32 {
    // Late 486s can have CPUID without CR4.
    if cpu_capabilities().cr4() { read_cr4_native() } else { 0 }
}

pub(crate) fn read_cr2_full_for(cpu: &CpuPaging) -> u64 {
    fault_address(cpu.mode == CpuMode::Compat)
}

pub(crate) fn fault_address(wide: bool) -> u64 {
    if wide { read_cr2_wide() } else { u64::from(read_cr2()) }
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
    crate::cpu::power_off(inl, outl, outw);
    // Fallback halt via Ring-1 arch call: shutdown() is called from the ring-1
    // kernel, where a direct `hlt` would #GP (CPL-0-only instruction).
    crate::calls::halt_forever()
}
