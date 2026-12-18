//! x86 CPU control and I/O routines

use arch_abi::eflags;
use core::arch::asm;

pub use crate::cpu::*;
pub use crate::hardware::X86;
pub use crate::x86_defs::FxState;
pub(crate) use crate::x86_defs::{EFER_MSR, IA32_PAT_MSR, cr4};
pub use crate::x86_defs::{cr0, efer};

/// The capabilities the BSP fixed during boot.
pub fn cpu_capabilities() -> &'static CpuCapabilities {
    &crate::glue::machine().caps
}

/// Probe only during core initialization. APs must support the BSP's choices.
/// # Safety
/// The BSP must call once, before starting APs. Each AP calls during its startup.
pub unsafe fn init_cpu_capabilities(bsp: bool) {
    let (detected, apic_id) = crate::cpu::detect(raw_cpuid);
    if bsp {
        unsafe { crate::glue::descriptors::build_machine(detected) };
    } else {
        assert!(detected.supports(cpu_capabilities()), "AP lacks BSP architectural capabilities");
    }
    unsafe { (*crate::glue::core_ptr()).apic_id = apic_id };
}

/// Return a copy of the clean FPU template for initializing a new thread's
/// save area.
pub fn clean_fx_template() -> FxState {
    unsafe { (*crate::glue::core_ptr()).clean_fx }
}

/// The one implementation of [`X86`]: every method is a single instruction.
pub fn cpu() -> impl X86 {
    crate::glue::Native::native()
}

unsafe extern "C" {
    fn save_fx_long_mode(state: *mut FxState);
    fn restore_fx_long_mode(state: *const FxState);
    fn read_cr2_long_mode() -> u64;
}

impl<T> X86 for super::Cpu<T> {
    #[inline]
    fn read_cr0(&self) -> u32 {
        let value: u32;
        unsafe { asm!("mov {}, cr0", out(reg) value, options(nomem, nostack)) };
        value
    }
    #[inline]
    fn write_cr0(&mut self, value: u32) {
        unsafe { asm!("mov cr0, {}", in(reg) value, options(nostack)) };
    }
    #[inline]
    fn read_cr2(&self) -> u32 {
        let value: u32;
        unsafe { asm!("mov {}, cr2", out(reg) value, options(nomem, nostack)) };
        value
    }
    fn read_cr2_wide(&self) -> u64 {
        unsafe { read_cr2_long_mode() }
    }
    #[inline]
    fn read_cr3(&self) -> u32 {
        let value: u32;
        unsafe { asm!("mov {}, cr3", out(reg) value, options(nomem, nostack)) };
        value
    }
    #[inline]
    fn write_cr3(&mut self, value: u32) {
        unsafe { asm!("mov cr3, {}", in(reg) value, options(nostack)) };
    }
    #[inline]
    fn read_cr4(&self) -> u32 {
        let value: u32;
        unsafe { asm!("mov {}, cr4", out(reg) value, options(nomem, nostack)) };
        value
    }
    #[inline]
    fn write_cr4(&mut self, value: u32) {
        unsafe { asm!("mov cr4, {}", in(reg) value, options(nostack)) };
    }
    #[inline]
    fn read_dr6(&self) -> u32 {
        let value: u32;
        unsafe { asm!("mov {}, dr6", out(reg) value, options(nomem, nostack)) };
        value
    }
    #[inline]
    fn write_dr6(&mut self, value: u32) {
        unsafe { asm!("mov dr6, {}", in(reg) value, options(nomem, nostack)) };
    }

    #[inline]
    fn invlpg(&mut self, address: usize) {
        unsafe { asm!("invlpg [{}]", in(reg) address, options(nostack)) };
    }
    #[inline]
    fn wbinvd(&mut self) {
        unsafe { asm!("wbinvd", options(nostack)) };
    }
    #[inline]
    fn mfence(&mut self) {
        unsafe { asm!("mfence", options(nostack, preserves_flags)) };
    }

    #[inline]
    fn rdmsr(&self, msr: u32) -> u64 {
        let (low, high): (u32, u32);
        unsafe { asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack)) };
        ((high as u64) << 32) | (low as u64)
    }
    #[inline]
    fn wrmsr(&mut self, msr: u32, value: u64) {
        let (low, high) = (value as u32, (value >> 32) as u32);
        unsafe { asm!("wrmsr", in("ecx") msr, in("eax") low, in("edx") high, options(nomem, nostack)) };
    }
    #[inline(always)]
    fn rdtsc(&self) -> u64 {
        let (lo, hi): (u32, u32);
        unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
        ((hi as u64) << 32) | (lo as u64)
    }
    fn has_cpuid(&self) -> bool {
        let changed: u32;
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
                lateout("eax") changed,
                lateout("ecx") _,
            )
        };
        changed != 0
    }
    fn cpuid(&self, leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
        let (eax, ebx, ecx, edx): (u32, u32, u32, u32);
        unsafe {
            asm!(
                "cpuid",
                inout("eax") leaf => eax,
                lateout("ebx") ebx,
                inout("ecx") subleaf => ecx,
                lateout("edx") edx,
                options(nomem, nostack),
            )
        };
        (eax, ebx, ecx, edx)
    }

    fn lgdt(&mut self, base: u32, limit: u16) {
        let pointer = TablePointer { limit, base };
        unsafe { asm!("lgdt [{}]", in(reg) &pointer, options(nostack)) };
    }
    fn lidt(&mut self, base: u32, limit: u16) {
        let pointer = TablePointer { limit, base };
        unsafe { asm!("lidt [{}]", in(reg) &pointer, options(nostack)) };
    }
    fn ltr(&mut self, selector: u16) {
        unsafe { asm!("ltr {:x}", in(reg) selector, options(nostack)) };
    }
    fn lldt(&mut self, selector: u16) {
        unsafe { asm!("lldt {:x}", in(reg) selector, options(nostack)) };
    }
    fn reload_segments(&mut self, data: u16, code: u16, tls: u16) {
        unsafe {
            asm!(
                "mov ds, {0:x}",
                "mov es, {0:x}",
                "mov fs, {0:x}",
                "mov gs, {tls:x}",
                "mov ss, {0:x}",
                // Far return to reload CS.
                "push {1:e}",
                "lea {2}, [2f]",
                "push {2}",
                "retf",
                "2:",
                in(reg) data,
                in(reg) code as u32,
                lateout(reg) _,
                tls = in(reg) tls,
            )
        };
    }
    #[inline]
    fn read_cs(&self) -> u16 {
        let cs: u16;
        unsafe { asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack)) };
        cs
    }
    /// Valid from the first Rust instruction: entry.asm initializes GS and its
    /// self-pointer before calling us.
    #[inline]
    fn thread_pointer(&self) -> u32 {
        let pointer: u32;
        unsafe { asm!("mov {0:e}, gs:[0]", out(reg) pointer, options(nostack, readonly, preserves_flags)) };
        pointer
    }

    #[inline]
    fn interrupts_enabled(&self) -> bool {
        let flags: u32;
        unsafe { asm!("pushfd", "pop {0:e}", out(reg) flags, options(nomem)) };
        flags & eflags::IF_FLAG != 0
    }
    #[inline]
    fn cli(&mut self) {
        unsafe { asm!("cli", options(nomem, nostack)) };
    }
    #[inline]
    fn sti(&mut self) {
        unsafe { asm!("sti", options(nomem, nostack)) };
    }
    #[inline]
    fn hlt(&mut self) {
        unsafe { asm!("hlt", options(nomem, nostack)) };
    }
    #[inline]
    fn sti_hlt_cli(&mut self) {
        unsafe { asm!("sti", "hlt", "cli", options(nomem, nostack)) };
    }

    #[inline]
    fn inb(&mut self, port: u16) -> u8 {
        let value: u8;
        unsafe { asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack)) };
        value
    }
    #[inline]
    fn inw(&mut self, port: u16) -> u16 {
        let value: u16;
        unsafe { asm!("in ax, dx", out("ax") value, in("dx") port, options(nomem, nostack)) };
        value
    }
    #[inline]
    fn inl(&mut self, port: u16) -> u32 {
        let value: u32;
        unsafe { asm!("in eax, dx", out("eax") value, in("dx") port, options(nomem, nostack)) };
        value
    }
    #[inline]
    fn outb(&mut self, port: u16, value: u8) {
        unsafe { asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack)) };
    }
    #[inline]
    fn outw(&mut self, port: u16, value: u16) {
        unsafe { asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack)) };
    }
    #[inline]
    fn outl(&mut self, port: u16, value: u32) {
        unsafe { asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack)) };
    }
    /// The bulk form is not a micro-optimization: on a virtualized host every
    /// discrete `in` is a VM exit, so a 512-byte ATA sector cost 256 of them.
    #[inline]
    fn insw(&mut self, port: u16, buffer: &mut [u16]) {
        unsafe {
            asm!(
                "rep insw",
                in("dx") port,
                inout("edi") buffer.as_mut_ptr() => _,
                inout("ecx") buffer.len() => _,
                options(nostack),
            )
        };
    }
    #[inline]
    fn outsw(&mut self, port: u16, buffer: &[u16]) {
        // `rep outsw` sources from DS:ESI, but LLVM reserves ESI on 32-bit x86 and
        // rejects it as an explicit operand. Load and restore it inside the asm.
        unsafe {
            asm!(
                "mov {saved}, esi",
                "mov esi, {ptr}",
                "rep outsw",
                "mov esi, {saved}",
                ptr = in(reg) buffer.as_ptr(),
                saved = out(reg) _,
                in("dx") port,
                inout("ecx") buffer.len() => _,
                options(nostack, readonly),
            )
        };
    }
    /// Unlike `outl`, this clobbers memory: the host may change guest RAM
    /// while the vCPU is suspended.
    #[inline]
    fn vm_exit(&mut self, port: u16, value: u32) {
        unsafe { asm!("out dx, eax", in("dx") port, in("eax") value, options(nostack, preserves_flags)) };
    }

    #[inline]
    fn fninit(&mut self) {
        unsafe { asm!("fninit", options(nomem, nostack)) };
    }
    fn fxsave(&mut self, area: &mut FxState) {
        unsafe { asm!("fxsave [{}]", in(reg) area as *mut FxState, options(nostack)) };
    }
    fn fxrstor(&mut self, area: &FxState) {
        unsafe { asm!("fxrstor [{}]", in(reg) area as *const FxState, options(nostack)) };
    }
    fn fsave(&mut self, area: &mut FxState) {
        unsafe { asm!("fsave [{}]", in(reg) area as *mut FxState, options(nostack)) };
    }
    fn frstor(&mut self, area: &FxState) {
        unsafe { asm!("frstor [{}]", in(reg) area as *const FxState, options(nostack)) };
    }
    fn fxsave_wide(&mut self, area: &mut FxState) {
        unsafe { save_fx_long_mode(area) };
    }
    fn fxrstor_wide(&mut self, area: &FxState) {
        unsafe { restore_fx_long_mode(area) };
    }
    fn toggle_prot_compat(&mut self, cr3: u32) {
        unsafe extern "fastcall" {
            fn toggle_prot_compat(new_cr3: u32);
        }
        unsafe { toggle_prot_compat(cr3) };
    }
    fn zero_rsp_high(&mut self) {
        unsafe extern "C" {
            fn zero_rsp_high();
        }
        unsafe { zero_rsp_high() };
    }

    fn load<V: Copy>(&self, address: usize) -> V {
        let ptr = address as *const V;
        unsafe { if ptr.is_aligned() { ptr.read_volatile() } else { ptr.read_unaligned() } }
    }
    fn store<V: Copy>(&mut self, address: usize, value: V) {
        let ptr = address as *mut V;
        unsafe { if ptr.is_aligned() { ptr.write_volatile(value) } else { ptr.write_unaligned(value) } }
    }
    fn swap_u32(&mut self, address: usize, value: u32) -> u32 {
        use core::sync::atomic::{AtomicU32, Ordering};
        unsafe { AtomicU32::from_ptr(address as *mut u32).swap(value, Ordering::AcqRel) }
    }
    fn swap_u64(&mut self, address: usize, value: u64) -> u64 {
        use core::sync::atomic::{AtomicU64, Ordering};
        unsafe { AtomicU64::from_ptr(address as *mut u64).swap(value, Ordering::AcqRel) }
    }
    fn copy(&mut self, dst: usize, src: usize, len: usize) {
        unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, len) }
    }
    fn fill(&mut self, dst: usize, byte: u8, len: usize) {
        unsafe { core::ptr::write_bytes(dst as *mut u8, byte, len) }
    }
    fn write_bytes(&mut self, dst: usize, src: &[u8]) {
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, src.len()) }
    }
}

/// `lgdt`/`lidt` operand.
#[repr(C, packed)]
struct TablePointer {
    limit: u16,
    base: u32,
}

/// The caller's frame pointer, for diagnostics in frame-pointer builds. Not an
/// `X86` method: it must inline into the caller to read the caller's EBP.
#[inline(always)]
pub fn frame_pointer() -> u32 {
    let value: u32;
    unsafe { asm!("mov {}, ebp", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

/// Initialization only. Returns zeros on CPUs without CPUID.
pub(crate) fn raw_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let cpu = cpu();
    if cpu.has_cpuid() { cpu.cpuid(leaf, subleaf) } else { (0, 0, 0, 0) }
}

/// Hardware APIC ID captured during this core's initialization.
/// IDs may be sparse; this is neither a dense core index nor a BSP indicator.
pub fn current_apic_id() -> Option<u32> {
    unsafe { (*crate::glue::core_ptr()).apic_id }
}

/// Current privilege level, from CS's low two bits.
pub fn cpl() -> u16 {
    cpu().read_cs() & 3
}

/// Flush the TLB by reloading CR3.
pub fn flush_tlb() {
    crate::live_paging::reload_cr3(&mut crate::glue::Native::native());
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
pub fn read_cr4() -> u32 {
    crate::cpu::cr4(&crate::glue::Native::native())
}

pub(crate) fn read_cr2_full_for(paging: &CpuPaging) -> u64 {
    crate::cpu::fault_address(&cpu(), paging.mode == CpuMode::Compat)
}

/// Disable interrupts and halt forever at Ring 0.
pub fn halt_forever() -> ! {
    let mut cpu = cpu();
    cpu.cli();
    loop {
        cpu.hlt();
    }
}

/// Shut the machine down. Writes the QEMU/Bochs ACPI shutdown ports —
/// QEMU exits cleanly. On real hardware this is a no-op fallback to a
/// halt loop; the user can power off manually.
pub fn shutdown() -> ! {
    cpu().cli();
    crate::cpu::power_off(|port| cpu().inl(port), |port, value| cpu().outl(port, value), |port, value| cpu().outw(port, value));
    // Fallback halt via Ring-1 arch call: shutdown() is called from the ring-1
    // kernel, where a direct `hlt` would #GP (CPL-0-only instruction).
    crate::calls::halt_forever()
}
