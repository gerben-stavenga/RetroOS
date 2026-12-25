//! x86 CPU control and I/O routines.

use crate::x86_defs::{CpuMode, CpuPaging};
use arch_abi::eflags;
use core::arch::asm;

pub use crate::cpu::*;
pub use crate::hardware::X86;
pub use crate::x86_defs::FxState;
pub(crate) use crate::x86_defs::{EFER_MSR, IA32_PAT_MSR, cr4};
pub use crate::x86_defs::{cr0, efer};

pub fn cpu_capabilities() -> &'static CpuCapabilities { &crate::glue::machine().caps }

/// # Safety
/// The BSP must call once before starting APs; each AP calls during startup.
pub unsafe fn init_cpu_capabilities(bsp: bool) {
    let (detected, apic_id) = crate::cpu::detect(raw_cpuid);
    if bsp {
        unsafe { crate::glue::descriptors::build_machine(detected) };
    } else {
        assert!(detected.supports(cpu_capabilities()), "AP lacks BSP architectural capabilities");
    }
    unsafe { (*crate::glue::core_ptr()).apic_id = apic_id };
}

pub fn clean_fx_template() -> FxState { unsafe { (*crate::glue::core_ptr()).clean_fx } }
pub fn cpu() -> impl X86 { crate::glue::Native::native() }

unsafe extern "C" {
    fn save_fx_long_mode(state: *mut FxState);
    fn restore_fx_long_mode(state: *const FxState);
    fn read_cr2_long_mode() -> u64;
    fn zero_rsp_high();
}
unsafe extern "fastcall" {
    fn toggle_prot_compat(new_cr3: u32);
}

#[repr(C, packed)]
struct TablePointer { limit: u16, base: u32 }

impl<T> X86 for super::Cpu<T> {
    #[inline] fn read_cr0(&self) -> u32 { let v: u32; unsafe { asm!("mov {}, cr0", out(reg) v, options(nomem, nostack)) }; v }
    #[inline] fn write_cr0(&mut self, v: u32) { unsafe { asm!("mov cr0, {}", in(reg) v, options(nostack)) }; }
    #[inline] fn read_cr2(&self) -> u32 { let v: u32; unsafe { asm!("mov {}, cr2", out(reg) v, options(nomem, nostack)) }; v }
    fn read_cr2_wide(&self) -> u64 { unsafe { read_cr2_long_mode() } }
    #[inline] fn read_cr3(&self) -> u32 { let v: u32; unsafe { asm!("mov {}, cr3", out(reg) v, options(nomem, nostack)) }; v }
    #[inline] fn write_cr3(&mut self, v: u32) { unsafe { asm!("mov cr3, {}", in(reg) v, options(nostack)) }; }
    #[inline] fn read_cr4(&self) -> u32 { let v: u32; unsafe { asm!("mov {}, cr4", out(reg) v, options(nomem, nostack)) }; v }
    #[inline] fn write_cr4(&mut self, v: u32) { unsafe { asm!("mov cr4, {}", in(reg) v, options(nostack)) }; }
    #[inline] fn read_dr6(&self) -> u32 { let v: u32; unsafe { asm!("mov {}, dr6", out(reg) v, options(nomem, nostack)) }; v }
    #[inline] fn write_dr6(&mut self, v: u32) { unsafe { asm!("mov dr6, {}", in(reg) v, options(nomem, nostack)) }; }

    #[inline] fn invlpg(&mut self, addr: usize) { unsafe { asm!("invlpg [{}]", in(reg) addr, options(nostack)) }; }
    #[inline] fn wbinvd(&mut self) { unsafe { asm!("wbinvd", options(nostack)) }; }
    #[inline] fn mfence(&mut self) { unsafe { asm!("mfence", options(nostack, preserves_flags)) }; }

    #[inline]
    fn rdmsr(&self, msr: u32) -> u64 {
        let (lo, hi): (u32, u32);
        unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack)) };
        ((hi as u64) << 32) | (lo as u64)
    }
    #[inline]
    fn wrmsr(&mut self, msr: u32, v: u64) {
        unsafe { asm!("wrmsr", in("ecx") msr, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nomem, nostack)) };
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
                "pushfd", "pop ecx", "mov eax, ecx", "xor eax, {id}", "push eax", "popfd",
                "pushfd", "pop eax", "push ecx", "popfd", "xor eax, ecx", "and eax, {id}",
                id = const eflags::ID_FLAG, lateout("eax") changed, lateout("ecx") _,
            );
        }
        changed != 0
    }
    fn cpuid(&self, leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
        let (eax, ebx, ecx, edx): (u32, u32, u32, u32);
        unsafe {
            asm!("cpuid", inout("eax") leaf => eax, lateout("ebx") ebx, inout("ecx") subleaf => ecx, lateout("edx") edx, options(nomem, nostack));
        }
        (eax, ebx, ecx, edx)
    }

    fn lgdt(&mut self, base: u32, limit: u16) {
        let p = TablePointer { limit, base };
        unsafe { asm!("lgdt [{}]", in(reg) &p, options(nostack)) };
    }
    fn lidt(&mut self, base: u32, limit: u16) {
        let p = TablePointer { limit, base };
        unsafe { asm!("lidt [{}]", in(reg) &p, options(nostack)) };
    }
    fn ltr(&mut self, sel: u16) { unsafe { asm!("ltr {:x}", in(reg) sel, options(nostack)) }; }
    fn lldt(&mut self, sel: u16) { unsafe { asm!("lldt {:x}", in(reg) sel, options(nostack)) }; }
    fn reload_segments(&mut self, data: u16, code: u16, tls: u16) {
        unsafe {
            asm!(
                "mov ds, {0:x}", "mov es, {0:x}", "mov fs, {0:x}", "mov gs, {tls:x}", "mov ss, {0:x}",
                "push {1:e}", "lea {2}, [2f]", "push {2}", "retf", "2:",
                in(reg) data, in(reg) code as u32, lateout(reg) _, tls = in(reg) tls,
            );
        }
    }
    #[inline] fn read_cs(&self) -> u16 { let cs: u16; unsafe { asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack)) }; cs }
    #[inline] fn thread_pointer(&self) -> u32 { let p: u32; unsafe { asm!("mov {0:e}, gs:[0]", out(reg) p, options(nostack, readonly, preserves_flags)) }; p }

    #[inline] fn interrupts_enabled(&self) -> bool { let f: u32; unsafe { asm!("pushfd", "pop {0:e}", out(reg) f, options(nomem)) }; f & eflags::IF_FLAG != 0 }
    #[inline] fn cli(&mut self) { unsafe { asm!("cli", options(nomem, nostack)) }; }
    #[inline] fn sti(&mut self) { unsafe { asm!("sti", options(nomem, nostack)) }; }
    #[inline] fn hlt(&mut self) { unsafe { asm!("hlt", options(nomem, nostack)) }; }
    #[inline] fn sti_hlt_cli(&mut self) { unsafe { asm!("sti", "hlt", "cli", options(nomem, nostack)) }; }

    #[inline] fn inb(&mut self, p: u16) -> u8 { let v: u8; unsafe { asm!("in al, dx", out("al") v, in("dx") p, options(nomem, nostack)) }; v }
    #[inline] fn inw(&mut self, p: u16) -> u16 { let v: u16; unsafe { asm!("in ax, dx", out("ax") v, in("dx") p, options(nomem, nostack)) }; v }
    #[inline] fn inl(&mut self, p: u16) -> u32 { let v: u32; unsafe { asm!("in eax, dx", out("eax") v, in("dx") p, options(nomem, nostack)) }; v }
    #[inline] fn outb(&mut self, p: u16, v: u8) { unsafe { asm!("out dx, al", in("dx") p, in("al") v, options(nomem, nostack)) }; }
    #[inline] fn outw(&mut self, p: u16, v: u16) { unsafe { asm!("out dx, ax", in("dx") p, in("ax") v, options(nomem, nostack)) }; }
    #[inline] fn outl(&mut self, p: u16, v: u32) { unsafe { asm!("out dx, eax", in("dx") p, in("eax") v, options(nomem, nostack)) }; }
    #[inline]
    fn insw(&mut self, port: u16, buf: &mut [u16]) {
        unsafe { asm!("rep insw", in("dx") port, inout("edi") buf.as_mut_ptr() => _, inout("ecx") buf.len() => _, options(nostack)) };
    }
    #[inline]
    fn outsw(&mut self, port: u16, buf: &[u16]) {
        unsafe {
            asm!(
                "mov {s}, esi", "mov esi, {p}", "rep outsw", "mov esi, {s}",
                p = in(reg) buf.as_ptr(), s = out(reg) _, in("dx") port, inout("ecx") buf.len() => _,
                options(nostack, readonly),
            );
        }
    }
    #[inline] fn vm_exit(&mut self, p: u16, v: u32) { unsafe { asm!("out dx, eax", in("dx") p, in("eax") v, options(nostack, preserves_flags)) }; }

    #[inline] fn fninit(&mut self) { unsafe { asm!("fninit", options(nomem, nostack)) }; }
    fn fxsave(&mut self, a: &mut FxState) { unsafe { asm!("fxsave [{}]", in(reg) a as *mut FxState, options(nostack)) }; }
    fn fxrstor(&mut self, a: &FxState) { unsafe { asm!("fxrstor [{}]", in(reg) a as *const FxState, options(nostack)) }; }
    fn fsave(&mut self, a: &mut FxState) { unsafe { asm!("fsave [{}]", in(reg) a as *mut FxState, options(nostack)) }; }
    fn frstor(&mut self, a: &FxState) { unsafe { asm!("frstor [{}]", in(reg) a as *const FxState, options(nostack)) }; }
    fn fxsave_wide(&mut self, a: &mut FxState) { unsafe { save_fx_long_mode(a) }; }
    fn fxrstor_wide(&mut self, a: &FxState) { unsafe { restore_fx_long_mode(a) }; }
    fn toggle_prot_compat(&mut self, cr3: u32) { unsafe { toggle_prot_compat(cr3) }; }
    fn zero_rsp_high(&mut self) { unsafe { zero_rsp_high() }; }

    fn load<V: Copy>(&self, addr: usize) -> V {
        let p = addr as *const V;
        unsafe { if p.is_aligned() { p.read_volatile() } else { p.read_unaligned() } }
    }
    fn store<V: Copy>(&mut self, addr: usize, v: V) {
        let p = addr as *mut V;
        unsafe { if p.is_aligned() { p.write_volatile(v) } else { p.write_unaligned(v) } }
    }
    fn swap_u32(&mut self, addr: usize, v: u32) -> u32 {
        unsafe { core::sync::atomic::AtomicU32::from_ptr(addr as *mut u32).swap(v, core::sync::atomic::Ordering::AcqRel) }
    }
    fn swap_u64(&mut self, addr: usize, v: u64) -> u64 {
        unsafe { core::sync::atomic::AtomicU64::from_ptr(addr as *mut u64).swap(v, core::sync::atomic::Ordering::AcqRel) }
    }
    fn copy(&mut self, dst: usize, src: usize, len: usize) { unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, len) } }
    fn fill(&mut self, dst: usize, byte: u8, len: usize) { unsafe { core::ptr::write_bytes(dst as *mut u8, byte, len) } }
    fn write_bytes(&mut self, dst: usize, src: &[u8]) { unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, src.len()) } }
}

#[inline(always)]
pub fn frame_pointer() -> u32 {
    let v: u32;
    unsafe { asm!("mov {}, ebp", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

pub(crate) fn raw_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let c = cpu();
    if c.has_cpuid() { c.cpuid(leaf, subleaf) } else { (0, 0, 0, 0) }
}

pub fn current_apic_id() -> Option<u32> { unsafe { (*crate::glue::core_ptr()).apic_id } }
pub fn cpl() -> u16 { cpu().read_cs() & 3 }
pub fn flush_tlb() { crate::live_paging::reload_cr3(&mut crate::glue::Native::native()); }
pub fn read_cr4() -> u32 { crate::cpu::cr4(&crate::glue::Native::native()) }
pub(crate) fn read_cr2_full_for(paging: &CpuPaging) -> u64 { crate::cpu::fault_address(&cpu(), paging.mode == CpuMode::Compat) }

#[inline]
pub unsafe fn read_stack_frame(frame: u32) -> (u32, u32) {
    let p = frame as *const u32;
    unsafe { (p.read_volatile(), p.add(1).read_volatile()) }
}

#[inline(always)]
pub(crate) unsafe fn rep_stosb(dest: *mut u8, val: u8, n: usize) {
    unsafe { asm!("cld", "rep stosb", inout("edi") dest => _, inout("ecx") n => _, in("eax") u32::from(val), options(nostack, preserves_flags)); }
}

#[inline(always)]
pub(crate) unsafe fn rep_movsb(dest: *mut u8, src: *const u8, n: usize) {
    unsafe { asm!("push esi", "mov esi, {s}", "cld", "rep movsb", "pop esi", s = in(reg) src, inout("edi") dest => _, inout("ecx") n => _, options(preserves_flags)); }
}

#[inline(always)]
pub(crate) unsafe fn rep_movsb_backward(dest_last: *mut u8, src_last: *const u8, n: usize) {
    unsafe { asm!("push esi", "mov esi, {s}", "std", "rep movsb", "cld", "pop esi", s = in(reg) src_last, inout("edi") dest_last => _, inout("ecx") n => _, options(preserves_flags)); }
}

/// Drop from ring 0 to ring 1 in place via `iretd`, setting IOPL=1 and IF=1.
#[inline]
pub(crate) unsafe fn enter_ring1(cs: u16, ds: u16, tls: u16) {
    unsafe {
        asm!(
            "mov ds, {ds:e}", "mov es, {ds:e}", "mov fs, {ds:e}", "mov gs, {tls:e}",
            "mov {tmp:e}, esp", "push {ss:e}", "push {tmp:e}",
            "pushfd", "or dword ptr [esp], 0x1200",
            "push {cs:e}", "lea {tmp:e}, [2f]", "push {tmp:e}", "iretd", "2:",
            tmp = out(reg) _, ss = in(reg) u32::from(ds), cs = in(reg) u32::from(cs),
            ds = in(reg) u32::from(ds), tls = in(reg) u32::from(tls),
        );
    }
}

pub fn halt_forever() -> ! {
    let mut c = cpu();
    c.cli();
    loop { c.hlt(); }
}

pub fn shutdown() -> ! {
    cpu().cli();
    crate::cpu::power_off(|p| cpu().inl(p), |p, v| cpu().outl(p, v), |p, v| cpu().outw(p, v));
    crate::calls::halt_forever()
}
