//! DOS's ring-3 `#GP` handler: the process's exception-13 table entry.
//!
//! Ring 0 never decodes a `#GP` from a DOS client, in any mode. It records
//! the client state in the scratch page (`arch_abi::landing::GpRecord`) and
//! runs the arch ring-3 handler on the arch stack, which emulates a strict
//! (virtual IOPL 1, untraced) unprefixed protected-mode `CLI`/`STI` itself
//! and continues here for everything else: flat segments, ESP at this DLL's
//! trap stack (registered in `EXC_STACK_VA`), the client stack untouched.
//!
//! [`dos_gp_run`] decodes the instruction in ring 3, the same way for VM86
//! and protected mode; only addressing differs (`seg << 4` vs the
//! descriptor). What traps differs too: at IOPL < 3, VM86 also traps
//! `PUSHF`/`POPF`/`INT n`/`IRET` (and, without VME, `CLI`/`STI`), where
//! protected-mode code silently keeps IF. `CLI`/`STI` update the virtual IF
//! and, at protected-mode virtual IOPL 2/3, drive the VIF learner (`vif.rs`).
//! VM86 `INT n` reflects through the real-mode IVT here, like any other
//! (IVT[31h] is the ROM's `int3` kernel call, [`dos_bp_run`]). Port
//! I/O continues in the ring-3 port path (chipset, VGA, UART), which declines
//! the ports it does not model to the kernel. Everything else the kernel
//! still owns (string I/O, `HLT`, real faults) is declined with an event
//! code. A step DOS.DLL has in flight (`exc.rs`) stays live: the resume
//! continues it.

use arch_abi::eflags::{
    self, ID_FLAG, IF_FLAG, IOPL_MASK, NT_FLAG, OF_FLAG, RF_FLAG, TF_FLAG, VIF_FLAG, VIP_FLAG,
    VM_FLAG,
};
use arch_abi::Regs;

use crate::irq::USER_PF_CTX_DATA;
use crate::vif::{read_u16_checked, read_u32_checked, read_u8_checked, write_u16_checked, write_u32_checked};
use x86_interp::SegmentView;
use crate::{SYS_SIGRETURN, os_syscall3};

unsafe extern "C" {
    /// Arch's regs page (`//arch-abi:regs_page`), registered as the
    /// `UserTrapConfig::handler32` stack page. Ring 0 writes the client's
    /// `Regs` at its top (`+4096 - REGS_FRAME_STACK_SIZE`).
    static arch_regs_page: [u8; 4096];
}

/// The protected-mode client's virtual `VIF`/`VIP`: DOS.DLL's own state.
/// Without PVI the CPU never acts on these bits in protected mode, so they
/// live here, not in EFLAGS; neither ring 0 nor the kernel reads them.
/// Entries put the word into the client frame ([`crate::exc::record`],
/// `user_irq_dispatch`); exits write it back ([`publish_vcpu`]).
#[unsafe(no_mangle)]
pub static mut DOS_VCPU: u32 = 0;

/// Nonzero forwards protected-mode `CLI`/`STI` to `dos_gp_run` (learning/step mode).
#[unsafe(no_mangle)]
pub static mut DOS_GP_PASSTHROUGH: u32 = 0;

/// Ring-3 exception handler table (32 vectors), dispatched by `_dos_trap_entry`.
#[unsafe(no_mangle)]
pub static mut DOS_EXC_TABLE: [u32; 32] = [0u32; 32];

/// `Regs::cr2` of a declined event: `GP_EVENT | kind`. Ports keep their own
/// `0xFFFE_0000` (IN) / `0xFFFF_0000` (OUT) encodings.
pub(crate) const GP_EVENT: u64 = dos_abi::USER_TRAP_GP_EVENT as u64;

/// Point the process's exception-3 and exception-13 entries at
/// [`dos_bp_run`] and [`dos_gp_run`].
pub(crate) fn install() {
    crate::exc::install();
    unsafe {
        core::ptr::write_volatile(&raw mut DOS_GP_PASSTHROUGH, u32::from(crate::irq::viopl() >= 2));
        core::ptr::write_volatile((&raw mut DOS_EXC_TABLE).cast::<u32>().add(3), dos_bp_run as *const () as usize as u32);
        core::ptr::write_volatile((&raw mut DOS_EXC_TABLE).cast::<u32>().add(13), dos_gp_run as *const () as usize as u32);
        core::ptr::write_volatile((&raw mut DOS_EXC_TABLE).cast::<u32>().add(14), dos_pf_run as *const () as usize as u32);
    }
}

/// `#PF` arch could not resolve. An access to an emulated device window
/// (the planar VGA aperture while it traps, or the Voodoo BAR) is emulated
/// here; anything else is the kernel's (DPMI exception or kill).
pub(crate) extern "C" fn dos_pf_run() -> ! {
    let mut regs = crate::exc::record(14);
    crate::exc::finish_carrier(&mut regs);
    let addr = regs.cr2;
    let runtime = crate::irq::dos_runtime();
    let planar = unsafe { core::ptr::read_volatile(&runtime.planar_vga) } != 0
        && (0xA0000..0xC0000).contains(&addr);
    let voodoo_base = u64::from(crate::voodoo::linear_base());
    let voodoo = voodoo_base != 0 && addr.wrapping_sub(voodoo_base) < (16 << 20);
    if !planar && !voodoo {
        dos_unhandled_trap();
    }
    unsafe { core::ptr::write(&raw mut USER_PF_CTX_DATA, regs) };
    crate::burst::dos_user_pf_run();
}

pub(crate) fn sync_passthrough() {
    unsafe {
        core::ptr::write_volatile(&raw mut DOS_GP_PASSTHROUGH, u32::from(crate::irq::viopl() >= 2));
    }
}

/// The client's virtual interrupt word ([`DOS_VCPU`]).
pub(crate) fn vcpu() -> *mut u32 {
    &raw mut DOS_VCPU
}

/// A client frame leaves DOS.DLL, resumed or handed to the kernel: its
/// virtual IF becomes the word's (VIP too in protected mode; a VM86 frame
/// carries its own VIP to ring 0). Every exit calls this: a change left in
/// the frame alone is lost at the next entry, which loads the word.
pub(crate) fn publish_vcpu(regs: &Regs) {
    let bits = if regs.flags32() & VM_FLAG != 0 { VIF_FLAG } else { VIF_FLAG | VIP_FLAG };
    let old = unsafe { core::ptr::read_volatile(vcpu()) };
    let new = (old & !bits) | (regs.flags32() & bits);
    if new != old {
        unsafe { core::ptr::write_volatile(vcpu(), new) };
    }
}

/// Put the word into a protected-mode client frame that entered DOS.DLL.
pub(crate) fn load_vcpu(regs: &mut Regs) {
    if regs.flags32() & VM_FLAG == 0 {
        let bits = unsafe { core::ptr::read_volatile(vcpu()) } & (VIF_FLAG | VIP_FLAG);
        regs.frame.rflags = (regs.frame.rflags & !u64::from(VIF_FLAG | VIP_FLAG)) | u64::from(bits);
    }
}

/// The client registers Ring 0 last wrote in arch's regs page.
pub(crate) fn trap_frame() -> Regs {
    let base = (&raw const arch_regs_page) as usize;
    let at = base + 4096 - arch_abi::trap_config::REGS_FRAME_STACK_SIZE as usize;
    unsafe { core::ptr::read_volatile(at as *const Regs) }
}

/// Default handler for any exception not handled in Ring 3 (or flat runtime fault):
/// declines to the kernel with full client registers.
#[unsafe(no_mangle)]
pub extern "C" fn dos_unhandled_trap() -> ! {
    let tf = trap_frame();
    let mut regs = crate::exc::record(tf.int_num as u8);
    regs.cr2 = GP_EVENT | u64::from(dos_abi::USER_TRAP_GP_EXCEPTION);
    publish_vcpu(&regs);
    unsafe { core::ptr::write(&raw mut USER_PF_CTX_DATA, regs) };
    os_syscall3(SYS_SIGRETURN, 2, tf.cr2 as u32, 0);
    unreachable!()
}

/// What the kernel finishes for a declined `#GP` (`Regs::err_code` carries
/// the operand facts for string I/O: size, `rep` bit 8, `addr32` bit 9).
#[derive(Clone, Copy)]
#[repr(u32)]
enum Declined {
    Fault = dos_abi::USER_TRAP_GP_FAULT,
    Hlt = dos_abi::USER_TRAP_GP_HLT,
    SoftInt = dos_abi::USER_TRAP_GP_SOFTINT,
}

fn decline(mut regs: Regs, event: Declined, info: u64) -> ! {
    regs.cr2 = GP_EVENT | event as u64;
    regs.err_code = info;
    publish_vcpu(&regs);
    unsafe { core::ptr::write(&raw mut USER_PF_CTX_DATA, regs) };
    let _ = os_syscall3(SYS_SIGRETURN, 2, 0, 0);
    // The kernel never returns to a declined frame.
    loop {
        core::hint::spin_loop();
    }
}

fn advance(regs: &mut Regs, cs32: bool, len: u32) {
    let ip = regs.ip32().wrapping_add(len);
    regs.set_ip32(if cs32 { ip } else { ip & 0xFFFF });
}

/// What VM86 code reads from CR0 (`mov r32, cr0`): PE, ET, PG. Programs
/// probe it to detect a V86 monitor; a write of the same value is accepted
/// as a no-op, any other write is a fault.
const VM86_CR0: u32 = 0x8000_0011;

/// `mov r32, cr0` / `mov cr0, r32` from VM86 (`0F 20/22`, register form).
fn vm86_cr0(regs: &mut Regs, opcode: u8, modrm: u8) -> bool {
    if !matches!(opcode, 0x20 | 0x22) || !(0xC0..=0xC7).contains(&modrm) {
        return false;
    }
    let register = match modrm & 7 {
        0 => &mut regs.rax,
        1 => &mut regs.rcx,
        2 => &mut regs.rdx,
        3 => &mut regs.rbx,
        4 => &mut regs.frame.rsp,
        5 => &mut regs.rbp,
        6 => &mut regs.rsi,
        _ => &mut regs.rdi,
    };
    if opcode == 0x20 {
        *register = (*register & !0xFFFF_FFFF) | u64::from(VM86_CR0);
        true
    } else {
        *register as u32 == VM86_CR0
    }
}

/// The client's stack: a view, and whether SP is 32-bit.
#[derive(Clone, Copy)]
struct Stack {
    view: SegmentView,
    wide_sp: bool,
}

impl Stack {
    fn sp(self, regs: &Regs) -> u32 {
        if self.wide_sp { regs.sp32() } else { regs.sp32() & 0xFFFF }
    }

    fn set_sp(self, regs: &mut Regs, sp: u32) {
        if self.wide_sp {
            regs.set_sp32(sp);
        } else {
            regs.set_sp32((regs.sp32() & !0xFFFF) | (sp & 0xFFFF));
        }
    }

    /// Push a word or dword. `None`: the stack is not writable there.
    fn push(self, regs: &mut Regs, wide: bool, val: u32) -> Option<()> {
        let size = if wide { 4 } else { 2 };
        let sp = self.sp(regs).wrapping_sub(size);
        let sp = if self.wide_sp { sp } else { sp & 0xFFFF };
        let ok = if wide {
            write_u32_checked(self.view, sp, val)
        } else {
            write_u16_checked(self.view, sp, val as u16)
        };
        ok.then(|| self.set_sp(regs, sp))
    }

    fn pop(self, regs: &mut Regs, wide: bool) -> Option<u32> {
        let sp = self.sp(regs);
        let val = if wide {
            read_u32_checked(self.view, sp)?
        } else {
            u32::from(read_u16_checked(self.view, sp)?)
        };
        self.set_sp(regs, sp.wrapping_add(if wide { 4 } else { 2 }));
        Some(val)
    }
}

/// The flags image the client sees: the virtual IF in the IF slot, its own
/// TF, never DOS.DLL's step mark.
fn guest_flags(regs: &Regs) -> u32 {
    let mut f = regs.flags32() & !(IF_FLAG | VIF_FLAG | VIP_FLAG | TF_FLAG);
    if crate::exc::step_armed() {
        f &= !ID_FLAG;
    }
    if regs.flags32() & VIF_FLAG != 0 {
        f |= IF_FLAG;
    }
    if crate::exc::client_tf(regs) {
        f |= TF_FLAG;
    }
    f
}

/// Load a popped flags image (`POPF`/`IRET`): IOPL, VM, the real IF and VIP
/// stay ours; IF becomes the virtual IF, TF the client's own TF.
fn apply_guest_flags(regs: &mut Regs, popped: u32, op32: bool, iret: bool) {
    const PRESERVED: u32 = IOPL_MASK | VM_FLAG | IF_FLAG | VIF_FLAG | VIP_FLAG | TF_FLAG | ID_FLAG;
    let old = regs.flags32();
    let popped = if op32 { popped } else { (old & 0xFFFF_0000) | (popped & 0xFFFF) };
    let mut nf = (popped & !PRESERVED) | (old & PRESERVED);
    if !op32 || !iret {
        nf &= !RF_FLAG;
    }
    if popped & IF_FLAG != 0 { nf |= VIF_FLAG } else { nf &= !VIF_FLAG }
    if !crate::exc::step_armed() {
        // The client's own ID (DOS.DLL's mark is not in the image).
        nf = (nf & !ID_FLAG) | (popped & ID_FLAG);
    }
    regs.set_flags32((nf & eflags::DEFINED_MASK) | eflags::FIXED_ONE);
    crate::exc::set_client_tf(regs, popped & TF_FLAG != 0);
}

/// Real-mode `INT vector`: push FLAGS, CS, IP on the client stack and enter
/// IVT[vector] with the virtual IF and the client's TF clear.
fn vm86_int(regs: &mut Regs, stack: Stack, vector: u8) -> Option<()> {
    let ivt = SegmentView::real_mode(0);
    let ip = read_u16_checked(ivt, u32::from(vector) * 4)?;
    let cs = read_u16_checked(ivt, u32::from(vector) * 4 + 2)?;
    let flags = guest_flags(regs);
    let sp = regs.sp32();
    let pushed = stack.push(regs, false, flags)
        .and_then(|()| stack.push(regs, false, u32::from(regs.code_seg())))
        .and_then(|()| stack.push(regs, false, regs.ip32() & 0xFFFF));
    if pushed.is_none() {
        regs.set_sp32(sp);
        return None;
    }
    regs.clear_flag32(VIF_FLAG);
    crate::exc::set_client_tf(regs, false);
    regs.set_cs32(u32::from(cs));
    regs.set_ip32(u32::from(ip));
    Some(())
}

/// A CPU-raised real-mode exception (`INT3`, `INTO`, `ICEBP`): through the
/// IVT when the program hooked it; the ROM default is a bare `IRET`, so an
/// unhooked one just retires.
fn vm86_exception(regs: &mut Regs, stack: Stack, vector: u8) -> Option<()> {
    let ivt = SegmentView::real_mode(0);
    if read_u16_checked(ivt, u32::from(vector) * 4 + 2)? == dos_abi::ROM_SEG {
        return Some(());
    }
    vm86_int(regs, stack, vector)
}

/// The ROM's `int3` exit (`rm_to_pm16`): back to protected mode in the
/// ROM's 16-bit code selector, with flat data segments and IP/SP masked to
/// 16 bits. Its way into VM86 is the kernel's frame resume
/// ([`crate::burst::dos_enter_rom_vm86`]).
fn vm86_to_pm16(regs: &mut Regs) {
    let flat = u64::from(dos_abi::USER_DS);
    regs.frame.rflags &= !u64::from(VM_FLAG);
    regs.frame.cs = u64::from(dos_abi::ROM_SEL);
    regs.frame.rip &= 0xFFFF;
    regs.frame.ss = flat;
    regs.frame.rsp &= 0xFFFF;
    regs.ds = flat;
    regs.es = flat;
    regs.fs = 0;
    regs.gs = flat;
}

/// A VM86 `int3` (protected-mode `int3` is the kernel call and never comes
/// here). The one at `rm_to_pm16` is BIOS.ROM's way back to protected mode;
/// the ROM control slots are the kernel's, handed back unchanged; any other
/// is the program's own INT 3, through the IVT.
pub(crate) extern "C" fn dos_bp_run() -> ! {
    let mut regs = crate::exc::record(3);
    crate::exc::finish_carrier(&mut regs);
    if regs.flags32() & VM_FLAG == 0 {
        decline(regs, Declined::Fault, 0);
    }
    if regs.code_seg() == dos_abi::ROM_SEG {
        let ip = regs.ip32();
        if ip == dos_abi::ROM_TO_PM16_OFF + 1 {
            vm86_to_pm16(&mut regs);
            crate::burst::resume_user_frame(&regs);
        }
        if ip == u32::from(dos_abi::ROM_INT31_OFF) + 1 {
            // AH=09h — SYNTH_SET_VIOPL: handled in Ring 3 (updates vIOPL, XMS
            // report limit, and delegates CPU duty limit to generic SYS_SET_CPU_LIMIT).
            if ((regs.rax >> 8) & 0xFF) == 0x09 {
                let cx = regs.rcx as u16;
                let viopl = match cx as u8 { 2 => 2, 3 => 3, _ => 1 };
                let xms32k = (cx & 0x0100) != 0;
                let cpu_percent = (cx >> 10).saturating_mul(5);
                let cpu_percent = if cpu_percent <= 100 { cpu_percent as u8 } else { 0 };
                crate::irq::set_viopl(viopl);
                crate::irq::set_xms_report_limit(if xms32k { i16::MAX as u16 } else { u16::MAX });
                sync_passthrough();
                crate::irq::set_cpu_limit(cpu_percent);
                // Return from the ROM INT 31h stub (IRET pops IP, CS, FLAGS from VM86 stack).
                let stack = Stack { view: SegmentView::real_mode(regs.stack_seg()), wide_sp: false };
                if let (Some(ret_ip), Some(ret_cs), Some(ret_fl)) =
                    (stack.pop(&mut regs, false), stack.pop(&mut regs, false), stack.pop(&mut regs, false))
                {
                    regs.frame.rip = u64::from(ret_ip & 0xFFFF);
                    regs.frame.cs = u64::from(ret_cs & 0xFFFF);
                    let mut fl = (regs.flags32() & !(0xFFFF | VIF_FLAG))
                        | (ret_fl & 0xFFFF & !arch_abi::eflags::CF_FLAG & !arch_abi::eflags::TF_FLAG)
                        | arch_abi::eflags::VM_FLAG
                        | arch_abi::eflags::IF_FLAG
                        | 0x2;
                    if ret_fl & arch_abi::eflags::IF_FLAG != 0 {
                        fl |= VIF_FLAG;
                    }
                    regs.frame.rflags = u64::from(fl);
                    crate::burst::resume_user_frame(&regs);
                }
            }
            decline(regs, Declined::SoftInt, 0x31);
        }
        let ctrl = u32::from(dos_abi::ROM_CTRL_OFF) + 1;
        if (ctrl..ctrl + u32::from(dos_abi::ROM_CTRL_COUNT)).contains(&ip) {
            decline(regs, Declined::SoftInt, 3);
        }
    }
    let stack = Stack { view: SegmentView::real_mode(regs.stack_seg()), wide_sp: false };
    if vm86_exception(&mut regs, stack, 3).is_none() {
        decline(regs, Declined::Fault, 0);
    }
    crate::burst::resume_user_frame(&regs);
}

const _: () = assert!(core::mem::offset_of!(dos_abi::DosRuntimePage, irq_deferred) == 0x18);

/// A protected-mode `INT n` / `INTO`: every IDT gate but 3 is DPL 0, so the
/// CPU raised `#GP(n * 8 + 2)` at the instruction. Deliver it as a ring-3
/// 32-bit trap gate would: push `[EIP, CS, EFLAGS]` on the client stack and
/// enter `USER_INT_SEL : n * 8` (`_dpmi_vec_table`) with TF/NT/RF clear.
fn pm_softint(mut regs: Regs, vector: u8) -> ! {
    // If an IRQ was deferred while inside DOS.DLL, hand the faulting client
    // frame (outside USER_INT_SEL) to the kernel so it delivers first; the
    // client will then re-execute the `INT n`.
    if unsafe { core::ptr::read_volatile(&crate::irq::dos_runtime().irq_deferred) } != 0 {
        crate::burst::resume_user_frame(&regs);
    }
    let (Some(cs), Some(ss)) = (crate::vif::seg_view(regs.code_seg()), crate::vif::seg_view(regs.stack_seg())) else {
        decline(regs, Declined::Fault, 0)
    };
    let cs32 = cs.default32();
    let ip = regs.ip32();
    let len = match read_u8_checked(cs, if cs32 { ip } else { ip & 0xFFFF }) {
        Some(0xCD) => 2,
        Some(0xCE) if vector == 4 => 1,
        _ => decline(regs, Declined::Fault, 0),
    };
    let faulting = regs;
    let ret = if cs32 { ip.wrapping_add(len) } else { ip.wrapping_add(len) & 0xFFFF };
    // The image the CPU would push: the real IF (always on in ring 3) and
    // IOPL 1, never the virtual flags.
    let flags = (regs.flags32() & !(VIF_FLAG | VIP_FLAG | IOPL_MASK)) | IF_FLAG | (1 << 12);
    let stack = Stack { view: ss, wide_sp: ss.default32() };
    let pushed = stack.push(&mut regs, true, flags)
        .and_then(|()| stack.push(&mut regs, true, u32::from(faulting.code_seg())))
        .and_then(|()| stack.push(&mut regs, true, ret));
    if pushed.is_none() {
        decline(faulting, Declined::Fault, 0);
    }
    regs.frame.cs = u64::from(dos_abi::USER_INT_SEL);
    regs.frame.rip = u64::from(vector) * 8;
    regs.frame.rflags &= !u64::from(TF_FLAG | NT_FLAG | RF_FLAG);
    crate::burst::resume_user_frame(&regs);
}

pub(crate) extern "C" fn dos_gp_run() -> ! {
    let mut regs = crate::exc::record(13);
    crate::exc::finish_carrier(&mut regs);
    let vm86 = regs.flags32() & VM_FLAG != 0;
    if !vm86 && regs.err_code & 3 == 2 {
        pm_softint(regs, (regs.err_code >> 3) as u8);
    }

    let code = if vm86 {
        Some(SegmentView::real_mode(regs.code_seg()))
    } else {
        crate::vif::seg_view(regs.code_seg())
    };
    let Some(cs) = code else { decline(regs, Declined::Fault, 0) };
    let cs32 = cs.default32();
    let ip = regs.ip32();
    let byte = |i: u32| {
        let off = ip.wrapping_add(i);
        read_u8_checked(cs, if cs32 { off } else { off & 0xFFFF })
    };

    let mut len = 0u32;
    let mut op_size = false;
    let mut addr_size = false;
    let mut rep = false;
    let opcode = loop {
        let Some(b) = byte(len) else { decline(regs, Declined::Fault, 0) };
        len += 1;
        match b {
            0x66 => op_size = true,
            0x67 => addr_size = true,
            0xF2 | 0xF3 => rep = true,
            _ => break b,
        }
        if len >= 15 {
            decline(regs, Declined::Fault, 0);
        }
    };
    let op32 = cs32 ^ op_size;
    let addr32 = cs32 ^ addr_size;
    let wide = if op32 { 4u64 } else { 2u64 };
    // Only VM86 traps the stack instructions; its stack is real mode.
    let stack = Stack { view: SegmentView::real_mode(regs.stack_seg()), wide_sp: false };

    match opcode {
        0x0F if vm86 => {
            let (Some(op), Some(modrm)) = (byte(len), byte(len + 1)) else {
                decline(regs, Declined::Fault, 0)
            };
            if !vm86_cr0(&mut regs, op, modrm) {
                decline(regs, Declined::Fault, 0);
            }
            advance(&mut regs, cs32, len + 2);
            crate::burst::resume_user_frame(&regs);
        }
        // VM86 CLI / STI (no VME): the virtual IF lives in the flags.
        0xFA | 0xFB if vm86 => {
            if opcode == 0xFB { regs.set_flag32(VIF_FLAG) } else { regs.clear_flag32(VIF_FLAG) }
            advance(&mut regs, cs32, len);
            crate::burst::resume_user_frame(&regs);
        }
        // CLI / STI the arch fast path left to us: prefixed, stepped, or a
        // relaxed virtual IOPL (2: learn the window, 3: always step it).
        0xFA | 0xFB => {
            let was_on = regs.flags32() & VIF_FLAG != 0;
            let old = unsafe { core::ptr::read_volatile(vcpu()) };
            let on = opcode == 0xFB;
            let word = if on { old | VIF_FLAG } else { old & !VIF_FLAG };
            unsafe { core::ptr::write_volatile(vcpu(), word) };
            regs.frame.rflags = (regs.frame.rflags & !u64::from(VIF_FLAG))
                | u64::from(word & VIF_FLAG);
            if on && word & VIP_FLAG != 0 {
                // Re-execute the STI with VIF and VIP both set:
                // `resume_user_frame` sees the pending interrupt and has it
                // delivered before the STI retires.
                crate::burst::resume_user_frame(&regs);
            }
            advance(&mut regs, cs32, len);
            let viopl = crate::irq::viopl();
            if !on && was_on && viopl >= 2 && !unsafe { crate::irq::IN_HW_IRQ }
                && crate::vif::on_cli(&mut regs, ip, viopl == 3)
            {
                crate::burst::step_user_frame(&regs);
            }
            if on && !was_on {
                crate::vif::on_sti(&mut regs);
            }
            crate::burst::resume_user_frame(&regs);
        }
        // PUSHF
        0x9C if vm86 => {
            let flags = guest_flags(&regs);
            if stack.push(&mut regs, op32, flags).is_none() {
                decline(regs, Declined::Fault, 0);
            }
            advance(&mut regs, cs32, len);
            crate::burst::resume_user_frame(&regs);
        }
        // POPF
        0x9D if vm86 => {
            let Some(flags) = stack.pop(&mut regs, op32) else { decline(regs, Declined::Fault, 0) };
            advance(&mut regs, cs32, len);
            apply_guest_flags(&mut regs, flags, op32, false);
            crate::burst::resume_user_frame(&regs);
        }
        // IRET
        0xCF if vm86 => {
            let sp = regs.sp32();
            let popped = (|| {
                let ip = stack.pop(&mut regs, op32)?;
                let cs = stack.pop(&mut regs, op32)? as u16;
                let flags = stack.pop(&mut regs, op32)?;
                Some((ip, cs, flags))
            })();
            let Some((new_ip, new_cs, flags)) = popped else {
                regs.set_sp32(sp);
                decline(regs, Declined::Fault, 0)
            };
            if op32 && new_cs == 0 {
                regs.set_sp32(sp);
                decline(regs, Declined::Fault, 0);
            }
            regs.set_ip32(new_ip & if op32 { u32::MAX } else { 0xFFFF });
            regs.set_cs32(u32::from(new_cs));
            apply_guest_flags(&mut regs, flags, op32, true);
            crate::burst::resume_user_frame(&regs);
        }
        // INT n
        0xCD if vm86 => {
            let Some(vector) = byte(len) else { decline(regs, Declined::Fault, 0) };
            advance(&mut regs, cs32, len + 1);
            if vm86_int(&mut regs, stack, vector).is_none() {
                regs.set_ip32(ip);
                decline(regs, Declined::Fault, 0);
            }
            crate::burst::resume_user_frame(&regs);
        }
        // INT3 / INTO / ICEBP
        0xCC | 0xCE | 0xF1 if vm86 => {
            advance(&mut regs, cs32, len);
            let vector = match opcode { 0xCC => 3, 0xCE => 4, _ => 1 };
            if vector != 4 || regs.flags32() & OF_FLAG != 0 {
                if vm86_exception(&mut regs, stack, vector).is_none() {
                    decline(regs, Declined::Fault, 0);
                }
            }
            crate::burst::resume_user_frame(&regs);
        }
        // IN / OUT: the ring-3 port path, exactly as reflected by ring 0.
        0xE4..=0xE7 | 0xEC..=0xEF => {
            let (port, size) = match opcode {
                0xE4 | 0xE6 => {
                    let Some(p) = byte(len) else { decline(regs, Declined::Fault, 0) };
                    len += 1;
                    (u16::from(p), 1)
                }
                0xE5 | 0xE7 => {
                    let Some(p) = byte(len) else { decline(regs, Declined::Fault, 0) };
                    len += 1;
                    (u16::from(p), wide)
                }
                0xEC | 0xEE => (regs.rdx as u16, 1),
                _ => (regs.rdx as u16, wide),
            };
            let out = matches!(opcode, 0xE6 | 0xE7 | 0xEE | 0xEF);
            advance(&mut regs, cs32, len);
            regs.cr2 = if out { 0xFFFF_0000 } else { 0xFFFE_0000 } | u64::from(port);
            regs.err_code = size;
            unsafe { core::ptr::write(&raw mut USER_PF_CTX_DATA, regs) };
            crate::burst::dos_user_pf_run();
        }
        // INS / OUTS: handled directly in Ring 3 against DOS.DLL's devices.
        0x6C..=0x6F => {
            let size = if opcode & 1 == 0 { 1 } else { wide };
            let is_out = opcode >= 0x6E;
            crate::burst::handle_string_io(regs, is_out, size as u32, rep, addr32, cs32, len);
        }
        0xF4 => {
            advance(&mut regs, cs32, len);
            decline(regs, Declined::Hlt, 0);
        }
        _ => {
            let err = regs.err_code;
            decline(regs, Declined::Fault, err);
        }
    }
}
