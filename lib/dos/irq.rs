//! Ring-3 DPMI/DOS IRQ delivery, RM INT reflection, and continuation unwind.
//!
//! Owns `SharedLockedStack` (`DLL_LOCKED_STACK_ADDR`) and executes:
//! - `op == 0`: `deliver_pm_irq(vec)` — including 32-bit default `INT 08h`/`INT 09h`
//!   directly in Ring 3 with zero PM↔RM mode switches when unhooked.
//! - `op == 1`: `resume_continuation_from_stub()` — unwinds `SLOT_RESUME_CONTINUATION`.
//! - `op == 2`: `reflect_int_to_real_mode(vec)` — reflects a PM soft INT to RM IVT.

use arch_abi::eflags;
use arch_abi::Regs;
use dos_abi::{
    DLL_EXC_ENTRY_OFF, DLL_MOUSE_STATE_ADDR, DOS_DLL_BASE, DPMI_ACTIVE_FRAME,
    DPMI_CLIENT_USE32, DPMI_RAW_PM_ESP, DPMI_RAW_PM_SS, DosDllData, HOST_STACK_PM16_SEL,
    HOST_STACK_PM32_SEL,
    HostContinuation, ROM_SEG, ROM_SEL, ROM_VEC_OFF, SharedLockedStack, SharedMouseState,
    StackCursors, USER_CS, USER_DS, USER_EV_HW_IRQ_CLEAR, USER_EV_HW_IRQ_RAISE, USER_EV_KEY,
    USER_EV_MOUSE, USER_EV_PIC_SYNC, USER_EV_TICK, USER_EV_VIP, USER_INT_SEL,
};

const fn default_pm_vectors() -> [u8; 256 * 8] {
    let mut out = [0u8; 256 * 8];
    let mut i = 0usize;
    while i < 256 {
        let (sel, off): (u16, u32) = match i as u8 {
            0x16 => (USER_INT_SEL, 0x0808),
            0x1A => (USER_INT_SEL, 0x0810),
            0x1C => (USER_INT_SEL, 0x0818),
            0x28 => (USER_INT_SEL, 0x0820),
            0x4B => (USER_INT_SEL, 0x0828),
            v => (ROM_SEL, (ROM_VEC_OFF + v as u16) as u32),
        };
        let off_b = off.to_le_bytes();
        let sel_b = sel.to_le_bytes();
        let base = i * 8;
        out[base] = off_b[0];
        out[base + 1] = off_b[1];
        out[base + 2] = off_b[2];
        out[base + 3] = off_b[3];
        out[base + 4] = sel_b[0];
        out[base + 5] = sel_b[1];
        i += 1;
    }
    out
}

const _: () = assert!(core::mem::offset_of!(dos_abi::DosRuntimePage, win16_mode) == 0x1E);

#[unsafe(no_mangle)]
pub(crate) static mut DOS_DATA: core::mem::MaybeUninit<DosDllData> =
    core::mem::MaybeUninit::zeroed();
#[unsafe(no_mangle)]
pub(crate) static mut PM_VECTORS_DATA: [u8; 256 * 8] = default_pm_vectors();
#[unsafe(no_mangle)]
pub(crate) static mut EXC_CTX_DATA: [u8; 256] = [0; 256];
#[unsafe(no_mangle)]
pub(crate) static mut IRQ_CTX_DATA: Regs = Regs::empty();
#[unsafe(no_mangle)]
pub(crate) static mut USER_PF_CTX_DATA: Regs = Regs::empty();
static mut CHIPSET_DATA: core::mem::MaybeUninit<pc_chipset::PcChipset> =
    core::mem::MaybeUninit::zeroed();

#[repr(C, align(4096))]
pub(crate) struct AlignedStack<const N: usize>([u8; N]);

#[unsafe(no_mangle)]
pub(crate) static mut PF_STACK: AlignedStack<PF_STACK_BYTES> = AlignedStack([0; PF_STACK_BYTES]);
pub(crate) const PF_STACK_BYTES: usize = 16384;
#[unsafe(no_mangle)]
pub(crate) static mut IRQ_STACK: AlignedStack<16384> = AlignedStack([0; 16384]);
#[unsafe(no_mangle)]
pub(crate) static mut MAIN_STACK: AlignedStack<32768> = AlignedStack([0; 32768]);

#[inline(always)]
pub(crate) fn dos_data() -> &'static mut DosDllData {
    unsafe { &mut *(&raw mut DOS_DATA).cast::<DosDllData>() }
}

#[inline(always)]
pub(crate) fn pm_vectors_addr() -> u32 {
    (&raw const PM_VECTORS_DATA) as u32
}

#[inline(always)]
pub(crate) fn exc_ctx_addr() -> u32 {
    (&raw const EXC_CTX_DATA) as u32
}

#[inline(always)]
pub(crate) fn main_stack_top() -> u32 {
    (&raw const MAIN_STACK).cast::<u8>().wrapping_add(32768) as u32
}

#[inline(always)]
pub(crate) fn user_pf_ctx_mut() -> &'static mut Regs {
    unsafe { &mut *(&raw mut USER_PF_CTX_DATA) }
}

use crate::{
    flat_read_u8, flat_read_u16, flat_read_u32, flat_write_u8, flat_write_u16, flat_write_u32,
    ldt_read_sel, os_syscall5,
};

const SYS_SIGRETURN: u32 = 119;
const SLOT_RESUME_CONTINUATION_OFF: u16 = ROM_VEC_OFF + 256 + 0x02;
const SLOT_MOUSE_CB_RET_OFF: u16 = ROM_VEC_OFF + 256 + 0x13;
const SYNTHETIC_HOST_IRET_EIP: u32 = 0;

#[repr(C)]
struct MouseCbSaved {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rbp: u64,
    cb_is_pm: u8,
}

static mut MOUSE_CB_SAVED: MouseCbSaved = MouseCbSaved {
    rax: 0, rbx: 0, rcx: 0, rdx: 0, rsi: 0, rdi: 0, rbp: 0, cb_is_pm: 0,
};

const BDA_BASE: u32 = 0x0400;
const BDA_KB_FLAGS: u32 = BDA_BASE + 0x17;
const BDA_KB_FLAGS2: u32 = BDA_BASE + 0x18;
const BDA_KB_HEAD: u32 = BDA_BASE + 0x1A;
const BDA_KB_TAIL: u32 = BDA_BASE + 0x1C;
const BDA_KB_RING_FIRST: u16 = 0x001E;
const BDA_KB_RING_END: u16 = 0x003E;
const BDA_MOTOR_STAT: u32 = BDA_BASE + 0x3F;
const BDA_MOTOR_TO: u32 = BDA_BASE + 0x40;
const BDA_TICK_COUNT: u32 = BDA_BASE + 0x6C;
const BDA_KB_FLAGS3: u32 = BDA_BASE + 0x96;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Pm,
    Rm,
}

#[inline]
fn current_side(regs: &Regs) -> Side {
    if (regs.frame.rflags & u64::from(eflags::VM_FLAG)) != 0 {
        Side::Rm
    } else {
        Side::Pm
    }
}

/// When the kernel must next enter DOS.DLL for the client resuming in
/// `regs` (it also enters for keys, mouse and device lines). An interrupt or
/// mouse callback it can take: now. One waiting for the client to enable
/// interrupts: latch VIP, so its `STI` (or the closing of its window) comes
/// here and delivers it; the timer alone need not wake DOS.DLL meanwhile.
///
/// The chipset's armed deadline stays the device one (port writes resync
/// when they move it earlier); only the kernel's wake-up differs.
pub(crate) fn wake_deadline(chip: &mut pc_chipset::PcChipset, regs: &mut Regs, now_ns: u64) -> u64 {
    let audio = crate::audio::next_deadline_ns(now_ns);
    let vga = crate::video::next_deadline_ns(now_ns);
    let periodic = audio.min(vga);
    let devices = chip.next_deadline_ns().min(periodic);
    chip.set_armed_deadline_ns(devices);
    let waiting = chip.vpic.peek().is_some() || mouse_cb_due();
    if !waiting {
        regs.frame.rflags &= !u64::from(eflags::VIP_FLAG);
        devices
    } else if vif(regs) {
        regs.frame.rflags &= !u64::from(eflags::VIP_FLAG);
        // At the nesting limit the poll refuses: the client unwinds first.
        if can_nest(&dos_data().locked_stack) { now_ns } else { devices }
    } else {
        regs.frame.rflags |= u64::from(eflags::VIP_FLAG);
        periodic
    }
}

/// Room on the locked stack for one more delivery's continuations.
fn can_nest(ls: &SharedLockedStack) -> bool {
    (ls.depth as usize) + 2 < dos_abi::MAX_CONTINUATIONS
}

/// A mouse callback is owed: its condition mask matched, none is running.
static mut MOUSE_CB_READY: bool = false;
static mut MOUSE_CB_IN_FLIGHT: bool = false;

fn mouse_cb_due() -> bool {
    unsafe { MOUSE_CB_READY && !MOUSE_CB_IN_FLIGHT }
}

#[inline]
fn vif(regs: &Regs) -> bool {
    (regs.frame.rflags & u64::from(eflags::VIF_FLAG)) != 0
}

#[inline]
fn guest_flags(regs: &Regs) -> u32 {
    let f = regs.flags32();
    let v = (f & eflags::VIF_FLAG) != 0;
    (f & !(eflags::IF_FLAG | eflags::VIF_FLAG))
        | if v { eflags::IF_FLAG } else { 0 }
}

#[inline]
fn apply_guest_flags(regs: &mut Regs, image: u32) {
    let want_vif = (image & eflags::IF_FLAG) != 0;
    let vm = regs.flags32() & eflags::VM_FLAG;
    let viopl = regs.flags32() & eflags::IOPL_MASK;
    let mut nf = (image & !(eflags::IF_FLAG | eflags::VIF_FLAG | eflags::VM_FLAG | eflags::IOPL_MASK))
        | vm
        | eflags::IF_FLAG
        | viopl;
    if want_vif {
        nf |= eflags::VIF_FLAG;
    }
    regs.set_flags32(nf);
}

#[inline]
fn seg_base_and_32(sel: u16) -> (u32, bool) {
    if (sel & 4) == 0 {
        return (0, true);
    }
    let Some(d) = ldt_read_sel(sel) else {
        return (0, true);
    };
    let b0 = ((d >> 16) & 0xFFFF) as u32;
    let b1 = ((d >> 32) & 0xFF) as u32;
    let b2 = ((d >> 56) & 0xFF) as u32;
    let is32 = (d & (1u64 << 54)) != 0;
    (b0 | (b1 << 16) | (b2 << 24), is32)
}

#[inline]
fn cursor_get(s: &StackCursors, side: Side) -> Option<(u16, u32)> {
    match side {
        Side::Pm => s.pm(),
        Side::Rm => s.rm(),
    }
}

#[inline]
fn cursor_select(s: &StackCursors, side: Side, live_side: Side, live: (u16, u32), fresh: (u16, u32)) -> (u16, u32) {
    match cursor_get(s, side) {
        Some(_) if side == live_side => live,
        Some(saved) => saved,
        None => fresh,
    }
}

#[inline]
fn cursor_suspend(s: &mut StackCursors, side: Side, live: (u16, u32)) {
    match side {
        Side::Pm => if s.pm_active != 0 { s.set_pm(Some(live)); },
        Side::Rm => if s.rm_active != 0 { s.set_rm(Some(live)); },
    }
}

#[inline]
fn capture_continuation(regs: &Regs, stacks: StackCursors) -> HostContinuation {
    HostContinuation {
        rip: regs.frame.rip,
        cs: regs.frame.cs,
        rflags: regs.frame.rflags,
        rsp: regs.frame.rsp,
        ss: regs.frame.ss,
        segments: [regs.ds, regs.es, regs.fs, regs.gs],
        stacks,
    }
}

#[inline]
fn restore_continuation_regs(c: &HostContinuation, regs: &mut Regs) {
    regs.frame.rip = c.rip;
    regs.frame.cs = c.cs;
    regs.frame.rflags = c.rflags;
    regs.frame.rsp = c.rsp;
    regs.frame.ss = c.ss;
    [regs.ds, regs.es, regs.fs, regs.gs] = c.segments;
}

#[inline]
fn client_use32() -> bool {
    unsafe { flat_read_u8(DPMI_CLIENT_USE32) != 0 }
}

#[inline]
fn host_stack_pm_seg() -> u16 {
    if client_use32() { HOST_STACK_PM32_SEL } else { HOST_STACK_PM16_SEL }
}

fn enter_pm_at(ls: &mut SharedLockedStack, regs: &mut Regs, cursor: Option<(u16, u32)>) -> (u16, u32) {
    let fresh = (host_stack_pm_seg(), ls.pm_fresh_sp);
    let pm_cursor = cursor.unwrap_or_else(|| {
        let cur_ss = regs.stack_seg();
        if current_side(regs) == Side::Pm && (cur_ss == dos_abi::LOW_MEM_SEL || cur_ss == ROM_SEL) {
            fresh
        } else {
            cursor_select(&ls.stacks, Side::Pm, current_side(regs), (cur_ss, regs.sp32()), fresh)
        }
    });
    let save = capture_continuation(regs, ls.stacks);
    ls.push(save);
    cursor_suspend(&mut ls.stacks, current_side(regs), (regs.stack_seg(), regs.sp32()));
    ls.stacks.set_pm(Some(pm_cursor));
    regs.clear_flag32(eflags::TF_FLAG);
    regs.frame.ss = u64::from(pm_cursor.0);
    regs.frame.rsp = u64::from(pm_cursor.1);
    regs.frame.rflags &= !u64::from(eflags::VM_FLAG);
    pm_cursor
}

fn enter_rm(ls: &mut SharedLockedStack, regs: &mut Regs) {
    let fresh = (ls.rm_fresh_seg, u32::from(ls.rm_fresh_sp));
    let rm_dest = cursor_select(&ls.stacks, Side::Rm, current_side(regs), (regs.stack_seg(), regs.sp32()), fresh);
    let save = capture_continuation(regs, ls.stacks);
    ls.push(save);
    if current_side(regs) == Side::Pm && client_use32() {
        ls.stacks.set_pm(Some((regs.stack_seg(), regs.sp32())));
    } else {
        cursor_suspend(&mut ls.stacks, current_side(regs), (regs.stack_seg(), regs.sp32()));
    }
    ls.stacks.set_rm(Some(rm_dest));
    regs.clear_flag32(eflags::TF_FLAG);
    regs.frame.ss = u64::from(rm_dest.0);
    regs.frame.rsp = u64::from(rm_dest.1);
    regs.frame.rflags |= u64::from(eflags::VM_FLAG);
}

/// Whether the client runs inside a hardware IRQ handler (the mode
/// `user_irq_dispatch` reports to the kernel: 0 = left, 1 = entered).
pub(crate) static mut IN_HW_IRQ: bool = false;

/// Reflect a VM86 exception `vector` through the client's IVT, as the CPU
/// does in real mode: push FLAGS (TF included) / CS / IP, clear IF and TF.
/// `false` (nothing changed): the vector still points at the ROM default.
pub(crate) fn reflect_vm86_exception(regs: &mut Regs, vector: u8, tf: bool) -> bool {
    if is_ivt_default(vector) {
        return false;
    }
    let flags = guest_flags(regs) as u16 | if tf { eflags::TF_FLAG as u16 } else { 0 };
    vm86_push(regs, flags);
    vm86_push(regs, regs.code_seg());
    vm86_push(regs, regs.ip32() as u16);
    regs.frame.rflags &= !u64::from(eflags::VIF_FLAG | eflags::TF_FLAG);
    let ivt_off = unsafe { flat_read_u16(u32::from(vector) * 4) };
    let ivt_seg = unsafe { flat_read_u16(u32::from(vector) * 4 + 2) };
    regs.set_cs32(u32::from(ivt_seg));
    regs.set_ip32(u32::from(ivt_off));
    true
}

fn vm86_push(regs: &mut Regs, val: u16) {
    let sp = (regs.sp32() as u16).wrapping_sub(2);
    regs.set_sp32((regs.sp32() & !0xFFFF) | u32::from(sp));
    let addr = (u32::from(regs.stack_seg()) << 4) + u32::from(sp);
    unsafe { flat_write_u16(addr, val) };
}

fn vm86_pop(regs: &mut Regs) -> u16 {
    let sp = regs.sp32() as u16;
    let addr = (u32::from(regs.stack_seg()) << 4) + u32::from(sp);
    let val = unsafe { flat_read_u16(addr) };
    regs.set_sp32((regs.sp32() & !0xFFFF) | u32::from(sp.wrapping_add(2)));
    val
}

fn push_farret_frame(regs: &mut Regs, handler_is_32: bool, eip: u32, cs: u16) {
    let ss = regs.frame.ss as u16;
    let (base, stack_is_32) = seg_base_and_32(ss);
    let frame_size: u32 = if handler_is_32 { 8 } else { 4 };
    let sp_in = regs.sp32();
    let sp = if stack_is_32 {
        sp_in.wrapping_sub(frame_size)
    } else {
        (sp_in & !0xFFFF) | u32::from((sp_in as u16).wrapping_sub(frame_size as u16))
    };
    let eff_sp = if stack_is_32 { sp } else { sp & 0xFFFF };
    let addr = base.wrapping_add(eff_sp);
    unsafe {
        if handler_is_32 {
            flat_write_u32(addr, eip);
            flat_write_u32(addr + 4, u32::from(cs));
        } else {
            flat_write_u16(addr, eip as u16);
            flat_write_u16(addr + 2, cs);
        }
    }
    regs.set_sp32(sp);
}

#[inline]
const fn dpmi_chain_off(vector: u8) -> Option<u32> {
    match vector {
        0x16 => Some(0x0808),
        0x1A => Some(0x0810),
        0x1C => Some(0x0818),
        0x28 => Some(0x0820),
        0x4B => Some(0x0828),
        0x21 => Some(0x0830),
        _ => None,
    }
}

#[inline]
const fn is_default_pm_vector(vector: u8, sel: u16, off: u32) -> bool {
    if sel == ROM_SEL && off == (ROM_VEC_OFF as u32) + (vector as u32) {
        return true;
    }
    if let Some(chain_off) = dpmi_chain_off(vector) {
        if sel == USER_INT_SEL && off == chain_off {
            return true;
        }
    }
    false
}

fn push_iret_frame(regs: &mut Regs, frame_use32: bool, eip: u32, cs: u16, flags: u32) {
    let ss = regs.frame.ss as u16;
    let (base, stack_is_32) = seg_base_and_32(ss);
    let frame_size: u32 = if frame_use32 { 12 } else { 6 };
    let sp_in = regs.sp32();
    let sp = if stack_is_32 {
        sp_in.wrapping_sub(frame_size)
    } else {
        (sp_in & !0xFFFF) | u32::from((sp_in as u16).wrapping_sub(frame_size as u16))
    };
    let eff_sp = if stack_is_32 { sp } else { sp & 0xFFFF };
    let addr = base.wrapping_add(eff_sp);
    unsafe {
        if frame_use32 {
            flat_write_u32(addr, eip);
            flat_write_u32(addr + 4, u32::from(cs));
            flat_write_u32(addr + 8, flags);
        } else {
            flat_write_u16(addr, eip as u16);
            flat_write_u16(addr + 2, cs);
            flat_write_u16(addr + 4, flags as u16);
        }
    }
    regs.set_sp32(sp);
}

fn pop_iret_frame(regs: &mut Regs, frame_use32: bool) -> (u32, u16, u32) {
    let ss = regs.frame.ss as u16;
    let (base, stack_is_32) = seg_base_and_32(ss);
    let frame_size: u32 = if frame_use32 { 12 } else { 6 };
    let sp_in = regs.sp32();
    let eff_sp = if stack_is_32 { sp_in } else { sp_in & 0xFFFF };
    let addr = base.wrapping_add(eff_sp);
    let frame = unsafe {
        if frame_use32 {
            (flat_read_u32(addr), flat_read_u32(addr + 4) as u16, flat_read_u32(addr + 8))
        } else {
            (u32::from(flat_read_u16(addr)), flat_read_u16(addr + 2), u32::from(flat_read_u16(addr + 4)))
        }
    };
    let new_sp = if stack_is_32 {
        sp_in.wrapping_add(frame_size)
    } else {
        (sp_in & !0xFFFF) | u32::from((sp_in as u16).wrapping_add(frame_size as u16))
    };
    regs.set_sp32(new_sp);
    frame
}

fn reflect_int_to_real_mode(ls: &mut SharedLockedStack, regs: &mut Regs, vector: u8) {
    let ret_flags = guest_flags(regs) as u16;
    enter_rm(ls, regs);
    let ivt_off = unsafe { flat_read_u16(u32::from(vector) * 4) };
    let ivt_seg = unsafe { flat_read_u16(u32::from(vector) * 4 + 2) };
    vm86_push(regs, ret_flags);
    vm86_push(regs, ROM_SEG);
    vm86_push(regs, SLOT_RESUME_CONTINUATION_OFF);
    regs.frame.cs = u64::from(ivt_seg);
    regs.frame.rip = u64::from(ivt_off);
    let new_flags = regs.flags32() & !eflags::VIF_FLAG;
    regs.set_flags32(new_flags);
}

static mut BIOS_KEYBOARD: lib::keyboard::State = lib::keyboard::State::new();

fn layout_from_u8(id: u8) -> lib::keyboard::Layout {
    match id {
        1 => lib::keyboard::Layout::De,
        2 => lib::keyboard::Layout::It,
        3 => lib::keyboard::Layout::Ru,
        4 => lib::keyboard::Layout::Pl,
        _ => lib::keyboard::Layout::Us,
    }
}

fn enhanced_key_word(key: u8) -> u16 {
    match key {
        0x1C => 0xE00D,
        0x35 => 0xE02F,
        _ => (u16::from(key) << 8) | 0x00E0,
    }
}

fn alt_key_word(key: u8, e0: bool) -> u16 {
    match key {
        0x3B..=0x44 => u16::from(0x68 + (key - 0x3B)) << 8,
        0x57 => 0x8B00,
        0x58 => 0x8C00,
        _ if e0 => enhanced_key_word(key),
        _ => u16::from(key) << 8,
    }
}

fn handle_default_int08_32(chip: &mut pc_chipset::PcChipset) {
    unsafe {
        let ticks = flat_read_u32(BDA_TICK_COUNT).wrapping_add(1);
        flat_write_u32(BDA_TICK_COUNT, ticks);
        let motor = flat_read_u8(BDA_MOTOR_TO);
        if motor != 0 {
            let next = motor - 1;
            flat_write_u8(BDA_MOTOR_TO, next);
            if next == 0 {
                let stat = flat_read_u8(BDA_MOTOR_STAT) & 0xF0;
                flat_write_u8(BDA_MOTOR_STAT, stat);
            }
        }
    }
    chip.vpic.master_ocw2(0x60);
}

pub(crate) fn finish_int09_scancode(sc: u8, chip: &mut pc_chipset::PcChipset) {
    if sc == 0xE0 {
        unsafe {
            let f3 = flat_read_u8(BDA_KB_FLAGS3);
            flat_write_u8(BDA_KB_FLAGS3, f3 | 0x02);
        }
        chip.vpic.master_ocw2(0x61);
        return;
    }
    if sc == 0xE1 {
        chip.vpic.master_ocw2(0x61);
        return;
    }

    let e0 = unsafe {
        let f3 = flat_read_u8(BDA_KB_FLAGS3);
        flat_write_u8(BDA_KB_FLAGS3, f3 & !0x02);
        (f3 & 0x02) != 0
    };
    let pressed = (sc & 0x80) == 0;
    let code = (sc & 0x7F) | if e0 { 0x80 } else { 0 };
    let layout = layout_from_u8(crate::dos_data().keyboard_layout);
    let cp = lib::codepage::codepage(crate::dos_data().codepage)
        .unwrap_or_else(|| lib::codepage::codepage(437).unwrap());
    let keyboard = unsafe { &mut *(&raw mut BIOS_KEYBOARD) };
    let event = keyboard.feed(layout, code, pressed);

    let f1 = u8::from(keyboard.down(0x36, false))
        | (u8::from(keyboard.down(0x2A, false)) << 1)
        | (u8::from(keyboard.ctrl()) << 2)
        | (u8::from(keyboard.alt()) << 3)
        | (u8::from(keyboard.scroll) << 4)
        | (u8::from(keyboard.num) << 5)
        | (u8::from(keyboard.caps) << 6);
    let f2 = u8::from(keyboard.down(0x1D, false))
        | (u8::from(keyboard.down(0x38, false)) << 1);
    unsafe {
        flat_write_u8(BDA_KB_FLAGS, f1);
        flat_write_u8(BDA_KB_FLAGS2, f2);
        let f3 = flat_read_u8(BDA_KB_FLAGS3);
        flat_write_u8(
            BDA_KB_FLAGS3,
            (f3 & !0x0C)
                | (u8::from(keyboard.down(0x1D, true)) << 2)
                | (u8::from(keyboard.down(0x38, true)) << 3),
        );
    }

    if !event.pressed
        || matches!(event.scan, 0x1D | 0x2A | 0x36 | 0x38 | 0x3A | 0x45 | 0x46)
        || (event.dead && event.length == 0)
    {
        chip.vpic.master_ocw2(0x61);
        return;
    }

    let alt_shortcut = keyboard.alt() && !keyboard.altgr();
    for index in 0..event.length.max(1) {
        let asc = if event.length == 0 {
            0
        } else {
            let ch = if event.text[index] == '\n' { '\r' } else { event.text[index] };
            cp.encode_exact(ch).unwrap_or(b'?')
        };
        let word = if alt_shortcut {
            alt_key_word(event.scan, event.extended)
        } else if event.extended {
            enhanced_key_word(event.scan)
        } else {
            (u16::from(event.scan) << 8) | u16::from(asc)
        };
        unsafe {
            let tail = flat_read_u16(BDA_KB_TAIL);
            let next = if tail + 2 >= BDA_KB_RING_END { BDA_KB_RING_FIRST } else { tail + 2 };
            let head = flat_read_u16(BDA_KB_HEAD);
            if next != head {
                flat_write_u16(BDA_BASE + u32::from(tail), word);
                flat_write_u16(BDA_KB_TAIL, next);
            }
        }
    }
    chip.vpic.master_ocw2(0x61);
}

fn handle_default_int09_32(chip: &mut pc_chipset::PcChipset) {
    let sc = chip.vkbd.read_port60();
    finish_int09_scancode(sc, chip);
}

#[inline]
fn is_ivt_default(vec: u8) -> bool {
    unsafe { flat_read_u16(u32::from(vec) * 4 + 2) == ROM_SEG }
}

/// Access (and lazily initialize) the Ring-3 `PcChipset` in `.bss`.
pub(crate) fn chipset_mut(now_ns: u64) -> &'static mut pc_chipset::PcChipset {
    let chip = unsafe { &mut *(&raw mut CHIPSET_DATA).cast::<pc_chipset::PcChipset>() };
    if chip.active == 0 {
        let sb_hw = unsafe { core::ptr::read_volatile(&dos_runtime().sb_hw_present) != 0 };
        *chip = pc_chipset::PcChipset::new_at(now_ns, sb_hw);
    }
    chip
}

static mut DOS_VIOPL: u8 = 1;
static mut DOS_XMS_REPORT_LIMIT: u16 = u16::MAX;
static mut DOS_LAST_CHILD_STATUS: u16 = 0;
static mut DOS_CPU_LIMIT: u8 = 0;

#[inline(always)]
pub(crate) fn viopl() -> u8 {
    unsafe { core::ptr::read_volatile(&raw const DOS_VIOPL) }
}

#[inline(always)]
pub(crate) fn set_viopl(v: u8) {
    unsafe { core::ptr::write_volatile(&raw mut DOS_VIOPL, v) }
}

#[inline(always)]
pub(crate) fn xms_report_limit() -> u16 {
    unsafe { core::ptr::read_volatile(&raw const DOS_XMS_REPORT_LIMIT) }
}

#[inline(always)]
pub(crate) fn set_xms_report_limit(v: u16) {
    unsafe { core::ptr::write_volatile(&raw mut DOS_XMS_REPORT_LIMIT, v) }
}

#[inline(always)]
pub(crate) fn last_child_status() -> u16 {
    unsafe { core::ptr::read_volatile(&raw const DOS_LAST_CHILD_STATUS) }
}

#[inline(always)]
pub(crate) fn set_last_child_status(v: u16) {
    unsafe { core::ptr::write_volatile(&raw mut DOS_LAST_CHILD_STATUS, v) }
}

#[inline(always)]
pub(crate) fn cpu_limit() -> u8 {
    unsafe { core::ptr::read_volatile(&raw const DOS_CPU_LIMIT) }
}

pub(crate) fn set_cpu_limit(percent: u8) {
    unsafe { core::ptr::write_volatile(&raw mut DOS_CPU_LIMIT, percent) };
    let _ = crate::os_syscall3(dos_abi::SYS_SET_CPU_LIMIT, u32::from(percent), 0, 0);
}

#[inline(always)]
pub(crate) fn dos_runtime() -> &'static mut dos_abi::DosRuntimePage {
    unsafe { &mut *(dos_abi::DOS_RUNTIME_VA as usize as *mut dos_abi::DosRuntimePage) }
}

#[inline]
pub(crate) fn fallback_now_ns() -> u64 {
    unsafe { core::ptr::read_volatile(&dos_runtime().fallback_now) }
}

fn pick_pending_vec(chip: &mut pc_chipset::PcChipset, regs: &mut Regs) -> Option<u8> {
    let has_vif = vif(regs);
    let candidate = chip.vpic.peek();

    if !has_vif {
        if candidate.is_some() {
            regs.frame.rflags |= u64::from(eflags::VIP_FLAG);
        } else {
            regs.frame.rflags &= !u64::from(eflags::VIP_FLAG);
        }
        return None;
    }

    let Some(irq) = candidate else {
        regs.frame.rflags &= !u64::from(eflags::VIP_FLAG);
        return None;
    };

    chip.vpic.ack(irq);
    regs.frame.rflags &= !u64::from(eflags::VIP_FLAG);
    let vec = if irq < 8 { 0x08 + irq } else { 0x70 + (irq - 8) };
    Some(vec)
}

fn deliver_pm_irq(
    ls: &mut SharedLockedStack,
    regs: &mut Regs,
    chip: &mut pc_chipset::PcChipset,
    vector: u8,
) -> u32 {
    let pm_addr = pm_vectors_addr() + u32::from(vector) * 8;
    let off = unsafe { flat_read_u32(pm_addr) };
    let sel = unsafe { flat_read_u16(pm_addr + 4) };
    let default_vector = sel == ROM_SEL && off == u32::from(ROM_VEC_OFF) + u32::from(vector);

    // 32-bit Ring-3 fast path for completely unhooked INT 08h / INT 09h:
    // avoids PM→RM→BIOS.ROM→PM round-trips altogether.
    if default_vector && is_ivt_default(vector) {
        if vector == 0x08 && unsafe { flat_read_u8(0x177B) } == 0 && is_ivt_default(0x1C) {
            handle_default_int08_32(chip);
            return 2; // leave IN_HW_IRQ_CONTEXT unchanged
        }
        if vector == 0x09 && is_ivt_default(0x15) {
            handle_default_int09_32(chip);
            return 2;
        }
    }

    let handler_use32 = client_use32();
    let in_pm = current_side(regs) == Side::Pm;
    if default_vector {
        if !in_pm {
            // Already in VM86 with no PM handler hooked for this IRQ: deliver
            // directly on the guest's real-mode stack via IVT[vector], matching
            // real hardware without touching the DPMI locked-stack continuations.
            let flags = guest_flags(regs) as u16;
            vm86_push(regs, flags);
            vm86_push(regs, regs.code_seg());
            vm86_push(regs, regs.ip32() as u16);
            regs.frame.rflags &= !u64::from(eflags::VIF_FLAG | eflags::TF_FLAG);
            let ivt_off = unsafe { flat_read_u16(u32::from(vector) * 4) };
            let ivt_seg = unsafe { flat_read_u16(u32::from(vector) * 4 + 2) };
            regs.set_cs32(u32::from(ivt_seg));
            regs.set_ip32(u32::from(ivt_off));
            return 2;
        }
        // In PM with no PM handler hooked: reflect directly to VM86 via one
        // locked-stack continuation without mutating the client's PM stack.
        reflect_int_to_real_mode(ls, regs, vector);
        return 1;
    }
    let use32 = client_use32();
    let on_client_pm_stack = in_pm
        && regs.stack_seg() != dos_abi::LOW_MEM_SEL
        && regs.code_seg() != ROM_SEL;
    let nested_on_pm = on_client_pm_stack && (use32 || ls.stacks.pm_active != 0);

    if nested_on_pm {
        let save = capture_continuation(regs, ls.stacks);
        ls.push(save);
        if use32 {
            ls.stacks.set_pm(Some((regs.stack_seg(), regs.sp32())));
        }
        regs.clear_flag32(eflags::TF_FLAG);
    } else {
        let cursor = if use32 || ls.stacks.pm_active != 0 {
            let fp = unsafe { flat_read_u16(DPMI_ACTIVE_FRAME) };
            let active = if fp != 0 {
                let saved_ss = unsafe { flat_read_u16(u32::from(fp) + 0x40) };
                let saved_esp = unsafe { flat_read_u32(u32::from(fp) + 0x44) };
                (saved_ss != 0 && saved_ss != dos_abi::LOW_MEM_SEL).then_some((saved_ss, saved_esp))
            } else {
                None
            };
            active.or_else(|| {
                if !use32 {
                    return None;
                }
                let raw_ss = unsafe { flat_read_u16(DPMI_RAW_PM_SS) };
                let raw_esp = unsafe { flat_read_u32(DPMI_RAW_PM_ESP) };
                (raw_ss != 0 && raw_ss != dos_abi::LOW_MEM_SEL && raw_esp >= 0x200)
                    .then_some((raw_ss, raw_esp))
            })
        } else {
            None
        };
        enter_pm_at(ls, regs, cursor);
        regs.ds = 0;
        regs.es = 0;
        regs.fs = 0;
        regs.gs = 0;
    }

    push_iret_frame(
        regs,
        handler_use32,
        u32::from(SLOT_RESUME_CONTINUATION_OFF),
        ROM_SEL,
        guest_flags(regs),
    );

    let viopl = u32::from(viopl().clamp(1, 3)) << eflags::IOPL_SHIFT;
    regs.frame.rflags &= !u64::from(eflags::VM_FLAG | eflags::VIF_FLAG | eflags::TF_FLAG);
    regs.frame.rflags = (regs.frame.rflags & !u64::from(eflags::IOPL_MASK)) | u64::from(viopl);
    regs.frame.cs = u64::from(sel);
    regs.frame.rip = u64::from(off);
    1
}

fn resume_continuation_from_stub(ls: &mut SharedLockedStack, regs: &mut Regs) -> u32 {
    let current_status = regs.flags32() & eflags::STATUS_MASK;
    let save = ls.pop();
    let resumes_to_host_iret =
        save.cs as u16 == ROM_SEL && save.rip as u32 == SYNTHETIC_HOST_IRET_EIP;
    let was_outermost = save.stacks.is_empty();
    restore_continuation_regs(&save, regs);
    ls.stacks = save.stacks;

    let continuation_vif = vif(regs);
    if resumes_to_host_iret {
        let use32 = client_use32();
        let (ret_eip, ret_cs, ret_flags) = pop_iret_frame(regs, use32);
        regs.set_ip32(ret_eip);
        regs.set_cs32(u32::from(ret_cs));
        apply_guest_flags(regs, (ret_flags & !eflags::STATUS_MASK) | current_status);
        let f = if continuation_vif {
            regs.flags32() | eflags::VIF_FLAG
        } else {
            regs.flags32() & !eflags::VIF_FLAG
        };
        regs.set_flags32(f);
    }

    if was_outermost { 0 } else { 2 }
}

fn apply_mouse_packet(dx: i16, dy: i16, buttons: u8) {
    let mut buf = [0u8; dos_abi::SharedMouseState::SIZE];
    unsafe {
        core::ptr::copy_nonoverlapping(
            dos_abi::DLL_MOUSE_STATE_ADDR as usize as *const u8,
            buf.as_mut_ptr(),
            buf.len(),
        );
    }
    let mut sm = dos_abi::SharedMouseState::from_bytes(buf);
    if sm.initialized == 0 {
        sm = dos_abi::SharedMouseState::reset_state();
    }
    sm.accum_dx = sm.accum_dx.saturating_add(dx as i32);
    sm.accum_dy = sm.accum_dy.saturating_add(dy as i32);
    sm.x = (sm.x as i32 + dx as i32).clamp(sm.min_x as i32, sm.max_x as i32) as i16;
    sm.y = (sm.y as i32 + dy as i32).clamp(sm.min_y as i32, sm.max_y as i32) as i16;
    let prev = sm.buttons;
    let cur = buttons;
    sm.buttons = cur;

    if sm.show_count <= 0 {
        let mode = unsafe { flat_read_u8(0x0449) & 0x7F };
        if !matches!(mode, 0..=3 | 7) {
            sm.drawn_at = 0xFFFF;
        } else {
            let col = (sm.x >> 3) as u32;
            let row = (sm.y >> 3) as u32;
            if col < 80 && row < 25 {
                let offset = (row * 80 + col) as u16;
                if sm.drawn_at != offset {
                    if sm.drawn_at != 0xFFFF {
                        let old_cell = 0xB8000u32 + u32::from(sm.drawn_at) * 2 + 1;
                        crate::video::mouse_write_text_attr(old_cell, sm.saved_attr);
                    }
                    let cell = 0xB8000u32 + u32::from(offset) * 2;
                    sm.saved_attr = crate::video::mouse_read_text_attr(cell);
                    crate::video::mouse_write_text_attr(cell + 1, sm.saved_attr ^ 0x77);
                    sm.drawn_at = offset;
                }
            }
        }
    }

    let mut cond: u16 = 0;
    if dx != 0 || dy != 0 { cond |= 0x01; }
    let pressed = !prev & cur;
    let released = prev & !cur;
    for button in 0..3 {
        let bit = 1u8 << button;
        if pressed & bit != 0 {
            sm.press_count[button] = sm.press_count[button].saturating_add(1);
            sm.last_press_x[button] = sm.x;
            sm.last_press_y[button] = sm.y;
        }
        if released & bit != 0 {
            sm.release_count[button] = sm.release_count[button].saturating_add(1);
            sm.last_release_x[button] = sm.x;
            sm.last_release_y[button] = sm.y;
        }
    }
    if pressed  & 0x01 != 0 { cond |= 0x02; }
    if released & 0x01 != 0 { cond |= 0x04; }
    if pressed  & 0x02 != 0 { cond |= 0x08; }
    if released & 0x02 != 0 { cond |= 0x10; }
    if pressed  & 0x04 != 0 { cond |= 0x20; }
    if released & 0x04 != 0 { cond |= 0x40; }

    sm.pending_cond |= cond;
    sm.last_dx = sm.last_dx.saturating_add(dx);
    sm.last_dy = sm.last_dy.saturating_add(dy);
    let out = sm.to_bytes();
    unsafe {
        core::ptr::copy_nonoverlapping(
            out.as_ptr(),
            dos_abi::DLL_MOUSE_STATE_ADDR as usize as *mut u8,
            out.len(),
        );
        MOUSE_CB_READY = sm.initialized != 0 && (sm.cb_mask & sm.pending_cond) != 0;
    }
}

fn poll_event_ring(
    ls: &mut SharedLockedStack,
    regs: &mut Regs,
    chip: &mut pc_chipset::PcChipset,
    now_ns: u64,
) -> u32 {
    let ring = &mut dos_runtime().event_ring;
    crate::audio::tick(now_ns, &mut chip.vpic);
    crate::voodoo::tick_vblank(now_ns);
    if crate::video::tick_present(now_ns, chip.vpic.peek().is_some()) {
        crate::audio::tick(crate::burst::dos_chipset_now_ns(), &mut chip.vpic);
    }
    while let Some((kind, payload)) = ring.pop64() {
        match kind {
            USER_EV_KEY => chip.vkbd.push_key(payload as u8, (payload & 0x0100) == 0),
            USER_EV_HW_IRQ_RAISE => chip.vpic.raise(payload as u8),
            USER_EV_HW_IRQ_CLEAR => chip.vpic.clear_request(payload as u8),
            USER_EV_MOUSE => {
                let buttons = (payload & 0xFF) as u8;
                let dx = ((payload >> 8) & 0xFFFF) as u16 as i16;
                let dy = ((payload >> 24) & 0xFFFF) as u16 as i16;
                apply_mouse_packet(dx, dy, buttons);
            }
            USER_EV_TICK | USER_EV_VIP | USER_EV_PIC_SYNC => {}
            _ => {}
        }
    }

    if chip.vpit.take_pending_irqs(now_ns) > 0 {
        chip.vpic.raise(0);
    }
    if chip.vrtc.take_pending_irqs(now_ns) > 0 {
        chip.vpic.raise(8);
    }
    if !chip.kbd_irq_busy() && chip.vkbd.try_surface(now_ns) {
        chip.vpic.raise(1);
    }
    if crate::uart::poll_irq() {
        chip.vpic.raise(4);
    }

    loop {
        if !can_nest(ls) {
            if chip.vpic.peek().is_some() {
                regs.frame.rflags |= u64::from(eflags::VIP_FLAG);
            }
            return 2;
        }
        let Some(vec) = pick_pending_vec(chip, regs) else {
            if vif(regs) && mouse_cb_due() {
                deliver_mouse_callback(ls, regs);
            }
            return 2;
        };
        let mode = deliver_pm_irq(ls, regs, chip, vec);
        if mode != 2 {
            return mode;
        }
        if !chip.kbd_irq_busy() && chip.vkbd.try_surface(now_ns) {
            chip.vpic.raise(1);
        }
    }
}

fn enter_dpmi_host_int(regs: &mut Regs, vector: u8) {
    push_iret_frame(regs, true, regs.ip32(), regs.code_seg(), guest_flags(regs));
    regs.clear_flag32(eflags::TF_FLAG);
    regs.set_cs32(u32::from(USER_INT_SEL));
    regs.set_ip32(u32::from(vector) * 8);
}

/// Service default emulated VGA palette calls in the original protected-mode
/// address context. Reflecting through the real-mode IVT would interpret the
/// client's ES selector as a paragraph address for pointer-bearing services.
fn handle_pm_palette(regs: &mut Regs) -> bool {
    if !matches!(regs.rax as u16 >> 8, 0x10 | 0x4F) || !is_ivt_default(0x10) {
        return false;
    }
    let mut eax = regs.rax as u32;
    let mut ebx = regs.rbx as u32;
    let mut ecx = regs.rcx as u32;
    let mut edx = regs.rdx as u32;
    let mut edi = regs.rdi as u32;
    let mut ebp = regs.rbp as u32;
    let mut es = regs.es as u16;
    if !crate::video::handle_int10(
        false, client_use32(), &mut eax, &mut ebx, &mut ecx, &mut edx,
        &mut edi, &mut ebp, &mut es,
    ) {
        return false;
    }
    regs.rax = u64::from(eax);
    regs.rbx = u64::from(ebx);
    regs.rcx = u64::from(ecx);
    regs.rdx = u64::from(edx);
    regs.rdi = u64::from(edi);
    regs.rbp = u64::from(ebp);
    regs.es = u64::from(es);
    true
}

fn deliver_pm_int(ls: &mut SharedLockedStack, regs: &mut Regs, vector: u8) {
    let pm_addr = pm_vectors_addr() + u32::from(vector) * 8;
    let off = unsafe { flat_read_u32(pm_addr) };
    let sel = unsafe { flat_read_u16(pm_addr + 4) };
    // INT 10h overlaps #MF, so its software interrupt can arrive through the
    // supervisor's soft-INT dispatcher instead of the direct Ring-3 IDT gate.
    // Keep protected-mode selectors intact for default emulated palette calls.
    if vector == 0x10 && is_default_pm_vector(vector, sel, off) && handle_pm_palette(regs) {
        return;
    }
    push_iret_frame(regs, client_use32(), regs.ip32(), regs.code_seg(), guest_flags(regs));
    regs.clear_flag32(eflags::TF_FLAG);
    if is_default_pm_vector(vector, sel, off) {
        regs.set_cs32(u32::from(ROM_SEL));
        regs.set_ip32(SYNTHETIC_HOST_IRET_EIP);
        reflect_int_to_real_mode(ls, regs, vector);
        return;
    }
    regs.set_cs32(u32::from(sel));
    regs.set_ip32(off);
}

fn vector_stub_reflect(ls: &mut SharedLockedStack, regs: &mut Regs) {
    let vector = regs.ip32().wrapping_sub(u32::from(ROM_VEC_OFF) + 1) as u8;
    // A PM hook may chain to the saved ROM default vector. Its caller has
    // already supplied the client-width IRET frame; complete it locally.
    if vector == 0x10 && handle_pm_palette(regs) {
        let (eip, cs, flags) = pop_iret_frame(regs, client_use32());
        regs.set_ip32(eip);
        regs.set_cs32(u32::from(cs));
        apply_guest_flags(regs, flags);
        return;
    }
    if vector == 0x31 {
        let (eip, cs, flags) = pop_iret_frame(regs, client_use32());
        regs.set_ip32(eip);
        regs.set_cs32(u32::from(cs));
        apply_guest_flags(regs, flags);
        enter_dpmi_host_int(regs, 0x31);
        return;
    }
    regs.set_cs32(u32::from(ROM_SEL));
    regs.set_ip32(SYNTHETIC_HOST_IRET_EIP);
    reflect_int_to_real_mode(ls, regs, vector);
}

fn reflect_exc_to_real_mode(ls: &mut SharedLockedStack, regs: &mut Regs, vector: u8) {
    let handler_flags = guest_flags(regs) & !(eflags::IF_FLAG | eflags::TF_FLAG);
    push_iret_frame(regs, client_use32(), regs.ip32(), regs.code_seg(), handler_flags);
    reflect_int_to_real_mode(ls, regs, vector);
}

fn deliver_mouse_callback(ls: &mut SharedLockedStack, regs: &mut Regs) {
    let sm = unsafe { &mut *(DLL_MOUSE_STATE_ADDR as *mut SharedMouseState) };
    let cb_is_pm = sm.cb_is_pm != 0;
    if cb_is_pm {
        enter_pm_at(ls, regs, None);
    } else {
        enter_rm(ls, regs);
    }
    // DOS INT 33h mouse callbacks are invoked from the mouse IRQ handler with
    // IF=0; leaving VIF=1 allows PIT/SB IRQs to preempt the callback prologue
    // while segment registers are zeroed or on the extender's callback stack.
    regs.clear_flag32(eflags::VIF_FLAG);
    unsafe {
        let saved = &mut *(&raw mut MOUSE_CB_SAVED);
        saved.cb_is_pm = u8::from(cb_is_pm);
        saved.rax = regs.rax;
        saved.rbx = regs.rbx;
        saved.rcx = regs.rcx;
        saved.rdx = regs.rdx;
        saved.rsi = regs.rsi;
        saved.rdi = regs.rdi;
        saved.rbp = regs.rbp;
    }
    let cond = sm.pending_cond;
    let buttons = u16::from(sm.buttons);
    let x = sm.x as u16;
    let y = sm.y as u16;
    let dx = sm.last_dx as u16;
    let dy = sm.last_dy as u16;
    let cb_seg = sm.cb_seg;
    let cb_off = sm.cb_off;
    sm.pending_cond = 0;
    sm.last_dx = 0;
    sm.last_dy = 0;
    unsafe {
        MOUSE_CB_READY = false;
        MOUSE_CB_IN_FLIGHT = true;
    }

    if cb_is_pm {
        let (_, handler_use32) = seg_base_and_32(cb_seg);
        push_farret_frame(regs, handler_use32, u32::from(SLOT_MOUSE_CB_RET_OFF), ROM_SEL);
    } else {
        vm86_push(regs, ROM_SEG);
        vm86_push(regs, SLOT_MOUSE_CB_RET_OFF);
    }

    regs.rax = (regs.rax & !0xFFFF) | u64::from(cond);
    regs.rbx = (regs.rbx & !0xFFFF) | u64::from(buttons);
    regs.rcx = (regs.rcx & !0xFFFF) | u64::from(x);
    regs.rdx = (regs.rdx & !0xFFFF) | u64::from(y);
    regs.rsi = (regs.rsi & !0xFFFF) | u64::from(dx);
    regs.rdi = (regs.rdi & !0xFFFF) | u64::from(dy);

    if cb_is_pm {
        regs.frame.cs = u64::from(cb_seg);
        regs.set_ip32(cb_off);
        regs.ds = 0;
        regs.es = 0;
        regs.fs = 0;
        regs.gs = 0;
    } else {
        regs.frame.cs = u64::from(cb_seg);
        regs.frame.rip = u64::from(cb_off as u16);
    }
}

fn mouse_callback_return(ls: &mut SharedLockedStack, regs: &mut Regs) -> u32 {
    let saved = unsafe { &*(&raw const MOUSE_CB_SAVED) };
    if saved.cb_is_pm == 0 {
        let _ = vm86_pop(regs);
        let _ = vm86_pop(regs);
        let _ = vm86_pop(regs);
    }
    regs.rax = saved.rax;
    regs.rbx = saved.rbx;
    regs.rcx = saved.rcx;
    regs.rdx = saved.rdx;
    regs.rsi = saved.rsi;
    regs.rdi = saved.rdi;
    regs.rbp = saved.rbp;
    resume_continuation_from_stub(ls, regs)
}

const EXC_STACK_TOP: u32 = 2048;
const EXC_STACK_SLOT: u32 = 1024;

fn log_dpmi_abort(exc_num: u32, regs: &Regs, depth: u32) {
    use core::fmt::Write;
    let mut buf = [0u8; 160];
    struct W<'a> {
        b: &'a mut [u8],
        n: usize,
    }
    impl<'a> Write for W<'a> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let k = bytes.len().min(self.b.len() - self.n);
            self.b[self.n..self.n + k].copy_from_slice(&bytes[..k]);
            self.n += k;
            Ok(())
        }
    }
    let mut w = W { b: &mut buf, n: 0 };
    let _ = writeln!(
        w,
        "DPMI: unhandled exception {} at CS:EIP={:04x}:{:#x} err={:#x} ss:esp={:04x}:{:#x} ds={:04x} es={:04x} fs={:04x} gs={:04x} (depth={})",
        exc_num,
        regs.code_seg(),
        regs.ip32(),
        regs.err_code,
        regs.stack_seg(),
        regs.sp32(),
        regs.ds as u16,
        regs.es as u16,
        regs.fs as u16,
        regs.gs as u16,
        depth,
    );
    let _ = crate::os_syscall3(crate::SYS_WRITE, 2, w.b.as_ptr() as u32, w.n as u32);
}

fn dpmi_exc_enter(ls: &mut SharedLockedStack, regs: &mut Regs, exc_num: u32) {
    let data = dos_data();
    let from_vm86 = regs.flags32() & eflags::VM_FLAG != 0;
    let read_exc = |tbl: &[u8], n: usize| -> (u16, u32) {
        let base = n * 8;
        let off = u32::from_le_bytes([tbl[base], tbl[base + 1], tbl[base + 2], tbl[base + 3]]);
        let sel = u16::from_le_bytes([tbl[base + 4], tbl[base + 5]]);
        (sel, off)
    };
    let (handler_sel, handler_off) = if (exc_num as usize) < 32 {
        let n = exc_num as usize;
        if from_vm86 {
            read_exc(&data.rm_exc_vectors, n)
        } else {
            let v10 = read_exc(&data.pm_exc_vectors, n);
            if v10 != (0, 0) {
                v10
            } else {
                read_exc(&data.exc_vectors, n)
            }
        }
    } else {
        (0, 0)
    };

    if handler_sel == 0 && handler_off == 0 {
        if from_vm86
            && matches!(exc_num, 0..=7 | 16 | 17 | 19)
            && unsafe { flat_read_u16(exc_num * 4 + 2) } != ROM_SEG
        {
            let flags = guest_flags(regs) as u16;
            let cs = regs.code_seg();
            let ip = regs.ip32() as u16;
            vm86_push(regs, flags);
            vm86_push(regs, cs);
            vm86_push(regs, ip);
            let new_ip = unsafe { flat_read_u16(exc_num * 4) };
            let new_cs = unsafe { flat_read_u16(exc_num * 4 + 2) };
            regs.set_cs32(u32::from(new_cs));
            regs.set_ip32(u32::from(new_ip));
            regs.clear_flag32(eflags::VIF_FLAG | eflags::TF_FLAG);
            return;
        }
        if matches!(exc_num, 0 | 3 | 4) {
            reflect_exc_to_real_mode(ls, regs, exc_num as u8);
            return;
        }
        log_dpmi_abort(exc_num, regs, data.dpmi_exc_depth);
        let _ = os_syscall5(crate::SYS_EXIT, 0x0200 | (exc_num & 0xFF), 0, 0, 0, 0);
        loop {
            unsafe { core::arch::asm!("ud2", options(noreturn)) };
        }
    }

    let depth = data.dpmi_exc_depth;
    if depth >= EXC_STACK_TOP / EXC_STACK_SLOT {
        log_dpmi_abort(exc_num, regs, depth);
        let _ = os_syscall5(crate::SYS_EXIT, 0x0200 | (exc_num & 0xFF), 0, 0, 0, 0);
        loop {
            unsafe { core::arch::asm!("ud2", options(noreturn)) };
        }
    }
    let mut f_eflags = guest_flags(regs);
    const STEP_MARK: u32 = eflags::TF_FLAG | eflags::ID_FLAG;
    if crate::exc::step_armed() && f_eflags & STEP_MARK == STEP_MARK {
        f_eflags &= !STEP_MARK;
    }
    let exc_cursor_sp = EXC_STACK_TOP - depth * EXC_STACK_SLOT;
    data.dpmi_exc_depth = depth + 1;

    let ctx = exc_ctx_addr();
    unsafe {
        flat_write_u32(ctx + 0x00, handler_off);
        flat_write_u32(ctx + 0x04, u32::from(handler_sel));
        flat_write_u32(ctx + 0x08, regs.err_code as u32);
        flat_write_u32(ctx + 0x0C, regs.ip32());
        flat_write_u32(ctx + 0x10, u32::from(regs.code_seg()));
        flat_write_u32(ctx + 0x14, f_eflags);
        flat_write_u32(ctx + 0x18, regs.sp32());
        flat_write_u32(ctx + 0x1C, u32::from(regs.stack_seg()));
        flat_write_u32(ctx + 0x20, regs.ds as u32);
        flat_write_u32(ctx + 0x24, regs.es as u32);
        flat_write_u32(ctx + 0x28, regs.fs as u32);
        flat_write_u32(ctx + 0x2C, regs.gs as u32);
        flat_write_u32(ctx + 0x30, u32::from(from_vm86));
    }

    let exc_cursor = (host_stack_pm_seg(), exc_cursor_sp);
    let pm_save_at = enter_pm_at(ls, regs, Some(exc_cursor));
    unsafe {
        flat_write_u32(ctx + 0x34, u32::from(pm_save_at.0));
        flat_write_u32(ctx + 0x38, pm_save_at.1);
    }
    regs.frame.cs = u64::from(USER_CS);
    regs.frame.rip = u64::from(DOS_DLL_BASE + u32::from(DLL_EXC_ENTRY_OFF));
    regs.frame.ss = u64::from(USER_DS);
    regs.frame.rsp = u64::from(data.sp);
    regs.ds = u64::from(USER_DS);
    regs.es = u64::from(USER_DS);
    regs.fs = 0;
    regs.gs = u64::from(USER_DS);
}

fn dpmi_exc_sigreturn(ls: &mut SharedLockedStack, regs: &mut Regs) {
    let data = dos_data();
    if data.dpmi_exc_depth > 0 {
        data.dpmi_exc_depth -= 1;
    }
    let ctx = exc_ctx_addr();
    let (new_eip, new_cs, new_eflags, new_esp, new_ss, via_v10, orig_ds, orig_eax, orig_es, orig_gs, orig_ebx) = unsafe {
        (
            flat_read_u32(ctx + 0x0C),
            flat_read_u32(ctx + 0x10),
            flat_read_u32(ctx + 0x14),
            flat_read_u32(ctx + 0x18),
            flat_read_u32(ctx + 0x1C),
            flat_read_u32(ctx + 0x3C) != 0,
            flat_read_u16(ctx + 0x40),
            flat_read_u32(ctx + 0x44),
            flat_read_u16(ctx + 0x48),
            flat_read_u16(ctx + 0x4A),
            flat_read_u32(ctx + 0x54),
        )
    };
    regs.rax = (regs.rax & !0xFFFF_FFFF) | u64::from(orig_eax);
    regs.rbx = (regs.rbx & !0xFFFF_FFFF) | u64::from(orig_ebx);
    regs.ds = u64::from(orig_ds);
    regs.es = u64::from(orig_es);
    regs.gs = u64::from(orig_gs);

    let mut save = ls.pop();
    if client_use32() || via_v10 {
        save.rip = u64::from(new_eip);
        save.cs = u64::from(new_cs);
        save.rflags = (save.rflags & !0xFFFF_FFFF) | u64::from(new_eflags);
        save.rsp = u64::from(new_esp);
        save.ss = u64::from(new_ss);
    } else {
        save.rip = if new_cs == save.cs as u32 {
            (save.rip & !0xFFFF) | u64::from(new_eip & 0xFFFF)
        } else {
            u64::from(new_eip & 0xFFFF)
        };
        save.cs = u64::from(new_cs);
        save.rflags = (save.rflags & !0xFFFF) | u64::from(new_eflags & 0xFFFF);
        save.rsp = if new_ss == save.ss as u32 {
            (save.rsp & !0xFFFF) | u64::from(new_esp & 0xFFFF)
        } else {
            u64::from(new_esp & 0xFFFF)
        };
        save.ss = u64::from(new_ss);
    }
    restore_continuation_regs(&save, regs);
    ls.stacks = save.stacks;
    apply_guest_flags(regs, regs.flags32());
}

#[unsafe(no_mangle)]
pub(crate) extern "C" fn user_irq_dispatch(op: u32, arg: u32) -> ! {
    // Copy the saved Regs out of IPC_VA *before* any syscall (such as
    // `dos_chipset_now_ns()` falling back to `SYS_CLOCK_GETTIME` when RDTSC
    // calibration is unavailable), because syscalls reuse the IPC page and
    // would overwrite `Regs.gs` at offset 0.
    let ctx = unsafe {
        let p = &raw mut IRQ_CTX_DATA;
        core::ptr::copy_nonoverlapping(
            crate::ipc_ptr() as *const u8,
            p.cast::<u8>(),
            core::mem::size_of::<Regs>(),
        );
        &mut *p
    };
    crate::gp::load_vcpu(ctx);
    let now_ns = crate::burst::dos_chipset_now_ns();
    let ls = &mut dos_data().locked_stack;
    let chip = chipset_mut(now_ns);
    let hw_irq_mode = match op {
        0 => deliver_pm_irq(ls, ctx, chip, arg as u8),
        1 => resume_continuation_from_stub(ls, ctx),
        2 => {
            ctx.set_cs32(u32::from(ROM_SEL));
            ctx.set_ip32(SYNTHETIC_HOST_IRET_EIP);
            reflect_int_to_real_mode(ls, ctx, arg as u8);
            2
        }
        3 => poll_event_ring(ls, ctx, chip, now_ns),
        4 => { deliver_pm_int(ls, ctx, arg as u8); 2 }
        5 => { vector_stub_reflect(ls, ctx); 2 }
        6 => { enter_dpmi_host_int(ctx, arg as u8); 2 }
        7 => { reflect_exc_to_real_mode(ls, ctx, arg as u8); 2 }
        9 => {
            unsafe { MOUSE_CB_IN_FLIGHT = false };
            mouse_callback_return(ls, ctx)
        }
        10 => { dpmi_exc_enter(ls, ctx, arg); 2 }
        11 => { dpmi_exc_sigreturn(ls, ctx); 2 }
        _ => 2,
    };
    match hw_irq_mode {
        0 => unsafe { IN_HW_IRQ = false },
        1 => unsafe { IN_HW_IRQ = true },
        _ => {}
    }
    crate::audio::tick(now_ns, &mut chip.vpic);
    let dl = wake_deadline(chip, ctx, now_ns);
    let status = u32::from(chip.vpic.irr_mask());
    crate::gp::publish_vcpu(ctx);
    let _ = os_syscall5(
        SYS_SIGRETURN,
        4,
        hw_irq_mode,
        dl as u32,
        (dl >> 32) as u32,
        status,
    );
    unreachable!();
}
