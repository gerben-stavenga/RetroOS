//! Ring-0 delivery & unwind for `INT 33h AX=000Ch` guest mouse callbacks.
//! The `INT 33h` driver API and state live in Ring-3 `DOS.DLL` (`SharedMouseState`).

use crate::Regs;
use crate::kernel::thread;

use super::lowmem::{ControlSlot, ROM_SEG};

/// Deliver the INT 33h AX=000Ch software mouse callback.
///
/// Bracket-saves the user GP regs we're about to clobber (AX/BX/CX/DX/SI/DI)
/// since `HostContinuation` only covers CS/EIP/SS/ESP/EFLAGS/segs. The user handler
/// returns via SLOT_MOUSE_CB_RET which restores them and then unwinds through
/// the standard `resume_continuation_from_stub`.
pub(in crate::kernel::dos) fn deliver_mouse_callback<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs) {
    use crate::kernel::dos::machine::vm86_push;
    use crate::kernel::dos::mode_transitions;

    let mut buf = [0u8; dos_abi::SharedMouseState::SIZE];
    machine.copy_from(dos_abi::DLL_MOUSE_STATE_ADDR as u64, &mut buf);
    let mut sm = dos_abi::SharedMouseState::from_bytes(buf);
    let cb_is_pm = sm.cb_is_pm != 0;

    if cb_is_pm {
        mode_transitions::enter_pm(machine, dos, regs);
    } else {
        let rm_dest = mode_transitions::rm_stack(machine, dos, regs);
        mode_transitions::enter_rm(machine, regs, rm_dest);
    }

    let m = &mut dos.pc.mouse;
    m.cb_is_pm = cb_is_pm;
    m.saved_rax = regs.rax;
    m.saved_rbx = regs.rbx;
    m.saved_rcx = regs.rcx;
    m.saved_rdx = regs.rdx;
    m.saved_rsi = regs.rsi;
    m.saved_rdi = regs.rdi;

    let cond = sm.pending_cond;
    let buttons = sm.buttons as u16;
    let x = sm.x as u16;
    let y = sm.y as u16;
    let dx = sm.last_dx as u16;
    let dy = sm.last_dy as u16;
    let cb_seg = sm.cb_seg;
    let cb_off = sm.cb_off;
    sm.pending_cond = 0;
    machine.copy_to(dos_abi::DLL_MOUSE_STATE_ADDR as u64, &sm.to_bytes());

    if cb_is_pm {
        let handler_use32 = mode_transitions::seg_is_32(&dos.ldt[..], cb_seg);
        mode_transitions::push_farret_frame(machine, &dos.ldt[..], regs, handler_use32,
            ControlSlot::MouseCbRet.offset() as u32, mode_transitions::ROM_SEL);
    } else {
        vm86_push(machine, regs, ROM_SEG);
        vm86_push(machine, regs, ControlSlot::MouseCbRet.offset());
    }

    regs.rax = (regs.rax & !0xFFFF) | cond as u64;
    regs.rbx = (regs.rbx & !0xFFFF) | buttons as u64;
    regs.rcx = (regs.rcx & !0xFFFF) | x as u64;
    regs.rdx = (regs.rdx & !0xFFFF) | y as u64;
    regs.rsi = (regs.rsi & !0xFFFF) | dx as u64;
    regs.rdi = (regs.rdi & !0xFFFF) | dy as u64;

    if cb_is_pm {
        regs.frame.cs = cb_seg as u64;
        regs.set_ip32(cb_off);
        regs.ds = 0;
        regs.es = 0;
        regs.fs = 0;
        regs.gs = 0;
    } else {
        crate::kernel::dos::machine::set_vm86_cs(regs, cb_seg);
        crate::kernel::dos::machine::set_vm86_ip(regs, cb_off as u16);
    }

    dos.pc.mouse.cb_in_flight = true;

    dos_trace!("[MOUSE] CB enter cond={:04X} buttons={:02X} x={} y={} dx={} dy={} -> {:04X}:{:08X}{}",
        cond, buttons, x as i16, y as i16, dx as i16, dy as i16, cb_seg, cb_off,
        if cb_is_pm { " (PM)" } else { "" });
}

/// SLOT_MOUSE_CB_RET dispatch: user handler RETFed to this slot.
/// Restore the GP regs `deliver_mouse_callback` clobbered, then unwind via
/// the same `resume_continuation_from_stub` that SLOT_RESUME_CONTINUATION uses.
pub(in crate::kernel::dos) fn mouse_callback_return<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs) {
    use crate::kernel::dos::machine::vm86_pop;
    if !dos.pc.mouse.cb_is_pm {
        // VM86: the stub's `CD 31` (INT 31h, IOPL=3) pushed FLAGS/CS/IP onto
        // the RM stack the handler ran on. Discard that trap iret-frame.
        let _ = vm86_pop(machine, regs);
        let _ = vm86_pop(machine, regs);
        let _ = vm86_pop(machine, regs);
    }
    // PM: the stub's `CD 31` trapped via a CPL3→ring1 transition, so the CPU
    // pushed the iret-frame on the kernel stack, not the client PM stack. The
    // client SS:SP is already at the HostContinuation level — nothing to pop.

    let m = &mut dos.pc.mouse;
    regs.rax = m.saved_rax;
    regs.rbx = m.saved_rbx;
    regs.rcx = m.saved_rcx;
    regs.rdx = m.saved_rdx;
    regs.rsi = m.saved_rsi;
    regs.rdi = m.saved_rdi;
    m.cb_in_flight = false;

    crate::kernel::dos::mode_transitions::resume_continuation_from_stub(machine, dos, regs);
}
