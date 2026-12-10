//! DOS interrupt dispatch and suspended-call continuations.

#[path = "dos/console.rs"]
mod console;
#[path = "dos/lowmem.rs"]
mod lowmem;

use arch_abi::eflags;
use crate::Regs;
use crate::kernel::thread;
use crate::kernel::dos::machine::vm86_cs;
pub(crate) use self::lowmem::{
    ControlSlot, ROM_BASE, ROM_CTRL_COUNT, ROM_CTRL_OFF,
    ROM_SEG, ROM_VEC_COUNT, ROM_VEC_OFF, dos_dll_data_addr, dos_dll_header,
    publish_dfs_to_dll, publish_locale_to_dll,
    reset_pm_vectors_mem, sync_dfs_from_dll,
    vector_slot_off,
};
pub(super) use self::lowmem::{
    font_8x14_addr, font_8x16_addr, font_8x8_addr,
    heap_start, host_stack_base, host_stack_size, set_first_mcb_seg,
    setup_instance_mem, setup_ivt, video_static_info_addr,
};
pub(super) use self::console::dos_putchar;
use self::console::log_dos_byte;

/// Dispatch a trapped ROM vector stub (CS == `ROM_SEG`): plain BIOS IRET.
#[inline(never)]
pub(super) fn rm_vector_dispatch<A: crate::Core>(
    machine: &mut A,
    regs: &mut Regs,
) -> thread::KernelAction {
    debug_assert_eq!(vm86_cs(regs), ROM_SEG, "rm_vector_dispatch: CS must be ROM_SEG");
    super::bios::dispatch(machine, regs)
}

/// Dispatch INT 31h from the stub array's CONTROL view (CS ==
/// `ROM_SEG`): the far-call entry points and continuation parks the
/// kernel hands out. Slot = (IP - STUB_BASE - 2) / 2 — the same arithmetic
/// as PM's `pm_stub_dispatch` over `SPECIAL_STUB_SEL`. Far-call entries
/// (XMS, save/restore) have a CS/IP frame to pop; everything else either
/// switches mode outright or owns its unwind.
#[inline(never)]
pub(super) fn rm_ctrl_dispatch<A: crate::Core>(
    machine: &mut A,
    _kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
    slot: ControlSlot,
) -> thread::KernelAction {
    debug_assert_eq!(vm86_cs(regs), ROM_SEG, "rm_ctrl_dispatch: CS must be ROM_SEG");

    let action = match slot {
        ControlSlot::ResumeContinuation => {
            super::enter_user_irq(machine, regs, 1, 0);
            thread::KernelAction::Done
        }
        ControlSlot::MouseCbRet => {
            dos.pc.mouse.cb_in_flight = false;
            super::enter_user_irq(machine, regs, 9, 0);
            thread::KernelAction::Done
        }
    };

    action
}

/// INT 31h from real mode user code. AH selects subfunction.
/// On success: AX=0, CF=0. On error: AX=errno (unsigned), CF=1.
#[inline(never)]
pub(super) fn rm_native_syscall<A: crate::Core>(_machine: &mut A, kt: &mut thread::KernelThread<A>, dos: &mut thread::DosState<A>, regs: &mut Regs) -> thread::KernelAction {
    let ah = (regs.rax >> 8) as u8;
    match ah {
        // AH=0Ch — a one-shot command interpreter announces that it is a
        // launch helper, rather than an independently selectable console.
        // In-process EXEC inside DN must keep DN's outer window selectable.
        0x0C => {
            if dos.exec_scopes.is_empty() { kt.window_hidden = true; }
            regs.rax &= !0xFFFF;
            regs.clear_flag32(eflags::CF_FLAG);
            thread::KernelAction::Done
        }
        // AH=02h — TRACE_ON: enable runtime DOS/DPMI trace gate.
        // AH=03h — TRACE_OFF: disable it.
        // No DPMI 0.9 collision (RM-only path; PM DPMI is dispatched separately).
        0x02 | 0x03 => {
            crate::kernel::startup::set_trace(ah == 0x02);
            regs.rax &= !0xFFFF;
            regs.clear_flag32(eflags::CF_FLAG);
            thread::KernelAction::Done
        }
        // AH=09h — SYNTH_SET_VIOPL: set THIS thread's virtual IOPL (`IfMode`).
        // CL = 1 iopl1 (spec-strict) | 2 repair | 3 iopl3; CH bit 0 = xms32k.
        // CX bits 10..15 = CPU duty percent / 5.
        // CF=0 always.
        //
        // Fork-exec (AH=01h) carries the child's vIOPL in CL because the child
        // is a new thread. An in-process EXEC (INT 21h AH=4Bh) has no new
        // thread to parameterise — it runs on ours — so a shell that runs a
        // .BAT in one address space needs to set the mode itself before each
        // line. `ExecParent` does not save rflags, so the value persists past
        // the child's return; COMMAND.COM restores its own afterwards.
        0x09 => {
            let policy = super::LaunchPolicy::from_synth(regs.rcx as u16);
            dos.runtime.set_xms_report_limit(if policy.xms32k { i16::MAX as u16 } else { u16::MAX });
            dos.runtime.set_viopl(policy.viopl);
            regs.frame.rflags = (regs.frame.rflags & !u64::from(eflags::IOPL_MASK))
                | ((u64::from(policy.viopl) << eflags::IOPL_SHIFT) & u64::from(eflags::IOPL_MASK));
            dos.cpu_limit_override = policy.cpu_percent;
            dos.cpu_pacer = super::cpu_pacing::CpuPacer::from_percent(policy.cpu_percent);
            if dos.cpu_pacer.limited() {
                crate::compact_println!("DOS CPU limit: {}%", dos.cpu_pacer.percent());
            }
            regs.clear_flag32(eflags::CF_FLAG);
            thread::KernelAction::Done
        }
        // AH=0Ah — SYNTH_LOG_BYTE: mirror AL to the ambient kernel log only.
        // This is the non-VGA half of DOS console output, used by COMMAND.COM
        // for diagnostics from `COPY ... >NUL`: installers keep their screen
        // intact while retroos.log and the in-memory LOG builtin retain the
        // suppressed command output.
        0x0A => {
            log_dos_byte(regs.rax as u8);
            regs.rax &= !0xFFFF;
            regs.clear_flag32(eflags::CF_FLAG);
            thread::KernelAction::Done
        }
        // AH=06h — SYNTH_VGA_NEEDS_TEXT_MODE: inspect the caller's CURRENT
        // live VGA, after a normal child has handed the adapter back.
        // Output: AL=0 if it is conventional colour 80x25 text; AL=1 if
        // COMMAND.COM should invoke BIOS mode 3 before returning to its caller.
        // This reads mode-defining registers only: the child's exit text,
        // attributes, cursor, palette and display page remain untouched.
        0x06 => {
            let needs_mode3 = !super::machine::vga::is_standard_text(&dos.pc.vga);
            regs.rax = (regs.rax & !0xFF) | needs_mode3 as u64;
            regs.clear_flag32(eflags::CF_FLAG);
            thread::KernelAction::Done
        }
        // AH=08h — SYNTH_SHUTDOWN: park the audio hardware and halt the
        // machine. Never returns to the guest. This is the safe way off real
        // hardware: a raw power-button hold mid-stream wedges the laptop's
        // ALC298 until a cold power cycle, but a codec left with its link in
        // reset rides out any power-off. Drives COMMAND.COM's `SHUTDOWN`
        // builtin.
        //
        // Host::Metal takes halt_forever, NOT shutdown(): shutdown() blind-
        // writes the QEMU/Bochs/VBox poweroff ports (0x604/0xB004/0x4004),
        // and on a real chipset those land in ACPI PM / SMI space with
        // undefined effect — the Blade 14's FCH warm-RESETS, which boots
        // RetroOS again, whose HDA bring-up re-activates the freshly parked
        // codec right before the user cuts power (observed 2026-07-10: that
        // re-wedged the ALC298 the SHUTDOWN command exists to protect).
        0x08 => {
            thread::KernelAction::Shutdown
        }
        // Unknown AH: RetroOS synth space is kernel-owned; anything outside
        // the documented subfunctions is a guest bug. Return AX=errno/CF=1.
        _ => {
            regs.rax = (regs.rax & !0xFFFF) | 1; // invalid function
            regs.set_flag32(eflags::CF_FLAG);
            thread::KernelAction::Done
        }
    }
}

pub(super) fn init_win16_psp<A: crate::Core>(machine: &mut A, psp: u16) {
    let mut value = lowmem::Psp {
        int_20: [0xcd, 0x20],
        top_of_mem: 0xa000,
        parent_psp: psp,
        jft: [0xff; 20],
        ..Default::default()
    };
    value.jft[..3].copy_from_slice(&[0, 1, 2]);
    value.max_files = thread::MAX_DOS_FDS as u16;
    value.jft_far_off = 0x100;
    value.jft_far_seg = psp;
    value.cmdline[0] = 0x0d;
    lowmem::Psp::store(machine, psp, value);
    for i in 0..thread::MAX_DOS_FDS {
        machine.write::<u8>(((usize::from(psp) << 4) + 0x100 + i) as u64, if i < 3 { i as u8 } else { 0xff });
    }
}
