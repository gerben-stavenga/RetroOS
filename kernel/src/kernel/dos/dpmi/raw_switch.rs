use crate::Regs;
use super::*;
use super::super::mode_transitions;

/// Dispatch INT 31h / `0xCC` traps from the ROM control slots (`0xFF70..0xFFAF`).
#[inline(never)]
pub(in crate::kernel::dos) fn pm_stub_dispatch<A: crate::Core>(
    machine: &mut A,
    bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
    slot: dos::ControlSlot,
) -> thread::KernelAction {
    use dos::ControlSlot;
    match slot {
        ControlSlot::PmdosInt10 => {
            super::super::dosabi::pmdos_int10_handler(machine, bios_display, dos, regs)
        }
        ControlSlot::PmdosInt21 => {
            super::super::dosabi::pmdos_int21_handler(machine, bios_display, kt, dos, regs)
        }
        ControlSlot::PmdosInt33 => {
            super::super::dosabi::pmdos_int33_handler(machine, dos, regs)
        }
        ControlSlot::ExceptionRet => {
            exception_return(machine, dos, regs, ExcReturnVia::V09)
        }
        ControlSlot::ExceptionRetV10 => {
            exception_return(machine, dos, regs, ExcReturnVia::V10)
        }
        ControlSlot::ResumeContinuation => {
            mode_transitions::resume_continuation_from_stub(machine, dos, regs);
            thread::KernelAction::Done
        }
        ControlSlot::MouseCbRet => {
            super::super::dosabi::mouse_callback_return(machine, dos, regs);
            thread::KernelAction::Done
        }
        ControlSlot::VbePm => {
            super::super::bios::video::int10(machine, bios_display, dos, regs);
            let ss_base = seg_base(&dos.ldt[..], regs.stack_seg());
            let ss_32 = seg_is_32(&dos.ldt[..], regs.stack_seg());
            let sp = if ss_32 { regs.sp32() } else { regs.sp32() & 0xFFFF };
            let ret_eip = machine.read::<u32>((ss_base.wrapping_add(sp)) as u64);
            let ret_cs = machine.read::<u32>((ss_base.wrapping_add(sp + 4)) as u64);
            let new_sp = sp.wrapping_add(8);
            if ss_32 { regs.set_sp32(new_sp); }
            else { let cur = regs.sp32(); regs.set_sp32((cur & !0xFFFF) | (new_sp & 0xFFFF)); }
            regs.set_ip32(ret_eip);
            regs.set_cs32(ret_cs);
            thread::KernelAction::Done
        }
        _ => lib::compact_panic!("pm_stub_dispatch: unhandled slot {}", slot.id()),
    }
}

// ============================================================================
// Helpers
// ============================================================================


/// Compute flat address from selector:offset.
/// Address size (16 vs 32 bit offset) determined by CS descriptor's D/B bit.
pub(super) fn flat_addr(ldt: &[u64], seg: u16, offset: u32, cs_32: bool) -> u32 {
    let offset = if cs_32 { offset } else { offset & 0xFFFF };
    seg_base(ldt, seg).wrapping_add(offset)
}
