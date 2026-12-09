//! DPMI (DOS Protected Mode Interface) 0.9 emulation
//!
//! Minimal DPMI server for DOS4GW/DOOM: mode switch, LDT descriptors,
//! linear memory allocation, real-mode interrupt simulation, and I/O
//! virtualization from protected mode.
//!
//! A DOS thread starts in VM86 (real mode), detects DPMI via INT 2F/1687h,
//! then calls the entry point to switch to protected mode. INT 31h
//! services are dispatched directly from the event loop (IDT DPL=3 for
//! vectors 0x30-0xFF). GP faults from protected mode (#13 with Mode32)
//! handle sensitive instructions: I/O, CLI/STI, PUSHF/POPF, HLT, IRET.

extern crate alloc;

use arch_abi::eflags;
use crate::Regs;
use crate::kernel::thread;
use crate::kernel::dos;

mod state;
pub(in crate::kernel::dos) use self::state::{LDT_ENTRIES, LOW_MEM_SEL};
use self::state::{LOW_MEM_LDT_IDX, PSP_LDT_IDX};
mod descriptors;
pub(in crate::kernel::dos) use self::descriptors::{
    desc_base, desc_limit, install_kernel_ldt_slots, seg_base, seg_is_32, seg_limit,
    valid_ldt_selector_idx,
};

/// Dispatch PM traps from the ROM control slots (`0xFF70..0xFFAF`).
#[inline(never)]
pub(in crate::kernel::dos) fn pm_stub_dispatch<A: crate::Core>(
    machine: &mut A,
    bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    _kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
    slot: dos::ControlSlot,
) -> thread::KernelAction {
    use dos::ControlSlot;
    match slot {
        ControlSlot::PmdosInt10 => {
            super::dosabi::pmdos_int10_handler(machine, bios_display, dos, regs)
        }
        ControlSlot::ResumeContinuation => {
            super::enter_user_irq(machine, regs, 1, 0);
            thread::KernelAction::Done
        }
        ControlSlot::MouseCbRet => {
            dos.pc.mouse.cb_in_flight = false;
            super::enter_user_irq(machine, regs, 9, 0);
            thread::KernelAction::Done
        }
    }
}

// ============================================================================
// DPMI session activation (called by Ring-3 `DOS.DLL` via `SYS_MODIFY_LDT` op 4)
// ============================================================================

/// Attach kernel VIF state after Ring-3 `DOS.DLL` (`dos_dpmi_enter`) has
/// installed `LDT[16..19]`, converted `PSP[0x2C]`, seeded `DLL_PSP_CACHE_ADDR`,
/// populated `PM_VECTORS`, and written client metadata to `DosDllData`.
/// Enables `VIF` so the client starts with virtual interrupts enabled.
pub(in crate::kernel::dos) fn activate_from_dll<A: crate::Core>(
    _machine: &mut A,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
) {
    let use32 = (regs.rcx as u32) != 0;
    dos.pm_dos = !use32;
    dos.dpmi_active = true;
    regs.frame.rflags |= eflags::VIF_FLAG as u64;
    regs.rax = 0;
}

// PM #GP monitor lives in `arch/monitor.rs`. The arch decoder handles
// CLI/STI/PUSHF/POPF/IRET directly (fast-path iret to user) and bubbles
// INT/HLT/IN/OUT/INS/OUTS up as `KernelEvent`s. PM software-INT dispatch
// for installed client vectors is `mode_transitions::deliver_pm_int`.


/// Replay client physical-device mappings after the machine's address decoding
/// changes (e.g. when an emulated PCI/Voodoo aperture acquires backing).
pub(super) fn refresh_physical_mappings<A: crate::Core>(
    machine: &mut A,
    dos: &mut super::DosState<A>,
) {
    if !dos.dpmi_active { return; }
    for &(physical, size, virtual_base, page_count, returned_linear) in &dos.phys_maps {
        dos.pc.map_physical(
            machine,
            physical,
            size,
            virtual_base,
            page_count,
            returned_linear,
        );
    }
}
