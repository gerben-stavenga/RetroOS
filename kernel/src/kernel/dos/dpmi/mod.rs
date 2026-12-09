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


// ============================================================================
// INT 31h — DPMI virtual interrupt state (0900h/0901h/0902h) fallback
// ============================================================================

#[inline(never)]
pub(super) fn dpmi_api<A: crate::Core>(dos: &mut thread::DosState<A>, regs: &mut Regs) -> thread::KernelAction {
    if !dos.dpmi_active {
        crate::compact_println!("DPMI: INT 31h from client but no DPMI state!");
        regs.set_flag32(eflags::CF_FLAG);
        return thread::KernelAction::Done;
    }

    let ax = regs.rax as u16;
    match ax {
        0x0900 => {
            let prev = if regs.frame.rflags & (eflags::VIF_FLAG as u64) != 0 { 1u64 } else { 0u64 };
            regs.frame.rflags &= !(eflags::VIF_FLAG as u64);
            regs.rax = (regs.rax & !0xFF) | prev;
            regs.clear_flag32(eflags::CF_FLAG);
        }
        0x0901 => {
            let prev = if regs.frame.rflags & (eflags::VIF_FLAG as u64) != 0 { 1u64 } else { 0u64 };
            regs.frame.rflags |= eflags::VIF_FLAG as u64;
            regs.rax = (regs.rax & !0xFF) | prev;
            regs.clear_flag32(eflags::CF_FLAG);
        }
        0x0902 => {
            regs.rax = (regs.rax & !0xFF) | if regs.frame.rflags & (eflags::VIF_FLAG as u64) != 0 { 1 } else { 0 };
            regs.clear_flag32(eflags::CF_FLAG);
        }
        _ => {
            dos_trace!("  DPMI: unhandled INT 31h AX={:04X} BX={:04X} CX={:04X} DX={:04X} CS:EIP={:04x}:{:#x}",
                ax, regs.rbx as u16, regs.rcx as u16, regs.rdx as u16,
                regs.code_seg(), regs.ip32());
            regs.set_flag32(eflags::CF_FLAG);
            regs.rax = (regs.rax & !0xFFFF) | 0x8001; // unsupported function
        }
    }

    thread::KernelAction::Done
}

/// Replay client mappings after the machine's address decoding changes, for
/// example when a previously absent emulated aperture acquires backing.
pub(super) fn refresh_physical_mappings<A: crate::Core>(
    machine: &mut A,
    dos: &mut super::DosState<A>,
) {
    if !dos.dpmi_active { return; }
    let owner = machine.read::<u32>(super::dosabi::dos_dll_data_addr(
        core::mem::offset_of!(dos_abi::DosDllData, dpmi_owner),
    ));
    let phys_map_base = super::dosabi::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, phys_map));
    for i in 0..dos_abi::MAX_PHYS_MAPPINGS {
        let slot = phys_map_base + (i as u64) * 20;
        let page_count = machine.read::<u32>(slot + 12);
        if page_count != 0 && machine.read::<u32>(slot + 16) == owner {
            let physical = machine.read::<u32>(slot);
            let returned_linear = machine.read::<u32>(slot + 4);
            let virtual_base = machine.read::<u32>(slot + 8);
            let size = page_count.saturating_mul(crate::PAGE_SIZE as u32);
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
}
