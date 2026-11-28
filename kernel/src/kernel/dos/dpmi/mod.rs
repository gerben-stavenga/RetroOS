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
use alloc::boxed::Box;
use crate::kernel::thread;
use crate::kernel::dos;
// used by exceptions.rs via its `use super::*`
use crate::kernel::startup;
use super::machine;
use super::mode_transitions::{seg_base, seg_is_32};

pub(in crate::kernel::dos) mod vif;
pub(in crate::kernel::dos) use self::vif::DbResult;
mod state;
pub(in crate::kernel::dos) use self::state::{DpmiState, LDT_ENTRIES, LOW_MEM_SEL};
use self::state::{LOW_MEM_LDT_IDX, PSP_LDT_IDX};
mod descriptors;
pub(in crate::kernel::dos) use self::descriptors::{desc_base, desc_limit, install_kernel_ldt_slots, valid_ldt_selector_idx};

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
            super::mode_transitions::resume_continuation_from_stub(machine, dos, regs);
            thread::KernelAction::Done
        }
        ControlSlot::MouseCbRet => {
            super::dosabi::mouse_callback_return(machine, dos, regs);
            thread::KernelAction::Done
        }
        ControlSlot::VbePm => {
            super::bios::video::int10(machine, bios_display, dos, regs);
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
// DPMI session activation (called by Ring-3 `DOS.DLL` via `SYS_MODIFY_LDT` op 4)
// ============================================================================

/// Attach per-thread `DpmiState` after Ring-3 `DOS.DLL` (`dos_dpmi_enter`) has
/// installed `LDT[16..19]`, converted `PSP[0x2C]`, seeded `DLL_PSP_CACHE_ADDR`,
/// and populated `PM_VECTORS`. Enables `VIF` so the client starts with virtual
/// interrupts enabled.
pub(in crate::kernel::dos) fn activate_from_dll<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
) {
    let ptr = (regs.rcx as u32) as u64;
    let owner = machine.read::<u32>(ptr);
    let mem_start = machine.read::<u32>(ptr + 4);
    let use32 = machine.read::<u32>(ptr + 8) != 0;
    let psp_env = machine.read::<u32>(ptr + 12);
    let env_ldt_idx = machine.read::<u32>(ptr + 16) as usize;
    let mut dpmi = DpmiState::new(owner, mem_start);
    dpmi.client_use32 = use32;
    dpmi.saved_rm_psp = (psp_env & 0xFFFF) as u16;
    dpmi.saved_rm_env = (psp_env >> 16) as u16;
    dpmi.env_ldt_idx = env_ldt_idx;
    dos.pm_dos = !use32;
    dos.dpmi = Some(Box::new(dpmi));
    regs.frame.rflags |= eflags::VIF_FLAG as u64;
    regs.rax = 0;
}

// PM #GP monitor lives in `arch/monitor.rs`. The arch decoder handles
// CLI/STI/PUSHF/POPF/IRET directly (fast-path iret to user) and bubbles
// INT/HLT/IN/OUT/INS/OUTS up as `KernelEvent`s. PM software-INT dispatch
// for installed client vectors is `mode_transitions::deliver_pm_int`.


// ============================================================================
// INT 31h — DPMI services API
// ============================================================================

#[inline(never)]
pub(super) fn dpmi_api<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs) -> thread::KernelAction {
    let function = regs.rax as u16;
    let action = dpmi_api_inner(machine, dos, regs);
    // Virtual interrupt enable/disable only changes saved registers.
    if !matches!(function, 0x0900 | 0x0901) { machine.on_ldt_changed(); }
    action
}

fn dpmi_api_inner<A: crate::Core>(_machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs) -> thread::KernelAction {
    if dos.dpmi.is_none() {
        crate::compact_println!("DPMI: INT 31h from client but no DPMI state!");
        regs.set_flag32(eflags::CF_FLAG);
        return thread::KernelAction::Done;
    }

    let ax = regs.rax as u16;
    match ax {
        // AX=0900h — Get and Disable Virtual Interrupt State
        // Returns: AL = previous state (1=enabled, 0=disabled)
        0x0900 => {
            let prev = if regs.frame.rflags & (eflags::VIF_FLAG as u64) != 0 { 1u64 } else { 0u64 };
            regs.frame.rflags &= !(eflags::VIF_FLAG as u64);
            regs.rax = (regs.rax & !0xFF) | prev;
            regs.clear_flag32(eflags::CF_FLAG);
            super::mode_transitions::if_record(7, regs, prev != 0, false, None);
        }
        // AX=0901h — Get and Enable Virtual Interrupt State
        0x0901 => {
            let prev = if regs.frame.rflags & (eflags::VIF_FLAG as u64) != 0 { 1u64 } else { 0u64 };
            regs.frame.rflags |= eflags::VIF_FLAG as u64;
            regs.rax = (regs.rax & !0xFF) | prev;
            regs.clear_flag32(eflags::CF_FLAG);
            super::mode_transitions::if_record(8, regs, prev != 0, true, None);
        }
        // AX=0902h — Get Virtual Interrupt State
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
    let Some(dpmi) = dos.dpmi.as_ref() else { return };
    let owner = dpmi.memory_owner();
    for i in 0..dos_abi::MAX_PHYS_MAPPINGS {
        let slot = (dos_abi::DLL_PHYS_MAP_ADDR + (i as u32) * 20) as u64;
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

/// Minimal Ring-0 exception handoff: checks if `DOS.DLL` has a DPMI handler
/// installed for `exc_num`; if so, saves a `HostContinuation`, writes the fault
/// context to `DLL_EXC_CTX_ADDR`, and vectors into `DOS.DLL` (`DLL_EXC_ENTRY_OFF`)
/// which builds the DPMI 0.9/1.0 stack frame and enters the client handler.
pub(in crate::kernel::dos) fn dispatch_dpmi_exception<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
    exc_num: u32,
) -> thread::KernelAction {
    let Some(dpmi) = dos.dpmi.as_ref() else {
        return thread::KernelAction::Exit(0x0200 | (exc_num as i32 & 0xFF));
    };
    let from_vm86 = regs.mode() == crate::UserMode::VM86;
    let read_exc = |tbl: u32, n: usize| -> (u16, u32) {
        let addr = (tbl + (n as u32) * 8) as u64;
        (machine.read::<u16>(addr + 4), machine.read::<u32>(addr))
    };
    let (handler_sel, handler_off) = if (exc_num as usize) < 32 {
        let n = exc_num as usize;
        if from_vm86 {
            read_exc(dos_abi::DLL_RM_EXC_VECTORS_ADDR, n)
        } else {
            let v10 = read_exc(dos_abi::DLL_PM_EXC_VECTORS_ADDR, n);
            if v10 != (0, 0) { v10 } else { read_exc(dos_abi::DLL_EXC_VECTORS_ADDR, n) }
        }
    } else {
        (0, 0)
    };

    if handler_sel == 0 && handler_off == 0 {
        if from_vm86
            && matches!(exc_num, 0..=7 | 16 | 17 | 19)
            && machine.read::<u16>((exc_num as usize * 4 + 2) as u64) != dos::ROM_SEG
        {
            machine.reflect_vm86_int(regs, exc_num as u8);
            return thread::KernelAction::Done;
        }
        if matches!(exc_num, 0 | 3 | 4) {
            let client_use32 = dpmi.client_use32;
            let handler_flags = machine::guest_flags_handler_entry(regs);
            super::mode_transitions::push_iret_frame(
                machine, &dos.ldt[..], regs, client_use32, regs.ip32(), regs.code_seg(), handler_flags,
            );
            return super::mode_transitions::reflect_int_to_real_mode(machine, dos, regs, exc_num as u8);
        }
        crate::compact_println!(
            "DPMI: exception {} at CS:EIP={:#06x}:{:#x} err={:#x}, no handler",
            exc_num, regs.frame.cs as u16, regs.ip32(), regs.err_code
        );
        startup::arch_dump_exception(machine, dos, regs);
        return thread::KernelAction::Exit(0x0200 | (exc_num as i32 & 0xFF));
    }

    let depth = dpmi.exc_depth as u32;
    if depth >= dos::EXC_STACK_TOP / dos::EXC_STACK_SLOT {
        return thread::KernelAction::Exit(0x0200 | (exc_num as i32 & 0xFF));
    }
    let f_eip = regs.ip32();
    let f_cs = regs.code_seg() as u32;
    let f_eflags = machine::guest_flags(regs);
    let f_esp = regs.sp32();
    let f_ss = regs.stack_seg() as u32;
    let f_ds = regs.ds as u32;
    let f_es = regs.es as u32;
    let f_fs = regs.fs as u32;
    let f_gs = regs.gs as u32;
    let err_code = regs.err_code as u32;

    let exc_cursor = (
        super::mode_transitions::host_stack_pm_seg(dos),
        dos::EXC_STACK_TOP - depth * dos::EXC_STACK_SLOT,
    );
    let pm_save_at = super::mode_transitions::enter_pm_at(dos, regs, Some(exc_cursor));
    if let Some(d) = dos.dpmi.as_mut() {
        d.exc_depth += 1;
    }

    let ctx = dos_abi::DLL_EXC_CTX_ADDR as u64;
    machine.write::<u32>(ctx + 0x00, handler_off);
    machine.write::<u32>(ctx + 0x04, handler_sel as u32);
    machine.write::<u32>(ctx + 0x08, err_code);
    machine.write::<u32>(ctx + 0x0C, f_eip);
    machine.write::<u32>(ctx + 0x10, f_cs);
    machine.write::<u32>(ctx + 0x14, f_eflags);
    machine.write::<u32>(ctx + 0x18, f_esp);
    machine.write::<u32>(ctx + 0x1C, f_ss);
    machine.write::<u32>(ctx + 0x20, f_ds);
    machine.write::<u32>(ctx + 0x24, f_es);
    machine.write::<u32>(ctx + 0x28, f_fs);
    machine.write::<u32>(ctx + 0x2C, f_gs);
    machine.write::<u32>(ctx + 0x30, u32::from(from_vm86));
    machine.write::<u32>(ctx + 0x34, pm_save_at.0 as u32);
    machine.write::<u32>(ctx + 0x38, pm_save_at.1);

    let dll_sp = machine.read::<u32>(dos_abi::DLL_SP_ADDR as u64);
    regs.frame.cs = arch_abi::USER_CS as u64;
    regs.frame.rip = (dos_abi::DOS_DLL_BASE + dos_abi::DLL_EXC_ENTRY_OFF as u32) as u64;
    regs.frame.ss = arch_abi::USER_DS as u64;
    regs.frame.rsp = dll_sp as u64;
    regs.ds = arch_abi::USER_DS as u64;
    regs.es = arch_abi::USER_DS as u64;
    regs.fs = 0;
    regs.gs = arch_abi::USER_DS as u64;
    regs.set_forced_tf(false);
    regs.project_tf();
    thread::KernelAction::Done
}

/// Complete a Ring-3 `SYS_SIGRETURN` after `DOS.DLL` parsed the handler-returned
/// DPMI 0.9/1.0 exception frame into `DLL_EXC_CTX_ADDR`.
pub(in crate::kernel::dos) fn sigreturn<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
) -> thread::KernelAction {
    let use32 = match dos.dpmi.as_mut() {
        Some(d) => {
            if d.exc_depth > 0 { d.exc_depth -= 1; }
            d.client_use32
        }
        None => return thread::KernelAction::Done,
    };
    let ctx = dos_abi::DLL_EXC_CTX_ADDR as u64;
    let new_eip = machine.read::<u32>(ctx + 0x0C);
    let new_cs = machine.read::<u32>(ctx + 0x10);
    let new_eflags = machine.read::<u32>(ctx + 0x14);
    let new_esp = machine.read::<u32>(ctx + 0x18);
    let new_ss = machine.read::<u32>(ctx + 0x1C);
    let via_v10 = machine.read::<u32>(ctx + 0x3C) != 0;
    let orig_ds = machine.read::<u16>(ctx + 0x40);
    let orig_eax = machine.read::<u32>(ctx + 0x44);
    let orig_es = machine.read::<u16>(ctx + 0x48);
    let orig_gs = machine.read::<u16>(ctx + 0x4A);

    regs.rax = (regs.rax & !0xFFFF_FFFF) | orig_eax as u64;
    regs.ds = orig_ds as u64;
    regs.es = orig_es as u64;
    regs.gs = orig_gs as u64;

    let mut save = super::mode_transitions::pop_continuation(dos);
    if use32 || via_v10 {
        save.frame.rip = new_eip as u64;
        save.frame.cs = new_cs as u64;
        save.frame.rflags = (save.frame.rflags & !0xFFFF_FFFF) | new_eflags as u64;
        save.frame.rsp = new_esp as u64;
        save.frame.ss = new_ss as u64;
    } else {
        save.frame.rip = (save.frame.rip & !0xFFFF) | new_eip as u64;
        save.frame.cs = new_cs as u64;
        save.frame.rflags = (save.frame.rflags & !0xFFFF) | new_eflags as u64;
        save.frame.rsp = (save.frame.rsp & !0xFFFF) | new_esp as u64;
        save.frame.ss = new_ss as u64;
    }
    super::mode_transitions::resume_continuation(dos, regs, save);
    let image = regs.flags32();
    machine::apply_guest_flags(regs, image);
    thread::KernelAction::Done
}

// ============================================================================
// Real-mode callbacks (INT 31h/0300h, 0301h)
// ============================================================================
