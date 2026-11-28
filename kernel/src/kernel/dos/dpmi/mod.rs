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
pub(in crate::kernel::dos) use self::state::{DpmiState, LDT_ENTRIES, LOW_MEM_SEL, PSP_SEL};
use self::state::{CLIENT_CS_LDT_IDX, CLIENT_DS_LDT_IDX, CLIENT_SS_LDT_IDX, LOW_MEM_LDT_IDX, PSP_LDT_IDX};
mod descriptors;
pub(in crate::kernel::dos) use self::descriptors::{desc_base, desc_limit, install_kernel_ldt_slots, valid_ldt_selector_idx};
use self::descriptors::{alloc_ldt, idx_to_sel, make_code_desc_ex, make_data_desc_ex};
mod psp;
pub(in crate::kernel::dos) use self::psp::install_dpmi_psp_view;
mod raw_switch;
pub(in crate::kernel::dos) use self::raw_switch::pm_stub_dispatch;

// ============================================================================
// DPMI entry — mode switch from Dos/VM86 to Dos/DPMI (protected mode)
// ============================================================================

/// Switch from VM86 to protected mode.
/// Called from rm_int31_dispatch when the DPMI entry stub executes.
pub(in crate::kernel::dos) fn dpmi_enter<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs) {
    let client_type = regs.rax as u16; // AX: 0=16-bit, 1=32-bit
    // DPMI entry is a FAR CALL; the real-mode stack holds the PM return CS:IP.
    let ret_ip = machine::vm86_pop(machine, regs);
    let ret_cs = machine::vm86_pop(machine, regs);
    let real_ss = regs.stack_seg();
    let real_sp = regs.sp32() as u16;
    dos_trace!("[DPMI] ENTER AX={} ({}bit client) caller={:04X}:{:04X} psp={:04X} rm_ss:sp={:04X}:{:04X} ds={:04X} es={:04X}",
        client_type, if client_type != 0 { 32 } else { 16 },
        ret_cs, ret_ip, dos.current_psp, real_ss, real_sp, regs.ds as u16, regs.es as u16);

    let (memory_owner, mem_start) = super::alloc_dll_dpmi_owner(machine);
    let mut dpmi = DpmiState::new(memory_owner, mem_start);
    machine.write::<u8>(dos_abi::DLL_DPMI_ACTIVE_ADDR as u64, 1);
    machine.write::<u32>(dos_abi::DLL_DPMI_OWNER_ADDR as u64, memory_owner);
    machine.write::<u32>(dos_abi::DLL_DPMI_MEM_START_ADDR as u64, mem_start);
    dpmi.client_use32 = client_type != 0;
    // 16-bit DPMI clients (Borland) issue INT 21 directly from PM with
    // high-base PM selector buffers and rely on the host to handle them.
    // PMDOS short-circuits INT 21 to a kernel handler that services the
    // call with PM regs intact — see SLOT_PMDOS_INT21 docstring.
    dos.pm_dos = !dpmi.client_use32;

    // Set up initial LDT entries.
    // Kernel slots (VECTOR_STUB, SPECIAL_STUB, LOW_MEM, IRQ_PM16/32_STACK) plus
    // PSP_LDT_IDX reservation are already installed on `dos.ldt` by
    // install_kernel_ldt_slots at thread init. Here we only write the three
    // per-DPMI-client selectors: CS/DS/SS based on the caller's RM state.
    //
    // CS stays 16-bit: the return from mode switch is still 16-bit stub code.
    // SS must be 32-bit for 32-bit clients so interrupts save/restore full ESP.
    // DS/ES stay 16-bit (data segments don't affect stack width).
    let use32 = client_type != 0;

    // CS — code, base = ret_cs * 16 (caller's CS, not stub segment).
    // Placed at LDT[16] (CWSDPMI's l_acode) — see CLIENT_CS_LDT_IDX docs.
    let cs_base = (ret_cs as u32) * 16;
    dos.ldt[CLIENT_CS_LDT_IDX] = make_code_desc_ex(cs_base, 0xFFFF, false);
    dos.ldt_alloc[CLIENT_CS_LDT_IDX / 32] |= 1 << (CLIENT_CS_LDT_IDX % 32);

    // DS — data, base = real-mode DS * 16, limit = 64K.
    // Placed at LDT[17] (CWSDPMI's l_adata).
    let ds_base = (regs.ds as u32) * 16;
    dos.ldt[CLIENT_DS_LDT_IDX] = make_data_desc_ex(ds_base, 0xFFFF, false);
    dos.ldt_alloc[CLIENT_DS_LDT_IDX / 32] |= 1 << (CLIENT_DS_LDT_IDX % 32);

    // SS — stack, base = real_ss * 16, limit = 64K.
    // 32-bit clients need B=1 so the CPU uses full ESP during interrupts.
    // Placed at LDT[19] (CWSDPMI's l_aenv slot, repurposed — RetroOS doesn't
    // separately allocate an env selector).
    let ss_base = (real_ss as u32) * 16;
    dos.ldt[CLIENT_SS_LDT_IDX] = make_data_desc_ex(ss_base, 0xFFFF, use32);
    dos.ldt_alloc[CLIENT_SS_LDT_IDX / 32] |= 1 << (CLIENT_SS_LDT_IDX % 32);

    let cs_sel = idx_to_sel(CLIENT_CS_LDT_IDX);
    let ds_sel = idx_to_sel(CLIENT_DS_LDT_IDX);
    let ss_sel = idx_to_sel(CLIENT_SS_LDT_IDX);

    // Attach DPMI state to thread, then install the one-shot DPMI PSP
    // view: LDT[18] (PSP_SEL) descriptor for the entering client's PSP,
    // seed the PSP cache with (initial_psp, PSP_SEL), capture
    // saved_rm_psp/saved_rm_env, and convert PSP[0x2C] from segment to
    // selector per §4.1. `dos.current_psp` stays as the segment value
    // (pure DOS state).
    dos.dpmi = Some(Box::new(dpmi));
    install_dpmi_psp_view(machine, dos);
    super::dosabi::set_dpmi_client_use32(machine, use32);

    if dos.pm_dos {
        super::dosabi::write_pm_vector(
            machine,
            0x21,
            super::mode_transitions::DPMI_CODE_SEL,
            super::dosabi::dpmi_chain_off(0x21).unwrap(),
        );
    }

    super::dosabi::write_pm_vector(
        machine,
        0x33,
        super::mode_transitions::ROM_SEL,
        dos::ControlSlot::PmdosInt33.offset() as u32,
    );

    super::dosabi::write_pm_vector(
        machine,
        0x10,
        super::mode_transitions::ROM_SEL,
        dos::ControlSlot::PmdosInt10.offset() as u32,
    );

    // No arch_load_ldt here: `dos.ldt` is a fixed per-thread buffer allocated
    // at thread init, and the context switch into this thread already pointed
    // LDTR at it. Mutations to `dos.ldt[CLIENT_CS/DS/SS]` are visible to the
    // CPU without reloading.

    // Trace non-empty low LDT slots for clients that derive paragraphs from descriptor bases.
    for i in 1..8 {
        let d = dos.ldt[i];
        if d != 0 {
            dos_trace!("[DPMI] INIT_LDT idx={} sel={:04X} base={:08X} raw={:016X}",
                i, idx_to_sel(i), desc_base(d), d);
        }
    }

    regs.frame.rflags &= !(eflags::VM_FLAG as u64);
    regs.frame.rflags |= eflags::VIF_FLAG as u64;
    regs.frame.cs = cs_sel as u64;
    regs.frame.rip = ret_ip as u64;
    regs.frame.ss = ss_sel as u64;
    regs.frame.rsp = real_sp as u64;
    regs.ds = ds_sel as u64;
    regs.es = PSP_SEL as u64;
    regs.fs = 0;
    regs.gs = 0;
    dos_trace!("[DPMI] ENTER -> pm cs:eip={:04X}:{:08X} ss:esp={:04X}:{:08X} ds={:04X} es={:04X}",
        regs.code_seg(), regs.ip32(), regs.stack_seg(), regs.sp32(),
        regs.ds as u16, regs.es as u16);
    // Client CS/DS/SS descriptors were written into the LDT above — the backend
    // must re-materialize its descriptor tables before the next entry.
    machine.on_ldt_changed();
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
    let pm_save_at = super::mode_transitions::enter_pm_at(dos, regs, None, Some(exc_cursor));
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
    super::mode_transitions::resume_continuation(machine, dos, regs, save);
    let image = regs.flags32();
    machine::apply_guest_flags(regs, image);
    thread::KernelAction::Done
}

// ============================================================================
// Real-mode callbacks (INT 31h/0300h, 0301h)
// ============================================================================
