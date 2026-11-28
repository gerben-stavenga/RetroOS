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
mod memory;
pub(in crate::kernel::dos) use self::state::{DpmiState, LDT_ENTRIES, LOW_MEM_SEL, PHYS_MAP_TOP, PSP_SEL};
use self::state::{exception_index, physical_mapping_layout, CLIENT_CS_LDT_IDX, CLIENT_DS_LDT_IDX, CLIENT_SS_LDT_IDX, LOW_MEM_LDT_IDX, PhysicalMapping, PSP_LDT_IDX};
mod descriptors;
pub(in crate::kernel::dos) use self::descriptors::{desc_base, desc_limit, install_kernel_ldt_slots, valid_ldt_selector_idx};
use self::descriptors::{alloc_ldt, idx_to_sel, make_code_desc_ex, make_data_desc_ex, sel_to_idx};
mod rm_calls;
pub(in crate::kernel::dos) use self::rm_calls::callback_entry;
mod exceptions;
pub(in crate::kernel::dos) use self::exceptions::dispatch_dpmi_exception;
use self::exceptions::{exception_return, ExcReturnVia};
mod psp;
pub(in crate::kernel::dos) use self::psp::{install_dpmi_psp_view, get_or_alloc_psp_sel, psp_sel_to_segment};
mod raw_switch;
pub(in crate::kernel::dos) use self::raw_switch::pm_stub_dispatch;
use self::raw_switch::flat_addr;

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

    let (memory_owner, mem_start) = dos.memory.new_dpmi_owner();
    let mut dpmi = DpmiState::new(memory_owner, mem_start);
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

fn dpmi_api_inner<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs) -> thread::KernelAction {
    let dpmi = match dos.dpmi.as_mut() {
        Some(d) => d,
        None => {
            crate::compact_println!("DPMI: INT 31h from client but no DPMI state!");
            regs.set_flag32(eflags::CF_FLAG);
            return thread::KernelAction::Done;
        }
    };

    let ax = regs.rax as u16;
    match ax {
        // AX=0202h — Get Processor Exception Handler Vector
        // BL = exception number (00H-1FH), including CPU-reserved slots.
        0x0202 => {
            let exc = regs.rbx as u8;
            if let Some(index) = exception_index(exc) {
                let (sel, off) = dpmi.exc_vectors[index];
                regs.rcx = (regs.rcx & !0xFFFF) | sel as u64;
                regs.rdx = (regs.rdx & !0xFFFFFFFF) | off as u64;
                regs.clear_flag32(eflags::CF_FLAG);
            } else {
                regs.set_flag32(eflags::CF_FLAG);
            }
        }
        // AX=0203h — Set Processor Exception Handler Vector
        // BL = exception number (00H-1FH), CX:EDX = selector:offset.
        0x0203 => {
            let exc = regs.rbx as u8;
            if let Some(index) = exception_index(exc) {
                // 16-bit client: DX only — EDX-high is stale (cf. 0205/0303).
                let off = if dpmi.client_use32 { regs.rdx as u32 } else { regs.rdx as u16 as u32 };
                dpmi.exc_vectors[index] = (regs.rcx as u16, off);
                dos_trace!("[DPMI] 0203 set exception {:02X} = {:04X}:{:08X}",
                    exc, regs.rcx as u16, off);
                regs.clear_flag32(eflags::CF_FLAG);
            } else {
                regs.set_flag32(eflags::CF_FLAG);
            }
        }
        // AX=0210h — Get Extended Processor Exception Handler Vector (PM)
        // BL = exception number (00H-1FH). Returns CX:(E)DX = selector:offset
        // of the 1.0 PM handler.
        0x0210 => {
            let exc = regs.rbx as u8;
            if let Some(index) = exception_index(exc) {
                let (sel, off) = dpmi.pm_exc_vectors[index];
                regs.rcx = (regs.rcx & !0xFFFF) | sel as u64;
                regs.rdx = (regs.rdx & !0xFFFFFFFF) | off as u64;
                regs.clear_flag32(eflags::CF_FLAG);
            } else {
                regs.rax = 0x8021;
                regs.set_flag32(eflags::CF_FLAG);
            }
        }
        // AX=0211h — Get Extended Processor Exception Handler Vector (RM)
        // BL = exception number (00H-1FH). Returns CX:(E)DX = selector:offset
        // of the 1.0 RM handler (PM target — host does implied mode switch).
        0x0211 => {
            let exc = regs.rbx as u8;
            if let Some(index) = exception_index(exc) {
                let (sel, off) = dpmi.rm_exc_vectors[index];
                regs.rcx = (regs.rcx & !0xFFFF) | sel as u64;
                regs.rdx = (regs.rdx & !0xFFFFFFFF) | off as u64;
                regs.clear_flag32(eflags::CF_FLAG);
            } else {
                regs.rax = 0x8021;
                regs.set_flag32(eflags::CF_FLAG);
            }
        }
        // AX=0212h — Set Extended Processor Exception Handler Vector (PM)
        // BL = exception number (00H-1FH), CX:(E)DX = handler. Installs into
        // the PM-origin table, leaving the 0.9 slot (exc_vectors) untouched
        // so it remains the fallback for vectors without a 1.0 handler.
        0x0212 => {
            let exc = regs.rbx as u8;
            if let Some(index) = exception_index(exc) {
                dpmi.pm_exc_vectors[index] = (regs.rcx as u16, regs.rdx as u32);
                dos_trace!("[DPMI] 0212 set PM exception {:02X} = {:04X}:{:08X}",
                    exc, regs.rcx as u16, regs.rdx as u32);
                regs.clear_flag32(eflags::CF_FLAG);
            } else {
                regs.rax = 0x8021;
                regs.set_flag32(eflags::CF_FLAG);
            }
        }
        // AX=0213h — Set Extended Processor Exception Handler Vector (RM)
        // BL = exception number (00H-1FH), CX:(E)DX = handler (PM target).
        // Installs into the RM-origin table; host does an implied mode switch
        // to PM to invoke the handler when a VM86-origin fault hits.
        0x0213 => {
            let exc = regs.rbx as u8;
            if let Some(index) = exception_index(exc) {
                dpmi.rm_exc_vectors[index] = (regs.rcx as u16, regs.rdx as u32);
                dos_trace!("[DPMI] 0213 set RM exception {:02X} = {:04X}:{:08X}",
                    exc, regs.rcx as u16, regs.rdx as u32);
                regs.clear_flag32(eflags::CF_FLAG);
            } else {
                regs.rax = 0x8021;
                regs.set_flag32(eflags::CF_FLAG);
            }
        }
        // AX=0303h — Allocate Real Mode Callback Address
        // DS:SI = PM callback handler, ES:DI = real-mode register structure
        // Returns: CX:DX = real-mode callback address (segment:offset)
        0x0303 => {
            let dpmi = dos.dpmi.as_mut().unwrap();
            // Find a free callback slot
            let slot = dpmi.callbacks.iter().position(|c| c.is_none());
            match slot {
                Some(i) => {
                    // 16-bit client: DS:SI / ES:DI — the high halves of
                    // ESI/EDI are legally stale garbage and MUST NOT enter
                    // the stored offsets (cf. 0205's use32 handling). DOS/16M
                    // registered its RM call structure with a leftover dirty
                    // EDI-high, making struct_addr a kernel-stack address:
                    // every callback then read/wrote the RmCallStruct inside
                    // the kernel stack and handed the wild ES:EDI to the
                    // handler, which dereferenced it → the DUKE3D music-start
                    // SEGV at [ESI+0x14].
                    let (pm_off, struct_off) = if dpmi.client_use32 {
                        (regs.rsi as u32, regs.rdi as u32)
                    } else {
                        (regs.rsi as u16 as u32, regs.rdi as u16 as u32)
                    };
                    dpmi.callbacks[i] = Some((
                        regs.ds as u16,
                        pm_off,
                        regs.es as u16,
                        struct_off,
                    ));
                    let rm_off = dos::ControlSlot::Callback(i as u8).offset();
                    regs.rcx = (regs.rcx & !0xFFFF) | dos::ROM_SEG as u64;
                    regs.rdx = (regs.rdx & !0xFFFF) | rm_off as u64;
                    regs.clear_flag32(eflags::CF_FLAG);
                }
                None => regs.set_flag32(eflags::CF_FLAG),
            }
        }
        // AX=0304h — Free Real Mode Callback Address
        // CX:DX = real-mode callback address to free
        0x0304 => {
            let dpmi = dos.dpmi.as_mut().unwrap();
            if regs.rcx as u16 == dos::ROM_SEG
                && let Some(dos::ControlSlot::Callback(idx)) = dos::ControlSlot::from_offset(regs.rdx as u16)
            {
                dpmi.callbacks[idx as usize] = None;
                regs.clear_flag32(eflags::CF_FLAG);
            } else {
                regs.set_flag32(eflags::CF_FLAG);
            }
        }
        // AX=0500h — Get Free Memory Information
        // ES:EDI = 48-byte buffer. Report actual backing, not fictitious swap.
        0x0500 => {
            let dest = flat_addr(&dos.ldt[..], regs.es as u16, regs.rdi as u32, dpmi.client_use32);
            for (i, value) in memory::info(machine, &dos.memory, dpmi).into_iter().enumerate() {
                machine.write::<u32>((dest as usize + i * 4) as u64, value);
            }
            regs.clear_flag32(eflags::CF_FLAG);
        }
        // AX=0501h — Allocate Memory Block
        // BX:CX = size in bytes. Returns: BX:CX = linear address, SI:DI = handle
        0x0501 => {
            let size = ((regs.rbx as u32 & 0xFFFF) << 16) | (regs.rcx as u32 & 0xFFFF);
            let base = match memory::allocate(machine, &mut dos.memory, dpmi, size) {
                Ok(base) => base,
                Err(error) => {
                    regs.rax = (regs.rax & !0xFFFF) | u64::from(error);
                    regs.set_flag32(eflags::CF_FLAG);
                    return thread::KernelAction::Done;
                }
            };
            // Keep the DPMI 0.9 handle equal to the base address. Several
            // extenders assume this CWSDPMI-compatible handle shape.
            let handle = base;
            // Return linear address in BX:CX
            dos_trace!("[DPMI] 0501 alloc size={:#x} -> base={:#x} handle={:#x}", size, base, handle);
            regs.rbx = (regs.rbx & !0xFFFF) | ((base >> 16) & 0xFFFF) as u64;
            regs.rcx = (regs.rcx & !0xFFFF) | (base & 0xFFFF) as u64;
            regs.rsi = (regs.rsi & !0xFFFF) | ((handle >> 16) & 0xFFFF) as u64;
            regs.rdi = (regs.rdi & !0xFFFF) | (handle & 0xFFFF) as u64;
            regs.clear_flag32(eflags::CF_FLAG);
        }
        // AX=0502h — Free Memory Block
        // SI:DI = handle
        0x0502 => {
            let handle = ((regs.rsi as u32 & 0xFFFF) << 16) | (regs.rdi as u32 & 0xFFFF);
            if let Err(error) = memory::free(machine, &mut dos.memory, dpmi, handle) {
                regs.rax = (regs.rax & !0xFFFF) | u64::from(error);
                regs.set_flag32(eflags::CF_FLAG);
                return thread::KernelAction::Done;
            }
            regs.clear_flag32(eflags::CF_FLAG);
        }
        // AX=0503h — Resize Memory Block
        // BX:CX = new size, SI:DI = handle
        // Returns: BX:CX = new linear address, SI:DI = new handle
        0x0503 => {
            let new_size = ((regs.rbx as u32 & 0xFFFF) << 16) | (regs.rcx as u32 & 0xFFFF);
            let handle = ((regs.rsi as u32 & 0xFFFF) << 16) | (regs.rdi as u32 & 0xFFFF);
            let base = match memory::resize(machine, &mut dos.memory, dpmi, handle, new_size) {
                Ok(base) => base,
                Err(error) => {
                    regs.rax = (regs.rax & !0xFFFF) | u64::from(error);
                    regs.set_flag32(eflags::CF_FLAG);
                    return thread::KernelAction::Done;
                }
            };
            regs.rbx = (regs.rbx & !0xFFFF) | ((base >> 16) & 0xFFFF) as u64;
            regs.rcx = (regs.rcx & !0xFFFF) | (base & 0xFFFF) as u64;
            regs.rsi = (regs.rsi & !0xFFFF) | ((base >> 16) & 0xFFFF) as u64;
            regs.rdi = (regs.rdi & !0xFFFF) | (base & 0xFFFF) as u64;
            regs.clear_flag32(eflags::CF_FLAG);
        }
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
        // AX=0800h — Map Physical Address.
        // BX:CX = physical address, SI:DI = size; returns BX:CX = linear.
        0x0800 => {
            let physical =
                ((regs.rbx as u32 & 0xFFFF) << 16) | (regs.rcx as u32 & 0xFFFF);
            let size =
                ((regs.rsi as u32 & 0xFFFF) << 16) | (regs.rdi as u32 & 0xFFFF);
            let Some(slot) = dpmi.free_phys_slot() else {
                regs.set_flag32(eflags::CF_FLAG);
                regs.rax = (regs.rax & !0xFFFF) | 0x8012;
                return thread::KernelAction::Done;
            };
            let Some((virtual_base, page_count, returned_linear)) =
                physical_mapping_layout(dos.dpmi_phys_next, physical, size)
            else {
                regs.set_flag32(eflags::CF_FLAG);
                regs.rax = (regs.rax & !0xFFFF) | 0x8012;
                return thread::KernelAction::Done;
            };

            if !dos.pc.map_physical(
                machine,
                physical,
                size,
                virtual_base,
                page_count,
                returned_linear,
            ) {
                regs.set_flag32(eflags::CF_FLAG);
                regs.rax = (regs.rax & !0xFFFF) | 0x8021;
                return thread::KernelAction::Done;
            }
            dpmi.phys_mappings[slot] = Some(PhysicalMapping {
                physical_page_base: physical & !0xFFF,
                returned_linear,
                virtual_page_base: virtual_base,
                page_count,
            });
            dos.dpmi_phys_next = virtual_base;
            regs.rbx =
                (regs.rbx & !0xFFFF) | ((returned_linear >> 16) & 0xFFFF) as u64;
            regs.rcx =
                (regs.rcx & !0xFFFF) | (returned_linear & 0xFFFF) as u64;
            dos_trace!(
                "[DPMI] 0800 map phys={:#x} size={:#x} -> linear={:#x} pages={}",
                physical, size, returned_linear, page_count
            );
            regs.clear_flag32(eflags::CF_FLAG);
        }
        // AX=0801h — Free Physical Address Mapping. BX:CX is the exact
        // (possibly unaligned) address previously returned by AX=0800h.
        0x0801 => {
            let returned_linear =
                ((regs.rbx as u32 & 0xFFFF) << 16) | (regs.rcx as u32 & 0xFFFF);
            let Some((slot, mapping)) = dpmi.physical_mapping(returned_linear)
            else {
                regs.set_flag32(eflags::CF_FLAG);
                regs.rax = (regs.rax & !0xFFFF) | 0x8021;
                return thread::KernelAction::Done;
            };
            crate::kernel::memory::reset(machine,
                (mapping.virtual_page_base >> 12) as usize,
                mapping.page_count as usize,
            );
            dpmi.phys_mappings[slot] = None;
            dos_trace!(
                "[DPMI] 0801 unmap linear={:#x} pages={}",
                returned_linear, mapping.page_count
            );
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
    for mapping in dpmi.phys_mappings.iter().flatten() {
        let physical = mapping.physical_page_base;
        let size = mapping.page_count.saturating_mul(crate::PAGE_SIZE as u32);
        dos.pc.map_physical(
            machine,
            physical,
            size,
            mapping.virtual_page_base,
            mapping.page_count,
            mapping.returned_linear,
        );
    }
}

// ============================================================================
// Real-mode callbacks (INT 31h/0300h, 0301h)
// ============================================================================
