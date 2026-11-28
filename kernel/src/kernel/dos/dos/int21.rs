//! INT 21h DOS service dispatch.

use arch_abi::eflags;
use crate::Regs;
use crate::kernel::thread;
use crate::kernel::dos::seg_offset;
use super::exec::{exec_program, exec_return, return_to_psp_parent, terminate_resident};
use super::lowmem::ControlSlot;

#[path = "lfn.rs"]
mod lfn;

// ============================================================================
// DOS INT 21h — DOS services
// ============================================================================

pub(super) enum DosExit {
    Ok,
    Ax(u16),
    Error(u16),
}

pub(super) fn int_21h<A: crate::Core>(
    machine: &mut A,
    bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
) -> thread::KernelAction {
    super::lowmem::sync_dfs_from_dll(machine, &mut dos.dfs);
    let dll_psp = machine.read::<u16>(dos_abi::DLL_CURRENT_PSP_ADDR as u64);
    if dll_psp != 0 { dos.current_psp = dll_psp; }
    let ah = (regs.rax >> 8) as u8;
    let exit = match ah {
        // AH=0x38: Get country information
        //
        // DOS 2.x uses a 32-byte buffer; DOS 3.0+ extended it to 34 bytes.
        // Many programs (including NC 2.0) allocate only 32 bytes, so write
        // field-by-field rather than blindly zeroing 34 bytes.
        0x38 => 'country: {
            if regs.rdx as u16 == 0xffff { break 'country DosExit::Error(1); } // Setting a country is not implemented.
            let country = match regs.rax as u8 { 0xff => regs.rbx as u16, n => u16::from(n) };
            let profile = if country == 0 { Some(lib::locale::current()) } else { lib::locale::by_country(country) };
            let Some(profile) = profile else { break 'country DosExit::Error(2); };
            let addr = seg_offset(dos, regs, regs.ds as u16, regs.rdx as u32) as usize;
            let data = crate::kernel::locale::dos_country(profile, lib::codepage::current_codepage().id);
            machine.copy_to(addr as u64, &data);
            // DOS programs call the far pointer at +12h to uppercase a byte
            // in AL. A zero pointer makes callers jump into the IVT.
            machine.write::<u32>((addr + 0x12) as u64, ControlSlot::CountryUpcase.rm_far_ptr());
            regs.rbx = (regs.rbx & !0xFFFF) | u64::from(profile.country);
            regs.rax = (regs.rax & !0xFFFF) | u64::from(profile.country);
            DosExit::Ok
        }
        // AH=00h terminates with status zero; AH=4Ch takes its status in AL.
        0x00 | 0x4C => {
            let status = if ah == 0 { 0 } else { regs.rax as u8 };
            // An AH=55h child may be nested inside an EXEC'd program. Only
            // termination of that EXEC program consumes its saved parent.
            if dos.exec_parent.as_ref().is_some_and(|parent| parent.child_psp == dos.current_psp)
                && let Some(parent) = dos.exec_parent.take()
            {
                // Termination type 00h (normal) | return code in AL.
                dos.last_child_exit_status = u16::from(status);
                return exec_return(machine, kt, dos, regs, parent, /*preserve_pm_env=*/false);
            }
            if return_to_psp_parent(machine, dos, regs, u16::from(status), None) {
                return thread::KernelAction::Done;
            }
            return thread::KernelAction::Exit(i32::from(status));
        }
        // AH=0x31: Terminate and Stay Resident (TSR)
        // AL = return code, DX = paragraphs to keep (from child's PSP)
        // Like AH=4Ch but the child's memory stays committed: heap_seg
        // remains above the resident block so subsequent parent allocations
        // don't overlap. INT vector hooks the child installed in the IVT
        // remain valid because the IVT is part of the address space and the
        // child's code at heap_seg+offset is still mapped.
        0x31 => {
            let keep = regs.rdx as u16;
            return terminate_resident(machine, kt, dos, regs, keep);
        }
        // AH=0x4B: EXEC — Load and Execute Program
        // AL=00: load+execute, DS:DX=ASCIIZ filename, ES:BX=param block
        0x4B => {
            return exec_program(machine, kt, dos, regs);
        }
        // AX=6601h/6602h: query or select the global DOS code page. The
        // display font is installed before byte-to-Unicode conversion changes.
        0x66 => match regs.rax as u8 {
            0x01 => {
                regs.rbx = (regs.rbx & !0xffff) | u64::from(lib::codepage::current_codepage().id);
                regs.rdx = (regs.rdx & !0xffff) | u64::from(lib::locale::system_oem());
                DosExit::Ok
            }
            0x02 => {
                let id = regs.rbx as u16;
                match lib::codepage::codepage(id) {
                    Some(page) if page.id == lib::codepage::current_codepage().id => DosExit::Ok,
                    Some(page) if crate::kernel::dos::bios::video::install_codepage_font(machine, bios_display, dos, page) => {
                        lib::codepage::select_codepage(id);
                        DosExit::Ok
                    }
                    _ => DosExit::Error(0x26), // code page not prepared
                }
            }
            _ => DosExit::Error(1),
        },
        // AH=0x4D: Get Return Code of Subprocess
        // Returns AL = code passed to AH=4Ch/AH=31h, AH = termination type
        // (00h normal, 01h Ctrl-Break, 02h critical error, 03h TSR).
        0x4D => {
            let status = dos.last_child_exit_status;
            regs.rax = (regs.rax & !0xFFFF) | status as u64;
            return thread::KernelAction::Done;
        }
        // AH=0x50: Set Current Process ID (BX = new PSP). In PM, client
        // passes a selector cached in `psp_cache` (HDPMI behavior); reverse
        // it to a segment before storing. If BX isn't a known selector
        // treat it as a segment value directly (matches HDPMI's
        // `bx_sel2segm` fallthrough).
        0x50 => {
            let bx = regs.rbx as u16;
            let in_pm = regs.mode() != crate::UserMode::VM86;
            let seg = if in_pm {
                crate::kernel::dos::dpmi::psp_sel_to_segment(dos, bx).unwrap_or(bx)
            } else {
                bx
            };
            dos.current_psp = seg;
            machine.write::<u16>(dos_abi::DLL_CURRENT_PSP_ADDR as u64, seg);
            DosExit::Ok
        }
        // AH=0x51 / AH=0x62: Get PSP. In PM, return the per-segment
        // selector from `psp_cache` (HDPMI's getpspsel); the client can
        // load it into ES and address its PSP. In RM, return the raw
        // segment.
        0x51 | 0x62 => {
            let in_pm = regs.mode() != crate::UserMode::VM86;
            let bx = if in_pm {
                crate::kernel::dos::dpmi::get_or_alloc_psp_sel(dos, dos.current_psp)
            } else {
                dos.current_psp
            };
            regs.rbx = (regs.rbx & !0xFFFF) | bx as u64;
            DosExit::Ok
        }
        0x71 => {
            let res = lfn::dispatch(machine, kt, dos, regs);
            super::lowmem::publish_dfs_to_dll(machine, &dos.dfs);
            res
        }
        _ => DosExit::Error(1),
    };
    let failed = match exit {
        DosExit::Ok => false,
        DosExit::Ax(value) => {
            regs.rax = (regs.rax & !0xFFFF) | u64::from(value);
            false
        }
        DosExit::Error(error) => {
            regs.rax = (regs.rax & !0xFFFF) | u64::from(error);
            true
        }
    };
    if failed {
        machine.write::<u16>(dos_abi::DLL_LAST_ERROR_ADDR as u64, regs.rax as u16);
        regs.set_flag32(eflags::CF_FLAG);
    } else {
        regs.clear_flag32(eflags::CF_FLAG);
    }
    thread::KernelAction::Done
}


