//! INT 21h DOS service dispatch.

use arch_abi::eflags;
use crate::Regs;
use crate::kernel::thread;
use crate::kernel::dos::seg_offset;
use crate::kernel::dos::machine::clear_bios_keyboard_buffer;
use super::{DosSuspension, ResumeEntry};
use super::console::{buffered_input_resume, dos_putchar, poll_dos_console_char};
use super::exec::{exec_program, exec_return, return_to_psp_parent, terminate_resident};
use super::lowmem::{ControlSlot, Psp};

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
    suspension: &mut Option<DosSuspension<A>>,
) -> thread::KernelAction {
    super::lowmem::sync_dfs_from_dll(machine, &mut dos.dfs);
    let ah = (regs.rax >> 8) as u8;
    let exit = match ah {
        // AH=0x02: Display character (DL)
        0x02 => {
            let ch = regs.rdx as u8; dos_putchar(machine, dos, ch);
            return thread::KernelAction::Done;
        }
        // AH=0x06: Direct console output (DL!=0xFF; DL=0xFF input is in DOS.DLL)
        0x06 => {
            dos_putchar(machine, dos, regs.rdx as u8);
            return thread::KernelAction::Done;
        }
        // AH=0x01: STDIN read with echo. Blocks; echoes the char.
        // AH=0x07: Direct STDIN read, no echo, no Ctrl-C check.
        // AH=0x08: STDIN read, no echo (Ctrl-C raises INT 23h — we don't).
        // All three block until a key is available. TC's getch() uses
        // AH=07h; without this AX falls through unmodified and getch()
        // returns garbage (often the AL=0xFF that AH=0Bh just set on
        // kbhit). Block-and-retry via SLOT_RESUME — the continuation owns the
        // original return computation while the active interrupt returns to
        // the stub with a balanced guest stack.
        0x01 | 0x07 | 0x08 => {
            let echo = ah == 0x01;
            // Console reads only reach here from VM86: PM/DPMI clients run under
            // an extender that installs its own INT 21h chain, so the pmdos
            // short-circuit never services char input. The INT 16 round-trip
            // below relies on real-mode INT framing (vm86_push, real-mode IVT).
            // Second byte of a prior extended key takes precedence (DOS returns
            // AL=0 then the scancode on the next read).
            if let Some(ch) = super::console::take_pending_char(machine) {
                regs.rax = (regs.rax & !0xFF) | ch as u64;
                if echo && ch != 0 { dos_putchar(machine, dos, ch); }
            } else {
                // Real DOS services console input through INT 16h — so do we.
                // Enter the guest's IVT[0x16] (AH=00, wait-for-key) with an
                // iret frame that returns to SLOT_RESUME, where
                // `int16_finish_resume` applies DOS char-read semantics to the
                // returned AX and enters the stored INT 21 continuation. A guest that
                // hooks INT 16/INT 9 (and keeps 40:1A empty) is honoured; an
                // unhooked guest just runs the BIOS INT 16h, reading the same
                // 40:1A the old fast path did.
                *suspension = Some(DosSuspension {
                    entry: ResumeEntry::Int16 { echo, func: ah },
                });
            }
            return thread::KernelAction::Done;
        }
        // AH=0x09: Display $-terminated string at DS:DX
        0x09 => {
            let start = seg_offset(dos, regs, regs.ds as u16, regs.rdx as u32);
            let mut addr = start;
            loop {
                let ch = machine.read::<u8>(addr as u64);
                if ch == b'$' { break; }
                dos_putchar(machine, dos, ch);
                addr = addr.wrapping_add(1);
                // Safety limit: cap at 64 KiB from start
                if addr.wrapping_sub(start) > 0xFFFF { break; }
            }
            return thread::KernelAction::Done;
        }
        // AH=0x0A: Buffered Keyboard Input. DS:DX → buffer.
        //   buffer[0] = max chars including the CR terminator (caller sets)
        //   buffer[1] = count actually typed, NOT including CR (we set)
        //   buffer[2..count+2] = typed characters
        //   buffer[count+2]    = 0x0D (CR terminator)
        // Blocks until Enter; backspace erases. Sokoban's "ENTER YOUR SYSTEM:"
        // prompt is the canonical reason this needs to exist — without it the
        // game spins forever asking for input.
        0x0A => {
            let buf_lin = seg_offset(dos, regs, regs.ds as u16, regs.rdx as u32);
            let max_chars = machine.read::<u8>(buf_lin as u64);
            if max_chars == 0 {
                machine.write::<u8>((buf_lin + 1) as u64, 0);
                return thread::KernelAction::Done;
            }
            *suspension = Some(DosSuspension {
                entry: ResumeEntry::Poll(buffered_input_resume(
                    machine, buf_lin, max_chars, 0,
                )),
            });
            return thread::KernelAction::Done;
        }
        // AH=0x0C: Flush input buffer then execute function in AL
        0x0C => {
            clear_bios_keyboard_buffer(machine, regs);
            machine.write::<u8>(dos_abi::DLL_PENDING_CHAR_ADDR as u64, 0);
            let sub_ah = regs.rax as u8;
            if sub_ah == 0x06 {
                if let Some(ch) = poll_dos_console_char(machine, dos, regs) {
                    regs.rax = (regs.rax & !0xFF) | ch as u64;
                    regs.clear_flag32(eflags::ZF_FLAG);
                } else {
                    regs.set_flag32(eflags::ZF_FLAG); // ZF=1
                }
            }
            return thread::KernelAction::Done;
        }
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
        // AH=0x40: Console write fallback (VFS/NUL writes are in DOS.DLL)
        0x40 => {
            let count = regs.rcx as u16;
            let addr = seg_offset(dos, regs, regs.ds as u16, regs.rdx as u32);
            for i in 0..count as u32 {
                let ch = machine.read::<u8>((addr + i) as u64);
                dos_putchar(machine, dos, ch);
            }
            DosExit::Ax(count)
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
        // AH=55h: create a child PSP in caller-allocated memory. DOS copies
        // the current PSP, takes INT 22h/23h/24h from the IVT, initializes an
        // inline inherited handle table, and makes DX the current PSP.
        0x55 => {
            let child = regs.rdx as u16;
            let top = regs.rsi as u16;
            let parent_seg = dos.current_psp;
            let parent = machine.read::<Psp>((Psp::base(parent_seg)) as u64);
            let allocated = crate::kernel::dos::dos_range_owned_by(machine, dos, parent_seg, child, top);
            if parent.int_20 != [0xCD, 0x20] || !allocated
                || top < child.saturating_add(0x10) || top > 0xA000
            {
                DosExit::Error(9)
            } else {
                let mut psp = parent;
                psp.top_of_mem = top;
                psp.parent_psp = parent_seg;
                psp._terminate_addr = machine.read::<u32>(0x22 * 4);
                psp._ctrl_break_addr = machine.read::<u32>(0x23 * 4);
                psp._critical_err = machine.read::<u32>(0x24 * 4);
                psp.max_files = 20;
                psp.jft_far_off = 0x18;
                psp.jft_far_seg = child;
                psp.jft.fill(0xFF);
                let parent_jft = Psp::jft_addr(machine, parent_seg);
                let inherited = usize::from(parent.max_files.min(20));
                if inherited != 0 && parent_jft <= 0x100000 - inherited {
                    machine.copy_from(parent_jft as u64, &mut psp.jft[..inherited]);
                }
                // PSP:38h is the previous-PSP pointer; each child starts
                // with two empty default FCBs rather than its parent's FCBs.
                psp._reserved_38[..4].copy_from_slice(&(u32::from(parent_seg) << 16).to_le_bytes());
                for offset in [0x5C - 0x38, 0x6C - 0x38] {
                    psp._reserved_38[offset] = 0;
                    psp._reserved_38[offset + 1..offset + 12].fill(b' ');
                }
                Psp::store(machine, child, psp);
                dos.current_psp = child;
                machine.write::<u16>(dos_abi::DLL_CURRENT_PSP_ADDR as u64, child);
                DosExit::Ok
            }
        }
        0x71 => {
            let res = lfn::dispatch(machine, kt, dos, regs);
            super::lowmem::publish_dfs_to_dll(machine, &dos.dfs);
            res
        }
        0xFF => {
            regs.set_flag32(eflags::CF_FLAG);
            return thread::KernelAction::Done;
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


