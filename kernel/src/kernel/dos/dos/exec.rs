//! DOS program execution, parent restoration and COM/MZ loaders.

use arch_abi::eflags;
use crate::Regs;
use crate::kernel::thread;
use crate::kernel::dos::{
    ExecParent, dfs, dos_keep_resident_block, machine, read_locked_stack, seg_offset, snapshot_env,
    write_locked_stack,
};
use crate::kernel::dos::machine::{read_u16, vm86_sp, vm86_ss, write_u16};
use super::files::{dfs_open_existing, read_asciiz};
use super::lowmem::{Psp, ROM_IRET_OFF, ROM_SEG, vector_slot_off};

const EXEC_SAVED_IVT_VECTORS: [u8; 11] =
    [0x13, 0x20, 0x21, 0x25, 0x26, 0x28, 0x29, 0x2E, 0x2F, 0x33, 0x67];

// /// DOS INT 21h/4B — Load and Execute Program
// ///
// /// Try to open a program file via VFS. If the name has no extension (no dot),
// /// try appending .COM and .EXE (DOS convention).
// ============================================================================
// INT 2Eh — COMMAND.COM internal execute
// ============================================================================

pub(super) fn int_2eh<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, dos: &mut thread::DosState<A>, regs: &mut Regs) -> thread::KernelAction {
    // DS:SI = pointer to command-line length byte + text (same as PSP:80h format)
    // Treat as COMMAND.COM /C — fork-exec the program in a fresh address space.
    let addr = seg_offset(dos, regs, regs.ds as u16, regs.rsi as u32);
    let len = machine.read::<u8>(((addr) as usize) as u64) as usize;
    let mut cmd = [0u8; 128];
    let copy = len.min(127);
    machine.copy_from(((addr + 1) as usize) as u64, &mut cmd[..copy]);
    let mut start = 0;
    while start < copy && cmd[start] == b' ' { start += 1; }
    let mut end = start;
    while end < copy && cmd[end] != b' ' && cmd[end] != b'\r' && cmd[end] != 0 { end += 1; }
    if end <= start { return thread::KernelAction::Done; }

    // Shift the program name to the start of the buffer.
    let plen = end - start;
    cmd.copy_within(start..end, 0);
    fork_exec(dos, &cmd[..plen], b"", Default::default(), regs, kt)
}

/// Open a DOS program file by literal name. No extension probing, no
/// PATH search -- those are shell concerns and live in COMMAND.COM,
/// matching real DOS where INT 21h AH=4B takes a fully-qualified name.
fn dos_open_program<A: crate::Core>(kt: &mut thread::KernelThread<A>, dos: &mut thread::DosState<A>, name: &[u8]) -> i32 {
    match dfs_open_existing(dos, name) {
        Ok((path, len)) => crate::kernel::vfs::open(&path[..len], &mut kt.fds),
        Err(_) => -2,
    }
}

/// Resolve path and return ForkExec action for the event loop to execute.
/// Synth ABI: on success BX=child_tid, CF=0. On error AX=errno, CF=1.
pub(super) fn fork_exec<A: crate::Core>(dos: &mut thread::DosState<A>, prog_name: &[u8], cmdtail: &[u8], mut policy: crate::kernel::dos::LaunchPolicy, regs: &mut Regs, _kt: &mut thread::KernelThread<A>) -> thread::KernelAction {
    // Verify the file exists (DFS resolve → VFS → would-be open); ENOENT else.
    if dfs_open_existing(dos, prog_name).is_err() {
        regs.rax = (regs.rax & !0xFFFF) | 2; // ENOENT
        regs.set_flag32(eflags::CF_FLAG);
        return thread::KernelAction::Done;
    }
    // Carry the absolute DOS path (the launcher's namespace), NOT the VFS path.
    // This is the program name a DOS extender reopens its own EXE by, so it must
    // be a real DOS path (the 8.3 names DN/the program used) — `resolve` keeps
    // them verbatim. It's mapped back to VFS only for the read (handle_fork_exec).
    // No VFS form ever reaches the DOS env, and ForkExec stays generic (a
    // personality tag, not a VFS/DOS path field).
    let mut path = [0u8; 164];
    let mut dos_abs = [0u8; dfs::DFS_PATH_MAX];
    let path_len = match dos.dfs.resolve(prog_name, &mut dos_abs) {
        Ok(n) => { path[..n].copy_from_slice(&dos_abs[..n]); n }
        Err(_) => {
            regs.rax = (regs.rax & !0xFFFF) | 2; // ENOENT
            regs.set_flag32(eflags::CF_FLAG);
            return thread::KernelAction::Done;
        }
    };

    fn on_error(regs: &mut Regs, err: i32) {
        regs.rax = (regs.rax & !0xFFFF) | err as u64;
        regs.set_flag32(eflags::CF_FLAG);
    }

    fn on_success(regs: &mut Regs, child_tid: i32) {
        regs.rax &= !0xFFFF;                            // AX=0 success
        regs.rbx = (regs.rbx & !0xFFFF) | ((child_tid as u16) as u64);
        regs.clear_flag32(eflags::CF_FLAG);
    }

    let mut cmdtail_buf = [0u8; 128];
    let cmdtail_len = cmdtail.len().min(127);
    cmdtail_buf[..cmdtail_len].copy_from_slice(&cmdtail[..cmdtail_len]);
    // This fork establishes a new DOS session. Its later INT 21h EXEC calls
    // (including nested COMMAND.COM /C) must share its resident memory.
    policy.tsr_session = true;

    thread::KernelAction::ForkExec {
        path,
        path_len,
        cmdtail: cmdtail_buf,
        cmdtail_len,
        cwd: [0; 164],
        cwd_len: 0,
        personality_name: Some(thread::PersonalityName::Dos),
        policy,
        on_error,
        on_success,
    }
}

/// Replace a one-shot shell's process, retaining its TID for a Win32
/// CreateProcess caller. DOS INT 21h EXEC is nested and returns to the shell;
/// it cannot provide this process-level replacement.
pub(super) fn exec_replace<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    prog_name: &[u8],
    cmdtail: &[u8],
    mut policy: crate::kernel::dos::LaunchPolicy,
    regs: &mut Regs,
) -> thread::KernelAction {
    let fail = |regs: &mut Regs| {
        regs.rax = (regs.rax & !0xFFFF) | 2;
        regs.set_flag32(eflags::CF_FLAG);
        thread::KernelAction::Done
    };
    let mut dos_abs = [0u8; dfs::DFS_PATH_MAX];
    let Ok(path_len) = dos.dfs.resolve(prog_name, &mut dos_abs) else {
        return fail(regs);
    };
    let path = dos_abs[..path_len].to_vec();
    let Some(vfs_path) = crate::kernel::dos::dos_abs_to_vfs(&path) else {
        return fail(regs);
    };
    let Ok(buffer) = crate::kernel::exec::load_file_resolved(&vfs_path) else {
        return fail(regs);
    };
    let mut cwd = alloc::vec::Vec::with_capacity(66);
    cwd.push(b'A' + dos.dfs.current_drive_number());
    cwd.push(b':');
    cwd.extend(dos.dfs.get_cwd().iter().map(|&c| if c == b'\\' { b'/' } else { c }));
    let env = crate::kernel::dos::snapshot_parent_env(machine, regs, dos);
    // The replaced shell's process is now the DOS session, just as a child
    // created by fork_exec would be.
    policy.tsr_session = true;
    thread::KernelAction::Exec {
        buffer: buffer.into(),
        path: path.clone(),
        args: alloc::vec![path],
        cmdtail: cmdtail.to_vec(),
        env,
        cwd,
        personality_name: Some(thread::PersonalityName::Dos),
        policy,
    }
}

/// DOS INT 4Bh EXEC — load and execute a DOS program in-process.
/// Loads a .COM or MZ .EXE into a fresh child segment above `heap_seg`,
/// shares the address space with the parent, and transfers control.
/// Parent resumes via exec_return on child INT 20h / 4C00.
/// Non-DOS formats (ELF, BAT) should be routed through COMMAND.COM /C.
/// A batch shell keeps its DOS children in this address space so resident
/// drivers remain visible; standalone commands may fork into new threads.
pub(super) fn exec_program<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, dos: &mut thread::DosState<A>, regs: &mut Regs) -> thread::KernelAction {
    let al = regs.rax as u8;
    if al != 0x00 && al != 0x01 {
        // AL=03 (load overlay) is handled in Ring 3 by `DOS.DLL`.
        regs.rax = (regs.rax & !0xFFFF) | 1;
        regs.set_flag32(eflags::CF_FLAG);
        return thread::KernelAction::Done;
    }

    // Read ASCIIZ filename from DS:DX
    let addr = seg_offset(dos, regs, regs.ds as u16, regs.rdx as u32);
    let mut filename = [0u8; 128];
    let flen = read_asciiz(machine, addr, &mut filename);

    // Read parameter block at ES:BX
    let pb = seg_offset(dos, regs, regs.es as u16, regs.rbx as u32);
    let cmdtail_off = machine.read::<u16>((pb + 2) as u64) as u32;
    let cmdtail_seg = machine.read::<u16>((pb + 4) as u64);
    // The embedded (segment, offset) far pointer is a PM selector:offset
    // when the caller is in PM, an RM paragraph:offset in VM86 — same
    // discriminator seg_offset() uses for buffer addresses elsewhere.
    let cmdtail_addr = seg_offset(dos, regs, cmdtail_seg, cmdtail_off);
    let tail_len = machine.read::<u8>(cmdtail_addr as u64) as usize;
    let mut tail = [0u8; 128];
    let copy_len = tail_len.min(127);
    machine.copy_from((cmdtail_addr + 1) as u64, &mut tail[..copy_len]);

    let prog_name: &[u8] = &filename[..flen];

    let fd = dos_open_program(kt, dos, prog_name);
    if fd < 0 {
        regs.rax = (regs.rax & !0xFFFF) | 2;
        regs.set_flag32(eflags::CF_FLAG);
        return thread::KernelAction::Done;
    }
    let size = crate::kernel::vfs::seek(fd, 0, 2, &kt.fds);
    if size <= 0 {
        crate::kernel::vfs::close(fd, &mut kt.fds);
        regs.rax = (regs.rax & !0xFFFF) | 2;
        regs.set_flag32(eflags::CF_FLAG);
        return thread::KernelAction::Done;
    }
    crate::kernel::vfs::seek(fd, 0, 0, &kt.fds);
    let mut buf = alloc::vec![0u8; size as usize];
    crate::kernel::vfs::read_raw(fd, &mut buf, &kt.fds);
    crate::kernel::vfs::close(fd, &mut kt.fds);

    // ELF binaries need a separate address space — route through fork_exec.
    let is_elf = buf.len() >= 4 && buf[0..4] == [0x7F, b'E', b'L', b'F'];
    if is_elf {
        return fork_exec(dos, prog_name, b"", Default::default(), regs, kt);
    }

    // Pre-validate MZ header and conventional-memory floor before suspending parent
    // so invalid binaries or OOM return AX=11, CF=1 cleanly without tearing down parent.
    let is_exe = buf.len() >= 28 && buf[0] == b'M' && buf[1] == b'Z';
    if is_exe {
        let w = |off: usize| u16::from_le_bytes([buf[off], buf[off + 1]]);
        let last_page = w(0x02) as u32;
        let total_pages = w(0x04) as u32;
        let reloc_count = w(0x06) as usize;
        let hdr_paras = w(0x08) as u32;
        let min_extra = w(0x0A);
        let reloc_off = w(0x18) as usize;
        let file_size = if last_page == 0 {
            total_pages.saturating_mul(512)
        } else {
            total_pages.saturating_sub(1).saturating_mul(512).saturating_add(last_page)
        };
        let hdr_size = hdr_paras.saturating_mul(16) as usize;
        let load_size = (file_size as usize).saturating_sub(hdr_size);
        let load_paras = (load_size as u32).div_ceil(16) as u16;
        let floor = 0x10u16.saturating_add(load_paras).saturating_add(min_extra);
        let avail = crate::kernel::dos::largest_dos_block(machine, dos);
        if hdr_size > buf.len()
            || load_size > buf.len() - hdr_size
            || reloc_off + reloc_count * 4 > buf.len()
        {
            regs.rax = (regs.rax & !0xFFFF) | 11;
            regs.set_flag32(eflags::CF_FLAG);
            return thread::KernelAction::Done;
        }
        if avail < floor.saturating_add(dos_abi::DOS_ENV_PARAS + 2) {
            regs.rax = (regs.rax & !0xFFFF) | 8;
            regs.set_flag32(eflags::CF_FLAG);
            return thread::KernelAction::Done;
        }
    }

    // Resolve the DOS-form absolute path for the env program-path suffix.
    // Must be drive-qualified uppercase (e.g. "C:\BIN\PROG.EXE") — DOS
    // extenders derive their cwd estimate from this field.
    let mut abs_dos = [0u8; dfs::DFS_PATH_MAX];
    let abs_len = dos.dfs.resolve(prog_name, &mut abs_dos).unwrap_or(0);

    // Parent's PSP segment is now always a real-mode paragraph in
    // `dos.current_psp`. The PSP[0x2C] in memory may have been converted
    // to a selector at `dpmi_enter` — use `saved_rm_env` in that case so
    // the child's parent link / copied env stay in segment form.
    let parent_rm_psp = dos.current_psp;
    let parent_env_seg = match dos.dpmi.as_ref() {
        Some(dpmi) if dpmi.env_ldt_idx != 0 && dpmi.saved_rm_psp == parent_rm_psp => {
            dpmi.saved_rm_env
        }
        _ => Psp::env_seg(machine, parent_rm_psp),
    };
    let parent_env_vec = snapshot_env(machine, parent_env_seg);

    // AL=01h: Load Program Without Executing (debugger / loader API).
    // Allocates env + PSP + image, relocates MZ, writes initial SS:SP and CS:IP
    // into caller's parameter block at ES:BX+0Eh..+15h, sets current PSP to
    // the loaded child, and returns to the caller with CF=0.
    if al == 0x01 {
        let req_env_seg = machine.read::<u16>(pb as u64);
        let (env_seg, own_env) = if req_env_seg != 0 {
            (req_env_seg, false)
        } else {
            let Ok(seg) = crate::kernel::dos::dos_alloc_block(machine, dos, dos_abi::DOS_ENV_PARAS) else {
                regs.rax = (regs.rax & !0xFFFF) | 8;
                regs.set_flag32(eflags::CF_FLAG);
                return thread::KernelAction::Done;
            };
            let env_base = (seg as u32) << 4;
            let cap = (dos_abi::DOS_ENV_PARAS as usize) * 16;
            let mut env_buf = alloc::vec![0u8; cap];
            let suffix_need = 2 + abs_len + 1;
            let vars_cap = cap.saturating_sub(suffix_need);
            let mut off = 0usize;
            let mut prev_nul = false;
            let mut terminated = false;
            for &b in &parent_env_vec {
                if off >= vars_cap { break; }
                env_buf[off] = b;
                off += 1;
                if b == 0 && prev_nul { terminated = true; break; }
                prev_nul = b == 0;
            }
            if !terminated {
                off = (off + if off == 0 || !prev_nul { 2 } else { 1 }).min(vars_cap);
            }
            if off + 2 <= cap {
                env_buf[off] = 0x01;
                env_buf[off + 1] = 0x00;
                off += 2;
            }
            for &b in &abs_dos[..abs_len] {
                if off + 1 >= cap { break; }
                env_buf[off] = b;
                off += 1;
            }
            machine.copy_to(env_base as u64, &env_buf);
            (seg, true)
        };

        let avail = crate::kernel::dos::largest_dos_block(machine, dos);
        let (psp_seg, alloc_paras, init_cs, init_ip, init_ss, init_sp) = if is_exe {
            let w = |off: usize| u16::from_le_bytes([buf[off], buf[off + 1]]);
            let last_page = w(0x02) as u32;
            let total_pages = w(0x04) as u32;
            let reloc_count = w(0x06) as usize;
            let hdr_paras = w(0x08) as u32;
            let min_extra = w(0x0A);
            let max_extra = w(0x0C);
            let exe_ss = w(0x0E);
            let exe_sp = w(0x10);
            let exe_ip = w(0x14);
            let exe_cs = w(0x16);
            let reloc_off = w(0x18) as usize;
            let file_size = if last_page == 0 {
                total_pages.saturating_mul(512)
            } else {
                total_pages.saturating_sub(1).saturating_mul(512).saturating_add(last_page)
            };
            let hdr_size = hdr_paras.saturating_mul(16) as usize;
            let load_size = (file_size as usize).saturating_sub(hdr_size);
            let load_paras = (load_size as u32).div_ceil(16) as u16;
            let floor = 0x10u16.saturating_add(load_paras).saturating_add(min_extra);
            let ceiling = 0x10u16.saturating_add(load_paras).saturating_add(max_extra);
            let want = avail.min(ceiling);
            let Some(seg) = (want >= floor)
                .then(|| crate::kernel::dos::dos_alloc_block(machine, dos, want).ok())
                .flatten()
            else {
                if own_env { let _ = crate::kernel::dos::dos_free_block(machine, dos, env_seg); }
                regs.rax = (regs.rax & !0xFFFF) | 8;
                regs.set_flag32(eflags::CF_FLAG);
                return thread::KernelAction::Done;
            };
            let reloc_seg = seg.wrapping_add(0x10);
            let load_base = (reloc_seg as u32) << 4;
            machine.copy_to(load_base as u64, &buf[hdr_size..hdr_size + load_size]);
            for i in 0..reloc_count {
                let off = w(reloc_off + i * 4) as u32;
                let rseg = w(reloc_off + i * 4 + 2) as u32;
                let addr = load_base.wrapping_add((rseg << 4) + off);
                let v = machine.read::<u16>(addr as u64);
                machine.write::<u16>(addr as u64, v.wrapping_add(reloc_seg));
            }
            (seg, want, reloc_seg.wrapping_add(exe_cs), exe_ip, reloc_seg.wrapping_add(exe_ss), exe_sp)
        } else {
            let com_paras = (buf.len() as u32).div_ceil(16) as u16;
            let floor = 0x10u16.saturating_add(com_paras).max(0x20);
            let Some(seg) = (avail >= floor)
                .then(|| crate::kernel::dos::dos_alloc_block(machine, dos, avail).ok())
                .flatten()
            else {
                if own_env { let _ = crate::kernel::dos::dos_free_block(machine, dos, env_seg); }
                regs.rax = (regs.rax & !0xFFFF) | 8;
                regs.set_flag32(eflags::CF_FLAG);
                return thread::KernelAction::Done;
            };
            let load_base = ((seg as u32) << 4) + 0x100;
            machine.copy_to(load_base as u64, &buf);
            let sp = if avail >= 0x1000 { 0xFFFE } else { (avail << 4).saturating_sub(2) };
            write_u16(machine, seg as u32, sp as u32, 0);
            (seg, avail, seg, 0x0100, seg, sp)
        };

        // Mark MCB owners to the child PSP.
        if own_env {
            machine.write::<u16>((((env_seg.wrapping_sub(1)) as u32) << 4) as u64 + 1, psp_seg);
        }
        machine.write::<u16>((((psp_seg.wrapping_sub(1)) as u32) << 4) as u64 + 1, psp_seg);

        // Build child PSP.
        let psp_base = (psp_seg as u32) << 4;
        let mut psp_bytes = [0u8; 256];
        psp_bytes[0x00] = 0xCD;
        psp_bytes[0x01] = 0x20;
        let top_mem = psp_seg.saturating_add(alloc_paras);
        psp_bytes[0x02..0x04].copy_from_slice(&top_mem.to_le_bytes());
        let int22_off = read_u16(machine, 0, 0x22 * 4);
        let int22_seg = read_u16(machine, 0, 0x22 * 4 + 2);
        psp_bytes[0x0A..0x0C].copy_from_slice(&int22_off.to_le_bytes());
        psp_bytes[0x0C..0x0E].copy_from_slice(&int22_seg.to_le_bytes());
        psp_bytes[0x16..0x18].copy_from_slice(&parent_rm_psp.to_le_bytes());
        psp_bytes[0x18] = 0;
        psp_bytes[0x19] = 1;
        psp_bytes[0x1A] = 2;
        for b in &mut psp_bytes[0x1B..0x2C] { *b = 0xFF; }
        psp_bytes[0x2C..0x2E].copy_from_slice(&env_seg.to_le_bytes());
        psp_bytes[0x32..0x34].copy_from_slice(&20u16.to_le_bytes());
        psp_bytes[0x34..0x36].copy_from_slice(&0x0018u16.to_le_bytes());
        psp_bytes[0x36..0x38].copy_from_slice(&psp_seg.to_le_bytes());
        let tlen = tail[..copy_len].iter().position(|&b| b == 0x0D).unwrap_or(copy_len).min(126);
        psp_bytes[0x80] = tlen as u8;
        psp_bytes[0x81..0x81 + tlen].copy_from_slice(&tail[..tlen]);
        psp_bytes[0x81 + tlen] = 0x0D;
        machine.copy_to(psp_base as u64, &psp_bytes);

        // MS-DOS 4B01h pushes initial AX (0x0000) onto the child's stack and
        // writes SS:SP and CS:IP into ES:BX+0Eh..+15h.
        let child_sp = init_sp.wrapping_sub(2);
        write_u16(machine, init_ss as u32, child_sp as u32, 0);
        machine.write::<u16>((pb + 0x0E) as u64, child_sp);
        machine.write::<u16>((pb + 0x10) as u64, init_ss);
        machine.write::<u16>((pb + 0x12) as u64, init_ip);
        machine.write::<u16>((pb + 0x14) as u64, init_cs);

        // Make the loaded child the active PSP (matching MS-DOS 4B01h).
        dos.current_psp = psp_seg;
        let d = super::dos_dll_data_addr;
        machine.write::<u16>(d(core::mem::offset_of!(dos_abi::DosDllData, current_psp)), psp_seg);
        machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, dta)), psp_base + 0x80);
        regs.clear_flag32(eflags::CF_FLAG);
        return thread::KernelAction::Done;
    }

    // Save parent state before handing off to Ring-3 `DOS.DLL` (`dos_boot_entry`).
    let d = super::dos_dll_data_addr;
    let prev = dos.exec_parent.take();
    let prev_exec_child_psp = machine.read::<u16>(d(core::mem::offset_of!(dos_abi::DosDllData, exec_child_psp)));
    let parent_heap_base = dos.heap_base_seg;
    let parent_dta = machine.read::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, dta)));
    let parent_cpu_pacer = dos.cpu_pacer;
    let parent_cpu_limit_override = dos.cpu_limit_override;
    let parent_viopl = ((regs.flags32() & eflags::IOPL_MASK) >> eflags::IOPL_SHIFT) as u8;
    let parent_ss = vm86_ss(regs);
    let parent_sp = vm86_sp(regs);
    let parent_ds = regs.ds as u16;
    let parent_es = regs.es as u16;
    let parent_pm_mode = regs.mode() != crate::UserMode::VM86;

    // DPMI host obligation: parent's PM state must not be observable to the
    // child (no PM handlers fire; child's DPMI entry, if any, allocates a
    // fresh DpmiState). Suspend DPMI state + pm_vectors + LDT, restore in
    // `exec_return`.
    let suspended_dpmi = dos.dpmi.take();
    let suspended_pm_vectors = super::read_all_pm_vectors(machine);
    let suspended_pm_dos = core::mem::replace(&mut dos.pm_dos, false);
    let suspended_ldt = core::mem::replace(&mut dos.ldt, crate::kernel::dos::fresh_ldt());
    let suspended_ldt_alloc = core::mem::replace(
        &mut dos.ldt_alloc,
        [0u32; crate::kernel::dos::dpmi::LDT_ENTRIES / 32],
    );
    let mut suspended_psp_cache = [0u8; dos_abi::DLL_PSP_CACHE_SLOTS * 4];
    let psp_cache_va = d(core::mem::offset_of!(dos_abi::DosDllData, psp_cache));
    machine.copy_from(psp_cache_va, &mut suspended_psp_cache);
    machine.copy_to(psp_cache_va, &[0u8; dos_abi::DLL_PSP_CACHE_SLOTS * 4]);
    let mut suspended_cb_table = [0u8; dos_abi::MAX_CALLBACKS * 16];
    let cb_table_va = d(core::mem::offset_of!(dos_abi::DosDllData, cb_table));
    machine.copy_from(cb_table_va, &mut suspended_cb_table);
    machine.copy_to(cb_table_va, &[0u8; dos_abi::MAX_CALLBACKS * 16]);
    let mut suspended_exc_tables = [0u8; dos_abi::DLL_EXC_TABLES_SIZE];
    let exc_vectors_va = d(core::mem::offset_of!(dos_abi::DosDllData, exc_vectors));
    machine.copy_from(exc_vectors_va, &mut suspended_exc_tables);
    machine.copy_to(exc_vectors_va, &[0u8; dos_abi::DLL_EXC_TABLES_SIZE]);
    let suspended_locked_stack = read_locked_stack(machine);
    write_locked_stack(
        machine,
        &dos_abi::SharedLockedStack::new_with_stacks(
            suspended_locked_stack.pm_fresh_sp,
            suspended_locked_stack.rm_fresh_seg,
            suspended_locked_stack.rm_fresh_sp,
        ),
    );
    dos.tf_sources = 0;
    let mut parent_ivt = [(0u8, 0u16, 0u16); EXEC_SAVED_IVT_VECTORS.len()];
    for (slot, &int_num) in parent_ivt.iter_mut().zip(EXEC_SAVED_IVT_VECTORS.iter()) {
        let off = read_u16(machine, 0, (int_num as u32) * 4);
        let seg = read_u16(machine, 0, (int_num as u32) * 4 + 2);
        *slot = (int_num, off, seg);
        if parent_pm_mode {
            let off = match int_num {
                0x21 => dos_abi::ROM_VM86_INT21_OFF,
                0x25 | 0x26 => dos_abi::ROM_VM86_INT25_26_OFF,
                0x28 => ROM_IRET_OFF,
                0x29 => dos_abi::ROM_VM86_INT29_OFF,
                0x2F => dos_abi::ROM_VM86_INT2F_OFF,
                0x33 => dos_abi::ROM_BIOS_INT33_OFF,
                0x67 => dos_abi::ROM_VM86_INT67_OFF,
                _ => vector_slot_off(int_num),
            };
            write_u16(machine, 0, (int_num as u32) * 4, off);
            write_u16(machine, 0, (int_num as u32) * 4 + 2, ROM_SEG);
        }
    }
    crate::kernel::dos::dpmi::install_kernel_ldt_slots(machine, dos);
    machine.copy_to(d(core::mem::offset_of!(dos_abi::DosDllData, ldt_valid)), &[0u8; 1024]);
    machine.write::<u8>(d(core::mem::offset_of!(dos_abi::DosDllData, dpmi_active)), 0);
    machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, dpmi_owner)), 0);
    machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, dpmi_mem_start)), 0);
    super::files::unmap_all_fast_files(machine, kt);
    machine.write::<u8>(d(core::mem::offset_of!(dos_abi::DosDllData, has_exec_parent)), 1);
    dos.exec_parent = Some(ExecParent {
        files: thread::SavedFdTable::capture(kt),
        cpu_pacer: parent_cpu_pacer,
        cpu_limit_override: parent_cpu_limit_override,
        child_psp: prev_exec_child_psp,
        ss: parent_ss,
        sp: parent_sp,
        ds: parent_ds,
        es: parent_es,
        heap_base_seg: parent_heap_base,
        psp: parent_rm_psp,
        dta: parent_dta,
        ivt_vectors: parent_ivt,
        dpmi: suspended_dpmi,
        pm_vectors: suspended_pm_vectors,
        ldt: suspended_ldt,
        ldt_alloc: suspended_ldt_alloc,
        psp_cache: suspended_psp_cache,
        cb_table: suspended_cb_table,
        exc_tables: suspended_exc_tables,
        pm_dos: suspended_pm_dos,
        locked_stack: suspended_locked_stack,
        pm_mode: parent_pm_mode,
        prev: prev.map(alloc::boxed::Box::new),
    });

    // Hand off `.COM`/`.EXE` loading to Ring-3 `DOS.DLL` (`dos_boot_entry`)
    // without resetting the MCB chain (`reset_mcb = false`).
    crate::kernel::dos::stage_dos_boot_handoff_raw(
        machine, dos, regs, &buf, true, &abs_dos[..abs_len], &tail[..copy_len],
        &parent_env_vec, parent_rm_psp, parent_viopl, /*reset_mcb=*/false,
    );
    thread::KernelAction::Done
}

/// Return from an EXEC'd child to the parent.
/// Restores the parent's CS:IP, SS:SP, DS, ES and clears carry (success).
pub(super) fn exec_return<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, dos: &mut thread::DosState<A>, regs: &mut Regs, parent: ExecParent,
               preserve_pm_env: bool) -> thread::KernelAction {
    let parent = parent;
    // TSRs deliberately retain their open handles in the resident session.
    // Normal termination instead closes the child and restores the parent.
    if !preserve_pm_env { parent.files.restore(kt); }
    regs.set_ss32(parent.ss as u32);
    regs.set_sp32(parent.sp as u32);
    // The live frame still belongs to the exiting child until the real-mode
    // dispatch stub consumes the parent's saved IRET frame below SS:SP.  DPMI
    // virtual-IF tracking may have armed TF in that child frame; carrying it
    // across EXEC return single-steps the dispatcher and eventually delivers
    // the child's #DB in the restored parent (Zone 66 exits this way).
    // Clear child CF and TF here.  A parent that was genuinely tracing keeps
    // TF in its saved FLAGS word and the dispatch IRET restores it normally.
    regs.clear_flag32(eflags::CF_FLAG);
    regs.set_user_tf(false);
    regs.project_tf();
    regs.ds = parent.ds as u64;
    regs.es = parent.es as u64;
    // Restore parent's mode. The child was always VM86; if the parent
    // was PM, clear VM_FLAG so the dispatch tail runs the PM iret-frame
    // pop on parent's PM stack instead of the VM86 one.
    if parent.pm_mode {
        regs.frame.rflags &= !(eflags::VM_FLAG as u64);
    } else {
        regs.frame.rflags |= eflags::VM_FLAG as u64;
    }
    let d = super::dos_dll_data_addr;
    dos.heap_base_seg = parent.heap_base_seg;
    dos.current_psp = parent.psp;
    machine.write::<u16>(d(core::mem::offset_of!(dos_abi::DosDllData, current_psp)), parent.psp);
    machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, dta)), parent.dta);
    let exiting_child_psp = machine.read::<u16>(d(core::mem::offset_of!(dos_abi::DosDllData, exec_child_psp)));
    machine.write::<u16>(d(core::mem::offset_of!(dos_abi::DosDllData, exec_child_psp)), parent.child_psp);
    if !preserve_pm_env && exiting_child_psp != 0 {
        crate::kernel::dos::dos_free_by_owner(machine, dos, exiting_child_psp);
    }
    if parent.pm_mode && !preserve_pm_env {
        for &(int_num, off, seg) in parent.ivt_vectors.iter() {
            write_u16(machine, 0, (int_num as u32) * 4, off);
            write_u16(machine, 0, (int_num as u32) * 4 + 2, seg);
        }
    }
    // PM-environment handling on exec_return:
    //   - Normal exit (AH=4Ch): drop child's dpmi/ldt/pm_vectors, restore
    //     parent's. Child's PM state vanishes with the process.
    //   - TSR exit (AH=31h) when child entered DPMI: keep child's dpmi/ldt/
    //     pm_vectors alive — DPMI host installers (Borland's dpmiload,
    //     CWSDPMI when run as a TSR, etc.) install PM services, switch to
    //     RM via 0306, and TSR. The host's LDT entries, INT vectors and
    //     dpmi state must outlive the TSR so subsequent programs can use
    //     the same PM session via the raw-switch trampoline.
    //   - TSR exit when child has no dpmi: nothing to preserve, fall back
    //     to parent's (might itself be Some if parent is the DPMI client).
    if preserve_pm_env && dos.dpmi.is_some() {
        if let Some(ref parent_dpmi) = parent.dpmi {
            crate::kernel::dos::release_dll_extmem_owner(machine, parent_dpmi.memory_owner());
        }
    } else {
        if let Some(ref child_dpmi) = dos.dpmi {
            crate::kernel::dos::release_dll_extmem_owner(machine, child_dpmi.memory_owner());
        }
        dos.dpmi = parent.dpmi;
        super::write_all_pm_vectors(machine, &parent.pm_vectors);
        super::set_dpmi_client_use32(machine, dos.dpmi.as_ref().is_some_and(|d| d.client_use32));
        if let Some(ref p) = dos.dpmi {
            machine.write::<u8>(d(core::mem::offset_of!(dos_abi::DosDllData, dpmi_active)), 1);
            machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, dpmi_owner)), p.memory_owner());
            machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, dpmi_mem_start)), p.mem_start);
        } else {
            machine.write::<u8>(d(core::mem::offset_of!(dos_abi::DosDllData, dpmi_active)), 0);
            machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, dpmi_owner)), 0);
            machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, dpmi_mem_start)), 0);
        }
        dos.ldt = parent.ldt;
        dos.ldt_alloc = parent.ldt_alloc;
        machine.copy_to(d(core::mem::offset_of!(dos_abi::DosDllData, ldt_valid)), &[0u8; 1024]);
        machine.copy_to(d(core::mem::offset_of!(dos_abi::DosDllData, psp_cache)), &parent.psp_cache);
        machine.copy_to(d(core::mem::offset_of!(dos_abi::DosDllData, cb_table)), &parent.cb_table);
        machine.copy_to(d(core::mem::offset_of!(dos_abi::DosDllData, exc_vectors)), &parent.exc_tables);
        dos.pm_dos = parent.pm_dos;
        write_locked_stack(machine, &parent.locked_stack);
    }
    // LDTR currently points at the child's LDT — reload (same box if we
    // preserved it, parent's box if we restored).
    dos.on_resume(machine);
    dos.cpu_pacer = parent.cpu_pacer;
    dos.cpu_limit_override = parent.cpu_limit_override;
    dos.exec_parent = parent.prev.map(|b| *b);
    machine.write::<u8>(
        d(core::mem::offset_of!(dos_abi::DosDllData, has_exec_parent)),
        u8::from(dos.exec_parent.is_some()),
    );
    thread::KernelAction::Done
}

/// Return from a PSP created by the guest with AH=55h. DOS uses the parent
/// PSP's saved INT 21h frame as its return context, replacing that frame's
/// destination with the child's INT 22h address. Keeping the return in the
/// ordinary IRET path also restores the parent's stack and flags together.
pub(super) fn return_to_psp_parent<A: crate::Core>(
    machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs, status: u16,
    resident_paras: Option<u16>,
) -> bool {
    if regs.mode() != crate::UserMode::VM86 { return false; }
    let child_seg = dos.current_psp;
    let child = machine.read::<Psp>((Psp::base(child_seg)) as u64);
    if child.int_20 != [0xCD, 0x20] || child.parent_psp == child_seg
        || child._terminate_addr == 0
    {
        return false;
    }
    let parent = machine.read::<Psp>((Psp::base(child.parent_psp)) as u64);
    let saved = parent._ss_sp;
    if parent.int_20 != [0xCD, 0x20] || saved == 0 { return false; }

    // The three DOS process vectors belong to the exiting PSP. A loader may
    // have supplied its own INT 22h continuation after AH=55h.
    for (vector, target) in [(0x22usize, child._terminate_addr),
                             (0x23, child._ctrl_break_addr),
                             (0x24, child._critical_err)] {
        machine.write::<u32>((vector * 4) as u64, target);
    }
    let ss = (saved >> 16) as u16;
    let sp = saved as u16;
    write_u16(machine, u32::from(ss), u32::from(sp), child._terminate_addr as u16);
    write_u16(machine, u32::from(ss), u32::from(sp).wrapping_add(2),
        (child._terminate_addr >> 16) as u16);
    write_u16(machine, u32::from(ss), u32::from(sp).wrapping_add(4), 0x0200);
    regs.set_ss32(u32::from(ss));
    regs.set_sp32(u32::from(sp));
    machine::set_vm86_flags(regs, eflags::IF_FLAG);
    dos.current_psp = child.parent_psp;
    machine.write::<u16>(super::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, current_psp)), child.parent_psp);
    dos.last_child_exit_status = status;
    machine.write::<u16>(super::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, last_child_status)), status);

    // AH=55h does not transfer ownership of its caller-allocated PSP block.
    // Only blocks the child subsequently allocated belong to the child.
    if let Some(keep) = resident_paras {
        if crate::kernel::dos::dos_contains_block(machine, dos, child_seg) {
            let _ = crate::kernel::dos::dos_resize_block(machine, dos, child_seg, keep.max(6));
        }
    } else {
        crate::kernel::dos::dos_free_by_owner(machine, dos, child_seg);
    }
    true
}

/// Terminate a DOS program while retaining `keep` paragraphs from its PSP.
/// INT 27h and INT 21h/AH=31h differ only in how that count is supplied.
pub(super) fn terminate_resident<A: crate::Core>(
    machine: &mut A, kt: &mut thread::KernelThread<A>, dos: &mut thread::DosState<A>, regs: &mut Regs, keep: u16,
) -> thread::KernelAction {
    let active_child = machine.read::<u16>(super::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, exec_child_psp)));
    if dos.exec_parent.is_some() && active_child != 0 && active_child == dos.current_psp
        && let Some(parent) = dos.exec_parent.take()
    {
        // Keep is measured from the *child's* PSP, not from the parent's
        // heap seg. They differ by the env block + MCB overhead
        // (ENV_PARAS + 2). Using parent.heap_seg here under-counts
        // and leaves the gap between (parent.heap_seg + keep) and
        // the actual resident-block end available for subsequent
        // allocs — overlapping the still-live TSR's image+stack.
        let child_psp_seg = dos.current_psp;
        // Termination type 03h (TSR) | return code in AL.
        dos.last_child_exit_status = 0x0300 | (regs.rax as u8) as u16;
        machine.write::<u16>(super::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, last_child_status)), dos.last_child_exit_status);
        // TSR: preserve child's PM env (LDT/dpmi/pm_vectors) so a
        // DPMI host installer like Borland's dpmiload — which
        // calls dpmi_enter, sets up host services, switches back
        // to RM via 0306, then TSRs — leaves the PM session usable
        // by subsequent programs that enter via the raw-switch
        // trampoline.
        let action = exec_return(machine, kt, dos, regs, parent, /*preserve_pm_env=*/true);
        dos_keep_resident_block(machine, dos, child_psp_seg, keep, child_psp_seg);
        return action;
    }
    let status = 0x0300 | u16::from(regs.rax as u8);
    if return_to_psp_parent(machine, dos, regs, status, Some(keep)) {
        return thread::KernelAction::Done;
    }
    // Cross-thread TSR. Encode termination type 03h
    // | AL into exit_code so the parent's last_child_exit_status
    // (set by exit_thread) carries the TSR marker per AH=4Dh spec.
    let code = regs.rax as u8;
    thread::KernelAction::Exit(0x0300 | (code as i32))
}
