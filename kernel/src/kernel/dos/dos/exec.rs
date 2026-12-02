//! Cross-thread DOS program launch (`fork_exec`, `exec_replace`, `INT 2Eh`).
//!
//! In-process DOS `EXEC` (`INT 21h AH=4Bh AL=00h/01h`), termination (`AH=00h/4Ch`,
//! `INT 20h`), TSR (`AH=31h`, `INT 27h`), and `AH=55h` child PSP return all run
//! in Ring-3 `DOS.DLL` (`lib/dos/loader.rs`).

use arch_abi::eflags;
use crate::Regs;
use crate::kernel::thread;
use crate::kernel::dos::{dfs, seg_offset};
use super::files::{dfs_open_existing, read_asciiz};

/// `INT 2Eh` — COMMAND.COM internal execute (cross-thread `fork_exec`).
pub(super) fn int_2eh<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
) -> thread::KernelAction {
    let addr = seg_offset(dos, regs, regs.ds as u16, regs.rsi as u32);
    let len = machine.read::<u8>(addr as u64) as usize;
    let mut cmd = [0u8; 128];
    let copy = len.min(127);
    machine.copy_from((addr + 1) as u64, &mut cmd[..copy]);
    let mut start = 0;
    while start < copy && cmd[start] == b' ' { start += 1; }
    let mut end = start;
    while end < copy && cmd[end] != b' ' && cmd[end] != b'\r' && cmd[end] != 0 { end += 1; }
    if end <= start { return thread::KernelAction::Done; }

    let plen = end - start;
    cmd.copy_within(start..end, 0);
    fork_exec(dos, &cmd[..plen], b"", Default::default(), regs, kt)
}

/// Fallback from Ring-3 `DOS.DLL` `INT 21h AH=4Bh` when the target file is a
/// Linux ELF binary that requires a separate address space (`fork_exec`).
pub(super) fn exec_elf_fallback<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
) -> thread::KernelAction {
    let addr = seg_offset(dos, regs, regs.ds as u16, regs.rdx as u32);
    let mut filename = [0u8; 128];
    let flen = read_asciiz(machine, addr, &mut filename);
    fork_exec(dos, &filename[..flen], b"", Default::default(), regs, kt)
}

/// Resolve path and return ForkExec action for the event loop to execute.
/// Synth ABI: on success BX=child_tid, CF=0. On error AX=errno, CF=1.
pub(super) fn fork_exec<A: crate::Core>(
    dos: &mut thread::DosState<A>,
    prog_name: &[u8],
    cmdtail: &[u8],
    mut policy: crate::kernel::dos::LaunchPolicy,
    regs: &mut Regs,
    _kt: &mut thread::KernelThread<A>,
) -> thread::KernelAction {
    if dfs_open_existing(dos, prog_name).is_err() {
        regs.rax = (regs.rax & !0xFFFF) | 2;
        regs.set_flag32(eflags::CF_FLAG);
        return thread::KernelAction::Done;
    }
    let mut path = [0u8; 164];
    let mut dos_abs = [0u8; dfs::DFS_PATH_MAX];
    let path_len = match dos.dfs.resolve(prog_name, &mut dos_abs) {
        Ok(n) => { path[..n].copy_from_slice(&dos_abs[..n]); n }
        Err(_) => {
            regs.rax = (regs.rax & !0xFFFF) | 2;
            regs.set_flag32(eflags::CF_FLAG);
            return thread::KernelAction::Done;
        }
    };

    fn on_error(regs: &mut Regs, err: i32) {
        regs.rax = (regs.rax & !0xFFFF) | err as u64;
        regs.set_flag32(eflags::CF_FLAG);
    }

    fn on_success(regs: &mut Regs, child_tid: i32) {
        regs.rax &= !0xFFFF;
        regs.rbx = (regs.rbx & !0xFFFF) | ((child_tid as u16) as u64);
        regs.clear_flag32(eflags::CF_FLAG);
    }

    let mut cmdtail_buf = [0u8; 128];
    let cmdtail_len = cmdtail.len().min(127);
    cmdtail_buf[..cmdtail_len].copy_from_slice(&cmdtail[..cmdtail_len]);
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
/// CreateProcess caller.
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
