//! OS-agnostic `int3` (`0xCC`) syscall dispatcher for Ring-3 personality
//! runtimes (e.g. `RETROOS/DOS.DLL` running in flat `USER_CS`).
//!
//! Register convention:
//!   `EAX` = syscall number, `EBX/ECX/EDX/ESI/EDI` = args 1..5 -> `EAX` = result / `-errno`.

use crate::Regs;
use crate::kernel::thread;

pub const SYS_READ: u32 = 3;
pub const SYS_WRITE: u32 = 4;
pub const SYS_CLOSE: u32 = 6;
pub const SYS_LSEEK: u32 = 19;
pub const SYS_DUP: u32 = 41;
pub const SYS_FCNTL: u32 = 55;
pub const SYS_DUP2: u32 = 63;
pub const SYS_MUNMAP: u32 = 91;
pub const SYS_FSTAT: u32 = 108;
pub const SYS_FSYNC: u32 = 118;
pub const SYS_CLOCK_GETTIME: u32 = 265;
pub const SYS_FUTIMENS: u32 = 320;

const F_SETLK: u32 = 6;
const F_UNLCK: u16 = 2;

const EBADF: i32 = -9;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EMFILE: i32 = -24;
const ENOSYS: i32 = -38;

fn is_vfs_fd<A: crate::Core>(kt: &thread::KernelThread<A>, fd: i32) -> bool {
    usize::try_from(fd)
        .ok()
        .and_then(|i| kt.fds.get(i))
        .is_some_and(|k| matches!(k, thread::FdKind::Vfs(_)))
}

fn dup_source_kind<A: crate::Core>(kt: &thread::KernelThread<A>, fd: usize) -> Option<thread::FdKind> {
    if fd >= thread::MAX_DOS_FDS {
        return None;
    }
    match kt.fds[fd] {
        thread::FdKind::None if fd <= 2 => Some(thread::FdKind::ConsoleOut),
        thread::FdKind::None => None,
        k => Some(k),
    }
}

/// Handle a generic OS syscall issued via `int3` (`0xCC`) from flat `USER_CS`.
pub fn dispatch<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    regs: &mut Regs,
) -> thread::KernelAction {
    let nr = regs.rax as u32;
    let a1 = regs.rbx as u32;
    let a2 = regs.rcx as u32;
    let a3 = regs.rdx as u32;

    let res: i32 = match nr {
        SYS_READ => {
            let fd = a1 as i32;
            if !is_vfs_fd(kt, fd) {
                ENODEV
            } else {
                let mut dst = a2 as u64;
                let mut rem = a3 as usize;
                let mut total = 0usize;
                let mut bounce = [0u8; 4096];
                let mut err = 0i32;
                while rem > 0 {
                    let chunk = rem.min(bounce.len());
                    let n = crate::kernel::vfs::read(fd, &mut bounce[..chunk], &kt.fds);
                    if n < 0 {
                        err = n;
                        break;
                    }
                    if n == 0 {
                        break;
                    }
                    let got = n as usize;
                    machine.copy_to(dst, &bounce[..got]);
                    dst += got as u64;
                    rem -= got;
                    total += got;
                    if got < chunk {
                        break;
                    }
                }
                if err < 0 && total == 0 { err } else { total as i32 }
            }
        }
        SYS_WRITE => {
            let fd = a1 as i32;
            if !is_vfs_fd(kt, fd) {
                ENODEV
            } else if a3 == 0 {
                crate::kernel::vfs::write(machine, fd, &[], &kt.fds)
            } else {
                let mut src = a2 as u64;
                let mut rem = a3 as usize;
                let mut total = 0usize;
                let mut bounce = [0u8; 4096];
                let mut err = 0i32;
                while rem > 0 {
                    let chunk = rem.min(bounce.len());
                    machine.copy_from(src, &mut bounce[..chunk]);
                    let n = crate::kernel::vfs::write(machine, fd, &bounce[..chunk], &kt.fds);
                    if n < 0 {
                        err = n;
                        break;
                    }
                    let put = n as usize;
                    src += put as u64;
                    rem -= put;
                    total += put;
                    if put < chunk {
                        break;
                    }
                }
                if err < 0 && total == 0 { err } else { total as i32 }
            }
        }
        SYS_CLOSE => {
            let fd = a1 as usize;
            if fd < thread::MAX_DOS_FDS
                && (matches!(kt.fds[fd], thread::FdKind::Vfs(_))
                    || kt.fds[fd] == thread::FdKind::ConsoleOut)
            {
                kt.close_fd(fd);
                1 // closed an active descriptor
            } else if fd <= 2 {
                0 // unredirected stdio: no-op
            } else {
                EBADF
            }
        }
        SYS_LSEEK => {
            let fd = a1 as i32;
            if !is_vfs_fd(kt, fd) {
                ENODEV
            } else {
                crate::kernel::vfs::seek(fd, a2 as i32, a3 as i32, &kt.fds)
            }
        }
        SYS_DUP => {
            let src = a1 as usize;
            match (
                dup_source_kind(kt, src),
                kt.alloc_fd(3).filter(|&fd| fd < thread::MAX_DOS_FDS),
            ) {
                (Some(kind), Some(new_fd)) => {
                    if let thread::FdKind::Vfs(h) = kind {
                        crate::kernel::vfs::add_vfs_ref(h);
                    }
                    kt.fds[new_fd] = kind;
                    new_fd as i32
                }
                (Some(_), None) => EMFILE,
                (None, _) => EBADF,
            }
        }
        SYS_DUP2 => {
            let src = a1 as usize;
            let dst = a2 as usize;
            match dup_source_kind(kt, src) {
                Some(kind) if dst < thread::MAX_DOS_FDS => {
                    if dst != src {
                        kt.close_fd(dst);
                        if let thread::FdKind::Vfs(h) = kind {
                            crate::kernel::vfs::add_vfs_ref(h);
                        }
                        kt.fds[dst] = kind;
                    }
                    dst as i32
                }
                _ => EBADF,
            }
        }
        SYS_MUNMAP => {
            let addr = a1 as usize;
            let len = a2 as usize;
            let end = addr.saturating_add(len);
            if (addr & 0xFFF) != 0 || addr < 0x10_0000 || end > 0xBF00_0000 {
                EINVAL
            } else {
                let pages = len.div_ceil(4096);
                if pages > 0 {
                    crate::kernel::memory::reset(machine, addr / 4096, pages);
                }
                0
            }
        }
        SYS_FSTAT => {
            let fd = a1 as i32;
            let dst = a2 as u64;
            if !is_vfs_fd(kt, fd) {
                ENODEV
            } else {
                let size = crate::kernel::vfs::file_size(fd, &kt.fds);
                let mtime_local = match crate::kernel::vfs::handle_mtime(fd, &kt.fds) {
                    Some(unix) if unix != 0 => crate::kernel::clock::unix_to_local(unix),
                    _ => 0,
                };
                machine.write::<u32>(dst, size);
                machine.write::<u32>(dst + 4, mtime_local);
                0
            }
        }
        SYS_FSYNC => crate::kernel::vfs::flush(a1 as i32, &kt.fds),
        SYS_FUTIMENS => {
            let fd = a1 as i32;
            let unix = crate::kernel::clock::local_to_unix(a2);
            crate::kernel::vfs::set_handle_mtime(fd, unix, &kt.fds)
        }
        SYS_FCNTL => {
            let fd = a1 as i32;
            if a2 == F_SETLK && is_vfs_fd(kt, fd) {
                // Linux i386 `struct flock`: type(u16), whence(u16), start(i32), len(i32), pid(i32).
                let l_type = machine.read::<u16>(a3 as u64);
                let start = machine.read::<u32>((a3 + 4) as u64);
                let len = machine.read::<u32>((a3 + 8) as u64);
                crate::kernel::vfs::lock_range(fd, l_type == F_UNLCK, start, len, &kt.fds)
            } else {
                EINVAL
            }
        }
        SYS_CLOCK_GETTIME => {
            if a1 == 0 {
                let unix = crate::kernel::clock::rtc_unix_timestamp().unwrap_or(1774137600);
                let local = crate::kernel::clock::unix_to_local(unix);
                machine.write::<u32>(a2 as u64, local);
                machine.write::<u32>((a2 + 4) as u64, 0);
                0
            } else {
                EINVAL
            }
        }
        _ => ENOSYS,
    };

    regs.rax = (res as u32) as u64;
    thread::KernelAction::Done
}
