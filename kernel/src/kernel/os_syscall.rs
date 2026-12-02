//! OS-agnostic `int3` (`0xCC`) syscall dispatcher for Ring-3 personality
//! runtimes (e.g. `RETROOS/DOS.DLL` running in flat `USER_CS`).
//!
//! Register convention:
//!   `EAX` = syscall number, `EBX/ECX/EDX/ESI/EDI` = args 1..5 -> `EAX` = result / `-errno`.

use crate::Regs;
use crate::kernel::thread;

pub const SYS_EXIT: u32 = 1;
pub const SYS_READ: u32 = 3;
pub const SYS_WRITE: u32 = 4;
pub const SYS_OPEN: u32 = 5;
pub const SYS_CLOSE: u32 = 6;
pub const SYS_UNLINK: u32 = 10;
pub const SYS_CHMOD: u32 = 15;
pub const SYS_LSEEK: u32 = 19;
pub const SYS_RENAME: u32 = 38;
pub const SYS_MKDIR: u32 = 39;
pub const SYS_RMDIR: u32 = 40;
pub const SYS_DUP: u32 = 41;
pub const SYS_FCNTL: u32 = 55;
pub const SYS_DUP2: u32 = 63;
pub const SYS_MMAP: u32 = 90;
pub const SYS_MUNMAP: u32 = 91;
pub const SYS_STATFS: u32 = 99;
pub const SYS_STAT: u32 = 106;
pub const SYS_FSTAT: u32 = 108;
pub const SYS_SYSINFO: u32 = 116;
pub const SYS_FSYNC: u32 = 118;
pub const SYS_SIGRETURN: u32 = 119;
pub const SYS_MODIFY_LDT: u32 = 123;
pub const SYS_MPROTECT: u32 = 125;
pub const SYS_GETDENTS: u32 = 141;
pub const SYS_MREMAP: u32 = 163;
pub const SYS_MMAP_PHYS: u32 = 192;
pub const SYS_CLOCK_GETTIME: u32 = 265;
pub const SYS_FUTIMENS: u32 = 320;

const O_CREAT: u32 = 0o100;
const O_EXCL: u32 = 0o200;
const O_TRUNC: u32 = 0o1000;

const F_SETLK: u32 = 6;
const F_UNLCK: u16 = 2;

const ENOENT: i32 = -2;
const EBADF: i32 = -9;
const ENOMEM: i32 = -12;
const EACCES: i32 = -13;
const EFAULT: i32 = -14;
const EEXIST: i32 = -17;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EMFILE: i32 = -24;
const ENAMETOOLONG: i32 = -36;
const ENOSYS: i32 = -38;

fn read_user_path<A: crate::Core>(
    machine: &A,
    ptr: u32,
    len: u32,
    buf: &mut [u8],
) -> Result<usize, i32> {
    let n = len as usize;
    if n > buf.len() {
        return Err(ENAMETOOLONG);
    }
    if n > 0 {
        machine.copy_from(ptr as u64, &mut buf[..n]);
    }
    Ok(n)
}

fn lan_session<A: crate::Core>(
    kt: &thread::KernelThread<A>,
    fd: i32,
) -> Option<crate::kernel::net::lan::Session> {
    usize::try_from(fd)
        .ok()
        .and_then(|i| kt.fds.get(i))
        .and_then(|k| match *k {
            thread::FdKind::Lan(s) => Some(s),
            _ => None,
        })
}

fn serial_handle<A: crate::Core>(
    kt: &thread::KernelThread<A>,
    fd: i32,
) -> Option<(u64, u64)> {
    usize::try_from(fd)
        .ok()
        .and_then(|i| kt.fds.get(i))
        .and_then(|k| match *k {
            thread::FdKind::Serial { owner, epoch } => Some((owner, epoch)),
            _ => None,
        })
}

fn floppy_handle<A: crate::Core>(
    kt: &thread::KernelThread<A>,
    fd: i32,
) -> Option<(usize, u8, u32)> {
    let idx = usize::try_from(fd).ok()?;
    match *kt.fds.get(idx)? {
        thread::FdKind::Floppy { drive, lba } => Some((idx, drive, lba)),
        _ => None,
    }
}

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

/// Optional mutable view of the thread's x86 LDT table and allocation bitmap
/// for `SYS_MODIFY_LDT`.
pub struct LdtView<'a> {
    pub ldt: &'a mut [u64],
    pub alloc: &'a mut [u32],
}

/// Handle a generic OS syscall issued via `int3` (`0xCC`) from flat `USER_CS`.
pub fn dispatch<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    regs: &mut Regs,
    mut ldt: Option<LdtView<'_>>,
    mut console_write: impl FnMut(&mut A, &[u8]),
    mut map_phys: impl FnMut(&mut A, u32, u32, u32, u32, u32) -> bool,
) -> thread::KernelAction {
    let nr = regs.rax as u32;
    let a1 = regs.rbx as u32;
    let a2 = regs.rcx as u32;
    let a3 = regs.rdx as u32;
    let a4 = regs.rsi as u32;
    let a5 = regs.rdi as u32;

    let res: i32 = match nr {
        SYS_EXIT => return thread::KernelAction::Exit(a1 as i32),
        SYS_READ => {
            let fd = a1 as i32;
            if let Some(session) = lan_session(kt, fd) {
                if !crate::kernel::net::lan::valid(session) {
                    ENODEV
                } else if a3 == 10 {
                    machine.copy_to(a2 as u64, &session.address);
                    10
                } else if let Some(pkt) = crate::kernel::net::lan::receive(session) {
                    let n = pkt.len().min(a3 as usize);
                    machine.copy_to(a2 as u64, &pkt[..n]);
                    n as i32
                } else {
                    0
                }
            } else if let Some((owner, epoch)) = serial_handle(kt, fd) {
                if !crate::kernel::net::lan::serial_connected()
                    || crate::kernel::net::lan::serial_epoch() != epoch
                {
                    ENODEV
                } else {
                    let want = (a3 as usize).min(64);
                    let mut buf = [0u8; 64];
                    let mut got = 0usize;
                    while got < want {
                        let Some(b) = crate::kernel::net::lan::serial_receive(owner) else {
                            break;
                        };
                        buf[got] = b;
                        got += 1;
                    }
                    if got > 0 {
                        machine.copy_to(a2 as u64, &buf[..got]);
                    }
                    got as i32
                }
            } else if let Some((slot, drive, mut lba)) = floppy_handle(kt, fd) {
                use crate::kernel::fs::floppy;
                let d = drive as usize;
                if a3 == 1 {
                    let changed = u8::from(floppy::take_change_line(d));
                    machine.copy_to(a2 as u64, &[changed]);
                    1
                } else if a3 == 16 {
                    let mut out = [0u8; 16];
                    if let Some(g) = floppy::chs_geometry(d) {
                        out[0..2].copy_from_slice(&g.cylinders.to_le_bytes());
                        out[2] = g.heads;
                        out[3] = g.sectors_per_track;
                        out[4] = g.drive_type;
                        out[5] = 1; // present
                        out[8..12].copy_from_slice(&g.total_sectors.to_le_bytes());
                    } else {
                        out[0..2].copy_from_slice(&80u16.to_le_bytes());
                        out[2] = 2;
                        out[3] = 18;
                        out[4] = 4; // 1.44M drive
                        out[5] = 0; // empty
                    }
                    machine.copy_to(a2 as u64, &out);
                    16
                } else if a3 >= 512 && a3.is_multiple_of(512) {
                    let count = (a3 / 512) as usize;
                    let mut sector = [0u8; 512];
                    let mut done = 0usize;
                    let mut dst = a2 as u64;
                    while done < count {
                        if floppy::read_sector(d, lba, &mut sector).is_err() {
                            break;
                        }
                        machine.copy_to(dst, &sector);
                        dst += 512;
                        lba = lba.wrapping_add(1);
                        done += 1;
                    }
                    kt.fds[slot] = thread::FdKind::Floppy { drive, lba };
                    (done * 512) as i32
                } else {
                    EINVAL
                }
            } else if !is_vfs_fd(kt, fd) {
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
                    if !machine.high_copy(dst, &mut bounce[..got], true) {
                        err = EFAULT;
                        break;
                    }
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
            let is_console = !is_vfs_fd(kt, fd)
                && (fd == 1
                    || fd == 2
                    || (fd >= 0
                        && (fd as usize) < thread::MAX_DOS_FDS
                        && kt.fds[fd as usize] == thread::FdKind::ConsoleOut));
            if let Some(session) = lan_session(kt, fd) {
                if !crate::kernel::net::lan::valid(session) {
                    ENODEV
                } else if (a3 as usize) < 6 || (a3 as usize) > 6 + 1424 {
                    EINVAL
                } else {
                    let mut buf = [0u8; 6 + 1424];
                    let total = a3 as usize;
                    machine.copy_from(a2 as u64, &mut buf[..total]);
                    let mut dest = [0u8; 6];
                    dest.copy_from_slice(&buf[..6]);
                    if crate::kernel::net::lan::send(session, dest, &buf[6..total]) {
                        total as i32
                    } else {
                        -5 // EIO
                    }
                }
            } else if let Some((owner, epoch)) = serial_handle(kt, fd) {
                if !crate::kernel::net::lan::serial_connected()
                    || crate::kernel::net::lan::serial_epoch() != epoch
                {
                    ENODEV
                } else {
                    let want = (a3 as usize).min(64);
                    let mut buf = [0u8; 64];
                    if want > 0 {
                        machine.copy_from(a2 as u64, &mut buf[..want]);
                    }
                    let mut sent = 0usize;
                    while sent < want {
                        if !crate::kernel::net::lan::serial_send(owner, buf[sent]) {
                            break;
                        }
                        sent += 1;
                    }
                    sent as i32
                }
            } else if let Some((slot, drive, mut lba)) = floppy_handle(kt, fd) {
                use crate::kernel::fs::floppy;
                if a3 >= 512 && a3.is_multiple_of(512) {
                    let d = drive as usize;
                    let count = (a3 / 512) as usize;
                    let mut sector = [0u8; 512];
                    let mut done = 0usize;
                    let mut src = a2 as u64;
                    while done < count {
                        machine.copy_from(src, &mut sector);
                        if floppy::write_sector(d, lba, &sector).is_err() {
                            break;
                        }
                        src += 512;
                        lba = lba.wrapping_add(1);
                        done += 1;
                    }
                    kt.fds[slot] = thread::FdKind::Floppy { drive, lba };
                    (done * 512) as i32
                } else {
                    EINVAL
                }
            } else if is_console {
                let mut src = a2 as u64;
                let mut rem = a3 as usize;
                let mut total = 0usize;
                let mut bounce = [0u8; 256];
                while rem > 0 {
                    let chunk = rem.min(bounce.len());
                    if !machine.high_copy(src, &mut bounce[..chunk], false) {
                        break;
                    }
                    console_write(machine, &bounce[..chunk]);
                    src += chunk as u64;
                    rem -= chunk;
                    total += chunk;
                }
                total as i32
            } else if !is_vfs_fd(kt, fd) {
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
                    if !machine.high_copy(src, &mut bounce[..chunk], false) {
                        err = EFAULT;
                        break;
                    }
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
        SYS_OPEN => {
            let mut buf = [0u8; dos_abi::VFS_PATH_CAPACITY];
            match read_user_path(machine, a1, a2, &mut buf) {
                Err(e) => e,
                Ok(n) => {
                    let path = &buf[..n];
                    if path == b"/dev/lan" {
                        let res = if let Some(session) = crate::kernel::net::lan::attach() {
                            if let Some(slot) = (3..thread::MAX_DOS_FDS).find(|&i| kt.fds[i].is_none()) {
                                kt.fds[slot] = thread::FdKind::Lan(session);
                                slot as i32
                            } else {
                                crate::kernel::net::lan::detach(session);
                                EMFILE
                            }
                        } else {
                            ENODEV
                        };
                        regs.rax = (res as u32) as u64;
                        return thread::KernelAction::Done;
                    }
                    if path == b"/dev/serial" {
                        let res = if crate::kernel::net::lan::serial_connected() {
                            if let Some(owner) = crate::kernel::net::lan::serial_claim() {
                                if let Some(slot) = (3..thread::MAX_DOS_FDS).find(|&i| kt.fds[i].is_none()) {
                                    kt.fds[slot] = thread::FdKind::Serial {
                                        owner,
                                        epoch: crate::kernel::net::lan::serial_epoch(),
                                    };
                                    slot as i32
                                } else {
                                    crate::kernel::net::lan::serial_release(owner);
                                    EMFILE
                                }
                            } else {
                                ENODEV
                            }
                        } else {
                            ENODEV
                        };
                        regs.rax = (res as u32) as u64;
                        return thread::KernelAction::Done;
                    }
                    if path == b"/dev/fd0" || path == b"/dev/fd1" {
                        let drive = if path[7] == b'1' { 1 } else { 0 };
                        let res = if let Some(slot) = (3..thread::MAX_DOS_FDS).find(|&i| kt.fds[i].is_none()) {
                            kt.fds[slot] = thread::FdKind::Floppy { drive, lba: 0 };
                            slot as i32
                        } else {
                            EMFILE
                        };
                        regs.rax = (res as u32) as u64;
                        return thread::KernelAction::Done;
                    }
                    let flags = a3;
                    let share_bits = (a4 & 7) as u8;
                    let access = match flags & 3 {
                        0 => crate::kernel::vfs::OpenAccess::Read,
                        1 => crate::kernel::vfs::OpenAccess::Write,
                        2 => crate::kernel::vfs::OpenAccess::ReadWrite,
                        _ => return { regs.rax = (EINVAL as u32) as u64; thread::KernelAction::Done },
                    };
                    let share = match share_bits {
                        0 => crate::kernel::vfs::SharePolicy::Compatibility,
                        1 => crate::kernel::vfs::SharePolicy::DenyAll,
                        2 => crate::kernel::vfs::SharePolicy::DenyWrite,
                        3 => crate::kernel::vfs::SharePolicy::DenyRead,
                        4 => crate::kernel::vfs::SharePolicy::DenyNone,
                        _ => return { regs.rax = (EINVAL as u32) as u64; thread::KernelAction::Done },
                    };
                    let want_create = (flags & O_CREAT) != 0;
                    let want_excl = (flags & O_EXCL) != 0;
                    let want_trunc = (flags & O_TRUNC) != 0;
                    let fd = if want_create && want_excl {
                        if crate::kernel::vfs::stat(path, true).is_some() {
                            EEXIST
                        } else if crate::kernel::vfs::dos_attributes(path).is_some_and(|a| a & 1 != 0) {
                            EACCES
                        } else {
                            crate::kernel::vfs::create(path, &mut kt.fds)
                        }
                    } else if want_create && want_trunc {
                        if crate::kernel::vfs::dos_attributes(path).is_some_and(|a| a & 1 != 0) {
                            EACCES
                        } else {
                            crate::kernel::vfs::create(path, &mut kt.fds)
                        }
                    } else {
                        let existing = crate::kernel::vfs::open(path, &mut kt.fds);
                        if existing >= 0 {
                            existing
                        } else if want_create {
                            if crate::kernel::vfs::dos_attributes(path).is_some_and(|a| a & 1 != 0) {
                                EACCES
                            } else {
                                crate::kernel::vfs::create(path, &mut kt.fds)
                            }
                        } else {
                            existing
                        }
                    };
                    if fd < 0 {
                        fd
                    } else {
                        let writable = (flags & 3) == 0
                            || (crate::kernel::vfs::fd_writable(fd, &kt.fds)
                                && crate::kernel::vfs::fd_dos_attributes(fd, &kt.fds)
                                    .is_some_and(|a| a & 1 == 0));
                        let rc = if writable {
                            crate::kernel::vfs::configure_open(fd, access, share, &kt.fds)
                        } else {
                            EACCES
                        };
                        if rc < 0 {
                            crate::kernel::vfs::close(fd, &mut kt.fds);
                            rc
                        } else {
                            fd
                        }
                    }
                }
            }
        }
        SYS_UNLINK => {
            let mut buf = [0u8; dos_abi::VFS_PATH_CAPACITY];
            match read_user_path(machine, a1, a2, &mut buf) {
                Err(e) => e,
                Ok(n) => crate::kernel::vfs::delete(&buf[..n]),
            }
        }
        SYS_RENAME => {
            let mut old_buf = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let mut new_buf = [0u8; dos_abi::VFS_PATH_CAPACITY];
            match (
                read_user_path(machine, a1, a2, &mut old_buf),
                read_user_path(machine, a3, a4, &mut new_buf),
            ) {
                (Ok(on), Ok(nn)) => crate::kernel::vfs::rename(&old_buf[..on], &new_buf[..nn]),
                (Err(e), _) | (_, Err(e)) => e,
            }
        }
        SYS_MKDIR => {
            let mut buf = [0u8; dos_abi::VFS_PATH_CAPACITY];
            match read_user_path(machine, a1, a2, &mut buf) {
                Err(e) => e,
                Ok(n) => crate::kernel::vfs::mkdir(&buf[..n]),
            }
        }
        SYS_RMDIR => {
            let mut buf = [0u8; dos_abi::VFS_PATH_CAPACITY];
            match read_user_path(machine, a1, a2, &mut buf) {
                Err(e) => e,
                Ok(n) => crate::kernel::vfs::rmdir(&buf[..n]),
            }
        }
        SYS_MMAP => {
            // mmap(addr=a1, len=a2, prot=a3, fd=a4, offset=a5)
            // fd == u32::MAX (-1) requests anonymous zeroed RAM pages.
            let addr = a1 as usize;
            let len = a2 as usize;
            let end = addr.saturating_add(len);
            if (addr & 0xFFF) != 0 || addr < 0x10_0000 || end > 0xBF00_0000 || len == 0 {
                EINVAL
            } else if a4 == u32::MAX {
                if (len & 0xFFF) != 0 {
                    EINVAL
                } else {
                    let pages = len / 4096;
                    let table_pages = pages.div_ceil(512) + 8;
                    let host_reserve = 256; // 1 MiB kernel bookkeeping reserve
                    if pages.saturating_add(table_pages).saturating_add(host_reserve)
                        > crate::kernel::phys_mm::free_page_count()
                    {
                        ENOMEM
                    } else {
                        crate::kernel::memory::fresh(machine, addr / 4096, pages);
                        addr as i32
                    }
                }
            } else if let Some(&thread::FdKind::Vfs(vfs_handle)) = kt.fds.get(a4 as usize) {
                match crate::kernel::vfs::mapping::map_private(
                    machine,
                    vfs_handle,
                    a5 as usize,
                    addr,
                    len,
                    a3 as u64,
                ) {
                    Ok(()) => addr as i32,
                    Err(e) => e,
                }
            } else {
                EBADF
            }
        }
        SYS_STATFS => {
            let mut buf = [0u8; dos_abi::VFS_PATH_CAPACITY];
            match read_user_path(machine, a1, a2, &mut buf) {
                Err(e) => e,
                Ok(n) => {
                    let path = &buf[..n];
                    let dst = a3 as u64;
                    if path == b"floppya" || path == b"floppyb" {
                        let unit = usize::from(path[6] == b'b');
                        match crate::kernel::fs::floppy::geometry(unit) {
                            Some((spc, bps, total, free)) => {
                                machine.write::<u32>(dst, (spc as u32) * (bps as u32));
                                machine.write::<u32>(dst + 4, total as u32);
                                machine.write::<u32>(dst + 8, free as u32);
                                machine.write::<u32>(dst + 12, free as u32);
                                0
                            }
                            None => ENODEV,
                        }
                    } else if path == b"cdrom" {
                        if crate::kernel::fs::cdrom::is_inserted() {
                            machine.write::<u32>(dst, 2048);
                            machine.write::<u32>(dst + 4, 0xFFFF);
                            machine.write::<u32>(dst + 8, 0);
                            machine.write::<u32>(dst + 12, 0);
                            0
                        } else {
                            ENODEV
                        }
                    } else {
                        match crate::kernel::vfs::statfs(path) {
                            Ok(st) => {
                                machine.write::<u32>(dst, st.block_size as u32);
                                machine.write::<u32>(dst + 4, st.blocks.min(u32::MAX as u64) as u32);
                                machine.write::<u32>(dst + 8, st.free_blocks.min(u32::MAX as u64) as u32);
                                machine.write::<u32>(dst + 12, st.available_blocks.min(u32::MAX as u64) as u32);
                                0
                            }
                            Err(e) => e,
                        }
                    }
                }
            }
        }
        SYS_STAT => {
            let mut buf = [0u8; dos_abi::VFS_PATH_CAPACITY];
            match read_user_path(machine, a1, a2, &mut buf) {
                Err(e) => e,
                Ok(n) => {
                    let path = &buf[..n];
                    match crate::kernel::vfs::stat(path, true) {
                        Some(st) => {
                            let dst = a3 as u64;
                            let mtime_local = match st.mtime {
                                Some(u) if u != 0 => crate::kernel::clock::unix_to_local(u),
                                _ => 0,
                            };
                            let dos_attr = crate::kernel::vfs::dos_attributes(path)
                                .unwrap_or(if st.is_dir { 0x10 } else { 0x20 }) as u32;
                            machine.write::<u32>(dst, st.size);
                            machine.write::<u32>(dst + 4, mtime_local);
                            machine.write::<u32>(dst + 8, u32::from(st.is_dir));
                            machine.write::<u32>(dst + 12, dos_attr);
                            0
                        }
                        None => ENOENT,
                    }
                }
            }
        }
        dos_abi::SYS_LOOKUP_CASE => {
            let mut buf = [0u8; dos_abi::VFS_PATH_CAPACITY];
            match read_user_path(machine, a1, a2, &mut buf) {
                Err(e) => e,
                Ok(n) => match crate::kernel::vfs::resolve_case_path(&buf[..n]) {
                    Some(path) if path.len() <= a4 as usize => {
                        machine.copy_to(a3 as u64, &path);
                        path.len() as i32
                    }
                    Some(_) => ENAMETOOLONG,
                    None => ENOENT,
                },
            }
        }
        SYS_GETDENTS => {
            // Batched getdents(dir_ptr=a1, dir_len=a2, start_idx=a3, out_ptr=a4, out_cap=a5)
            // Packs entries into `out_ptr..out_ptr+out_cap`:
            //   [rec_len: u16, flags_attr: u16, size: u32, mtime_local: u32, name_len: u8, name...]
            // Returns total bytes written (0 = end of directory), or negative errno.
            let mut buf = [0u8; dos_abi::VFS_PATH_CAPACITY];
            match read_user_path(machine, a1, a2, &mut buf) {
                Err(e) => e,
                Ok(n) => {
                    let dir = &buf[..n];
                    let cap = (a5 as usize).min(4096);
                    let mut out = [0u8; 4096];
                    let mut pos = 0usize;
                    let mut append = |e: &crate::kernel::vfs::DirEntry, is_dir, size, mtime_unix, mut attr| {
                        let name_len = e.name_len.min(255);
                        let rec_len = (13 + name_len + 3) & !3;
                        if pos + rec_len > cap { return false; }
                        if attr == 0x80 { attr = 0x20; } // SMB NORMAL -> DOS ARCHIVE
                        let mtime_local = if mtime_unix != 0 {
                            crate::kernel::clock::unix_to_local(mtime_unix)
                        } else { 0 };
                        let flags_attr = (attr as u16) | (u16::from(is_dir) << 8);
                        out[pos..pos + 2].copy_from_slice(&(rec_len as u16).to_le_bytes());
                        out[pos + 2..pos + 4].copy_from_slice(&flags_attr.to_le_bytes());
                        out[pos + 4..pos + 8].copy_from_slice(&u32::to_le_bytes(size));
                        out[pos + 8..pos + 12].copy_from_slice(&mtime_local.to_le_bytes());
                        out[pos + 12] = name_len as u8;
                        out[pos + 13..pos + 13 + name_len].copy_from_slice(&e.name[..name_len]);
                        pos += rec_len;
                        true
                    };
                    let mut idx = a3 as usize;
                    loop {
                        let mut link = false;
                        // Visit the cached listing once per batch, not once per entry.
                        // Symlink resolution needs its own VFS lookup outside this lock.
                        idx = crate::kernel::vfs::visit_directory(dir, idx, |_, e| {
                            if e.is_symlink { link = true; return false; }
                            append(e, e.is_dir, e.size, e.mtime,
                                e.dos_attributes.unwrap_or(if e.is_dir { 0x10 } else { 0x20 }))
                        });
                        if !link { break; }
                        let Some(e) = crate::kernel::vfs::readdir(dir, idx) else { break; };
                        let mut child = alloc::vec::Vec::with_capacity(dir.len() + 1 + e.name_len);
                        child.extend_from_slice(dir);
                        if !child.is_empty() && !child.ends_with(b"/") { child.push(b'/'); }
                        child.extend_from_slice(&e.name[..e.name_len]);
                        if let Some(target) = crate::kernel::vfs::stat(&child, true) {
                            let attr = e.dos_attributes
                                .map(|a| a | u8::from(target.mode & 0o222 == 0))
                                .unwrap_or(if target.is_dir { 0x10 } else { 0x20 });
                            if !append(&e, target.is_dir, target.size, target.mtime.unwrap_or(0), attr) {
                                break;
                            }
                        }
                        // Dangling symlinks are omitted, as before.
                        idx += 1;
                    }
                    if pos > 0 { machine.copy_to(a4 as u64, &out[..pos]); }
                    pos as i32
                }
            }
        }
        SYS_CLOSE => {
            let fd = a1 as usize;
            if fd < thread::MAX_DOS_FDS
                && (matches!(
                    kt.fds[fd],
                    thread::FdKind::Vfs(_)
                        | thread::FdKind::Lan(_)
                        | thread::FdKind::Serial { .. }
                        | thread::FdKind::Floppy { .. }
                )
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
            if let Some((slot, drive, _)) = floppy_handle(kt, fd) {
                if a3 == 0 {
                    let lba = a2 / 512;
                    kt.fds[slot] = thread::FdKind::Floppy { drive, lba };
                    (lba * 512) as i32
                } else {
                    EINVAL
                }
            } else if !is_vfs_fd(kt, fd) {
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
            if (addr & 0xFFF) != 0 || addr < 0x0A_0000 || end > 0xBF00_0000 {
                EINVAL
            } else {
                let pages = len.div_ceil(4096);
                if pages > 0 {
                    crate::kernel::memory::reset(machine, addr / 4096, pages);
                }
                0
            }
        }
        SYS_MPROTECT => {
            // mprotect(addr=a1, len=a2, prot=a3):
            //   prot == 0 (PROT_NONE): unmap (Install::ABSENT, faults to user_pf_handler)
            //   prot != 0: update write/exec permissions on backed pages
            let addr = a1 as usize;
            let len = a2 as usize;
            let end = addr.saturating_add(len);
            if (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 || len == 0
                || addr < 0x0A_0000 || end > 0xBF00_0000
            {
                EINVAL
            } else if a3 == 0 {
                match crate::kernel::memory::unmap(
                    machine,
                    arch_abi::UserPage::new(addr as u64).unwrap(),
                    len / 4096,
                ) {
                    Ok(()) => 0,
                    Err(_) => ENOMEM,
                }
            } else {
                crate::kernel::memory::protect(
                    machine,
                    addr / 4096,
                    len / 4096,
                    (a3 & 2) != 0,
                    (a3 & 4) != 0,
                );
                0
            }
        }
        SYS_MREMAP => {
            // mremap(old_addr=a1, len=a2, new_addr=a3, flags=a4):
            //   flags == 0: move pages (`swap`) within 0x10_0000..0xBF00_0000
            //   flags == 1: alias pages (`alias`) from user/VRAM backing into >=0x0A_0000
            let old_addr = a1 as usize;
            let len = a2 as usize;
            let new_addr = a3 as usize;
            let old_end = old_addr.saturating_add(len);
            let new_end = new_addr.saturating_add(len);
            let vram_start = dos_abi::VGA_USER_VRAM_BASE as usize;
            let vram_end = vram_start + 0x4_0000;
            let old_in_user = old_addr >= 0x10_0000 && old_end <= 0xBF00_0000;
            let old_in_vram = old_addr >= vram_start && old_end <= vram_end;
            if (old_addr & 0xFFF) != 0
                || (new_addr & 0xFFF) != 0
                || (len & 0xFFF) != 0
                || len == 0
                || new_end > 0xBF00_0000
            {
                EINVAL
            } else if a4 == 0 {
                if !old_in_user || new_addr < 0x10_0000 || (old_addr < new_end && new_addr < old_end) {
                    EINVAL
                } else {
                    crate::kernel::memory::swap(machine, old_addr / 4096, new_addr / 4096, len / 4096);
                    0
                }
            } else if a4 == 1 {
                if !(old_in_user || old_in_vram) || new_addr < 0x0A_0000 {
                    EINVAL
                } else {
                    crate::kernel::memory::alias(machine, old_addr / 4096, new_addr / 4096, len / 4096);
                    0
                }
            } else {
                EINVAL
            }
        }
        SYS_SYSINFO => crate::kernel::phys_mm::free_page_count().min(i32::MAX as usize) as i32,
        SYS_MMAP_PHYS => {
            if map_phys(machine, a1, a2, a3, a4, a5) { 0 } else { EINVAL }
        }
        SYS_FSTAT => {
            let fd = a1 as i32;
            let dst = a2 as u64;
            let hidx = fd as usize;
            if is_vfs_fd(kt, fd) {
                let size = crate::kernel::vfs::file_size(fd, &kt.fds);
                let mtime_local = match crate::kernel::vfs::handle_mtime(fd, &kt.fds) {
                    Some(unix) if unix != 0 => crate::kernel::clock::unix_to_local(unix),
                    _ => 0,
                };
                let dev_info: u32 = crate::kernel::vfs::mount_prefix(fd, &kt.fds)
                    .map_or(2u32, |prefix| match prefix {
                        b"floppya/" => 0,
                        b"floppyb/" => 1,
                        b"cdrom/" => 0x8000 | 3,
                        b"host/" => 0x8000 | 7,
                        _ => (b'E'..=b'Z')
                            .find(|&letter| crate::kernel::dos::extra_drive_prefix(letter) == Some(prefix))
                            .map_or(2, |letter| u32::from(letter - b'A')),
                    });
                machine.write::<u32>(dst, size);
                machine.write::<u32>(dst + 4, mtime_local);
                machine.write::<u32>(dst + 8, 1 | (dev_info << 8)); // bit 0 = vfs
                if a3 == 1 {
                    let dos_attr = crate::kernel::vfs::fd_dos_attributes(fd, &kt.fds).unwrap_or(0x20) as u32;
                    let ino = crate::kernel::vfs::fd_info(fd, &kt.fds).map_or(0u64, |(st, _)| st.ino);
                    machine.write::<u32>(dst + 12, dos_attr);
                    machine.write::<u32>(dst + 16, ino as u32);
                    machine.write::<u32>(dst + 20, (ino >> 32) as u32);
                }
                0
            } else if fd >= 0
                && (hidx <= 2
                    || (hidx < thread::MAX_DOS_FDS && kt.fds[hidx] == thread::FdKind::ConsoleOut))
            {
                machine.write::<u32>(dst, 0);
                machine.write::<u32>(dst + 4, 0);
                machine.write::<u32>(dst + 8, 2); // bit 1 = console tty
                0
            } else {
                ENODEV
            }
        }
        SYS_FSYNC => crate::kernel::vfs::flush(a1 as i32, &kt.fds),
        SYS_MODIFY_LDT => {
            let Some(view) = ldt.as_mut() else {
                regs.rax = (ENOSYS as u32) as u64;
                return thread::KernelAction::Done;
            };
            let n_entries = view.ldt.len();
            let is_alloc = |alloc: &[u32], idx: usize| -> bool {
                idx < n_entries && (alloc[idx / 32] & (1 << (idx % 32))) != 0
            };
            let sanitize_desc = |mut d: u64| -> u64 {
                d |= 1u64 << 44; // S=1 (code/data)
                d |= 3u64 << 45; // DPL=3 (ring 3)
                d
            };
            match a1 {
                // op 0: read LDT[a2] -> write u64 to a3; return 1 if allocated, 0 if free.
                0 => {
                    let idx = a2 as usize;
                    if idx >= n_entries {
                        EINVAL
                    } else {
                        machine.write::<u64>(a3 as u64, view.ldt[idx]);
                        i32::from(is_alloc(view.alloc, idx))
                    }
                }
                // op 1: write LDT[a2] from u64 at a3 (0 = free). Only user slots (>= 16).
                1 => {
                    let idx = a2 as usize;
                    if idx < 16 || idx >= n_entries {
                        EINVAL
                    } else {
                        let raw = machine.read::<u64>(a3 as u64);
                        if raw == 0 {
                            view.ldt[idx] = 0;
                            view.alloc[idx / 32] &= !(1 << (idx % 32));
                        } else {
                            view.ldt[idx] = sanitize_desc(raw);
                            view.alloc[idx / 32] |= 1 << (idx % 32);
                        }
                        // Scrub any live user segment register holding a freed
                        // or non-present LDT selector so Ring-0 return cannot #GP.
                        if (view.ldt[idx] & (1u64 << 47)) == 0 {
                            for seg in [&mut regs.ds, &mut regs.es, &mut regs.fs, &mut regs.gs] {
                                let sel = *seg as u16;
                                if (sel & 4) != 0 && ((sel >> 3) as usize) == idx {
                                    *seg = 0;
                                }
                            }
                        }
                        machine.on_ldt_changed();
                        0
                    }
                }
                // op 2: allocate a2 contiguous user slots (>= 16), init from u64 at a3.
                2 => {
                    let count = a2 as usize;
                    if count == 0 || count > n_entries.saturating_sub(16) {
                        EINVAL
                    } else {
                        let init = sanitize_desc(machine.read::<u64>(a3 as u64));
                        let mut found = None;
                        'outer: for first in 16..=(n_entries - count) {
                            for idx in first..(first + count) {
                                if is_alloc(view.alloc, idx) {
                                    continue 'outer;
                                }
                            }
                            found = Some(first);
                            break;
                        }
                        match found {
                            Some(first) => {
                                for idx in first..(first + count) {
                                    view.ldt[idx] = init;
                                    view.alloc[idx / 32] |= 1 << (idx % 32);
                                }
                                machine.on_ldt_changed();
                                first as i32
                            }
                            None => ENOMEM,
                        }
                    }
                }
                // op 3: find or allocate a 16-bit 64 KiB data alias for linear base a2.
                3 => {
                    let base = a2;
                    let mut existing = None;
                    for idx in 1..n_entries {
                        if is_alloc(view.alloc, idx) {
                            let d = view.ldt[idx];
                            let lim0 = (d & 0xFFFF) as u16;
                            let lim1 = ((d >> 48) & 0xFF) as u8;
                            let b0 = ((d >> 16) & 0xFFFF) as u16;
                            let b1 = ((d >> 32) & 0xFF) as u8;
                            let b2 = ((d >> 56) & 0xFF) as u8;
                            if lim0 == 0xFFFF
                                && lim1 == 0
                                && b2 == 0
                                && b0 == (base as u16)
                                && b1 == ((base >> 16) as u8)
                            {
                                existing = Some(idx);
                                break;
                            }
                        }
                    }
                    if let Some(idx) = existing {
                        idx as i32
                    } else if let Some(idx) = (16..n_entries).find(|&i| !is_alloc(view.alloc, i)) {
                        let mut d: u64 = 0xFFFF;
                        d |= ((base & 0xFFFF) as u64) << 16;
                        d |= (((base >> 16) & 0xFF) as u64) << 32;
                        d |= 0xF2u64 << 40;
                        d |= (((base >> 24) & 0xFF) as u64) << 56;
                        view.ldt[idx] = d;
                        view.alloc[idx / 32] |= 1 << (idx % 32);
                        machine.on_ldt_changed();
                        idx as i32
                    } else {
                        ENOMEM
                    }
                }
                _ => EINVAL,
            }
        }
        SYS_CHMOD => {
            let mut path = [0u8; dos_abi::VFS_PATH_CAPACITY];
            match read_user_path(machine, a1, a2, &mut path) {
                Ok(n) => crate::kernel::vfs::set_dos_attributes(&path[..n], a3 as u8),
                Err(e) => e,
            }
        }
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
                let nsec = (machine.now() % 1_000_000_000) as u32;
                machine.write::<u32>(a2 as u64, local);
                machine.write::<u32>((a2 + 4) as u64, nsec);
                0
            } else if a1 == 1 {
                machine.write::<u64>(a2 as u64, machine.now());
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
