//! Ring-3 Linux x86-64 personality runtime, combined with `linux-vdso.so.1`.
//!
//! Runs in Ring-3 on a dedicated runtime stack inside the vDSO mapping,
//! marshals user buffers directly without kernel `GuestBytes`, and calls
//! `os_syscall` (`int3`) via `IPC_VA` for kernel primitives.
#![no_std]

const IPC_VA: usize = 0xBFFF_8000;
const USER_LIMIT: u64 = 0xC000_0000;

const ENOENT: i64 = 2;
const ESRCH: i64 = 3;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const ENAMETOOLONG: i64 = 36;
const ENOSYS: i64 = 38;
const EOPNOTSUPP: i64 = 95;

const MAX_FDS: u64 = 64;

const SYS_LINUX_SYSINFO: u32 = 1;
const SYS_LINUX_STATFS: u32 = 2;

#[repr(C)]
pub struct SyscallFrame {
    pub nr: u64,
    pub a0: u64,
    pub a1: u64,
    pub a2: u64,
    pub a3: u64,
    pub a4: u64,
    pub a5: u64,
    pub user_rip: u64,
    pub user_rflags: u64,
    pub user_rsp: u64,
    pub tid: u64,
}

#[inline(always)]
unsafe fn linux_os_syscall(nr: u32, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32) -> i32 {
    let mut ret = nr;
    unsafe {
        core::arch::asm!(
            "xchg rbx, {a1}",
            "int3",
            "xchg rbx, {a1}",
            inout("eax") ret,
            a1 = inout(reg) a1 as u64 => _,
            in("ecx") a2,
            in("edx") a3,
            in("esi") a4,
            in("edi") a5,
            options(nostack),
        );
    }
    ret as i32
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        unsafe { core::arch::asm!("ud2", options(noreturn)); }
    }
}

#[inline]
fn valid_range(ptr: u64, len: u64) -> bool {
    ptr != 0 && ptr.checked_add(len).is_some_and(|end| end <= USER_LIMIT)
}

#[inline]
unsafe fn write_bytes(dst: u64, val: u8, len: usize) {
    let p = dst as *mut u8;
    for i in 0..len {
        unsafe { core::ptr::write_volatile(p.add(i), val); }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dst: *mut u8, val: i32, len: usize) -> *mut u8 {
    for i in 0..len {
        unsafe { core::ptr::write_volatile(dst.add(i), val as u8); }
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, len: usize) -> *mut u8 {
    for i in 0..len {
        unsafe { core::ptr::write_volatile(dst.add(i), *src.add(i)); }
    }
    dst
}

#[inline]
unsafe fn write_u64(dst: u64, val: u64) {
    unsafe { core::ptr::write_unaligned(dst as *mut u64, val); }
}

#[inline]
unsafe fn write_u32(dst: u64, val: u32) {
    unsafe { core::ptr::write_unaligned(dst as *mut u32, val); }
}

#[inline]
unsafe fn write_u16(dst: u64, val: u16) {
    unsafe { core::ptr::write_unaligned(dst as *mut u16, val); }
}

#[inline]
unsafe fn read_u64(src: u64) -> u64 {
    unsafe { core::ptr::read_unaligned(src as *const u64) }
}

#[inline]
fn ipc_read_u64(off: usize) -> u64 {
    unsafe { core::ptr::read_unaligned((IPC_VA + off) as *const u64) }
}

#[inline]
fn ipc_read_u32(off: usize) -> u32 {
    unsafe { core::ptr::read_unaligned((IPC_VA + off) as *const u32) }
}

fn sys_uname(buf: u64) -> i64 {
    if !valid_range(buf, 390) {
        return -EFAULT;
    }
    unsafe {
        write_bytes(buf, 0, 390);
        let fields: [(usize, &[u8]); 5] = [
            (0, b"Linux"),
            (65, b"retroos"),
            (130, b"6.1.0-retroos"),
            (195, b"#1 RetroOS"),
            (260, b"x86_64"),
        ];
        for (off, bytes) in fields {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), (buf + off as u64) as *mut u8, bytes.len());
        }
    }
    0
}

fn rlimit_values(resource: u64) -> Option<(u64, u64)> {
    let limit = match resource {
        4 => 0,       // RLIMIT_CORE
        7 => MAX_FDS, // RLIMIT_NOFILE
        0..=15 => u64::MAX,
        _ => return None,
    };
    Some((limit, limit))
}

fn sys_getrlimit(resource: u64, rlim: u64) -> i64 {
    let Some((soft, hard)) = rlimit_values(resource) else {
        return -EINVAL;
    };
    if !valid_range(rlim, 16) {
        return -EFAULT;
    }
    unsafe {
        write_u64(rlim, soft);
        write_u64(rlim + 8, hard);
    }
    0
}

fn sys_prlimit64(tid: u64, pid: u64, resource: u64, new_rlim: u64, old_rlim: u64) -> i64 {
    if pid != 0 && pid != tid {
        return -ESRCH;
    }
    let Some((soft, hard)) = rlimit_values(resource) else {
        return -EINVAL;
    };
    if (new_rlim != 0 && !valid_range(new_rlim, 16))
        || (old_rlim != 0 && !valid_range(old_rlim, 16))
    {
        return -EFAULT;
    }
    if new_rlim != 0 {
        let proposed_soft = unsafe { read_u64(new_rlim) };
        let proposed_hard = unsafe { read_u64(new_rlim + 8) };
        if proposed_soft > proposed_hard {
            return -EINVAL;
        }
        if (proposed_soft, proposed_hard) != (soft, hard) {
            return -EOPNOTSUPP;
        }
    }
    if old_rlim != 0 {
        unsafe {
            write_u64(old_rlim, soft);
            write_u64(old_rlim + 8, hard);
        }
    }
    0
}

fn sys_sysinfo(ptr: u64) -> i64 {
    if !valid_range(ptr, 112) {
        return -EFAULT;
    }
    let rc = unsafe { linux_os_syscall(SYS_LINUX_SYSINFO, 0, 0, 0, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    // os_syscall SYS_SYSINFO writes:
    //   [0..8]   uptime_secs (u64)
    //   [8..16]  total_pages (u64)
    //   [16..24] free_pages  (u64)
    //   [24..28] tasks       (u32)
    let uptime = ipc_read_u64(0);
    let total = ipc_read_u64(8);
    let free = ipc_read_u64(16);
    let tasks = ipc_read_u32(24) as u16;
    unsafe {
        write_bytes(ptr, 0, 112);
        write_u64(ptr, uptime);
        write_u64(ptr + 32, total);
        write_u64(ptr + 40, free);
        write_u16(ptr + 80, tasks);
        write_u32(ptr + 104, 4096);
    }
    0
}

fn sys_statfs(path_or_fd: u64, buf: u64, is_fd: bool) -> i64 {
    if !valid_range(buf, 120) {
        return -EFAULT;
    }
    let rc = if is_fd {
        unsafe { linux_os_syscall(SYS_LINUX_STATFS, 1, path_or_fd as u32, 0, 0, 0) }
    } else {
        if !valid_range(path_or_fd, 1) {
            return -EFAULT;
        }
        let mut len = 0usize;
        while len < 512 {
            let b = unsafe { *((path_or_fd + len as u64) as *const u8) };
            if b == 0 {
                break;
            }
            unsafe { *((IPC_VA + len) as *mut u8) = b; }
            len += 1;
        }
        if len == 512 {
            return -ENAMETOOLONG;
        }
        if len == 0 {
            return -ENOENT;
        }
        unsafe { linux_os_syscall(SYS_LINUX_STATFS, 0, len as u32, 0, 0, 0) }
    };
    if rc < 0 {
        return rc as i64;
    }
    // os_syscall SYS_STATFS writes 11 u64s (88 bytes) to IPC_VA[0..88]:
    //   [kind, block_size, blocks, free_blocks, available_blocks,
    //    files, free_files, id, name_max, block_size, flags]
    unsafe {
        write_bytes(buf, 0, 120);
        for i in 0..11 {
            write_u64(buf + (i * 8) as u64, ipc_read_u64(i * 8));
        }
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn linux_dispatch64(frame: *mut SyscallFrame) -> i64 {
    let f = unsafe { &*frame };
    match f.nr {
        63 => sys_uname(f.a0),
        97 => sys_getrlimit(f.a0, f.a1),
        99 => sys_sysinfo(f.a0),
        137 => sys_statfs(f.a0, f.a1, false),
        138 => sys_statfs(f.a0, f.a1, true),
        302 => sys_prlimit64(f.tid, f.a0, f.a1, f.a2, f.a3),
        _ => -ENOSYS,
    }
}
