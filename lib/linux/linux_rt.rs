//! Ring-3 Linux x86-64 personality runtime, combined with `linux-vdso.so.1`.
//!
//! Runs in Ring-3 on a dedicated runtime stack inside the vDSO mapping,
//! marshals user buffers directly without kernel `GuestBytes`, and calls
//! `os_syscall` (`int3`) via `IPC_VA` for kernel primitives.
#![no_std]

const IPC_VA: usize = 0xBFFF_8000;
const USER_LIMIT: usize = 0xC000_0000;
#[cfg(target_arch = "x86_64")]
const HIGH_START: usize = 1 << 39;
#[cfg(target_arch = "x86_64")]
const HIGH_END: usize = 1 << 47;

const ENOENT: i64 = 2;
const ESRCH: i64 = 3;
const EAGAIN: i64 = 11;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const ENAMETOOLONG: i64 = 36;
#[cfg(target_arch = "x86_64")]
const ENOSYS: i64 = 38;
const EOVERFLOW: i64 = 75;
const EOPNOTSUPP: i64 = 95;

const MAX_FDS: u64 = 1024;

const SYS_LINUX_SYSINFO: u32 = 1;
const SYS_LINUX_STATFS: u32 = 2;
#[cfg(target_arch = "x86")]
const SYS_LINUX_GETTID: u32 = 3;
const SYS_LINUX_TIME: u32 = 4;
const SYS_LINUX_GETRANDOM: u32 = 5;
const SYS_LINUX_YIELD: u32 = 6;
const SYS_LINUX_RECORD_LOCK: u32 = 7;
const SYS_LINUX_FCNTL: u32 = 8;
const SYS_LINUX_PREAD: u32 = 9;
const SYS_LINUX_PWRITE: u32 = 10;
const SYS_LINUX_WRITE_CHUNK: u32 = 11;
const SYS_LINUX_READ_CHUNK: u32 = 12;
const SYS_LINUX_ITIMER: u32 = 13;
const SYS_LINUX_SENDMSG: u32 = 14;
const SYS_LINUX_RECVMSG: u32 = 15;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_SIGACTION: u32 = 16;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_SIGPROCMASK: u32 = 17;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_SIGALTSTACK: u32 = 18;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_SIGRETURN: u32 = 19;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_SIGFAULT: u32 = 20;
const SYS_LINUX_PIPE: u32 = 21;
const SYS_LINUX_GETCWD: u32 = 22;
const SYS_LINUX_LSEEK: u32 = 23;
const SYS_LINUX_OPENAT: u32 = 24;
const SYS_LINUX_CHDIR: u32 = 25;
const SYS_LINUX_FACCESSAT: u32 = 26;
const SYS_LINUX_PATH_OP: u32 = 27;
const SYS_LINUX_DUAL_PATH_OP: u32 = 28;
const SYS_LINUX_READLINKAT: u32 = 29;
const SYS_LINUX_FD_SIMPLE: u32 = 30;
const SYS_LINUX_STAT: u32 = 31;
const SYS_LINUX_GETDENTS64: u32 = 32;
const SYS_LINUX_UTIMENSAT: u32 = 33;
const SYS_LINUX_XATTR: u32 = 34;
const SYS_LINUX_IOCTL: u32 = 35;
const SYS_LINUX_MADVISE: u32 = 36;
const SYS_LINUX_GETCPU: u32 = 37;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_ASYNC_CREATE_CTL: u32 = 38;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_TIMERFD_TIME: u32 = 39;
const SYS_LINUX_SOCKET_OP: u32 = 40;
const SYS_LINUX_SENDTO: u32 = 41;
const SYS_LINUX_RECVFROM: u32 = 42;
const SYS_LINUX_PRCTL: u32 = 43;
const SYS_LINUX_TLS: u32 = 44;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_SCHED_GETAFFINITY: u32 = 45;
const SYS_LINUX_POLL_ONCE: u32 = 46;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_EPOLL_ONCE: u32 = 47;
const SYS_LINUX_PSELECT_ONCE: u32 = 48;
const SYS_LINUX_WAIT_MASK: u32 = 49;
const SYS_LINUX_MEM_OP: u32 = 50;
const SYS_LINUX_ID_OP: u32 = 51;
const SYS_LINUX_FLOCK: u32 = 52;
const SYS_LINUX_KILL: u32 = 53;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_SPLICE: u32 = 54;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_FUTEX: u32 = 55;
const SYS_LINUX_SET_TID_ADDRESS: u32 = 56;
const SYS_LINUX_EXIT: u32 = 57;
const SYS_LINUX_WAIT4_POLL: u32 = 58;
#[cfg(target_arch = "x86_64")]
const SYS_LINUX_CLONE_VM: u32 = 59;
const SYS_LINUX_EXECVE_STAGE: u32 = 60;
const SYS_LINUX_EXECVE_GO: u32 = 61;
#[cfg(target_arch = "x86")]
const SYS_LINUX32_LEGACY: u32 = 0x100;

const PATH_KEY_MAX: usize = 1024;
const AT_FDCWD: u32 = (-100i32) as u32;
const ERANGE: i64 = 34;

const ERESTARTSYS_INTERNAL: i32 = -512;
const READ_MORE_FLAG: i32 = 1 << 16;
const SEND_STREAM_FLAG: i32 = 1 << 16;
const WRITE_RESERVED_FLAG: i32 = 1 << 17;
const MAX_WRITE: usize = 0x7fff_f000;
const IPC_CHUNK: usize = 4096;
const SENDMSG_HDR: usize = 132;
const SENDMSG_CHUNK: usize = IPC_CHUNK - SENDMSG_HDR;
const RECVMSG_HDR: usize = 144;
const RECVMSG_CHUNK: usize = IPC_CHUNK - RECVMSG_HDR;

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

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86")]
#[inline(always)]
unsafe fn linux_os_syscall(nr: u32, a1: u32, a2: u32, a3: u32, _a4: u32, _a5: u32) -> i32 {
    let mut ret = nr;
    unsafe {
        core::arch::asm!(
            "xchg ebx, {a1}",
            "int3",
            "xchg ebx, {a1}",
            inout("eax") ret,
            a1 = inout(reg) a1 => _,
            in("ecx") a2,
            in("edx") a3,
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
fn valid_range(ptr: usize, len: usize) -> bool {
    let Some(end) = ptr.checked_add(len) else {
        return false;
    };
    if ptr == 0 && len != 0 {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        end <= USER_LIMIT || (ptr >= HIGH_START && end <= HIGH_END)
    }
    #[cfg(target_arch = "x86")]
    {
        end <= USER_LIMIT
    }
}

unsafe extern "C" {
    fn linux_uaccess_copy(dst: *mut u8, src: *const u8, len: usize) -> i32;
    fn linux_uaccess_zero(dst: *mut u8, len: usize) -> i32;
    fn linux_uaccess_cstr(dst: *mut u8, src: *const u8, max_len: usize) -> isize;
}

#[inline]
fn copy_to_user(user_dst: usize, src: &[u8]) -> bool {
    if src.is_empty() {
        return true;
    }
    if !valid_range(user_dst, src.len()) {
        return false;
    }
    unsafe { linux_uaccess_copy(user_dst as *mut u8, src.as_ptr(), src.len()) == 0 }
}

#[inline]
fn copy_from_user(dst: &mut [u8], user_src: usize) -> bool {
    if dst.is_empty() {
        return true;
    }
    if !valid_range(user_src, dst.len()) {
        return false;
    }
    unsafe { linux_uaccess_copy(dst.as_mut_ptr(), user_src as *const u8, dst.len()) == 0 }
}

#[inline]
fn zero_user(user_dst: usize, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if !valid_range(user_dst, len) {
        return false;
    }
    unsafe { linux_uaccess_zero(user_dst as *mut u8, len) == 0 }
}

#[inline]
fn cstr_from_user(dst: *mut u8, user_src: usize, max_len: usize) -> isize {
    if !valid_range(user_src, 1) {
        return -1;
    }
    unsafe { linux_uaccess_cstr(dst, user_src as *const u8, max_len) }
}

#[inline]
fn write_user_u64(dst: usize, val: u64) -> bool {
    copy_to_user(dst, &val.to_le_bytes())
}

#[inline]
fn write_user_u32(dst: usize, val: u32) -> bool {
    copy_to_user(dst, &val.to_le_bytes())
}

#[inline]
fn read_user_u64(src: usize) -> Option<u64> {
    let mut b = [0u8; 8];
    if !copy_from_user(&mut b, src) {
        return None;
    }
    Some(u64::from_le_bytes(b))
}

#[inline]
unsafe fn read_u64(src: usize) -> u64 {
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

#[inline]
fn ipc_write_u32(off: usize, val: u32) {
    unsafe { core::ptr::write_unaligned((IPC_VA + off) as *mut u32, val); }
}

#[inline]
fn ipc_write_u64(off: usize, val: u64) {
    unsafe { core::ptr::write_unaligned((IPC_VA + off) as *mut u64, val); }
}

fn sys_uname(buf: usize, arch: &[u8]) -> i64 {
    if !zero_user(buf, 390) {
        return -EFAULT;
    }
    let fields: [(usize, &[u8]); 5] = [
        (0, b"Linux"),
        (65, b"retroos"),
        (130, b"6.1.0-retroos"),
        (195, b"#1 RetroOS"),
        (260, arch),
    ];
    for (off, bytes) in fields {
        if !copy_to_user(buf + off, bytes) {
            return -EFAULT;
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

fn sys_getrlimit(resource: u64, rlim: usize, wide: bool) -> i64 {
    let Some((soft, hard)) = rlimit_values(resource) else {
        return -EINVAL;
    };
    let ok = if wide {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&soft.to_le_bytes());
        b[8..16].copy_from_slice(&hard.to_le_bytes());
        copy_to_user(rlim, &b)
    } else {
        let mut b = [0u8; 8];
        b[0..4].copy_from_slice(&(soft.min(u32::MAX as u64) as u32).to_le_bytes());
        b[4..8].copy_from_slice(&(hard.min(u32::MAX as u64) as u32).to_le_bytes());
        copy_to_user(rlim, &b)
    };
    if ok { 0 } else { -EFAULT }
}

fn sys_prlimit64(tid: u64, pid: u64, resource: u64, new_rlim: usize, old_rlim: usize) -> i64 {
    if pid != 0 && pid != tid {
        return -ESRCH;
    }
    let Some((soft, hard)) = rlimit_values(resource) else {
        return -EINVAL;
    };
    if new_rlim != 0 {
        let Some(proposed_soft) = read_user_u64(new_rlim) else {
            return -EFAULT;
        };
        let Some(proposed_hard) = read_user_u64(new_rlim + 8) else {
            return -EFAULT;
        };
        if proposed_soft > proposed_hard {
            return -EINVAL;
        }
        if (proposed_soft, proposed_hard) != (soft, hard) {
            return -EOPNOTSUPP;
        }
    }
    if old_rlim != 0 {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&soft.to_le_bytes());
        b[8..16].copy_from_slice(&hard.to_le_bytes());
        if !copy_to_user(old_rlim, &b) {
            return -EFAULT;
        }
    }
    0
}

fn sys_sysinfo(ptr: usize, wide: bool) -> i64 {
    let size = if wide { 112 } else { 64 };
    if !valid_range(ptr, size) {
        return -EFAULT;
    }
    let rc = unsafe { linux_os_syscall(SYS_LINUX_SYSINFO, 0, 0, 0, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    let uptime = ipc_read_u64(0);
    let total = ipc_read_u64(8);
    let free = ipc_read_u64(16);
    let tasks = ipc_read_u32(24) as u16;
    let mut out = [0u8; 112];
    if wide {
        out[0..8].copy_from_slice(&uptime.to_le_bytes());
        out[32..40].copy_from_slice(&total.to_le_bytes());
        out[40..48].copy_from_slice(&free.to_le_bytes());
        out[80..82].copy_from_slice(&tasks.to_le_bytes());
        out[104..108].copy_from_slice(&4096u32.to_le_bytes());
    } else {
        out[0..4].copy_from_slice(&(uptime as u32).to_le_bytes());
        out[16..20].copy_from_slice(&(total as u32).to_le_bytes());
        out[20..24].copy_from_slice(&(free as u32).to_le_bytes());
        out[40..42].copy_from_slice(&tasks.to_le_bytes());
        out[52..56].copy_from_slice(&4096u32.to_le_bytes());
    }
    if copy_to_user(ptr, &out[..size]) { 0 } else { -EFAULT }
}

fn sys_statfs(path_or_fd: usize, arg1: usize, arg2: usize, wide: bool, is_fd: bool, large32: bool) -> i64 {
    let size = if wide { 120 } else if large32 { 84 } else { 64 };
    if large32 && arg1 != size {
        return -EINVAL;
    }
    let buf = if large32 { arg2 } else { arg1 };
    if !valid_range(buf, size) {
        return -EFAULT;
    }
    let rc = if is_fd {
        unsafe { linux_os_syscall(SYS_LINUX_STATFS, 1, path_or_fd as u32, 0, 0, 0) }
    } else {
        let len = cstr_from_user(IPC_VA as *mut u8, path_or_fd, 512);
        if len < 0 {
            return -EFAULT;
        }
        let len = len as usize;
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
    let vals: [u64; 11] = [
        ipc_read_u64(0), ipc_read_u64(8), ipc_read_u64(16), ipc_read_u64(24),
        ipc_read_u64(32), ipc_read_u64(40), ipc_read_u64(48), ipc_read_u64(56),
        ipc_read_u64(64), ipc_read_u64(72), ipc_read_u64(80),
    ];
    if !wide && !large32 && vals[2..7].iter().any(|&v| v > u32::MAX as u64) {
        return -EOVERFLOW;
    }
    let mut out = [0u8; 120];
    if wide {
        for (i, v) in vals.into_iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
        }
    } else {
        out[0..4].copy_from_slice(&(vals[0] as u32).to_le_bytes());
        out[4..8].copy_from_slice(&(vals[1] as u32).to_le_bytes());
        for (i, v) in vals[2..7].iter().copied().enumerate() {
            if large32 {
                out[8 + i * 8..16 + i * 8].copy_from_slice(&v.to_le_bytes());
            } else {
                out[8 + i * 4..12 + i * 4].copy_from_slice(&(v as u32).to_le_bytes());
            }
        }
        let id_at = if large32 { 48 } else { 28 };
        out[id_at..id_at + 8].copy_from_slice(&vals[7].to_le_bytes());
        out[id_at + 8..id_at + 12].copy_from_slice(&(vals[8] as u32).to_le_bytes());
        out[id_at + 12..id_at + 16].copy_from_slice(&(vals[9] as u32).to_le_bytes());
        out[id_at + 16..id_at + 20].copy_from_slice(&(vals[10] as u32).to_le_bytes());
    }
    if copy_to_user(buf, &out[..size]) { 0 } else { -EFAULT }
}

// ---------------------------------------------------------------------------
// Time syscalls (with Ring-3 RDTSC fast path on both 64-bit and 32-bit)
// ---------------------------------------------------------------------------

const TICK_NS: u64 = 1_000_000;

#[inline]
fn divmod_u64_u32(n: u64, d: u32) -> (u64, u32) {
    #[cfg(target_arch = "x86_64")]
    {
        (n / d as u64, (n % d as u64) as u32)
    }
    #[cfg(target_arch = "x86")]
    {
        let hi = (n >> 32) as u32;
        let lo = n as u32;
        let q_hi = hi / d;
        let r_hi = hi % d;
        let q_lo: u32;
        let r_lo: u32;
        unsafe {
            core::arch::asm!(
                "div {d}",
                d = in(reg) d,
                inout("eax") lo => q_lo,
                inout("edx") r_hi => r_lo,
                options(pure, nomem, nostack),
            );
        }
        (((q_hi as u64) << 32) | (q_lo as u64), r_lo)
    }
}

#[inline]
fn read_clock_calibration() -> (u64, u64) {
    let ptr: usize;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "lea {p}, [rip + linux_clock_data]",
            p = out(reg) ptr,
            options(pure, nomem, nostack),
        );
    }
    #[cfg(target_arch = "x86")]
    unsafe {
        core::arch::asm!(
            "call 2f",
            "2: popl {p}",
            "addl $(linux32_clock_data - 2b), {p}",
            p = out(reg) ptr,
            options(att_syntax, nostack),
        );
    }
    unsafe { (read_u64(ptr), read_u64(ptr + 8)) }
}

/// Fast Ring-3 monotonic milliseconds via RDTSC when calibrated (zero Ring-0 traps).
#[inline]
fn read_tsc_monotonic_ms() -> Option<u64> {
    let (epoch, mult) = read_clock_calibration();
    if mult == 0 {
        return None;
    }
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!(
            "lfence",
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nostack),
        );
    }
    let tsc = ((hi as u64) << 32) | (lo as u64);
    let delta = tsc.wrapping_sub(epoch);
    let a_lo = delta as u32 as u64;
    let a_hi = (delta >> 32) as u64;
    let b_lo = mult as u32 as u64;
    let b_hi = (mult >> 32) as u64;
    let mid = (a_lo * b_hi)
        .wrapping_add(a_hi * b_lo)
        .wrapping_add((a_lo * b_lo) >> 32);
    let ns = mid.wrapping_add((a_hi * b_hi) << 32);
    Some(divmod_u64_u32(ns, 1_000_000).0)
}

#[inline]
fn kernel_time_pair() -> (u64, u64) {
    unsafe { linux_os_syscall(SYS_LINUX_TIME, 0, 0, 0, 0, 0) };
    (ipc_read_u64(0), ipc_read_u64(8))
}

#[inline]
fn clock_supported(clock: u64) -> bool {
    matches!(clock, 0 | 1 | 4 | 5 | 6 | 7)
}

#[inline]
fn write_time_pair(ptr: usize, secs: u64, frac: u64, wide: bool) -> bool {
    if wide {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&secs.to_le_bytes());
        b[8..16].copy_from_slice(&frac.to_le_bytes());
        copy_to_user(ptr, &b)
    } else {
        let mut b = [0u8; 8];
        b[0..4].copy_from_slice(&(secs as u32).to_le_bytes());
        b[4..8].copy_from_slice(&(frac as u32).to_le_bytes());
        copy_to_user(ptr, &b)
    }
}

fn sys_clock_gettime(clock: u64, tp: usize, wide: bool) -> i64 {
    if !clock_supported(clock) {
        return -EINVAL;
    }
    if tp == 0 {
        return -EFAULT;
    }
    let (secs, nanos) = if matches!(clock, 0 | 5) {
        (kernel_time_pair().1, 0)
    } else {
        let ms = read_tsc_monotonic_ms().unwrap_or_else(|| kernel_time_pair().0);
        let (s, rem_ms) = divmod_u64_u32(ms, 1000);
        (s, (rem_ms as u64) * TICK_NS)
    };
    if write_time_pair(tp, secs, nanos, wide) { 0 } else { -EFAULT }
}

fn sys_clock_getres(clock: u64, tp: usize, wide: bool) -> i64 {
    if !clock_supported(clock) {
        return -EINVAL;
    }
    if tp != 0 {
        let realtime = matches!(clock, 0 | 5);
        let secs = if realtime { 1 } else { 0 };
        let nanos = if realtime { 0 } else { TICK_NS };
        if !write_time_pair(tp, secs, nanos, wide) {
            return -EFAULT;
        }
    }
    0
}

fn sys_gettimeofday(tv: usize, tz: usize, wide: bool) -> i64 {
    if tv != 0 {
        let realtime = kernel_time_pair().1;
        if !write_time_pair(tv, realtime, 0, wide) {
            return -EFAULT;
        }
    }
    if tz != 0 && !zero_user(tz, 8) {
        return -EFAULT;
    }
    0
}

fn sys_time(tloc: usize, wide: bool) -> i64 {
    let secs = kernel_time_pair().1;
    if tloc != 0 {
        let ok = if wide {
            write_user_u64(tloc, secs)
        } else {
            write_user_u32(tloc, secs as u32)
        };
        if !ok {
            return -EFAULT;
        }
    }
    secs as i64
}

// ---------------------------------------------------------------------------
// getrandom(318 x86_64 / 355 i386)
// ---------------------------------------------------------------------------

const GRND_NONBLOCK: u64 = 1;
const GRND_RANDOM: u64 = 2;
const MAX_RANDOM_REQUEST: usize = 65536;
const RANDOM_CHUNK: usize = 4096;

fn sys_getrandom(buf: usize, len: usize, flags: u64) -> i64 {
    if flags & !(GRND_NONBLOCK | GRND_RANDOM) != 0 {
        return -EINVAL;
    }
    let total = len.min(MAX_RANDOM_REQUEST);
    if total == 0 {
        return 0;
    }
    if !valid_range(buf, total) {
        return -EFAULT;
    }
    let nonblock = (flags & GRND_NONBLOCK) != 0;
    let mut done = 0usize;
    while done < total {
        let chunk = (total - done).min(RANDOM_CHUNK);
        let rc = unsafe { linux_os_syscall(SYS_LINUX_GETRANDOM, chunk as u32, 0, 0, 0, 0) };
        if rc == -(EAGAIN as i32) {
            if nonblock {
                return if done > 0 { done as i64 } else { -EAGAIN };
            }
            unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
            continue;
        }
        if rc < 0 {
            return if done > 0 { done as i64 } else { rc as i64 };
        }
        let got = (rc as usize).min(chunk);
        let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, got) };
        if !copy_to_user(buf + done, src) {
            return if done > 0 { done as i64 } else { -EFAULT };
        }
        done += got;
        if got == 0 {
            break;
        }
    }
    done as i64
}

// ---------------------------------------------------------------------------
// fcntl(72 x86_64 / 55, 221 i386) + POSIX record locks
// ---------------------------------------------------------------------------

fn sys_fcntl(fd: u32, cmd: u32, arg: usize, native64: bool) -> i64 {
    if !matches!(cmd, 5..=7 | 12..=14) {
        return unsafe { linux_os_syscall(SYS_LINUX_FCNTL, fd, cmd, arg as u32, 0, 0) } as i64;
    }
    let packed64 = !native64 && matches!(cmd, 12..=14);
    let size = if native64 { 32 } else if packed64 { 24 } else { 16 };
    let mut raw = [0u8; 32];
    if !copy_from_user(&mut raw[..size], arg) {
        return -EFAULT;
    }
    let l_type = u16::from_le_bytes([raw[0], raw[1]]);
    let l_whence = u16::from_le_bytes([raw[2], raw[3]]);
    let (l_start, l_len) = if native64 {
        (
            i64::from_le_bytes(raw[8..16].try_into().unwrap()),
            i64::from_le_bytes(raw[16..24].try_into().unwrap()),
        )
    } else if packed64 {
        (
            i64::from_le_bytes(raw[4..12].try_into().unwrap()),
            i64::from_le_bytes(raw[12..20].try_into().unwrap()),
        )
    } else {
        (
            i64::from(i32::from_le_bytes(raw[4..8].try_into().unwrap())),
            i64::from(i32::from_le_bytes(raw[8..12].try_into().unwrap())),
        )
    };
    let query = matches!(cmd, 5 | 12);
    let blocking = matches!(cmd, 7 | 14);
    loop {
        ipc_write_u32(0, fd);
        ipc_write_u32(4, cmd);
        ipc_write_u32(8, (l_type as u32) | ((l_whence as u32) << 16));
        ipc_write_u64(12, l_start as u64);
        ipc_write_u64(20, l_len as u64);
        let rc = unsafe { linux_os_syscall(SYS_LINUX_RECORD_LOCK, 0, 0, 0, 0, 0) };
        if rc == -(EAGAIN as i32) && blocking {
            let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
            if y < 0 {
                return y as i64;
            }
            continue;
        }
        if rc < 0 {
            return rc as i64;
        }
        if query {
            let has_conflict = ipc_read_u32(0) != 0;
            if has_conflict {
                let kind = ipc_read_u32(4) as u16;
                let owner = ipc_read_u32(8) as i32;
                let start = ipc_read_u64(12);
                let end = ipc_read_u64(20);
                let length = if end == u64::MAX { 0i64 } else { (end - start) as i64 };
                if !native64 && !packed64 && (start > i32::MAX as u64 || length > i64::from(i32::MAX)) {
                    return -EOVERFLOW;
                }
                let mut out = [0u8; 32];
                out[0..2].copy_from_slice(&kind.to_le_bytes());
                out[2..4].copy_from_slice(&0u16.to_le_bytes());
                if native64 {
                    out[8..16].copy_from_slice(&(start as i64).to_le_bytes());
                    out[16..24].copy_from_slice(&length.to_le_bytes());
                    out[24..28].copy_from_slice(&owner.to_le_bytes());
                } else if packed64 {
                    out[4..12].copy_from_slice(&(start as i64).to_le_bytes());
                    out[12..20].copy_from_slice(&length.to_le_bytes());
                    out[20..24].copy_from_slice(&owner.to_le_bytes());
                } else {
                    out[4..8].copy_from_slice(&(start as i32).to_le_bytes());
                    out[8..12].copy_from_slice(&(length as i32).to_le_bytes());
                    out[12..16].copy_from_slice(&owner.to_le_bytes());
                }
                if !copy_to_user(arg, &out[..size]) {
                    return -EFAULT;
                }
            } else if !copy_to_user(arg, &2u16.to_le_bytes()) {
                return -EFAULT;
            }
        }
        return 0;
    }
}

// ---------------------------------------------------------------------------
// pread64 / pwrite64 / readv / writev (usize IoVec shared across 32 & 64 bit)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct IoVec {
    base: usize,
    len: usize,
}

fn read_iovec(iov_ptr: usize, index: usize) -> Option<IoVec> {
    let mut b = [0u8; core::mem::size_of::<IoVec>()];
    let addr = iov_ptr.checked_add(index.checked_mul(core::mem::size_of::<IoVec>())?)?;
    if !copy_from_user(&mut b, addr) {
        return None;
    }
    let word = core::mem::size_of::<usize>();
    let base = usize::from_ne_bytes(b[..word].try_into().unwrap());
    let len = usize::from_ne_bytes(b[word..word * 2].try_into().unwrap());
    Some(IoVec { base, len })
}

fn sys_pread64(fd: u32, buf: usize, len: usize, offset: u64) -> i64 {
    if offset > u32::MAX as u64 {
        return -EINVAL;
    }
    let total = len.min(MAX_WRITE);
    if total > 0 && !valid_range(buf, total) {
        return -EFAULT;
    }
    if total == 0 {
        return unsafe { linux_os_syscall(SYS_LINUX_PREAD, fd, 0, offset as u32, 0, 0) } as i64;
    }
    let mut done = 0usize;
    while done < total {
        let chunk = (total - done).min(IPC_CHUNK);
        let Some(pos) = offset.checked_add(done as u64).filter(|&p| p <= u32::MAX as u64) else {
            return if done > 0 { done as i64 } else { -EINVAL };
        };
        let rc = unsafe { linux_os_syscall(SYS_LINUX_PREAD, fd, chunk as u32, pos as u32, 0, 0) };
        if rc < 0 {
            return if done > 0 { done as i64 } else { rc as i64 };
        }
        let got = (rc as usize).min(chunk);
        if got > 0 {
            let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, got) };
            if !copy_to_user(buf + done, src) {
                return if done > 0 { done as i64 } else { -EFAULT };
            }
            done += got;
        }
        if got < chunk {
            break;
        }
    }
    done as i64
}

fn sys_pwrite64(fd: u32, buf: usize, len: usize, offset: u64) -> i64 {
    if offset > u32::MAX as u64 || len > i32::MAX as usize {
        return -EINVAL;
    }
    if len > 0 && !valid_range(buf, len) {
        return -EFAULT;
    }
    let total = len.min(65536);
    if total == 0 {
        return unsafe { linux_os_syscall(SYS_LINUX_PWRITE, fd, 0, offset as u32, 0, 0) } as i64;
    }
    let mut done = 0usize;
    while done < total {
        let chunk = (total - done).min(IPC_CHUNK);
        let Some(pos) = offset.checked_add(done as u64).filter(|&p| p <= u32::MAX as u64) else {
            return if done > 0 { done as i64 } else { -EINVAL };
        };
        let dst = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, chunk) };
        if !copy_from_user(dst, buf + done) {
            return if done > 0 { done as i64 } else { -EFAULT };
        }
        let rc = unsafe { linux_os_syscall(SYS_LINUX_PWRITE, fd, chunk as u32, pos as u32, 0, 0) };
        if rc < 0 {
            return if done > 0 { done as i64 } else { rc as i64 };
        }
        let written = (rc as usize).min(chunk);
        done += written;
        if written < chunk {
            break;
        }
    }
    done as i64
}

fn write_chunk_retry(fd: u32, len: usize) -> i32 {
    loop {
        let rc = unsafe { linux_os_syscall(SYS_LINUX_WRITE_CHUNK, fd, len as u32, 0, 0, 0) };
        if rc == ERESTARTSYS_INTERNAL {
            let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
            if y < 0 {
                return y;
            }
            continue;
        }
        return rc;
    }
}

fn sys_writev(fd: u32, iov_ptr: usize, iovcnt: usize) -> i64 {
    if iovcnt > 1024 {
        return -EINVAL;
    }
    if iovcnt == 0 {
        return write_chunk_retry(fd, 0) as i64;
    }
    let mut total = 0usize;
    let mut buffered = 0usize;
    let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, IPC_CHUNK) };
    for i in 0..iovcnt {
        let Some(iov) = read_iovec(iov_ptr, i) else {
            return if total > 0 { total as i64 } else { -EFAULT };
        };
        if iov.len == 0 {
            continue;
        }
        let mut off = 0usize;
        let cap = iov.len.min(MAX_WRITE.saturating_sub(total + buffered));
        while off < cap {
            let space = IPC_CHUNK - buffered;
            let take = (cap - off).min(space);
            if !copy_from_user(&mut ipc[buffered..buffered + take], iov.base + off) {
                return if total > 0 { total as i64 } else { -EFAULT };
            }
            buffered += take;
            off += take;
            if buffered == IPC_CHUNK {
                let rc = write_chunk_retry(fd, buffered);
                if rc < 0 {
                    return if total > 0 { total as i64 } else { rc as i64 };
                }
                let written = (rc as usize).min(buffered);
                total += written;
                let short = written < buffered;
                buffered = 0;
                if short || total >= MAX_WRITE {
                    return total as i64;
                }
            }
        }
        if total + buffered >= MAX_WRITE {
            break;
        }
    }
    if buffered > 0 {
        let rc = write_chunk_retry(fd, buffered);
        if rc < 0 {
            return if total > 0 { total as i64 } else { rc as i64 };
        }
        total += (rc as usize).min(buffered);
    } else if total == 0 {
        let rc = write_chunk_retry(fd, 0);
        if rc < 0 {
            return rc as i64;
        }
    }
    total as i64
}

fn sys_readv(fd: u32, iov_ptr: usize, iovcnt: usize) -> i64 {
    if iovcnt > 1024 {
        return -EINVAL;
    }
    let mut total_req = 0usize;
    for i in 0..iovcnt {
        let Some(iov) = read_iovec(iov_ptr, i) else {
            return -EFAULT;
        };
        if iov.len == 0 {
            continue;
        }
        if !valid_range(iov.base, iov.len) {
            return -EFAULT;
        }
        let Some(next) = total_req.checked_add(iov.len).filter(|&n| n <= MAX_WRITE) else {
            return -EINVAL;
        };
        total_req = next;
    }
    if total_req == 0 {
        return unsafe { linux_os_syscall(SYS_LINUX_READ_CHUNK, fd, 0, 1, 0, 0) } as i64;
    }
    let want = total_req.min(IPC_CHUNK);
    let got = loop {
        let rc = unsafe { linux_os_syscall(SYS_LINUX_READ_CHUNK, fd, want as u32, 1, 0, 0) };
        if rc == ERESTARTSYS_INTERNAL {
            let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
            if y < 0 {
                return y as i64;
            }
            continue;
        }
        if rc < 0 {
            return rc as i64;
        }
        break (rc as usize).min(want);
    };
    if got == 0 {
        return 0;
    }
    let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, got) };
    let mut off = 0usize;
    for i in 0..iovcnt {
        let Some(iov) = read_iovec(iov_ptr, i) else {
            return if off > 0 { off as i64 } else { -EFAULT };
        };
        if iov.len == 0 {
            continue;
        }
        let take = iov.len.min(got - off);
        if !copy_to_user(iov.base, &src[off..off + take]) {
            return if off > 0 { off as i64 } else { -EFAULT };
        }
        off += take;
        if off == got {
            break;
        }
    }
    off as i64
}

// ---------------------------------------------------------------------------
// read(0 x86_64 / 3 i386) & write(1 x86_64 / 4 i386)
// ---------------------------------------------------------------------------

fn sys_read(fd: u32, buf: usize, len: usize) -> i64 {
    let total = len.min(MAX_WRITE);
    if total > 0 && !valid_range(buf, total) {
        return -EFAULT;
    }
    if total == 0 {
        let rc = unsafe { linux_os_syscall(SYS_LINUX_READ_CHUNK, fd, 0, 0, 0, 0) };
        return if rc < 0 { rc as i64 } else { 0 };
    }
    let mut done = 0usize;
    while done < total {
        let chunk = (total - done).min(IPC_CHUNK);
        let rc = loop {
            let r = unsafe { linux_os_syscall(SYS_LINUX_READ_CHUNK, fd, chunk as u32, 0, 0, 0) };
            if r == ERESTARTSYS_INTERNAL {
                if done > 0 {
                    return done as i64;
                }
                let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
                if y < 0 {
                    return y as i64;
                }
                continue;
            }
            break r;
        };
        if rc < 0 {
            return if done > 0 { done as i64 } else { rc as i64 };
        }
        let more = (rc & READ_MORE_FLAG) != 0;
        let got = ((rc & !READ_MORE_FLAG) as usize).min(chunk);
        if got > 0 {
            let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, got) };
            if !copy_to_user(buf + done, src) {
                return if done > 0 { done as i64 } else { -EFAULT };
            }
            done += got;
        }
        if !more || got < chunk {
            break;
        }
    }
    done as i64
}

fn sys_write(fd: u32, buf: usize, len: usize) -> i64 {
    let total = len.min(MAX_WRITE);
    if total > 0 && !valid_range(buf, total) {
        return -EFAULT;
    }
    if total == 0 {
        let rc = write_chunk_retry(fd, 0);
        return if rc < 0 { rc as i64 } else { 0 };
    }
    let mut done = 0usize;
    let mut reserved_off: Option<u32> = None;
    let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, IPC_CHUNK) };
    while done < total {
        let chunk = (total - done).min(IPC_CHUNK);
        if !copy_from_user(&mut ipc[..chunk], buf + done) {
            return if done > 0 { done as i64 } else { -EFAULT };
        }
        let rc = if let Some(base) = reserved_off {
            unsafe { linux_os_syscall(SYS_LINUX_PWRITE, fd, chunk as u32, base + done as u32, 0, 0) }
        } else if done == 0 && total > IPC_CHUNK {
            loop {
                let r = unsafe { linux_os_syscall(SYS_LINUX_WRITE_CHUNK, fd, chunk as u32, total as u32, 0, 0) };
                if r == ERESTARTSYS_INTERNAL {
                    let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
                    if y < 0 {
                        return y as i64;
                    }
                    continue;
                }
                break r;
            }
        } else {
            write_chunk_retry(fd, chunk)
        };
        if rc < 0 {
            return if done > 0 { done as i64 } else { rc as i64 };
        }
        let written = if (rc & WRITE_RESERVED_FLAG) != 0 {
            reserved_off = Some(ipc_read_u32(0));
            ((rc & !WRITE_RESERVED_FLAG) as usize).min(chunk)
        } else {
            (rc as usize).min(chunk)
        };
        done += written;
        if written < chunk {
            break;
        }
    }
    done as i64
}

// ---------------------------------------------------------------------------
// getitimer(36/105) & setitimer(38/104)
// ---------------------------------------------------------------------------

fn duration_ns(secs: i64, usecs: i64) -> Option<u64> {
    if secs < 0 || !(0..1_000_000).contains(&usecs) {
        return None;
    }
    (secs as u64)
        .checked_mul(1_000_000_000)?
        .checked_add((usecs as u64) * 1000)
}

fn read_itimerval(ptr: usize) -> Result<(u64, u64), i64> {
    let word = core::mem::size_of::<usize>();
    let mut raw = [0u8; core::mem::size_of::<usize>() * 4];
    if !copy_from_user(&mut raw, ptr) {
        return Err(-EFAULT);
    }
    let read_w = |idx: usize| -> i64 {
        let off = idx * word;
        isize::from_ne_bytes(raw[off..off + word].try_into().unwrap()) as i64
    };
    let interval = duration_ns(read_w(0), read_w(1)).ok_or(-EINVAL)?;
    let value = duration_ns(read_w(2), read_w(3)).ok_or(-EINVAL)?;
    Ok((interval, value))
}

fn write_itimerval(ptr: usize, interval_ns: u64, remaining_ns: u64) -> bool {
    let word = core::mem::size_of::<usize>();
    let mut raw = [0u8; core::mem::size_of::<usize>() * 4];
    for (pair_idx, nanos) in [(0usize, interval_ns), (2usize, remaining_ns)] {
        let micros = if nanos == 0 {
            0
        } else {
            divmod_u64_u32(nanos.saturating_add(999), 1000).0
        };
        let (secs, rem_us) = divmod_u64_u32(micros, 1_000_000);
        let s_bytes = (secs as isize).to_ne_bytes();
        let u_bytes = (rem_us as isize).to_ne_bytes();
        raw[pair_idx * word..(pair_idx + 1) * word].copy_from_slice(&s_bytes);
        raw[(pair_idx + 1) * word..(pair_idx + 2) * word].copy_from_slice(&u_bytes);
    }
    copy_to_user(ptr, &raw)
}

fn sys_itimer(which: u64, a1: usize, a2: usize, set: bool) -> i64 {
    if which > 2 {
        return -EINVAL;
    }
    if which != 0 {
        return -38; // ENOSYS for virtual/prof timers
    }
    let out_ptr = if set { a2 } else { a1 };
    let itv_size = core::mem::size_of::<usize>() * 4;
    if (!set || out_ptr != 0) && !valid_range(out_ptr, itv_size) {
        return -EFAULT;
    }
    let has_new = set && a1 != 0;
    if has_new {
        let (interval, value) = match read_itimerval(a1) {
            Ok(v) => v,
            Err(e) => return e,
        };
        ipc_write_u64(0, interval);
        ipc_write_u64(8, value);
    }
    let rc = unsafe {
        linux_os_syscall(SYS_LINUX_ITIMER, u32::from(set), u32::from(has_new), 0, 0, 0)
    };
    if rc < 0 {
        return rc as i64;
    }
    if out_ptr != 0 {
        let old_interval = ipc_read_u64(0);
        let old_remaining = ipc_read_u64(8);
        if !write_itimerval(out_ptr, old_interval, old_remaining) {
            return -EFAULT;
        }
    }
    0
}

// ---------------------------------------------------------------------------
// sendmsg(46/370), recvmsg(47/372), sendmmsg(307/345) — native usize MsgHdr
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct MsgHdr {
    name: usize,
    namelen: u32,
    iov: usize,
    iovlen: usize,
    control: usize,
    controllen: usize,
    flags: u32,
}

fn read_msghdr(ptr: usize) -> Option<MsgHdr> {
    let mut raw = [0u8; core::mem::size_of::<MsgHdr>()];
    if !copy_from_user(&mut raw, ptr) {
        return None;
    }
    Some(unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const MsgHdr) })
}

fn sendmsg_one(fd: u32, hdr_ptr: usize, flags: u32) -> i64 {
    let Some(hdr) = read_msghdr(hdr_ptr) else {
        return -EFAULT;
    };
    if hdr.controllen != 0 {
        return -EOPNOTSUPP;
    }
    if hdr.iovlen > 1024 {
        return -EINVAL;
    }
    if hdr.iovlen != 0 && hdr.iov == 0 {
        return -EFAULT;
    }
    let mut addr = [0u8; 128];
    let addr_len = if hdr.name != 0 {
        if hdr.namelen < 16 {
            return -EINVAL;
        }
        let n = (hdr.namelen as usize).min(128);
        if !copy_from_user(&mut addr[..n], hdr.name) {
            return -EFAULT;
        }
        n
    } else {
        0
    };

    let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, IPC_CHUNK) };
    let flush = |ipc: &mut [u8], addr: &[u8; 128], addr_len: usize, len: usize| -> i32 {
        loop {
            ipc[0..4].copy_from_slice(&(addr_len as u32).to_le_bytes());
            for j in 0..addr_len {
                unsafe { core::ptr::write_volatile(ipc.as_mut_ptr().add(4 + j), addr[j]); }
            }
            let r = unsafe { linux_os_syscall(SYS_LINUX_SENDMSG, fd, len as u32, flags, 0, 0) };
            if r == ERESTARTSYS_INTERNAL {
                let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
                if y < 0 {
                    return y;
                }
                continue;
            }
            return r;
        }
    };

    let mut total = 0usize;
    let mut buffered = 0usize;
    for i in 0..hdr.iovlen {
        let Some(iov) = read_iovec(hdr.iov, i) else {
            return if total > 0 { total as i64 } else { -EFAULT };
        };
        if iov.len == 0 {
            continue;
        }
        let mut off = 0usize;
        while off < iov.len {
            let space = SENDMSG_CHUNK - buffered;
            let take = (iov.len - off).min(space);
            if !copy_from_user(&mut ipc[SENDMSG_HDR + buffered..SENDMSG_HDR + buffered + take], iov.base + off) {
                return if total > 0 { total as i64 } else { -EFAULT };
            }
            buffered += take;
            off += take;
            if buffered == SENDMSG_CHUNK {
                let rc = flush(ipc, &addr, addr_len, buffered);
                if rc < 0 {
                    return if total > 0 { total as i64 } else { rc as i64 };
                }
                let is_stream = (rc & SEND_STREAM_FLAG) != 0;
                let sent = ((rc & !SEND_STREAM_FLAG) as usize).min(buffered);
                total += sent;
                let short = sent < buffered;
                buffered = 0;
                if !is_stream || short {
                    return total as i64;
                }
            }
        }
    }
    if buffered > 0 || total == 0 {
        let rc = flush(ipc, &addr, addr_len, buffered);
        if rc < 0 {
            return if total > 0 { total as i64 } else { rc as i64 };
        }
        total += ((rc & !SEND_STREAM_FLAG) as usize).min(buffered);
    }
    total as i64
}

fn sys_sendmmsg(fd: u32, msgvec: usize, vlen: usize, flags: u32) -> i64 {
    let hdr_size = core::mem::size_of::<MsgHdr>();
    let stride = hdr_size + core::mem::size_of::<usize>();
    let count = vlen.min(1024);
    for i in 0..count {
        let Some(at) = i.checked_mul(stride).and_then(|n| msgvec.checked_add(n)) else {
            return if i == 0 { -EFAULT } else { i as i64 };
        };
        let n = sendmsg_one(fd, at, flags);
        if n < 0 {
            return if i == 0 { n } else { i as i64 };
        }
        if !write_user_u32(at + hdr_size, n as u32) {
            return if i == 0 { -EFAULT } else { i as i64 };
        }
    }
    count as i64
}

fn sys_recvmsg(fd: u32, hdr_ptr: usize, flags: u32) -> i64 {
    if flags & !(2 | 0x20 | 0x40) != 0 {
        return -EOPNOTSUPP;
    }
    let Some(mut hdr) = read_msghdr(hdr_ptr) else {
        return -EFAULT;
    };
    if hdr.iovlen > 1024 {
        return -EINVAL;
    }
    if hdr.iovlen != 0 && hdr.iov == 0 {
        return -EFAULT;
    }
    let mut capacity = 0usize;
    for i in 0..hdr.iovlen {
        let Some(iov) = read_iovec(hdr.iov, i) else {
            return -EFAULT;
        };
        if iov.len != 0 && !valid_range(iov.base, iov.len) {
            return -EFAULT;
        }
        let Some(next) = capacity.checked_add(iov.len) else {
            return -EINVAL;
        };
        capacity = next;
    }
    let cap = capacity.min(RECVMSG_CHUNK);
    let rc = loop {
        let r = unsafe { linux_os_syscall(SYS_LINUX_RECVMSG, fd, cap as u32, flags, 0, 0) };
        if r == ERESTARTSYS_INTERNAL {
            let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
            if y < 0 {
                return y as i64;
            }
            continue;
        }
        break r;
    };
    if rc < 0 {
        return rc as i64;
    }
    let copied = (rc as usize).min(cap);
    let src_addr_len = ipc_read_u32(128) as usize;
    let orig_len = ipc_read_u32(132) as i64;
    let out_flags = ipc_read_u32(136);
    let payload = unsafe { core::slice::from_raw_parts((IPC_VA + RECVMSG_HDR) as *const u8, copied) };
    let mut off = 0usize;
    for i in 0..hdr.iovlen {
        let Some(iov) = read_iovec(hdr.iov, i) else {
            return -EFAULT;
        };
        let take = iov.len.min(copied - off);
        if take > 0 && !copy_to_user(iov.base, &payload[off..off + take]) {
            return -EFAULT;
        }
        off += take;
        if off == copied {
            break;
        }
    }
    if hdr.name != 0 {
        let copy_addr = (hdr.namelen as usize).min(src_addr_len).min(128);
        let addr_slice = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, copy_addr) };
        if copy_addr > 0 && !copy_to_user(hdr.name, addr_slice) {
            return -EFAULT;
        }
        hdr.namelen = src_addr_len as u32;
    } else {
        hdr.namelen = 0;
    }
    hdr.controllen = 0;
    hdr.flags = out_flags;
    let out_bytes = unsafe {
        core::slice::from_raw_parts(&hdr as *const MsgHdr as *const u8, core::mem::size_of::<MsgHdr>())
    };
    if !copy_to_user(hdr_ptr, out_bytes) {
        return -EFAULT;
    }
    orig_len
}

// ---------------------------------------------------------------------------
// Signals: rt_sigaction(13), rt_sigprocmask(14), rt_sigreturn(15), sigaltstack(131)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
fn sys_rt_sigaction(sig: u64, act: usize, oldact: usize, sigsetsize: u64) -> i64 {
    if sig == 0 || sig > 64 || sigsetsize != 8 || (act != 0 && matches!(sig, 9 | 19)) {
        return -EINVAL;
    }
    if act != 0 {
        let mut raw = [0u8; 32];
        if !copy_from_user(&mut raw, act) {
            return -EFAULT;
        }
        for i in 0..4 {
            let v = u64::from_le_bytes(raw[i * 8..(i + 1) * 8].try_into().unwrap());
            ipc_write_u64(i * 8, v);
        }
    }
    let rc = unsafe {
        linux_os_syscall(SYS_LINUX_SIGACTION, sig as u32, u32::from(act != 0), 0, 0, 0)
    };
    if rc < 0 {
        return rc as i64;
    }
    if oldact != 0 {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&ipc_read_u64(i * 8).to_le_bytes());
        }
        if !copy_to_user(oldact, &out) {
            return -EFAULT;
        }
    }
    0
}

#[cfg(target_arch = "x86_64")]
fn sys_rt_sigprocmask(how: u64, set: usize, oldset: usize, sigsetsize: u64) -> i64 {
    if sigsetsize != 8 || (set != 0 && how > 2) {
        return -EINVAL;
    }
    if set != 0 {
        let Some(mask) = read_user_u64(set) else {
            return -EFAULT;
        };
        ipc_write_u64(0, mask);
    }
    let rc = unsafe {
        linux_os_syscall(SYS_LINUX_SIGPROCMASK, how as u32, u32::from(set != 0), 0, 0, 0)
    };
    if rc < 0 {
        return rc as i64;
    }
    if oldset != 0 {
        let old = ipc_read_u64(0);
        if !write_user_u64(oldset, old) {
            return -EFAULT;
        }
    }
    0
}

#[cfg(target_arch = "x86_64")]
fn sys_sigaltstack(ss: usize, old_ss: usize, user_rsp: u64) -> i64 {
    let mut new_flags = 0u32;
    let mut new_stack = 0u64;
    let mut new_size = 0u64;
    if ss != 0 {
        let mut raw = [0u8; 24];
        if !copy_from_user(&mut raw, ss) {
            return -EFAULT;
        }
        new_stack = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        new_flags = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        new_size = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        if new_flags != 0 && new_flags != 2 {
            return -EINVAL;
        }
        if new_flags == 0 && new_size < 2048 {
            return -12; // ENOMEM
        }
        if new_flags == 0 && !valid_range(new_stack as usize, new_size as usize) {
            return -EFAULT;
        }
    }
    ipc_write_u64(0, new_stack);
    ipc_write_u64(8, new_size);
    ipc_write_u64(16, user_rsp);
    let rc = unsafe {
        linux_os_syscall(SYS_LINUX_SIGALTSTACK, u32::from(ss != 0), new_flags, 0, 0, 0)
    };
    if rc < 0 {
        return rc as i64;
    }
    if old_ss != 0 {
        let mut out = [0u8; 24];
        out[0..8].copy_from_slice(&ipc_read_u64(0).to_le_bytes());
        out[8..12].copy_from_slice(&ipc_read_u32(16).to_le_bytes());
        out[16..24].copy_from_slice(&ipc_read_u64(8).to_le_bytes());
        if !copy_to_user(old_ss, &out) {
            return -EFAULT;
        }
    }
    0
}

#[cfg(target_arch = "x86_64")]
fn sys_rt_sigreturn(user_rsp: u64) -> i64 {
    const FRAME_SIZE: usize = 952;
    const MC_FPSTATE: usize = 8 + 40 + 184;
    let Some(base) = user_rsp.checked_sub(8) else {
        unsafe { linux_os_syscall(SYS_LINUX_SIGFAULT, 0, 0, 0, 0, 0) };
        return -EFAULT;
    };
    let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, IPC_CHUNK) };
    if !copy_from_user(&mut ipc[0..FRAME_SIZE], base as usize) {
        unsafe { linux_os_syscall(SYS_LINUX_SIGFAULT, 0, 0, 0, 0, 0) };
        return -EFAULT;
    }
    let fp_ptr = ipc_read_u64(MC_FPSTATE);
    let mut has_fp = 0u32;
    if fp_ptr != 0 {
        if !copy_from_user(&mut ipc[1024..1024 + 512], fp_ptr as usize) {
            unsafe { linux_os_syscall(SYS_LINUX_SIGFAULT, 0, 0, 0, 0, 0) };
            return -EFAULT;
        }
        has_fp = 1;
    }
    ipc_write_u64(960, base);
    // On success, kernel restores regs directly to interrupted RIP and never returns here.
    (unsafe { linux_os_syscall(SYS_LINUX_SIGRETURN, has_fp, 0, 0, 0, 0) }) as i64
}

// ---------------------------------------------------------------------------
// Filesystem & FD syscalls (shared across 32-bit and 64-bit)
// ---------------------------------------------------------------------------

#[inline]
fn copy_path_to_ipc(ipc_off: usize, user_path: usize) -> Result<usize, i64> {
    let n = cstr_from_user((IPC_VA + ipc_off) as *mut u8, user_path, PATH_KEY_MAX);
    if n < 0 {
        return Err(-EFAULT);
    }
    let n = n as usize;
    if n == PATH_KEY_MAX {
        return Err(-ENAMETOOLONG);
    }
    Ok(n)
}

fn sys_pipe(pipefd: usize, flags: u32) -> i64 {
    if !valid_range(pipefd, 8) {
        return -EFAULT;
    }
    let rc = unsafe { linux_os_syscall(SYS_LINUX_PIPE, flags, 0, 0, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&ipc_read_u32(0).to_le_bytes());
    out[4..8].copy_from_slice(&ipc_read_u32(4).to_le_bytes());
    if !copy_to_user(pipefd, &out) {
        return -EFAULT;
    }
    0
}

fn sys_getcwd(buf: usize, size: usize) -> i64 {
    let rc = unsafe { linux_os_syscall(SYS_LINUX_GETCWD, 0, 0, 0, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    let len = rc as usize;
    if size < len {
        return -ERANGE;
    }
    let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, len) };
    if !copy_to_user(buf, src) {
        return -EFAULT;
    }
    len as i64
}

fn sys_lseek(fd: u32, offset: i64, whence: u32) -> i64 {
    ipc_write_u64(0, offset as u64);
    let rc = unsafe { linux_os_syscall(SYS_LINUX_LSEEK, fd, whence, 0, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    let pos = ipc_read_u64(0) as i64;
    #[cfg(target_arch = "x86")]
    if pos > i32::MAX as i64 {
        return -EOVERFLOW;
    }
    pos
}

#[cfg(target_arch = "x86")]
fn sys_llseek(fd: u32, off_hi: u32, off_lo: u32, result_ptr: usize, whence: u32) -> i64 {
    let offset = ((off_hi as i64) << 32) | (off_lo as i64);
    ipc_write_u64(0, offset as u64);
    let rc = unsafe { linux_os_syscall(SYS_LINUX_LSEEK, fd, whence, 0, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    let pos = ipc_read_u64(0);
    if result_ptr == 0 || !write_user_u64(result_ptr, pos) {
        return -EFAULT;
    }
    0
}

fn sys_openat(dirfd: u32, path_ptr: usize, flags: u32, mode: u32) -> i64 {
    let len = match copy_path_to_ipc(4, path_ptr) {
        Ok(0) => return -ENOENT,
        Ok(n) => n,
        Err(e) => return e,
    };
    ipc_write_u32(0, mode);
    (unsafe { linux_os_syscall(SYS_LINUX_OPENAT, dirfd, len as u32, flags, 0, 0) }) as i64
}

fn sys_chdir(path_ptr: usize) -> i64 {
    let len = match copy_path_to_ipc(0, path_ptr) {
        Ok(n) => n,
        Err(e) => return e,
    };
    (unsafe { linux_os_syscall(SYS_LINUX_CHDIR, 0, len as u32, 0, 0, 0) }) as i64
}

fn sys_fchdir(fd: u32) -> i64 {
    (unsafe { linux_os_syscall(SYS_LINUX_CHDIR, 1, fd, 0, 0, 0) }) as i64
}

fn sys_faccessat(dirfd: u32, path_ptr: usize, mode: u32) -> i64 {
    let len = match copy_path_to_ipc(0, path_ptr) {
        Ok(n) => n,
        Err(e) => return e,
    };
    (unsafe { linux_os_syscall(SYS_LINUX_FACCESSAT, dirfd, len as u32, mode, 0, 0) }) as i64
}

/// op: 0=mkdirat, 1=unlinkat, 2=fchmodat, 3=rmdir
fn sys_path_op(op: u32, dirfd: u32, path_ptr: usize, arg: u32, extra_flags: u32) -> i64 {
    let len = match copy_path_to_ipc(8, path_ptr) {
        Ok(n) => n,
        Err(e) => return e,
    };
    ipc_write_u32(0, len as u32);
    ipc_write_u32(4, extra_flags);
    (unsafe { linux_os_syscall(SYS_LINUX_PATH_OP, op, dirfd, arg, 0, 0) }) as i64
}

/// op: 0=renameat, 1=linkat, 2=symlinkat
fn sys_dual_path_op(
    op: u32,
    dirfd1: u32,
    path1_ptr: usize,
    dirfd2: u32,
    path2_ptr: usize,
    flags: u32,
) -> i64 {
    let len1 = match copy_path_to_ipc(12, path1_ptr) {
        Ok(0) => return -ENOENT,
        Ok(n) => n,
        Err(e) => return e,
    };
    let len2 = match copy_path_to_ipc(12 + len1, path2_ptr) {
        Ok(0) => return -ENOENT,
        Ok(n) => n,
        Err(e) => return e,
    };
    ipc_write_u32(0, len1 as u32);
    ipc_write_u32(4, len2 as u32);
    ipc_write_u32(8, flags);
    (unsafe { linux_os_syscall(SYS_LINUX_DUAL_PATH_OP, op, dirfd1, dirfd2, 0, 0) }) as i64
}

fn sys_readlinkat(dirfd: u32, path_ptr: usize, buf: usize, bufsz: usize) -> i64 {
    if bufsz == 0 {
        return -EINVAL;
    }
    let len = match copy_path_to_ipc(0, path_ptr) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let cap = bufsz.min(IPC_CHUNK);
    let rc = unsafe { linux_os_syscall(SYS_LINUX_READLINKAT, dirfd, len as u32, cap as u32, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    let n = (rc as usize).min(cap);
    let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, n) };
    if !copy_to_user(buf, src) {
        return -EFAULT;
    }
    n as i64
}

/// op: 0=close, 1=dup, 2=dup2, 3=dup3, 4=fsync, 5=ftruncate, 6=fchmod, 7=umask, 8=close_range
#[inline]
fn sys_fd_simple(op: u32, a0: u32, a1: u32, a2: u32) -> i64 {
    ipc_write_u32(0, a2);
    (unsafe { linux_os_syscall(SYS_LINUX_FD_SIMPLE, op, a0, a1, 0, 0) }) as i64
}

// ---------------------------------------------------------------------------
// stat / fstat / fstatat / statx, getdents64, utimensat, xattr
// ---------------------------------------------------------------------------

const VFS_DEV_MAJOR: u32 = 0;
const VFS_DEV_MINOR: u32 = 1;
const VFS_DEV: u64 = (VFS_DEV_MINOR as u64 & 0xff)
    | ((VFS_DEV_MAJOR as u64) << 8)
    | ((VFS_DEV_MINOR as u64 & !0xff) << 12);

#[inline]
fn zero_ipc(len: usize) {
    let p = IPC_VA as *mut u8;
    let mut i = 0;
    while i < len {
        unsafe { core::ptr::write_volatile(p.add(i), 0) };
        i += 1;
    }
}

#[inline]
fn ipc_write_u16(off: usize, val: u16) {
    unsafe { core::ptr::write_unaligned((IPC_VA + off) as *mut u16, val) }
}

/// Format raw stat fields from IPC[0..36] into user buffer `buf`.
/// `fmt`: 0 = x86-64 struct stat (144B), 1 = i386 struct stat64 (96B),
///        2 = i386 old struct stat (64B), 3 = struct statx (256B).
fn write_stat_from_ipc(buf: usize, fmt: u32) -> i64 {
    let mode = ipc_read_u32(0);
    let size = ipc_read_u32(4);
    let ino = ipc_read_u64(8);
    let has_mtime = ipc_read_u32(16) != 0;
    let mtime = if has_mtime { ipc_read_u32(20) } else { 0 };
    let uid = ipc_read_u32(24);
    let gid = ipc_read_u32(28);
    let nlink = ipc_read_u32(32);
    let blocks = (size as u64).div_ceil(512);

    let len = match fmt {
        0 => {
            zero_ipc(144);
            ipc_write_u64(0, VFS_DEV);
            ipc_write_u64(8, ino);
            ipc_write_u64(16, nlink as u64);
            ipc_write_u32(24, mode);
            ipc_write_u32(28, uid);
            ipc_write_u32(32, gid);
            ipc_write_u64(48, size as u64);
            ipc_write_u64(56, 4096);
            ipc_write_u64(64, blocks);
            ipc_write_u64(88, mtime as u64);
            144
        }
        1 => {
            zero_ipc(96);
            ipc_write_u64(0, VFS_DEV);
            ipc_write_u32(12, ino as u32);
            ipc_write_u32(16, mode);
            ipc_write_u32(20, nlink);
            ipc_write_u32(24, uid);
            ipc_write_u32(28, gid);
            ipc_write_u64(44, size as u64);
            ipc_write_u32(56, 4096);
            ipc_write_u64(64, blocks);
            ipc_write_u32(72, mtime);
            ipc_write_u64(88, ino);
            96
        }
        2 => {
            zero_ipc(64);
            ipc_write_u16(8, mode as u16);
            ipc_write_u16(10, nlink as u16);
            ipc_write_u16(12, uid.min(65534) as u16);
            ipc_write_u16(14, gid.min(65534) as u16);
            ipc_write_u32(20, size);
            ipc_write_u32(24, 4096);
            ipc_write_u32(28, blocks as u32);
            ipc_write_u32(40, mtime);
            64
        }
        _ => {
            zero_ipc(256);
            ipc_write_u32(0, 0x71F | if has_mtime { 0x40 } else { 0 });
            ipc_write_u32(4, 4096);
            ipc_write_u32(16, nlink);
            ipc_write_u32(20, uid);
            ipc_write_u32(24, gid);
            ipc_write_u16(28, mode as u16);
            ipc_write_u64(32, ino);
            ipc_write_u64(40, size as u64);
            ipc_write_u64(48, blocks);
            ipc_write_u64(112, mtime as u64);
            ipc_write_u32(136, VFS_DEV_MAJOR);
            ipc_write_u32(140, VFS_DEV_MINOR);
            256
        }
    };
    let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, len) };
    if copy_to_user(buf, src) { 0 } else { -EFAULT }
}

fn sys_fstat(fd: u32, buf: usize, fmt: u32) -> i64 {
    let rc = unsafe { linux_os_syscall(SYS_LINUX_STAT, 1, fd, 0, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    write_stat_from_ipc(buf, fmt)
}

fn sys_fstatat(dirfd: u32, path_ptr: usize, buf: usize, flags: u32, fmt: u32) -> i64 {
    let len = match copy_path_to_ipc(4, path_ptr) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if len == 0 && (fmt == 3 || (flags & 0x1000 != 0 && (dirfd as i32) >= 0)) {
        return sys_fstat(dirfd, buf, fmt);
    }
    ipc_write_u32(0, flags);
    let rc = unsafe { linux_os_syscall(SYS_LINUX_STAT, 0, dirfd, len as u32, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    write_stat_from_ipc(buf, fmt)
}

fn sys_getdents64(fd: u32, dirp: usize, count: usize) -> i64 {
    let cap = count.min(IPC_CHUNK);
    let rc = unsafe { linux_os_syscall(SYS_LINUX_GETDENTS64, fd, cap as u32, 0, 0, 0) };
    if rc <= 0 {
        return rc as i64;
    }
    let n = (rc as usize).min(cap);
    let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, n) };
    if !copy_to_user(dirp, src) {
        return -EFAULT;
    }
    n as i64
}

fn sys_utimensat(dirfd: u32, path_ptr: usize, times_ptr: usize, flags: u32, wide: bool) -> i64 {
    if flags & !(0x100 | 0x1000) != 0 {
        return -EINVAL;
    }
    let mut kinds = [1u32; 2];
    let mut secs = [0u32; 2];
    if times_ptr != 0 {
        let stride = if wide { 16 } else { 8 };
        let mut raw = [0u8; 32];
        if !copy_from_user(&mut raw[..2 * stride], times_ptr) {
            return -EFAULT;
        }
        let mut i = 0;
        while i < 2 {
            let base = i * stride;
            let (sec, nsec) = if wide {
                (
                    i64::from_le_bytes(raw[base..base + 8].try_into().unwrap()),
                    i64::from_le_bytes(raw[base + 8..base + 16].try_into().unwrap()),
                )
            } else {
                (
                    i32::from_le_bytes(raw[base..base + 4].try_into().unwrap()) as i64,
                    i32::from_le_bytes(raw[base + 4..base + 8].try_into().unwrap()) as i64,
                )
            };
            match nsec {
                1_073_741_823 => kinds[i] = 1, // UTIME_NOW
                1_073_741_822 => kinds[i] = 0, // UTIME_OMIT
                0..=999_999_999 => {
                    if sec < 0 || sec > u32::MAX as i64 {
                        return -EOVERFLOW;
                    }
                    kinds[i] = 2;
                    secs[i] = sec as u32;
                }
                _ => return -EINVAL,
            }
            i += 1;
        }
    }
    if kinds[0] == 0 && kinds[1] == 0 {
        return 0;
    }
    let path_len = if path_ptr == 0 {
        u32::MAX
    } else {
        match copy_path_to_ipc(16, path_ptr) {
            Ok(n) => n as u32,
            Err(e) => return e,
        }
    };
    ipc_write_u32(0, kinds[0]);
    ipc_write_u32(4, secs[0]);
    ipc_write_u32(8, kinds[1]);
    ipc_write_u32(12, secs[1]);
    (unsafe { linux_os_syscall(SYS_LINUX_UTIMENSAT, dirfd, path_len, flags, 0, 0) }) as i64
}

fn sys_xattr(arg0: usize, operation: u32) -> i64 {
    if operation % 3 == 2 {
        return (unsafe { linux_os_syscall(SYS_LINUX_XATTR, 2, arg0 as u32, 0, 0, 0) }) as i64;
    }
    let len = match copy_path_to_ipc(0, arg0) {
        Ok(0) => return -ENOENT,
        Ok(n) => n,
        Err(e) => return e,
    };
    let mode = if operation % 3 == 0 { 0 } else { 1 };
    (unsafe { linux_os_syscall(SYS_LINUX_XATTR, mode, len as u32, 0, 0, 0) }) as i64
}

// ---------------------------------------------------------------------------
// ioctl, madvise, getcpu, epoll_create1/ctl, eventfd2, timerfd
// ---------------------------------------------------------------------------

fn sys_ioctl(fd: u32, cmd: u32, arg: usize) -> i64 {
    const TCGETS: u32 = 0x5401;
    const TCSETS: u32 = 0x5402;
    const TIOCGPGRP: u32 = 0x540F;
    const TIOCGWINSZ: u32 = 0x5413;
    const FIONREAD: u32 = 0x541b;
    const FIONBIO: u32 = 0x5421;

    if cmd == FIONREAD {
        if arg == 0 || !valid_range(arg, 4) {
            return -EFAULT;
        }
        let rc = unsafe { linux_os_syscall(SYS_LINUX_IOCTL, fd, cmd, 1, 0, 0) };
        if rc < 0 {
            return rc as i64;
        }
        let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, 4) };
        return if copy_to_user(arg, src) { 0 } else { -EFAULT };
    }
    if cmd == FIONBIO {
        if arg == 0 || !valid_range(arg, 4) {
            return -EFAULT;
        }
        let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, 4) };
        if !copy_from_user(ipc, arg) {
            return -EFAULT;
        }
        return (unsafe { linux_os_syscall(SYS_LINUX_IOCTL, fd, cmd, 1, 0, 0) }) as i64;
    }
    if matches!(cmd, TCSETS | 0x5403 | 0x5404) && arg != 0 {
        let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, 36) };
        if !copy_from_user(ipc, arg) {
            return -EFAULT;
        }
    }
    let rc = unsafe { linux_os_syscall(SYS_LINUX_IOCTL, fd, cmd, u32::from(arg != 0), 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    match cmd {
        TCGETS => {
            let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, 36) };
            if !copy_to_user(arg, src) {
                return -EFAULT;
            }
        }
        TIOCGWINSZ if arg != 0 => {
            let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, 8) };
            if !copy_to_user(arg, src) {
                return -EFAULT;
            }
        }
        TIOCGPGRP if arg != 0 => {
            let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, 4) };
            if !copy_to_user(arg, src) {
                return -EFAULT;
            }
        }
        _ => {}
    }
    0
}

fn sys_madvise(addr: u64, len: u64, advice: u32) -> i64 {
    ipc_write_u64(0, addr);
    ipc_write_u64(8, len);
    (unsafe { linux_os_syscall(SYS_LINUX_MADVISE, advice, 0, 0, 0, 0) }) as i64
}

fn sys_getcpu(cpu_ptr: usize, node_ptr: usize) -> i64 {
    if (cpu_ptr != 0 && !valid_range(cpu_ptr, 4)) || (node_ptr != 0 && !valid_range(node_ptr, 4)) {
        return -EFAULT;
    }
    let cpu = unsafe { linux_os_syscall(SYS_LINUX_GETCPU, 0, 0, 0, 0, 0) } as u32;
    if cpu_ptr != 0 && !copy_to_user(cpu_ptr, &cpu.to_le_bytes()) {
        return -EFAULT;
    }
    if node_ptr != 0 && !copy_to_user(node_ptr, &0u32.to_le_bytes()) {
        return -EFAULT;
    }
    0
}

#[cfg(target_arch = "x86_64")]
fn sys_epoll_ctl(epfd: u32, op: u32, watched: u32, event_ptr: usize) -> i64 {
    ipc_write_u32(0, watched);
    if op != 2 {
        let mut raw = [0u8; 12];
        if !copy_from_user(&mut raw, event_ptr) {
            return -EFAULT;
        }
        ipc_write_u32(4, u32::from_le_bytes(raw[0..4].try_into().unwrap()));
        ipc_write_u64(8, u64::from_le_bytes(raw[4..12].try_into().unwrap()));
    } else {
        ipc_write_u32(4, 0);
        ipc_write_u64(8, 0);
    }
    (unsafe { linux_os_syscall(SYS_LINUX_ASYNC_CREATE_CTL, 3, epfd, op, 0, 0) }) as i64
}

#[cfg(target_arch = "x86_64")]
fn sys_timerfd_time(is_set: bool, fd: u32, flags: u32, new_ptr: usize, old_ptr: usize) -> i64 {
    const SECOND: u64 = 1_000_000_000;
    if is_set {
        let mut raw = [0u8; 32];
        if !copy_from_user(&mut raw, new_ptr) {
            return -EFAULT;
        }
        let parse_half = |at: usize| -> Result<u64, i64> {
            let sec = i64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
            let nsec = i64::from_le_bytes(raw[at + 8..at + 16].try_into().unwrap());
            if sec < 0 || !(0..SECOND as i64).contains(&nsec) {
                return Err(-EINVAL);
            }
            Ok((sec as u64).saturating_mul(SECOND).saturating_add(nsec as u64))
        };
        let interval = match parse_half(0) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let value = match parse_half(16) {
            Ok(v) => v,
            Err(e) => return e,
        };
        ipc_write_u64(0, interval);
        ipc_write_u64(8, value);
    }
    let rc = unsafe {
        linux_os_syscall(SYS_LINUX_TIMERFD_TIME, u32::from(is_set), fd, flags, 0, 0)
    };
    if rc < 0 {
        return rc as i64;
    }
    if old_ptr != 0 {
        let interval = ipc_read_u64(0);
        let value = ipc_read_u64(8);
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&(interval / SECOND).to_le_bytes());
        out[8..16].copy_from_slice(&(interval % SECOND).to_le_bytes());
        out[16..24].copy_from_slice(&(value / SECOND).to_le_bytes());
        out[24..32].copy_from_slice(&(value % SECOND).to_le_bytes());
        if !copy_to_user(old_ptr, &out) {
            return -EFAULT;
        }
    }
    0
}

// ---------------------------------------------------------------------------
// Sockets, prctl, TLS (shared across 32-bit and 64-bit)
// ---------------------------------------------------------------------------

fn write_sockaddr_from_ipc(addr_ptr: usize, addrlen_ptr: usize) {
    if addr_ptr == 0 || addrlen_ptr == 0 {
        return;
    }
    let actual = ipc_read_u32(0) as usize;
    let mut cap_bytes = [0u8; 4];
    if !copy_from_user(&mut cap_bytes, addrlen_ptr) {
        return;
    }
    let cap = u32::from_le_bytes(cap_bytes) as usize;
    let n = cap.min(actual).min(128);
    if n > 0 {
        let src = unsafe { core::slice::from_raw_parts((IPC_VA + 4) as *const u8, n) };
        let _ = copy_to_user(addr_ptr, src);
    }
    let _ = copy_to_user(addrlen_ptr, &(actual as u32).to_le_bytes());
}

fn sys_socket(domain: u32, ty: u32, proto: u32) -> i64 {
    ipc_write_u32(0, proto);
    (unsafe { linux_os_syscall(SYS_LINUX_SOCKET_OP, 0, domain, ty, 0, 0) }) as i64
}

fn sys_socketpair(domain: u32, ty: u32, proto: u32, out_ptr: usize) -> i64 {
    if !valid_range(out_ptr, 8) {
        return -EFAULT;
    }
    ipc_write_u32(0, proto);
    let rc = unsafe { linux_os_syscall(SYS_LINUX_SOCKET_OP, 1, domain, ty, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&ipc_read_u32(0).to_le_bytes());
    out[4..8].copy_from_slice(&ipc_read_u32(4).to_le_bytes());
    if !copy_to_user(out_ptr, &out) {
        return -EFAULT;
    }
    0
}

fn sys_bind(fd: u32, addr_ptr: usize, addr_len: usize) -> i64 {
    let n = addr_len.min(128);
    if addr_ptr != 0 && n > 0 {
        let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, n) };
        if !copy_from_user(ipc, addr_ptr) {
            return -EFAULT;
        }
    }
    (unsafe { linux_os_syscall(SYS_LINUX_SOCKET_OP, 2, fd, n as u32, 0, 0) }) as i64
}

fn sys_connect(fd: u32, addr_ptr: usize, addr_len: usize) -> i64 {
    let n = addr_len.min(128);
    let mut addr = [0u8; 128];
    if addr_ptr != 0 && n > 0 && !copy_from_user(&mut addr[..n], addr_ptr) {
        return -EFAULT;
    }
    let mut deadline_ms: Option<u64> = None;
    loop {
        if n > 0 {
            let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, n) };
            let mut i = 0;
            while i < n {
                ipc[i] = addr[i];
                i += 1;
            }
        }
        let rc = unsafe { linux_os_syscall(SYS_LINUX_SOCKET_OP, 3, fd, n as u32, 0, 0) };
        if rc == ERESTARTSYS_INTERNAL {
            let _ = unsafe { linux_os_syscall(SYS_LINUX_TIME, 0, 0, 0, 0, 0) };
            let now_ms = ipc_read_u64(0);
            let end = match deadline_ms {
                Some(d) => d,
                None => {
                    let d = now_ms.saturating_add(30_000);
                    deadline_ms = Some(d);
                    d
                }
            };
            if now_ms >= end {
                return -110; // ETIMEDOUT
            }
            let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
            if y < 0 {
                return y as i64;
            }
            continue;
        }
        return rc as i64;
    }
}

fn sys_listen(fd: u32, backlog: u32) -> i64 {
    (unsafe { linux_os_syscall(SYS_LINUX_SOCKET_OP, 4, fd, backlog, 0, 0) }) as i64
}

fn sys_accept(fd: u32, addr_ptr: usize, addrlen_ptr: usize, flags: u32) -> i64 {
    loop {
        let rc = unsafe { linux_os_syscall(SYS_LINUX_SOCKET_OP, 5, fd, flags, 0, 0) };
        if rc == ERESTARTSYS_INTERNAL {
            let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
            if y < 0 {
                return y as i64;
            }
            continue;
        }
        if rc < 0 {
            return rc as i64;
        }
        write_sockaddr_from_ipc(addr_ptr, addrlen_ptr);
        return rc as i64;
    }
}

fn sys_getsockname(fd: u32, addr_ptr: usize, addrlen_ptr: usize, peer: bool) -> i64 {
    let rc = unsafe { linux_os_syscall(SYS_LINUX_SOCKET_OP, 6, fd, u32::from(peer), 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    write_sockaddr_from_ipc(addr_ptr, addrlen_ptr);
    0
}

fn sys_shutdown(fd: u32, how: u32) -> i64 {
    (unsafe { linux_os_syscall(SYS_LINUX_SOCKET_OP, 7, fd, how, 0, 0) }) as i64
}

fn sys_setsockopt(fd: u32, level: u32, optname: u32, opt_ptr: usize, opt_len: usize) -> i64 {
    let n = opt_len.min(128);
    ipc_write_u32(0, optname);
    ipc_write_u32(4, n as u32);
    if opt_ptr != 0 && n > 0 {
        let ipc = unsafe { core::slice::from_raw_parts_mut((IPC_VA + 8) as *mut u8, n) };
        if !copy_from_user(ipc, opt_ptr) {
            return -EFAULT;
        }
    }
    (unsafe { linux_os_syscall(SYS_LINUX_SOCKET_OP, 8, fd, level, 0, 0) }) as i64
}

fn sys_getsockopt(fd: u32, level: u32, name: u32, value_ptr: usize, length_ptr: usize) -> i64 {
    if value_ptr == 0 || length_ptr == 0 {
        return -EFAULT;
    }
    let mut cap_bytes = [0u8; 4];
    if !copy_from_user(&mut cap_bytes, length_ptr) {
        return -EFAULT;
    }
    let cap = u32::from_le_bytes(cap_bytes);
    ipc_write_u32(0, name);
    ipc_write_u32(4, cap);
    let rc = unsafe { linux_os_syscall(SYS_LINUX_SOCKET_OP, 9, fd, level, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    let count = (rc as usize).min(128);
    if count > 0 {
        let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, count) };
        if !copy_to_user(value_ptr, src) {
            return -EFAULT;
        }
    }
    if !copy_to_user(length_ptr, &(count as u32).to_le_bytes()) {
        return -EFAULT;
    }
    0
}

fn sys_sendto(fd: u32, buf_ptr: usize, len: usize, flags: u32, addr_ptr: usize, addr_len: usize) -> i64 {
    const MAX_CHUNK: usize = IPC_CHUNK - 132;
    let take = len.min(MAX_CHUNK);
    let an = addr_len.min(128);
    let mut addr = [0u8; 128];
    if addr_ptr != 0 && an > 0 && !copy_from_user(&mut addr[..an], addr_ptr) {
        return -EFAULT;
    }
    loop {
        ipc_write_u32(0, an as u32);
        if an > 0 {
            let dst = unsafe { core::slice::from_raw_parts_mut((IPC_VA + 4) as *mut u8, an) };
            let mut i = 0;
            while i < an {
                dst[i] = addr[i];
                i += 1;
            }
        }
        if take > 0 {
            let dst = unsafe { core::slice::from_raw_parts_mut((IPC_VA + 132) as *mut u8, take) };
            if !copy_from_user(dst, buf_ptr) {
                return -EFAULT;
            }
        }
        let rc = unsafe { linux_os_syscall(SYS_LINUX_SENDTO, fd, take as u32, flags, 0, 0) };
        if rc == ERESTARTSYS_INTERNAL {
            let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
            if y < 0 {
                return y as i64;
            }
            continue;
        }
        return rc as i64;
    }
}

fn sys_recvfrom(
    fd: u32,
    buf_ptr: usize,
    len: usize,
    flags: u32,
    addr_ptr: usize,
    addrlen_ptr: usize,
) -> i64 {
    const MAX_CHUNK: usize = IPC_CHUNK - 132;
    let cap = len.min(MAX_CHUNK);
    loop {
        let rc = unsafe { linux_os_syscall(SYS_LINUX_RECVFROM, fd, cap as u32, flags, 0, 0) };
        if rc == ERESTARTSYS_INTERNAL {
            let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) };
            if y < 0 {
                return y as i64;
            }
            continue;
        }
        if rc < 0 {
            return rc as i64;
        }
        let n = (rc as usize).min(cap);
        if n > 0 {
            let src = unsafe { core::slice::from_raw_parts((IPC_VA + 132) as *const u8, n) };
            if !copy_to_user(buf_ptr, src) {
                return -EFAULT;
            }
        }
        write_sockaddr_from_ipc(addr_ptr, addrlen_ptr);
        return n as i64;
    }
}

fn sys_prctl(option: u32, arg1: u64) -> i64 {
    match option {
        1 => {
            ipc_write_u64(0, arg1);
            (unsafe { linux_os_syscall(SYS_LINUX_PRCTL, 1, 0, 0, 0, 0) }) as i64
        }
        2 => {
            let rc = unsafe { linux_os_syscall(SYS_LINUX_PRCTL, 2, 0, 0, 0, 0) };
            if rc < 0 {
                return rc as i64;
            }
            let sig = ipc_read_u32(0);
            if !copy_to_user(arg1 as usize, &sig.to_le_bytes()) {
                return -EFAULT;
            }
            0
        }
        15 => {
            if arg1 == 0 {
                return -EFAULT;
            }
            zero_ipc(16);
            let n = cstr_from_user(IPC_VA as *mut u8, arg1 as usize, 15);
            if n < 0 {
                return -EFAULT;
            }
            (unsafe { linux_os_syscall(SYS_LINUX_PRCTL, 15, 0, 0, 0, 0) }) as i64
        }
        16 => {
            if arg1 == 0 {
                return -EFAULT;
            }
            let rc = unsafe { linux_os_syscall(SYS_LINUX_PRCTL, 16, 0, 0, 0, 0) };
            if rc < 0 {
                return rc as i64;
            }
            let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, 16) };
            if !copy_to_user(arg1 as usize, src) {
                return -EFAULT;
            }
            0
        }
        _ => -EINVAL,
    }
}

#[cfg(target_arch = "x86")]
fn sys_set_thread_area(u_info: usize) -> i64 {
    if u_info == 0 {
        return -EFAULT;
    }
    let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, 16) };
    if !copy_from_user(ipc, u_info) {
        return -EFAULT;
    }
    let idx = unsafe { linux_os_syscall(SYS_LINUX_TLS, 0, 0, 0, 0, 0) };
    if idx < 0 {
        return idx as i64;
    }
    if !copy_to_user(u_info, &idx.to_le_bytes()) {
        return -EFAULT;
    }
    0
}

#[cfg(target_arch = "x86_64")]
fn sys_arch_prctl(code: u32, addr: u64) -> i64 {
    ipc_write_u64(0, addr);
    let rc = unsafe { linux_os_syscall(SYS_LINUX_TLS, 1, code, 0, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    if matches!(code, 0x1003 | 0x1004) && addr != 0 {
        let val = ipc_read_u64(0);
        if !copy_to_user(addr as usize, &val.to_le_bytes()) {
            return -EFAULT;
        }
    }
    0
}

// ---------------------------------------------------------------------------
// poll, pselect6, epoll_wait/pwait, nanosleep/clock_nanosleep, sched_getaffinity
// ---------------------------------------------------------------------------

#[inline]
fn kernel_now_ns() -> u64 {
    let _ = unsafe { linux_os_syscall(SYS_LINUX_TIME, 0, 0, 0, 0, 0) };
    ipc_read_u64(16)
}

#[cfg(target_arch = "x86_64")]
fn sys_sched_getaffinity(size: usize, mask_ptr: usize) -> i64 {
    if size < 8 {
        return -EINVAL;
    }
    let rc = unsafe { linux_os_syscall(SYS_LINUX_SCHED_GETAFFINITY, 0, 0, 0, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, 8) };
    if !copy_to_user(mask_ptr, src) {
        return -EFAULT;
    }
    8
}

fn sys_poll(fds_ptr: usize, nfds: usize, timeout_ms: i32) -> i64 {
    if nfds > 4096 {
        return -EINVAL;
    }
    let start_gen = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 2, 0, 0, 0, 0) } as u32;
    let deadline = if timeout_ms > 0 {
        Some(kernel_now_ns().saturating_add((timeout_ms as u64).saturating_mul(1_000_000)))
    } else {
        None
    };
    loop {
        let mut total_ready = 0i32;
        let mut done = 0usize;
        while done < nfds {
            let batch = (nfds - done).min(512);
            let bytes = batch * 8;
            let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, bytes) };
            if !copy_from_user(ipc, fds_ptr + done * 8) {
                return -EFAULT;
            }
            let r = unsafe { linux_os_syscall(SYS_LINUX_POLL_ONCE, batch as u32, 0, 0, 0, 0) };
            if r < 0 {
                return r as i64;
            }
            let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, bytes) };
            if !copy_to_user(fds_ptr + done * 8, src) {
                return -EFAULT;
            }
            total_ready += r;
            done += batch;
        }
        if total_ready > 0 || timeout_ms == 0 {
            return total_ready as i64;
        }
        if let Some(end) = deadline
            && kernel_now_ns() >= end
        {
            return 0;
        }
        let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 1, start_gen, 0, 0, 0) };
        if y < 0 {
            return y as i64;
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn sys_epoll_wait(epfd: u32, events_ptr: usize, maxevents: usize, timeout_ms: i32) -> i64 {
    if maxevents == 0 || maxevents > i32::MAX as usize {
        return -EINVAL;
    }
    let cap = maxevents.min(IPC_CHUNK / 12);
    let start_gen = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 2, 0, 0, 0, 0) } as u32;
    let deadline = if timeout_ms > 0 {
        Some(kernel_now_ns().saturating_add((timeout_ms as u64).saturating_mul(1_000_000)))
    } else {
        None
    };
    loop {
        let n = unsafe { linux_os_syscall(SYS_LINUX_EPOLL_ONCE, epfd, cap as u32, 0, 0, 0) };
        if n < 0 {
            return n as i64;
        }
        if n > 0 {
            let bytes = (n as usize) * 12;
            let src = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, bytes) };
            if !copy_to_user(events_ptr, src) {
                return -EFAULT;
            }
            return n as i64;
        }
        if timeout_ms == 0 {
            return 0;
        }
        if let Some(end) = deadline
            && kernel_now_ns() >= end
        {
            return 0;
        }
        let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 1, start_gen, 0, 0, 0) };
        if y < 0 {
            return y as i64;
        }
    }
}

fn parse_timespec_ns(ptr: usize, wide: bool) -> Result<u64, i64> {
    let mut raw = [0u8; 16];
    let len = if wide { 16 } else { 8 };
    if !copy_from_user(&mut raw[..len], ptr) {
        return Err(-EFAULT);
    }
    let (sec, nsec) = if wide {
        (
            i64::from_le_bytes(raw[0..8].try_into().unwrap()),
            i64::from_le_bytes(raw[8..16].try_into().unwrap()),
        )
    } else {
        (
            i32::from_le_bytes(raw[0..4].try_into().unwrap()) as i64,
            i32::from_le_bytes(raw[4..8].try_into().unwrap()) as i64,
        )
    };
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(-EINVAL);
    }
    Ok((sec as u64).saturating_mul(1_000_000_000).saturating_add(nsec as u64))
}

fn sys_pselect6(
    nfds: usize,
    r_ptr: usize,
    w_ptr: usize,
    e_ptr: usize,
    timeout_ptr: usize,
    sigmask_ptr: usize,
    wide: bool,
) -> i64 {
    if nfds > 1024 {
        return -EINVAL;
    }
    let unit = if wide { 8 } else { 4 };
    let size = nfds.div_ceil(unit * 8) * unit;
    let ptrs = [r_ptr, w_ptr, e_ptr];
    let mut in_r = [0u8; 128];
    let mut in_w = [0u8; 128];
    let mut in_e = [0u8; 128];
    let mut present = 0u32;
    if r_ptr != 0 {
        present |= 1;
        if size != 0 && !copy_from_user(&mut in_r[..size], r_ptr) {
            return -EFAULT;
        }
    }
    if w_ptr != 0 {
        present |= 2;
        if size != 0 && !copy_from_user(&mut in_w[..size], w_ptr) {
            return -EFAULT;
        }
    }
    if e_ptr != 0 {
        present |= 4;
        if size != 0 && !copy_from_user(&mut in_e[..size], e_ptr) {
            return -EFAULT;
        }
    }
    let deadline = if timeout_ptr != 0 {
        match parse_timespec_ns(timeout_ptr, wide) {
            Ok(ns) => Some(kernel_now_ns().saturating_add(ns)),
            Err(e) => return e,
        }
    } else {
        None
    };
    let mut has_mask = false;
    let mut sigmask = 0u64;
    if sigmask_ptr != 0 {
        let mut desc = [0u8; 16];
        if !copy_from_user(&mut desc[..unit * 2], sigmask_ptr) {
            return -EFAULT;
        }
        let (ptr, len) = if wide {
            (
                u64::from_le_bytes(desc[0..8].try_into().unwrap()) as usize,
                u64::from_le_bytes(desc[8..16].try_into().unwrap()),
            )
        } else {
            (
                u32::from_le_bytes(desc[0..4].try_into().unwrap()) as usize,
                u32::from_le_bytes(desc[4..8].try_into().unwrap()) as u64,
            )
        };
        if ptr != 0 {
            if len != 8 {
                return -EINVAL;
            }
            let mut m = [0u8; 8];
            if !copy_from_user(&mut m, ptr) {
                return -EFAULT;
            }
            sigmask = u64::from_le_bytes(m);
            has_mask = true;
        }
    }
    let start_gen = if has_mask {
        ipc_write_u64(0, sigmask);
        (unsafe { linux_os_syscall(SYS_LINUX_WAIT_MASK, 1, 0, 0, 0, 0) }) as u32
    } else {
        (unsafe { linux_os_syscall(SYS_LINUX_YIELD, 2, 0, 0, 0, 0) }) as u32
    };
    let finish = |has_mask: bool| {
        if has_mask {
            let _ = unsafe { linux_os_syscall(SYS_LINUX_WAIT_MASK, 0, 0, 0, 0, 0) };
        }
    };
    loop {
        if size != 0 {
            let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, 384) };
            let mut i = 0;
            while i < size {
                if present & 1 != 0 { ipc[i] = in_r[i]; }
                if present & 2 != 0 { ipc[128 + i] = in_w[i]; }
                if present & 4 != 0 { ipc[256 + i] = in_e[i]; }
                i += 1;
            }
        }
        let rc = unsafe {
            linux_os_syscall(SYS_LINUX_PSELECT_ONCE, nfds as u32, size as u32, present, 0, 0)
        };
        if rc < 0 {
            finish(has_mask);
            return rc as i64;
        }
        let expired = deadline.is_some_and(|end| kernel_now_ns() >= end);
        if rc > 0 || expired {
            if size != 0 {
                let ipc = unsafe { core::slice::from_raw_parts(IPC_VA as *const u8, 384) };
                for idx in 0..3 {
                    if ptrs[idx] != 0 && !copy_to_user(ptrs[idx], &ipc[idx * 128..idx * 128 + size]) {
                        finish(has_mask);
                        return -EFAULT;
                    }
                }
            }
            finish(has_mask);
            return rc as i64;
        }
        let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 1, start_gen, 0, 0, 0) };
        if y < 0 {
            finish(has_mask);
            return y as i64;
        }
    }
}

fn sys_nanosleep(req_ptr: usize, rem_ptr: usize, wide: bool, abstime: bool) -> i64 {
    let ns = match parse_timespec_ns(req_ptr, wide) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let start_gen = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 2, 0, 0, 0, 0) } as u32;
    let deadline = if abstime { ns } else { kernel_now_ns().saturating_add(ns) };
    loop {
        let now = kernel_now_ns();
        if now >= deadline {
            return 0;
        }
        let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 1, start_gen, 0, 0, 0) };
        if y < 0 {
            if !abstime && rem_ptr != 0 {
                let rem = deadline.saturating_sub(kernel_now_ns());
                let (sec, nsec) = divmod_u64_u32(rem, 1_000_000_000);
                if wide {
                    let mut out = [0u8; 16];
                    out[0..8].copy_from_slice(&sec.to_le_bytes());
                    out[8..16].copy_from_slice(&(nsec as u64).to_le_bytes());
                    let _ = copy_to_user(rem_ptr, &out);
                } else {
                    let mut out = [0u8; 8];
                    out[0..4].copy_from_slice(&(sec as u32).to_le_bytes());
                    out[4..8].copy_from_slice(&nsec.to_le_bytes());
                    let _ = copy_to_user(rem_ptr, &out);
                }
            }
            return y as i64;
        }
    }
}

// ---------------------------------------------------------------------------
// Memory, identity, process groups, flock, kill
// ---------------------------------------------------------------------------

fn sys_mem_op(op: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    ipc_write_u64(0, a0);
    ipc_write_u64(8, a1);
    ipc_write_u64(16, a2);
    ipc_write_u64(24, a3);
    ipc_write_u64(32, a4);
    ipc_write_u64(40, a5);
    let _ = unsafe { linux_os_syscall(SYS_LINUX_MEM_OP, op, 0, 0, 0, 0) };
    ipc_read_u64(0) as i64
}

#[inline]
fn sys_id_op(op: u32, a0: u32, a1: u32) -> i64 {
    (unsafe { linux_os_syscall(SYS_LINUX_ID_OP, op, a0, a1, 0, 0) }) as i64
}

fn sys_fixed_id_change(nr: u32, a0: u64, a1: u64, a2: u64) -> i64 {
    ipc_write_u64(0, a0);
    ipc_write_u64(8, a1);
    ipc_write_u64(16, a2);
    (unsafe { linux_os_syscall(SYS_LINUX_ID_OP, 5, nr, 0, 0, 0) }) as i64
}

fn sys_flock(fd: u32, op: u64) -> i64 {
    if op > u32::MAX as u64 {
        return -EINVAL;
    }
    let start_gen = (unsafe { linux_os_syscall(SYS_LINUX_YIELD, 2, 0, 0, 0, 0) }) as u32;
    loop {
        let rc = unsafe { linux_os_syscall(SYS_LINUX_FLOCK, fd, op as u32, 0, 0, 0) };
        if rc == ERESTARTSYS_INTERNAL {
            let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 1, start_gen, 0, 0, 0) };
            if y < 0 {
                return y as i64;
            }
            continue;
        }
        return rc as i64;
    }
}

#[inline]
fn sys_kill(op: u32, a0: u32, a1: u32, a2: u32) -> i64 {
    ipc_write_u32(0, a2);
    (unsafe { linux_os_syscall(SYS_LINUX_KILL, op, a0, a1, 0, 0) }) as i64
}

// ---------------------------------------------------------------------------
// splice, futex, set_tid_address, exit/exit_group, wait4/waitpid
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
fn sys_splice(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let start_gen = (unsafe { linux_os_syscall(SYS_LINUX_YIELD, 2, 0, 0, 0, 0) }) as u32;
    loop {
        ipc_write_u64(0, a0);
        ipc_write_u64(8, a1);
        ipc_write_u64(16, a2);
        ipc_write_u64(24, a3);
        ipc_write_u64(32, a4);
        ipc_write_u64(40, a5);
        let rc = unsafe { linux_os_syscall(SYS_LINUX_SPLICE, 0, 0, 0, 0, 0) };
        if rc == ERESTARTSYS_INTERNAL {
            let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 1, start_gen, 0, 0, 0) };
            if y < 0 {
                return y as i64;
            }
            continue;
        }
        return rc as i64;
    }
}

#[cfg(target_arch = "x86_64")]
fn sys_futex(uaddr: u64, raw_op: u64, val: u64, timeout_ptr: u64) -> i64 {
    let op = (raw_op as u32) & 0x7f;
    let private = (raw_op & 128) != 0;
    match op {
        0 | 9 => {
            let mut cur_bytes = [0u8; 4];
            if !copy_from_user(&mut cur_bytes, uaddr as usize) {
                return -EFAULT;
            }
            let cur = u32::from_le_bytes(cur_bytes);
            if cur != val as u32 {
                return -EAGAIN;
            }
            let until = if timeout_ptr == 0 {
                u64::MAX
            } else {
                let t = match parse_timespec_ns(timeout_ptr as usize, true) {
                    Ok(ns) => ns,
                    Err(e) => return e,
                };
                if op == 9 { t } else { kernel_now_ns().saturating_add(t) }
            };
            if private {
                ipc_write_u64(0, uaddr);
                ipc_write_u64(8, val);
                ipc_write_u64(16, until);
                (unsafe { linux_os_syscall(SYS_LINUX_FUTEX, 0, 0, 0, 0, 0) }) as i64
            } else {
                // Shared futex: poll in Ring-3 with interruptible yield.
                let start_gen = (unsafe { linux_os_syscall(SYS_LINUX_YIELD, 2, 0, 0, 0, 0) }) as u32;
                loop {
                    if !copy_from_user(&mut cur_bytes, uaddr as usize) {
                        return -EFAULT;
                    }
                    if u32::from_le_bytes(cur_bytes) != val as u32 {
                        return 0;
                    }
                    if until != u64::MAX && kernel_now_ns() >= until {
                        return -110; // ETIMEDOUT
                    }
                    let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 1, start_gen, 0, 0, 0) };
                    if y < 0 {
                        return y as i64;
                    }
                }
            }
        }
        1 | 10 => {
            ipc_write_u64(0, uaddr);
            ipc_write_u64(8, val);
            ipc_write_u64(16, 0);
            (unsafe { linux_os_syscall(SYS_LINUX_FUTEX, 1, 0, 0, 0, 0) }) as i64
        }
        _ => -ENOSYS,
    }
}

fn sys_set_tid_address(tidptr: u64) -> i64 {
    ipc_write_u64(0, tidptr);
    (unsafe { linux_os_syscall(SYS_LINUX_SET_TID_ADDRESS, 0, 0, 0, 0, 0) }) as i64
}

fn sys_exit(is_group: bool, code: u32) -> i64 {
    let rc = unsafe { linux_os_syscall(SYS_LINUX_EXIT, u32::from(is_group), code, 0, 0, 0) };
    if rc == 1 {
        let ptr = ipc_read_u64(0) as usize;
        if ptr != 0 {
            let _ = copy_to_user(ptr, &0u32.to_le_bytes());
            #[cfg(target_arch = "x86_64")]
            {
                ipc_write_u64(0, ptr as u64);
                ipc_write_u64(8, 1);
                ipc_write_u64(16, 0);
                let _ = unsafe { linux_os_syscall(SYS_LINUX_FUTEX, 1, 0, 0, 0, 0) };
            }
        }
        return (unsafe { linux_os_syscall(SYS_LINUX_EXIT, u32::from(is_group), code, 0, 0, 0) }) as i64;
    }
    rc as i64
}

fn sys_wait4(pid: u32, status_ptr: usize, options: u32) -> i64 {
    if status_ptr != 0 && !valid_range(status_ptr, 4) {
        return -EFAULT;
    }
    let start_gen = (unsafe { linux_os_syscall(SYS_LINUX_YIELD, 2, 0, 0, 0, 0) }) as u32;
    loop {
        let rc = unsafe { linux_os_syscall(SYS_LINUX_WAIT4_POLL, pid, options, 0, 0, 0) };
        if rc > 0 {
            if status_ptr != 0 {
                let code = ipc_read_u32(0) as i32;
                let wstatus = if (-64..0).contains(&code) { -code } else { (code & 0xff) << 8 };
                if !copy_to_user(status_ptr, &wstatus.to_le_bytes()) {
                    return -EFAULT;
                }
            }
            return rc as i64;
        }
        if rc < 0 || (options & 1 != 0) {
            return rc as i64;
        }
        let y = unsafe { linux_os_syscall(SYS_LINUX_YIELD, 1, start_gen, 0, 0, 0) };
        if y < 0 {
            return y as i64;
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn sys_mremap(old_addr: u64, old_len: u64, new_len: u64, flags: u64, new_addr: u64) -> i64 {
    let base = sys_mem_op(4, old_addr, old_len, new_len, flags, new_addr, 0);
    if base > 0 && base as u64 != old_addr && old_len > 0 {
        let len = old_len as usize;
        let src = old_addr as usize;
        let dst = base as usize;
        let mut off = 0usize;
        let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, IPC_CHUNK) };
        while off < len {
            let chunk = (len - off).min(IPC_CHUNK);
            if !copy_from_user(&mut ipc[..chunk], src + off) {
                break;
            }
            if !copy_to_user(dst + off, &ipc[..chunk]) {
                break;
            }
            off += chunk;
        }
    }
    base
}

#[cfg(target_arch = "x86_64")]
fn sys_clone_vm(frame: *const SyscallFrame) -> i64 {
    let f = unsafe { &*frame };
    let flags = f.a0;
    if flags & 0x100000 != 0 && !valid_range(f.a2 as usize, 4) {
        return -EFAULT;
    }
    if flags & 0x1000000 != 0 && !valid_range(f.a3 as usize, 4) {
        return -EFAULT;
    }
    ipc_write_u64(0, flags);
    ipc_write_u64(8, f.a1);
    ipc_write_u64(16, f.a3);
    ipc_write_u64(24, f.a4);
    ipc_write_u64(32, f.user_rip);
    ipc_write_u64(40, f.user_rflags);
    // Saved GPRs pushed by linux_syscall64_entry sit at frame + 96 bytes (12 u64s).
    let saved = unsafe { (frame as *const u8).add(96) as *const u64 };
    let mut i = 0;
    while i < 12 {
        let v = unsafe { core::ptr::read_unaligned(saved.add(i)) };
        ipc_write_u64(48 + i * 8, v);
        i += 1;
    }
    let id = unsafe { linux_os_syscall(SYS_LINUX_CLONE_VM, 0, 0, 0, 0, 0) };
    if id < 0 {
        return id as i64;
    }
    if flags & 0x100000 != 0 && !copy_to_user(f.a2 as usize, &id.to_le_bytes()) {
        return -EFAULT;
    }
    if flags & 0x1000000 != 0 && !copy_to_user(f.a3 as usize, &id.to_le_bytes()) {
        return -EFAULT;
    }
    id as i64
}

fn stage_c_argv(op: u32, mut ptr: usize, budget: &mut usize) -> Result<(), i64> {
    const MAX_STRING: usize = 32 * 4096;
    const E2BIG: i64 = 7;
    if ptr == 0 {
        return Ok(());
    }
    let word = core::mem::size_of::<usize>();
    loop {
        let mut raw_ptr = [0u8; core::mem::size_of::<usize>()];
        if !copy_from_user(&mut raw_ptr, ptr) {
            return Err(-EFAULT);
        }
        let mut arg_ptr = usize::from_ne_bytes(raw_ptr);
        if arg_ptr == 0 {
            break;
        }
        // Charge 8 bytes even on i386 (can exec an ELF64).
        *budget = match budget.checked_sub(8) {
            Some(b) => b,
            None => return Err(-E2BIG),
        };
        let mut str_len = 0usize;
        loop {
            let max_step = IPC_CHUNK
                .min(4096 - (arg_ptr & 4095))
                .min(MAX_STRING - str_len)
                .min(*budget);
            if max_step == 0 {
                return Err(-E2BIG);
            }
            let ipc = unsafe { core::slice::from_raw_parts_mut(IPC_VA as *mut u8, max_step) };
            let n = cstr_from_user(ipc.as_mut_ptr(), arg_ptr, max_step);
            if n < 0 {
                return Err(-EFAULT);
            }
            let n = n as usize;
            let found_nul = n < max_step;
            *budget -= n + usize::from(found_nul);
            str_len += n;
            let rc = unsafe {
                linux_os_syscall(SYS_LINUX_EXECVE_STAGE, op, n as u32, u32::from(found_nul), 0, 0)
            };
            if rc < 0 {
                return Err(rc as i64);
            }
            if found_nul {
                break;
            }
            arg_ptr = match arg_ptr.checked_add(max_step) {
                Some(p) => p,
                None => return Err(-EFAULT),
            };
        }
        ptr = match ptr.checked_add(word) {
            Some(p) => p,
            None => return Err(-EFAULT),
        };
    }
    Ok(())
}

fn sys_execve(path_ptr: usize, argv_ptr: usize, envp_ptr: usize) -> i64 {
    let path_len = match copy_path_to_ipc(0, path_ptr) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let rc = unsafe { linux_os_syscall(SYS_LINUX_EXECVE_STAGE, 0, path_len as u32, 0, 0, 0) };
    if rc < 0 {
        return rc as i64;
    }
    let mut budget = 2 * 1024 * 1024;
    if let Err(e) = stage_c_argv(1, argv_ptr, &mut budget) {
        return e;
    }
    if let Err(e) = stage_c_argv(2, envp_ptr, &mut budget) {
        return e;
    }
    (unsafe { linux_os_syscall(SYS_LINUX_EXECVE_GO, 0, 0, 0, 0, 0) }) as i64
}

#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn linux_dispatch64(frame: *mut SyscallFrame) -> i64 {
    let f = unsafe { &*frame };
    match f.nr {
        0 => sys_read(f.a0 as u32, f.a1 as usize, f.a2 as usize),
        1 => sys_write(f.a0 as u32, f.a1 as usize, f.a2 as usize),
        2 => sys_openat(AT_FDCWD, f.a0 as usize, f.a1 as u32, f.a2 as u32),
        3 => sys_fd_simple(0, f.a0 as u32, 0, 0),
        4 => sys_fstatat(AT_FDCWD, f.a0 as usize, f.a1 as usize, 0, 0),
        5 => sys_fstat(f.a0 as u32, f.a1 as usize, 0),
        6 => sys_fstatat(AT_FDCWD, f.a0 as usize, f.a1 as usize, 0x100, 0),
        7 => sys_poll(f.a0 as usize, f.a1 as usize, f.a2 as i32),
        8 => sys_lseek(f.a0 as u32, f.a1 as i64, f.a2 as u32),
        9 => sys_mem_op(0, f.a0, f.a1, f.a2, f.a3, f.a4, f.a5),
        10 => sys_mem_op(1, f.a0, f.a1, f.a2, 0, 0, 0),
        11 => sys_mem_op(2, f.a0, f.a1, 0, 0, 0, 0),
        12 => sys_mem_op(3, f.a0, 0, 0, 0, 0, 0),
        13 => sys_rt_sigaction(f.a0, f.a1 as usize, f.a2 as usize, f.a3),
        14 => sys_rt_sigprocmask(f.a0, f.a1 as usize, f.a2 as usize, f.a3),
        15 => sys_rt_sigreturn(f.user_rsp),
        16 => sys_ioctl(f.a0 as u32, f.a1 as u32, f.a2 as usize),
        17 => sys_pread64(f.a0 as u32, f.a1 as usize, f.a2 as usize, f.a3),
        18 => sys_pwrite64(f.a0 as u32, f.a1 as usize, f.a2 as usize, f.a3),
        19 => sys_readv(f.a0 as u32, f.a1 as usize, f.a2 as usize),
        20 => sys_writev(f.a0 as u32, f.a1 as usize, f.a2 as usize),
        21 => sys_faccessat(AT_FDCWD, f.a0 as usize, f.a1 as u32),
        22 => sys_pipe(f.a0 as usize, 0),
        24 => (unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) }) as i64,
        25 => sys_mremap(f.a0, f.a1, f.a2, f.a3, f.a4),
        26 => sys_mem_op(5, f.a0, f.a1, f.a2, 0, 0, 0),
        28 => sys_madvise(f.a0, f.a1, f.a2 as u32),
        32 => sys_fd_simple(1, f.a0 as u32, 0, 0),
        33 => sys_fd_simple(2, f.a0 as u32, f.a1 as u32, 0),
        35 => sys_nanosleep(f.a0 as usize, f.a1 as usize, true, false),
        36 => sys_itimer(f.a0, f.a1 as usize, f.a2 as usize, false),
        38 => sys_itimer(f.a0, f.a1 as usize, f.a2 as usize, true),
        39 => sys_id_op(0, 0, 0),
        41 => sys_socket(f.a0 as u32, f.a1 as u32, f.a2 as u32),
        42 => sys_connect(f.a0 as u32, f.a1 as usize, f.a2 as usize),
        43 => sys_accept(f.a0 as u32, f.a1 as usize, f.a2 as usize, 0),
        44 => sys_sendto(f.a0 as u32, f.a1 as usize, f.a2 as usize, f.a3 as u32, f.a4 as usize, f.a5 as usize),
        45 => sys_recvfrom(f.a0 as u32, f.a1 as usize, f.a2 as usize, f.a3 as u32, f.a4 as usize, f.a5 as usize),
        46 => sendmsg_one(f.a0 as u32, f.a1 as usize, f.a2 as u32),
        47 => sys_recvmsg(f.a0 as u32, f.a1 as usize, f.a2 as u32),
        48 => sys_shutdown(f.a0 as u32, f.a1 as u32),
        49 => sys_bind(f.a0 as u32, f.a1 as usize, f.a2 as usize),
        50 => sys_listen(f.a0 as u32, f.a1 as u32),
        51 => sys_getsockname(f.a0 as u32, f.a1 as usize, f.a2 as usize, false),
        52 => sys_getsockname(f.a0 as u32, f.a1 as usize, f.a2 as usize, true),
        53 => sys_socketpair(f.a0 as u32, f.a1 as u32, f.a2 as u32, f.a3 as usize),
        54 => sys_setsockopt(f.a0 as u32, f.a1 as u32, f.a2 as u32, f.a3 as usize, f.a4 as usize),
        55 => sys_getsockopt(f.a0 as u32, f.a1 as u32, f.a2 as u32, f.a3 as usize, f.a4 as usize),
        56 => sys_clone_vm(frame),
        59 => sys_execve(f.a0 as usize, f.a1 as usize, f.a2 as usize),
        60 => sys_exit(false, f.a0 as u32),
        61 => sys_wait4(f.a0 as u32, f.a1 as usize, f.a2 as u32),
        62 => sys_kill(0, f.a0 as u32, f.a1 as u32, 0),
        63 => sys_uname(f.a0 as usize, b"x86_64"),
        72 => sys_fcntl(f.a0 as u32, f.a1 as u32, f.a2 as usize, true),
        73 => sys_flock(f.a0 as u32, f.a1),
        74 | 75 => sys_fd_simple(4, f.a0 as u32, 0, 0),
        77 => {
            if (f.a1 as i64) < 0 { -EINVAL } else { sys_fd_simple(5, f.a0 as u32, f.a1 as u32, 0) }
        }
        79 => sys_getcwd(f.a0 as usize, f.a1 as usize),
        80 => sys_chdir(f.a0 as usize),
        81 => sys_fchdir(f.a0 as u32),
        82 => sys_dual_path_op(0, AT_FDCWD, f.a0 as usize, AT_FDCWD, f.a1 as usize, 0),
        83 => sys_path_op(0, AT_FDCWD, f.a0 as usize, f.a1 as u32, 0),
        84 => sys_path_op(3, AT_FDCWD, f.a0 as usize, 0, 0),
        85 => sys_openat(AT_FDCWD, f.a0 as usize, 0x241, f.a1 as u32),
        86 => sys_dual_path_op(1, AT_FDCWD, f.a0 as usize, AT_FDCWD, f.a1 as usize, 0),
        87 => sys_path_op(1, AT_FDCWD, f.a0 as usize, 0, 0),
        88 => sys_dual_path_op(2, AT_FDCWD, f.a0 as usize, AT_FDCWD, f.a1 as usize, 0),
        89 => sys_readlinkat(AT_FDCWD, f.a0 as usize, f.a1 as usize, f.a2 as usize),
        90 => sys_path_op(2, AT_FDCWD, f.a0 as usize, f.a1 as u32, 0),
        91 => sys_fd_simple(6, f.a0 as u32, f.a1 as u32, 0),
        95 => sys_fd_simple(7, f.a0 as u32, 0, 0),
        96 => sys_gettimeofday(f.a0 as usize, f.a1 as usize, true),
        97 => sys_getrlimit(f.a0, f.a1 as usize, true),
        99 => sys_sysinfo(f.a0 as usize, true),
        102 | 107 => sys_id_op(3, 0, 0),
        104 | 108 => sys_id_op(4, 0, 0),
        105 | 106 | 113 | 114 | 117 | 119 => sys_fixed_id_change(f.nr as u32, f.a0, f.a1, f.a2),
        109 => sys_id_op(6, f.a0 as u32, f.a1 as u32),
        110 => sys_id_op(1, 0, 0),
        111 => sys_id_op(7, 0, 0),
        112 => sys_id_op(8, 0, 0),
        121 => sys_id_op(9, f.a0 as u32, 0),
        124 => sys_id_op(10, f.a0 as u32, 0),
        131 => sys_sigaltstack(f.a0 as usize, f.a1 as usize, f.user_rsp),
        137 => sys_statfs(f.a0 as usize, f.a1 as usize, f.a2 as usize, true, false, false),
        138 => sys_statfs(f.a0 as usize, f.a1 as usize, f.a2 as usize, true, true, false),
        157 => sys_prctl(f.a0 as u32, f.a1),
        158 => sys_arch_prctl(f.a0 as u32, f.a1),
        186 => sys_id_op(2, 0, 0),
        188..=199 => sys_xattr(f.a0 as usize, (f.nr - 188) as u32),
        200 => sys_kill(1, f.a0 as u32, f.a1 as u32, 0),
        201 => sys_time(f.a0 as usize, true),
        202 => sys_futex(f.a0, f.a1, f.a2, f.a3),
        204 => sys_sched_getaffinity(f.a1 as usize, f.a2 as usize),
        217 => sys_getdents64(f.a0 as u32, f.a1 as usize, f.a2 as usize),
        218 => sys_set_tid_address(f.a0),
        221 | 273 => 0,
        228 => sys_clock_gettime(f.a0, f.a1 as usize, true),
        229 => sys_clock_getres(f.a0, f.a1 as usize, true),
        230 => sys_nanosleep(f.a2 as usize, f.a3 as usize, true, f.a1 & 1 != 0),
        231 => sys_exit(true, f.a0 as u32),
        232 | 281 => sys_epoll_wait(f.a0 as u32, f.a1 as usize, f.a2 as usize, f.a3 as i32),
        233 => sys_epoll_ctl(f.a0 as u32, f.a1 as u32, f.a2 as u32, f.a3 as usize),
        234 => sys_kill(2, f.a0 as u32, f.a1 as u32, f.a2 as u32),
        257 => sys_openat(f.a0 as u32, f.a1 as usize, f.a2 as u32, f.a3 as u32),
        258 => sys_path_op(0, f.a0 as u32, f.a1 as usize, f.a2 as u32, 0),
        262 => sys_fstatat(f.a0 as u32, f.a1 as usize, f.a2 as usize, f.a3 as u32, 0),
        263 => sys_path_op(1, f.a0 as u32, f.a1 as usize, f.a2 as u32, 0),
        264 => sys_dual_path_op(0, f.a0 as u32, f.a1 as usize, f.a2 as u32, f.a3 as usize, 0),
        265 => sys_dual_path_op(1, f.a0 as u32, f.a1 as usize, f.a2 as u32, f.a3 as usize, f.a4 as u32),
        266 => sys_dual_path_op(2, AT_FDCWD, f.a0 as usize, f.a1 as u32, f.a2 as usize, 0),
        267 => sys_readlinkat(f.a0 as u32, f.a1 as usize, f.a2 as usize, f.a3 as usize),
        268 => sys_path_op(2, f.a0 as u32, f.a1 as usize, f.a2 as u32, 0),
        269 | 439 => sys_faccessat(f.a0 as u32, f.a1 as usize, f.a2 as u32),
        270 => sys_pselect6(f.a0 as usize, f.a1 as usize, f.a2 as usize, f.a3 as usize, f.a4 as usize, f.a5 as usize, true),
        275 => sys_splice(f.a0, f.a1, f.a2, f.a3, f.a4, f.a5),
        280 => sys_utimensat(f.a0 as u32, f.a1 as usize, f.a2 as usize, f.a3 as u32, true),
        283 => (unsafe { linux_os_syscall(SYS_LINUX_ASYNC_CREATE_CTL, 2, f.a0 as u32, f.a1 as u32, 0, 0) }) as i64,
        286 => sys_timerfd_time(true, f.a0 as u32, f.a1 as u32, f.a2 as usize, f.a3 as usize),
        287 => sys_timerfd_time(false, f.a0 as u32, 0, 0, f.a1 as usize),
        288 => sys_accept(f.a0 as u32, f.a1 as usize, f.a2 as usize, f.a3 as u32),
        290 => (unsafe { linux_os_syscall(SYS_LINUX_ASYNC_CREATE_CTL, 1, f.a0 as u32, f.a1 as u32, 0, 0) }) as i64,
        291 => (unsafe { linux_os_syscall(SYS_LINUX_ASYNC_CREATE_CTL, 0, f.a0 as u32, 0, 0, 0) }) as i64,
        292 => sys_fd_simple(3, f.a0 as u32, f.a1 as u32, f.a2 as u32),
        293 => sys_pipe(f.a0 as usize, f.a1 as u32),
        294 | 334 => -ENOSYS,
        302 => sys_prlimit64(f.tid, f.a0, f.a1, f.a2 as usize, f.a3 as usize),
        307 => sys_sendmmsg(f.a0 as u32, f.a1 as usize, f.a2 as usize, f.a3 as u32),
        309 => sys_getcpu(f.a0 as usize, f.a1 as usize),
        316 => sys_dual_path_op(0, f.a0 as u32, f.a1 as usize, f.a2 as u32, f.a3 as usize, 0),
        318 => sys_getrandom(f.a0 as usize, f.a1 as usize, f.a2),
        332 => sys_fstatat(f.a0 as u32, f.a1 as usize, f.a4 as usize, f.a2 as u32, 3),
        436 => sys_fd_simple(8, f.a0 as u32, f.a1 as u32, f.a2 as u32),
        452 => sys_path_op(2, f.a0 as u32, f.a1 as usize, f.a2 as u32, f.a3 as u32),
        _ => -ENOSYS,
    }
}

#[cfg(target_arch = "x86")]
#[repr(C)]
pub struct SyscallFrame32 {
    pub nr: u32,
    pub a0: u32,
    pub a1: u32,
    pub a2: u32,
    pub a3: u32,
    pub a4: u32,
    pub a5: u32,
}

#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub extern "C" fn linux_dispatch32(frame: *mut SyscallFrame32) -> i32 {
    let f = unsafe { &*frame };
    let res: Option<i64> = match f.nr {
        1 => Some(sys_exit(false, f.a0)),
        3 => Some(sys_read(f.a0, f.a1 as usize, f.a2 as usize)),
        4 => Some(sys_write(f.a0, f.a1 as usize, f.a2 as usize)),
        5 => Some(sys_openat(AT_FDCWD, f.a0 as usize, f.a1, f.a2)),
        6 => Some(sys_fd_simple(0, f.a0, 0, 0)),
        7 => Some(sys_wait4(f.a0, f.a1 as usize, f.a2)),
        8 => Some(sys_openat(AT_FDCWD, f.a0 as usize, 0x241, f.a1)),
        9 => Some(sys_dual_path_op(1, AT_FDCWD, f.a0 as usize, AT_FDCWD, f.a1 as usize, 0)),
        10 => Some(sys_path_op(1, AT_FDCWD, f.a0 as usize, 0, 0)),
        11 => Some(sys_execve(f.a0 as usize, f.a1 as usize, f.a2 as usize)),
        12 => Some(sys_chdir(f.a0 as usize)),
        13 => Some(sys_time(f.a0 as usize, false)),
        15 => Some(sys_path_op(2, AT_FDCWD, f.a0 as usize, f.a1, 0)),
        19 => Some(sys_lseek(f.a0, f.a1 as i32 as i64, f.a2)),
        20 => Some(sys_id_op(0, 0, 0)),
        24 | 49 => Some(sys_id_op(3, 1, 0)),
        33 => Some(sys_faccessat(AT_FDCWD, f.a0 as usize, f.a1)),
        37 => Some(sys_kill(0, f.a0, f.a1, 0)),
        38 => Some(sys_dual_path_op(0, AT_FDCWD, f.a0 as usize, AT_FDCWD, f.a1 as usize, 0)),
        39 => Some(sys_path_op(0, AT_FDCWD, f.a0 as usize, f.a1, 0)),
        40 => Some(sys_path_op(3, AT_FDCWD, f.a0 as usize, 0, 0)),
        41 => Some(sys_fd_simple(1, f.a0, 0, 0)),
        42 => Some(sys_pipe(f.a0 as usize, 0)),
        45 => Some(sys_mem_op(3, f.a0 as u64, 0, 0, 0, 0, 0)),
        47 | 50 => Some(sys_id_op(4, 1, 0)),
        54 => Some(sys_ioctl(f.a0, f.a1, f.a2 as usize)),
        55 | 221 => Some(sys_fcntl(f.a0, f.a1, f.a2 as usize, false)),
        57 => Some(sys_id_op(6, f.a0, f.a1)),
        60 => Some(sys_fd_simple(7, f.a0, 0, 0)),
        63 => Some(sys_fd_simple(2, f.a0, f.a1, 0)),
        64 => Some(sys_id_op(1, 0, 0)),
        65 => Some(sys_id_op(7, 0, 0)),
        66 => Some(sys_id_op(8, 0, 0)),
        76 | 191 => Some(sys_getrlimit(f.a0 as u64, f.a1 as usize, false)),
        78 => Some(sys_gettimeofday(f.a0 as usize, f.a1 as usize, false)),
        83 => Some(sys_dual_path_op(2, AT_FDCWD, f.a0 as usize, AT_FDCWD, f.a1 as usize, 0)),
        85 => Some(sys_readlinkat(AT_FDCWD, f.a0 as usize, f.a1 as usize, f.a2 as usize)),
        91 => Some(sys_mem_op(2, f.a0 as u64, f.a1 as u64, 0, 0, 0, 0)),
        93 => Some(if (f.a1 as i32) < 0 { -EINVAL } else { sys_fd_simple(5, f.a0, f.a1, 0) }),
        94 => Some(sys_fd_simple(6, f.a0, f.a1, 0)),
        99 => Some(sys_statfs(f.a0 as usize, f.a1 as usize, f.a2 as usize, false, false, false)),
        100 => Some(sys_statfs(f.a0 as usize, f.a1 as usize, f.a2 as usize, false, true, false)),
        102 => {
            let mut raw = [0u8; 24];
            let need = match f.a0 {
                1 | 2 | 3 | 5 | 6 | 7 | 16 | 17 => 12,
                4 | 13 => 8,
                8 | 9 | 10 | 18 | 20 => 16,
                14 | 15 => 20,
                11 | 12 => 24,
                _ => 0,
            };
            if need == 0 {
                Some(-38) // ENOSYS
            } else if !copy_from_user(&mut raw[..need], f.a1 as usize) {
                Some(-EFAULT)
            } else {
                let g = |i: usize| u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap());
                Some(match f.a0 {
                    1 => sys_socket(g(0), g(1), g(2)),
                    2 => sys_bind(g(0), g(1) as usize, g(2) as usize),
                    3 => sys_connect(g(0), g(1) as usize, g(2) as usize),
                    4 => sys_listen(g(0), g(1)),
                    5 => sys_accept(g(0), g(1) as usize, g(2) as usize, 0),
                    6 => sys_getsockname(g(0), g(1) as usize, g(2) as usize, false),
                    7 => sys_getsockname(g(0), g(1) as usize, g(2) as usize, true),
                    8 => sys_socketpair(g(0), g(1), g(2), g(3) as usize),
                    9 => sys_sendto(g(0), g(1) as usize, g(2) as usize, g(3), 0, 0),
                    10 => sys_recvfrom(g(0), g(1) as usize, g(2) as usize, g(3), 0, 0),
                    11 => sys_sendto(g(0), g(1) as usize, g(2) as usize, g(3), g(4) as usize, g(5) as usize),
                    12 => sys_recvfrom(g(0), g(1) as usize, g(2) as usize, g(3), g(4) as usize, g(5) as usize),
                    13 => sys_shutdown(g(0), g(1)),
                    14 => sys_setsockopt(g(0), g(1), g(2), g(3) as usize, g(4) as usize),
                    15 => sys_getsockopt(g(0), g(1), g(2), g(3) as usize, g(4) as usize),
                    16 => sendmsg_one(g(0), g(1) as usize, g(2)),
                    17 => sys_recvmsg(g(0), g(1) as usize, g(2)),
                    18 => sys_accept(g(0), g(1) as usize, g(2) as usize, g(3)),
                    20 => sys_sendmmsg(g(0), g(1) as usize, g(2) as usize, g(3)),
                    _ => -38,
                })
            }
        }
        104 => Some(sys_itimer(f.a0 as u64, f.a1 as usize, f.a2 as usize, true)),
        105 => Some(sys_itimer(f.a0 as u64, f.a1 as usize, f.a2 as usize, false)),
        106 => Some(sys_fstatat(AT_FDCWD, f.a0 as usize, f.a1 as usize, 0, 2)),
        107 => Some(sys_fstatat(AT_FDCWD, f.a0 as usize, f.a1 as usize, 0x100, 2)),
        108 => Some(sys_fstat(f.a0, f.a1 as usize, 2)),
        114 => Some(sys_wait4(f.a0, f.a1 as usize, f.a2)),
        116 => Some(sys_sysinfo(f.a0 as usize, false)),
        118 | 148 => Some(sys_fd_simple(4, f.a0, 0, 0)),
        122 => Some(sys_uname(f.a0 as usize, b"i686")),
        125 => Some(sys_mem_op(1, f.a0 as u64, f.a1 as u64, f.a2 as u64, 0, 0, 0)),
        132 => Some(sys_id_op(9, f.a0, 0)),
        133 => Some(sys_fchdir(f.a0)),
        140 => Some(sys_llseek(f.a0, f.a1, f.a2, f.a3 as usize, f.a4)),
        143 => Some(sys_flock(f.a0, f.a1 as u64)),
        144 => Some(sys_mem_op(5, f.a0 as u64, f.a1 as u64, f.a2 as u64, 0, 0, 0)),
        145 => Some(sys_readv(f.a0, f.a1 as usize, f.a2 as usize)),
        146 => Some(sys_writev(f.a0, f.a1 as usize, f.a2 as usize)),
        147 => Some(sys_id_op(10, f.a0, 0)),
        158 => Some((unsafe { linux_os_syscall(SYS_LINUX_YIELD, 0, 0, 0, 0, 0) }) as i64),
        162 => Some(sys_nanosleep(f.a0 as usize, f.a1 as usize, false, false)),
        168 => Some(sys_poll(f.a0 as usize, f.a1 as usize, f.a2 as i32)),
        172 => Some(sys_prctl(f.a0, f.a1 as u64)),
        174 | 175 | 186 | 240 => Some(0),
        180 => {
            let off = (f.a3 as u64) | ((f.a4 as u64) << 32);
            Some(sys_pread64(f.a0, f.a1 as usize, f.a2 as usize, off))
        }
        181 => {
            let off = (f.a3 as u64) | ((f.a4 as u64) << 32);
            Some(sys_pwrite64(f.a0, f.a1 as usize, f.a2 as usize, off))
        }
        183 => Some(sys_getcwd(f.a0 as usize, f.a1 as usize)),
        192 => Some(sys_mem_op(0, f.a0 as u64, f.a1 as u64, f.a2 as u64, f.a3 as u64, f.a4 as u64, f.a5 as u64)),
        195 => Some(sys_fstatat(AT_FDCWD, f.a0 as usize, f.a1 as usize, 0, 1)),
        196 => Some(sys_fstatat(AT_FDCWD, f.a0 as usize, f.a1 as usize, 0x100, 1)),
        197 => Some(sys_fstat(f.a0, f.a1 as usize, 1)),
        199 | 201 => Some(sys_id_op(3, 0, 0)),
        200 | 202 => Some(sys_id_op(4, 0, 0)),
        203 | 204 | 208 | 210 | 213 | 214 => Some(sys_fixed_id_change(f.nr, f.a0 as u64, f.a1 as u64, f.a2 as u64)),
        219 => Some(sys_madvise(f.a0 as u64, f.a1 as u64, f.a2)),
        220 => Some(sys_getdents64(f.a0, f.a1 as usize, f.a2 as usize)),
        226..=237 => Some(sys_xattr(f.a0 as usize, f.nr - 226)),
        238 => Some(sys_kill(1, f.a0, f.a1, 0)),
        243 => Some(sys_set_thread_area(f.a0 as usize)),
        252 => Some(sys_exit(true, f.a0)),
        258 => Some(sys_set_tid_address(f.a0 as u64)),
        265 => Some(sys_clock_gettime(f.a0 as u64, f.a1 as usize, false)),
        266 => Some(sys_clock_getres(f.a0 as u64, f.a1 as usize, false)),
        268 => Some(sys_statfs(f.a0 as usize, f.a1 as usize, f.a2 as usize, false, false, true)),
        269 => Some(sys_statfs(f.a0 as usize, f.a1 as usize, f.a2 as usize, false, true, true)),
        270 => Some(sys_kill(2, f.a0, f.a1, f.a2)),
        295 => Some(sys_openat(f.a0, f.a1 as usize, f.a2, f.a3)),
        296 => Some(sys_path_op(0, f.a0, f.a1 as usize, f.a2, 0)),
        300 => Some(sys_fstatat(f.a0, f.a1 as usize, f.a2 as usize, f.a3, 1)),
        301 => Some(sys_path_op(1, f.a0, f.a1 as usize, f.a2, 0)),
        302 | 354 => Some(sys_dual_path_op(0, f.a0, f.a1 as usize, f.a2, f.a3 as usize, 0)),
        303 => Some(sys_dual_path_op(1, f.a0, f.a1 as usize, f.a2, f.a3 as usize, f.a4)),
        304 => Some(sys_dual_path_op(2, AT_FDCWD, f.a0 as usize, f.a1, f.a2 as usize, 0)),
        305 => Some(sys_readlinkat(f.a0, f.a1 as usize, f.a2 as usize, f.a3 as usize)),
        306 => Some(sys_path_op(2, f.a0, f.a1 as usize, f.a2, 0)),
        308 => Some(sys_pselect6(f.a0 as usize, f.a1 as usize, f.a2 as usize, f.a3 as usize, f.a4 as usize, f.a5 as usize, false)),
        318 => Some(sys_getcpu(f.a0 as usize, f.a1 as usize)),
        320 => Some(sys_utimensat(f.a0, f.a1 as usize, f.a2 as usize, f.a3, false)),
        330 => Some(sys_fd_simple(3, f.a0, f.a1, f.a2)),
        331 => Some(sys_pipe(f.a0 as usize, f.a1)),
        340 => {
            let tid = unsafe { linux_os_syscall(SYS_LINUX_GETTID, 0, 0, 0, 0, 0) } as u64;
            Some(sys_prlimit64(tid, f.a0 as u64, f.a1 as u64, f.a2 as usize, f.a3 as usize))
        }
        345 => Some(sys_sendmmsg(f.a0, f.a1 as usize, f.a2 as usize, f.a3)),
        355 => Some(sys_getrandom(f.a0 as usize, f.a1 as usize, f.a2 as u64)),
        360 => Some(sys_socketpair(f.a0, f.a1, f.a2, f.a3 as usize)),
        370 => Some(sendmsg_one(f.a0, f.a1 as usize, f.a2)),
        372 => Some(sys_recvmsg(f.a0, f.a1 as usize, f.a2)),
        383 => Some(sys_fstatat(f.a0, f.a1 as usize, f.a4 as usize, f.a2, 3)),
        403 => Some(sys_clock_gettime(f.a0 as u64, f.a1 as usize, true)),
        406 => Some(sys_clock_getres(f.a0 as u64, f.a1 as usize, true)),
        412 => Some(sys_utimensat(f.a0, f.a1 as usize, f.a2 as usize, f.a3, true)),
        413 => Some(sys_pselect6(f.a0 as usize, f.a1 as usize, f.a2 as usize, f.a3 as usize, f.a4 as usize, f.a5 as usize, true)),
        436 => Some(sys_fd_simple(8, f.a0, f.a1, f.a2)),
        452 => Some(sys_path_op(2, f.a0, f.a1 as usize, f.a2, f.a3)),
        _ => None,
    };
    if let Some(v) = res {
        return v as i32;
    }
    // Forward remaining 32-bit Linux syscalls to kernel via IPC_VA + int3.
    unsafe {
        let p = IPC_VA as *mut u32;
        core::ptr::write_unaligned(p.add(0), f.nr);
        core::ptr::write_unaligned(p.add(1), f.a0);
        core::ptr::write_unaligned(p.add(2), f.a1);
        core::ptr::write_unaligned(p.add(3), f.a2);
        core::ptr::write_unaligned(p.add(4), f.a3);
        core::ptr::write_unaligned(p.add(5), f.a4);
        core::ptr::write_unaligned(p.add(6), f.a5);
        linux_os_syscall(SYS_LINUX32_LEGACY, 0, 0, 0, 0, 0)
    }
}
