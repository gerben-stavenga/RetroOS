//! Ring-3 Linux signal state, delivery, and `rt_sigreturn` runtime.
//!
//! Owns `sigaction` dispositions, per-thread signal masks, `sigaltstack`,
//! `pselect`/`epoll_pwait` wait masks, `rt_sigframe` construction, and
//! `rt_sigreturn` entirely in Ring 3. Ring 0 only queues raw async events
//! and forwards hardware exceptions (`#PF`, `#UD`, `#DB`) into
//! `linux_sigtrap_entry`.

#![cfg_attr(target_arch = "x86", allow(dead_code))]

use crate::{
    copy_from_user, copy_to_user, ipc_read_u32, ipc_write_u64, linux_os_syscall, valid_range,
    EFAULT, EINVAL, ENOMEM, EPERM, IPC_STATUS_OFF, SYS_LINUX_EVENT_SYNC,
};
#[cfg(target_arch = "x86_64")]
use crate::{ipc_va, SYS_LINUX_EVENT_POLL, SYS_LINUX_EVENT_STOP, SYS_LINUX_EXIT};

const UNBLOCKABLE: u64 = (1 << 8) | (1 << 18); // SIGKILL (9), SIGSTOP (19)
const DEFAULT_IGNORED: u64 = (1 << 16) | (1 << 17) | (1 << 22) | (1 << 27); // CHLD, CONT, URG, WINCH

const SA_RESTORER: u64 = 0x0400_0000;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;

#[cfg(target_arch = "x86_64")]
const UC: usize = 8;
#[cfg(target_arch = "x86_64")]
const MC: usize = UC + 40;
#[cfg(target_arch = "x86_64")]
const MASK: usize = UC + 296;
#[cfg(target_arch = "x86_64")]
const INFO: usize = UC + 304;
#[cfg(target_arch = "x86_64")]
const FP: usize = 440;
#[cfg(target_arch = "x86_64")]
const FRAME_SIZE: usize = FP + 512;
#[cfg(target_arch = "x86_64")]
const MC_FPSTATE: usize = MC + 184;

const MAX_LOCALS: usize = 64;
#[cfg(target_arch = "x86_64")]
const MAX_FRAMES: usize = 32;

#[derive(Clone, Copy)]
struct Action {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

impl Action {
    const ZERO: Self = Self { handler: 0, flags: 0, restorer: 0, mask: 0 };
}

#[derive(Clone, Copy)]
struct Local {
    used: bool,
    tid: i32,
    mask: u64,
    has_wait_mask: bool,
    saved_wait_mask: u64,
    stack: u64,
    size: u64,
}

impl Local {
    const ZERO: Self = Self {
        used: false,
        tid: 0,
        mask: 0,
        has_wait_mask: false,
        saved_wait_mask: 0,
        stack: 0,
        size: 0,
    };
}

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
struct FrameSlot {
    used: bool,
    tid: i32,
    base: u64,
    orig_rflags: u64,
}

#[cfg(target_arch = "x86_64")]
impl FrameSlot {
    const ZERO: Self = Self { used: false, tid: 0, base: 0, orig_rflags: 0x202 };
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrapContext {
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rdx: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rsp: u64,
    pub rip: u64,
    pub rflags: u64,
    pub cs_ss: u64,
    pub err_code: u64,
    pub trapno: u64,
    pub addr: u64,
    pub sig: u32,
    pub si_code: i32,
    pub tid: i32,
    pub pid: i32,
}

#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
pub struct RestoreContext {
    pub gregs: [u64; 16], // r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp
    pub rip: u64,         // +128
    pub rflags: u64,      // +136
    pub fx: [u8; 512],    // +144 (16-byte aligned!)
    pub iret_frame: [u64; 5], // +656 (rip, cs, rflags, rsp, ss)
}

#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
struct AlignedFx([u8; 512]);

struct SigState {
    initialized: bool,
    owner_pid: i32,
    last_tid: i32,
    ignored_mask: u64,
    actions: [Action; 65],
    locals: [Local; MAX_LOCALS],
    #[cfg(target_arch = "x86_64")]
    frames: [FrameSlot; MAX_FRAMES],
}

static mut STATE: SigState = SigState {
    initialized: false,
    owner_pid: 0,
    last_tid: 0,
    ignored_mask: DEFAULT_IGNORED,
    actions: [Action::ZERO; 65],
    locals: [Local::ZERO; MAX_LOCALS],
    #[cfg(target_arch = "x86_64")]
    frames: [FrameSlot::ZERO; MAX_FRAMES],
};

#[cfg(target_arch = "x86_64")]
static mut RESTORE_CTX: RestoreContext = RestoreContext {
    gregs: [0; 16],
    rip: 0,
    rflags: 0x202,
    fx: [0; 512],
    iret_frame: [0; 5],
};

#[cfg(target_arch = "x86_64")]
static mut FX_BUF: AlignedFx = AlignedFx([0; 512]);

#[cfg(target_arch = "x86_64")]
static mut SIGFRAME_BUF: [u8; FRAME_SIZE] = [0; FRAME_SIZE];

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    fn linux_rt_data_ptr() -> *const u64;
    fn linux_trap_ctx_ptr() -> *mut TrapContext;
    fn linux_fxsave(buf: *mut u8);
    fn linux_fxrstor(buf: *const u8);
    fn linux_enter_handler(base: u64, handler: u64, sig: u64, siginfo: u64, ucontext: u64) -> !;
    fn linux_restore_context(ctx: *mut RestoreContext) -> !;
}

#[inline]
fn is_default_ignored(sig: usize) -> bool {
    matches!(sig, 17 | 18 | 23 | 28)
}

#[inline]
fn on_stack(local: &Local, rsp: u64) -> bool {
    local.size != 0 && rsp.wrapping_sub(local.stack) < local.size
}

#[inline]
fn sync_mask_to_kernel(tid: i32, mask: u64) {
    ipc_write_u64(0, mask);
    unsafe { linux_os_syscall(SYS_LINUX_EVENT_SYNC, 0, tid as u32, 0, 0, 0) };
}

#[inline]
fn sync_ignored_to_kernel(ignored: u64) {
    ipc_write_u64(0, ignored);
    unsafe { linux_os_syscall(SYS_LINUX_EVENT_SYNC, 1, 0, 0, 0, 0) };
}

#[inline]
pub fn has_pending_event() -> bool {
    ipc_read_u32(IPC_STATUS_OFF) != 0
}

fn ensure_init(pid: i32, tid: i32) {
    unsafe {
        let s = &mut *core::ptr::addr_of_mut!(STATE);
        if !s.initialized {
            s.initialized = true;
            s.owner_pid = pid;
            s.last_tid = tid;
            #[cfg(target_arch = "x86_64")]
            let (exec_ign, exec_mask) = {
                let rt = linux_rt_data_ptr();
                (core::ptr::read_volatile(rt), core::ptr::read_volatile(rt.add(1)))
            };
            #[cfg(target_arch = "x86")]
            let (exec_ign, exec_mask) = (0u64, 0u64);
            let mut ign = DEFAULT_IGNORED;
            let mut sig = 1usize;
            while sig <= 64 {
                if exec_ign & (1u64 << (sig - 1)) != 0 {
                    s.actions[sig].handler = 1;
                    ign |= 1u64 << (sig - 1);
                }
                sig += 1;
            }
            s.ignored_mask = ign;
            s.locals[0] = Local {
                used: true,
                tid,
                mask: exec_mask & !UNBLOCKABLE,
                has_wait_mask: false,
                saved_wait_mask: 0,
                stack: 0,
                size: 0,
            };
            return;
        }
        if pid != 0 && s.owner_pid != pid {
            // Process was forked: keep only the forking thread's local & frames,
            // rebound to the new child tid/pid.
            let parent_tid = s.last_tid;
            let mut inherited = Local::ZERO;
            let mut found = false;
            for l in &s.locals {
                if l.used && l.tid == parent_tid {
                    inherited = *l;
                    found = true;
                    break;
                }
            }
            if !found && s.locals[0].used {
                inherited = s.locals[0];
            }
            for l in &mut s.locals {
                *l = Local::ZERO;
            }
            inherited.used = true;
            inherited.tid = tid;
            inherited.has_wait_mask = false;
            inherited.saved_wait_mask = 0;
            s.locals[0] = inherited;
            #[cfg(target_arch = "x86_64")]
            for f in &mut s.frames {
                if f.used {
                    if f.tid == parent_tid {
                        f.tid = tid;
                    } else {
                        *f = FrameSlot::ZERO;
                    }
                }
            }
            s.owner_pid = pid;
        }
        s.last_tid = tid;
    }
}

fn local_mut(pid: i32, tid: i32) -> &'static mut Local {
    ensure_init(pid, tid);
    unsafe {
        let s = &mut *core::ptr::addr_of_mut!(STATE);
        let mut i = 0;
        while i < MAX_LOCALS {
            if s.locals[i].used && s.locals[i].tid == tid {
                return &mut s.locals[i];
            }
            i += 1;
        }
        let mut j = 0;
        while j < MAX_LOCALS {
            if !s.locals[j].used {
                s.locals[j] = Local { used: true, tid, ..Local::ZERO };
                return &mut s.locals[j];
            }
            j += 1;
        }
        &mut s.locals[0]
    }
}

pub fn note_active_tid(pid: i32, tid: i32) {
    ensure_init(pid, tid);
}

pub fn retire_thread(tid: i32) {
    unsafe {
        let s = &mut *core::ptr::addr_of_mut!(STATE);
        for l in &mut s.locals {
            if l.used && l.tid == tid {
                *l = Local::ZERO;
            }
        }
        #[cfg(target_arch = "x86_64")]
        for f in &mut s.frames {
            if f.used && f.tid == tid {
                *f = FrameSlot::ZERO;
            }
        }
    }
}

pub fn inherit_thread(pid: i32, parent_tid: i32, child_tid: i32) {
    ensure_init(pid, parent_tid);
    let mask = local_mut(pid, parent_tid).mask;
    let child = local_mut(pid, child_tid);
    child.mask = mask;
    child.stack = 0;
    child.size = 0;
    child.has_wait_mask = false;
    child.saved_wait_mask = 0;
    sync_mask_to_kernel(child_tid, mask);
}

pub fn exec_carry(pid: i32, tid: i32) -> (u64, u64) {
    ensure_init(pid, tid);
    let mask = local_mut(pid, tid).mask;
    let mut ign = 0u64;
    unsafe {
        let s = &*core::ptr::addr_of!(STATE);
        let mut sig = 1usize;
        while sig <= 64 {
            if s.actions[sig].handler == 1 {
                ign |= 1u64 << (sig - 1);
            }
            sig += 1;
        }
    }
    (ign, mask)
}

pub fn begin_wait(pid: i32, tid: i32, mask: u64) {
    let l = local_mut(pid, tid);
    if !l.has_wait_mask {
        l.saved_wait_mask = l.mask;
        l.has_wait_mask = true;
    }
    let new_mask = mask & !UNBLOCKABLE;
    l.mask = new_mask;
    sync_mask_to_kernel(tid, new_mask);
}

pub fn finish_wait(pid: i32, tid: i32) {
    let l = local_mut(pid, tid);
    if l.has_wait_mask {
        l.has_wait_mask = false;
        l.mask = l.saved_wait_mask;
        sync_mask_to_kernel(tid, l.mask);
    }
}

pub fn sys_rt_sigaction(
    pid: i32,
    tid: i32,
    sig: u32,
    act_ptr: usize,
    oldact_ptr: usize,
    sigsetsize: usize,
) -> i64 {
    if sigsetsize != 8 {
        return -EINVAL;
    }
    let sig = sig as usize;
    if sig == 0 || sig > 64 || (act_ptr != 0 && matches!(sig, 9 | 19)) {
        return -EINVAL;
    }
    ensure_init(pid, tid);
    let new_action = if act_ptr != 0 {
        let mut raw = [0u8; 32];
        #[cfg(target_arch = "x86_64")]
        {
            if !copy_from_user(&mut raw, act_ptr) {
                return -EFAULT;
            }
            Some(Action {
                handler: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
                flags: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
                restorer: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
                mask: u64::from_le_bytes(raw[24..32].try_into().unwrap()) & !UNBLOCKABLE,
            })
        }
        #[cfg(target_arch = "x86")]
        {
            if !copy_from_user(&mut raw[..20], act_ptr) {
                return -EFAULT;
            }
            Some(Action {
                handler: u32::from_le_bytes(raw[0..4].try_into().unwrap()) as u64,
                flags: u32::from_le_bytes(raw[4..8].try_into().unwrap()) as u64,
                restorer: u32::from_le_bytes(raw[8..12].try_into().unwrap()) as u64,
                mask: u64::from_le_bytes(raw[12..20].try_into().unwrap()) & !UNBLOCKABLE,
            })
        }
    } else {
        None
    };

    let old = unsafe { (*core::ptr::addr_of!(STATE)).actions[sig] };
    if oldact_ptr != 0 {
        #[cfg(target_arch = "x86_64")]
        {
            let mut out = [0u8; 32];
            put(&mut out, 0, &old.handler.to_le_bytes());
            put(&mut out, 8, &old.flags.to_le_bytes());
            put(&mut out, 16, &old.restorer.to_le_bytes());
            put(&mut out, 24, &old.mask.to_le_bytes());
            if !copy_to_user(oldact_ptr, &out) {
                return -EFAULT;
            }
        }
        #[cfg(target_arch = "x86")]
        {
            let mut out = [0u8; 20];
            put(&mut out, 0, &(old.handler as u32).to_le_bytes());
            put(&mut out, 4, &(old.flags as u32).to_le_bytes());
            put(&mut out, 8, &(old.restorer as u32).to_le_bytes());
            put(&mut out, 12, &old.mask.to_le_bytes());
            if !copy_to_user(oldact_ptr, &out) {
                return -EFAULT;
            }
        }
    }

    if let Some(action) = new_action {
        unsafe {
            let s = &mut *core::ptr::addr_of_mut!(STATE);
            s.actions[sig] = action;
            let bit = 1u64 << (sig - 1);
            let is_ign = action.handler == 1 || (action.handler == 0 && is_default_ignored(sig));
            let new_ign = if is_ign { s.ignored_mask | bit } else { s.ignored_mask & !bit };
            if new_ign != s.ignored_mask {
                s.ignored_mask = new_ign;
                sync_ignored_to_kernel(new_ign);
            }
        }
    }
    0
}

pub fn sys_rt_sigprocmask(
    pid: i32,
    tid: i32,
    how: u32,
    set_ptr: usize,
    oldset_ptr: usize,
    sigsetsize: usize,
) -> i64 {
    if sigsetsize != 8 {
        return -EINVAL;
    }
    if set_ptr != 0 && how > 2 {
        return -EINVAL;
    }
    let new_set = if set_ptr != 0 {
        let mut raw = [0u8; 8];
        if !copy_from_user(&mut raw, set_ptr) {
            return -EFAULT;
        }
        Some(u64::from_le_bytes(raw))
    } else {
        None
    };

    let l = local_mut(pid, tid);
    let old = l.mask;
    if oldset_ptr != 0 && !copy_to_user(oldset_ptr, &old.to_le_bytes()) {
        return -EFAULT;
    }
    if let Some(mask) = new_set {
        let updated = match how {
            0 => old | mask,
            1 => old & !mask,
            _ => mask,
        } & !UNBLOCKABLE;
        l.mask = updated;
        if updated != old {
            sync_mask_to_kernel(tid, updated);
        }
    }
    0
}

pub fn sys_sigaltstack(
    pid: i32,
    tid: i32,
    ss_ptr: usize,
    old_ss_ptr: usize,
    user_rsp: usize,
) -> i64 {
    let l = local_mut(pid, tid);
    let active = on_stack(l, user_rsp as u64);

    let new_local = if ss_ptr != 0 {
        let (new_stack, new_flags, new_size) = {
            #[cfg(target_arch = "x86_64")]
            {
                let mut raw = [0u8; 24];
                if !copy_from_user(&mut raw, ss_ptr) {
                    return -EFAULT;
                }
                (
                    u64::from_le_bytes(raw[0..8].try_into().unwrap()),
                    u32::from_le_bytes(raw[8..12].try_into().unwrap()),
                    u64::from_le_bytes(raw[16..24].try_into().unwrap()),
                )
            }
            #[cfg(target_arch = "x86")]
            {
                let mut raw = [0u8; 12];
                if !copy_from_user(&mut raw, ss_ptr) {
                    return -EFAULT;
                }
                (
                    u32::from_le_bytes(raw[0..4].try_into().unwrap()) as u64,
                    u32::from_le_bytes(raw[4..8].try_into().unwrap()),
                    u32::from_le_bytes(raw[8..12].try_into().unwrap()) as u64,
                )
            }
        };
        if active {
            return -EPERM;
        }
        if new_flags != 0 && new_flags != 2 {
            return -EINVAL;
        }
        if new_flags == 0 && new_size < 2048 {
            return -ENOMEM;
        }
        if new_flags == 0 && !valid_range(new_stack as usize, new_size as usize) {
            return -EFAULT;
        }
        if new_flags == 2 {
            Some((0u64, 0u64))
        } else {
            Some((new_stack, new_size))
        }
    } else {
        None
    };

    if old_ss_ptr != 0 {
        let old_flags = if l.size == 0 { 2u32 } else { u32::from(active) };
        #[cfg(target_arch = "x86_64")]
        {
            let mut out = [0u8; 24];
            put(&mut out, 0, &l.stack.to_le_bytes());
            put(&mut out, 8, &old_flags.to_le_bytes());
            put(&mut out, 16, &l.size.to_le_bytes());
            if !copy_to_user(old_ss_ptr, &out) {
                return -EFAULT;
            }
        }
        #[cfg(target_arch = "x86")]
        {
            let mut out = [0u8; 12];
            put(&mut out, 0, &(l.stack as u32).to_le_bytes());
            put(&mut out, 4, &old_flags.to_le_bytes());
            put(&mut out, 8, &(l.size as u32).to_le_bytes());
            if !copy_to_user(old_ss_ptr, &out) {
                return -EFAULT;
            }
        }
    }

    if let Some((stack, size)) = new_local {
        l.stack = stack;
        l.size = size;
    }
    0
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn exit_with_signal(sig: i32) -> ! {
    unsafe { linux_os_syscall(SYS_LINUX_EXIT, 2, (-sig) as u32, 0, 0, 0) };
    loop {
        unsafe { core::arch::asm!("ud2", options(noreturn)); }
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn zero_bytes(dst: &mut [u8]) {
    unsafe {
        crate::linux_uaccess_zero(dst.as_mut_ptr(), dst.len());
    }
}

#[inline]
fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    if at + value.len() <= bytes.len() {
        let mut i = 0;
        while i < value.len() {
            unsafe { *bytes.as_mut_ptr().add(at + i) = *value.as_ptr().add(i); }
            i += 1;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

#[cfg(target_arch = "x86_64")]
fn push_frame(tid: i32, base: u64, orig_rflags: u64) {
    unsafe {
        let s = &mut *core::ptr::addr_of_mut!(STATE);
        for slot in &mut s.frames {
            if !slot.used {
                *slot = FrameSlot { used: true, tid, base, orig_rflags };
                return;
            }
        }
        // Overwrite oldest slot if deeply nested beyond 32 frames.
        s.frames[0] = FrameSlot { used: true, tid, base, orig_rflags };
    }
}

#[cfg(target_arch = "x86_64")]
fn pop_frame(tid: i32, base: u64) -> Option<u64> {
    unsafe {
        let s = &mut *core::ptr::addr_of_mut!(STATE);
        let mut i = MAX_FRAMES;
        while i > 0 {
            i -= 1;
            if s.frames[i].used && s.frames[i].tid == tid {
                if s.frames[i].base != base {
                    return None;
                }
                let orig = s.frames[i].orig_rflags;
                s.frames[i] = FrameSlot::ZERO;
                return Some(orig);
            }
        }
        None
    }
}

#[cfg(target_arch = "x86_64")]
fn deliver_frame(
    ctx: &TrapContext,
    sig: usize,
    si_code: i32,
    si_addr_or_pid: u64,
    si_uid: u32,
    si_status: i32,
) -> bool {
    if sig == 0 || sig > 64 {
        return false;
    }
    let fault = sig == 11 && matches!(si_code, 1 | 2);
    ensure_init(ctx.pid, ctx.tid);
    let action = unsafe { (*core::ptr::addr_of!(STATE)).actions[sig] };
    let local = *local_mut(ctx.pid, ctx.tid);
    if action.handler <= 1
        || !valid_range(action.handler as usize, 1)
        || action.flags & SA_RESTORER == 0
        || !valid_range(action.restorer as usize, 1)
        || local.mask & (1u64 << (sig - 1)) != 0
    {
        return false;
    }

    let using_alt =
        action.flags & SA_ONSTACK != 0 && local.size != 0 && !on_stack(&local, ctx.rsp);
    let top = if using_alt { local.stack + local.size } else { ctx.rsp };
    let Some(base) = top.checked_sub((128 + FRAME_SIZE + 64) as u64).map(|p| (p & !63) + 8) else {
        return false;
    };
    if !valid_range(base as usize, FRAME_SIZE)
        || ((using_alt || on_stack(&local, ctx.rsp)) && base < local.stack)
    {
        return false;
    }

    // Snapshot live floating-point/SSE state directly in Ring 3.
    unsafe {
        let fx = &mut (*core::ptr::addr_of_mut!(FX_BUF)).0;
        zero_bytes(fx);
        linux_fxsave(fx.as_mut_ptr());
    }

    let saved_mask = if local.has_wait_mask { local.saved_wait_mask } else { local.mask };
    let ss_flags = if local.size == 0 { 2u32 } else { u32::from(on_stack(&local, ctx.rsp)) };

    let frame = unsafe { &mut *core::ptr::addr_of_mut!(SIGFRAME_BUF) };
    zero_bytes(frame);
    put(frame, 0, &action.restorer.to_le_bytes());
    put(frame, UC + 16, &local.stack.to_le_bytes());
    put(frame, UC + 24, &ss_flags.to_le_bytes());
    put(frame, UC + 32, &local.size.to_le_bytes());

    let general: [u64; 23] = [
        ctx.r8,
        ctx.r9,
        ctx.r10,
        ctx.r11,
        ctx.r12,
        ctx.r13,
        ctx.r14,
        ctx.r15,
        ctx.rdi,
        ctx.rsi,
        ctx.rbp,
        ctx.rbx,
        ctx.rdx,
        ctx.rax,
        ctx.rcx,
        ctx.rsp,
        ctx.rip,
        ctx.rflags,
        ctx.cs_ss,
        if fault { ctx.err_code } else { 0 },
        if fault { 14 } else if sig == 4 && si_code == 2 { 6 } else { 0 },
        saved_mask,
        if fault { si_addr_or_pid } else { 0 },
    ];
    for (i, v) in general.iter().enumerate() {
        put(frame, MC + i * 8, &v.to_le_bytes());
    }
    put(frame, MC_FPSTATE, &(base + FP as u64).to_le_bytes());
    put(frame, MASK, &saved_mask.to_le_bytes());
    put(frame, INFO, &(sig as i32).to_le_bytes());
    put(frame, INFO + 8, &si_code.to_le_bytes());
    put(frame, INFO + 16, &si_addr_or_pid.to_le_bytes());
    if matches!(si_code, 0 | -6) && !fault {
        put(frame, INFO + 20, &si_uid.to_le_bytes());
    }
    put(frame, INFO + 24, &si_status.to_le_bytes());
    unsafe {
        let fx = &(*core::ptr::addr_of!(FX_BUF)).0;
        crate::linux_uaccess_copy(frame.as_mut_ptr().add(FP), fx.as_ptr(), fx.len());
    }

    if !copy_to_user(base as usize, frame) {
        return false;
    }

    push_frame(ctx.tid, base, ctx.rflags);
    let new_mask = (local.mask
        | action.mask
        | if action.flags & SA_NODEFER == 0 { 1u64 << (sig - 1) } else { 0 })
        & !UNBLOCKABLE;
    let l = local_mut(ctx.pid, ctx.tid);
    l.has_wait_mask = false;
    l.saved_wait_mask = 0;
    l.mask = new_mask;
    sync_mask_to_kernel(ctx.tid, new_mask);

    if action.flags & SA_RESETHAND != 0 {
        unsafe {
            let s = &mut *core::ptr::addr_of_mut!(STATE);
            s.actions[sig] = Action::ZERO;
            let bit = 1u64 << (sig - 1);
            let new_ign = if is_default_ignored(sig) {
                s.ignored_mask | bit
            } else {
                s.ignored_mask & !bit
            };
            if new_ign != s.ignored_mask {
                s.ignored_mask = new_ign;
                sync_ignored_to_kernel(new_ign);
            }
        }
    }

    unsafe {
        linux_enter_handler(
            base,
            action.handler,
            sig as u64,
            base + INFO as u64,
            base + UC as u64,
        );
    }
}

/// Unified Ring-3 signal delivery entry point for:
/// 1. Synchronous hardware faults (`ctx.sig != 0`),
/// 2. Preemptive `KE::Irq` async events (`ctx.sig == 0`),
/// 3. Syscall-exit gate in `linux_syscall64_entry` (`ctx.sig == 0`).
///
/// Never returns if a signal handler is entered or the process exits; returns 0
/// if no handler was invoked and the caller should resume user execution.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn linux_deliver_events(ctx_ptr: *mut TrapContext) -> i32 {
    let ctx = unsafe { &*ctx_ptr };
    ensure_init(ctx.pid, ctx.tid);

    if ctx.sig != 0 {
        let sig = ctx.sig as usize;
        if !deliver_frame(ctx, sig, ctx.si_code, ctx.addr, 0, 0) {
            exit_with_signal(sig as i32);
        }
    }

    loop {
        let mask = local_mut(ctx.pid, ctx.tid).mask;
        ipc_write_u64(0, mask);
        let sig = unsafe { linux_os_syscall(SYS_LINUX_EVENT_POLL, ctx.tid as u32, 0, 0, 0, 0) };
        if sig <= 0 {
            finish_wait(ctx.pid, ctx.tid);
            return 0;
        }
        let sig = sig as usize;
        let si_code = ipc_read_u32(0) as i32;
        let sender = ipc_read_u32(4) as i32;
        let status = ipc_read_u32(8) as i32;
        let uid = ipc_read_u32(12);

        if sig == 0 || sig > 64 {
            continue;
        }
        if sig == 9 {
            exit_with_signal(9);
        }
        let action = unsafe { (*core::ptr::addr_of!(STATE)).actions[sig] };
        if sig == 19 || (action.handler == 0 && matches!(sig, 20..=22)) {
            unsafe { linux_os_syscall(SYS_LINUX_EVENT_STOP, 0, 0, 0, 0, 0) };
            continue;
        }
        if action.handler == 1 || (action.handler == 0 && is_default_ignored(sig)) {
            continue;
        }
        if action.handler == 0 {
            exit_with_signal(sig as i32);
        }
        if !deliver_frame(ctx, sig, si_code, sender as u64, uid, status) {
            exit_with_signal(sig as i32);
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub fn sys_rt_sigreturn(pid: i32, tid: i32, user_rsp: u64) -> i64 {
    let Some(base) = user_rsp.checked_sub(8) else {
        exit_with_signal(11);
    };
    ensure_init(pid, tid);
    let Some(orig_rflags) = pop_frame(tid, base) else {
        exit_with_signal(11);
    };

    let frame = unsafe { &mut *core::ptr::addr_of_mut!(SIGFRAME_BUF) };
    if !copy_from_user(frame, base as usize) {
        exit_with_signal(11);
    }

    let mut general = [0u64; 18];
    for (i, slot) in general.iter_mut().enumerate() {
        *slot = read_u64(frame, MC + i * 8);
    }
    let saved_mask = read_u64(frame, MASK) & !UNBLOCKABLE;
    let fp_ptr = read_u64(frame, MC_FPSTATE);

    if !valid_range(general[16] as usize, 1) || !valid_range(general[15] as usize, 1) {
        exit_with_signal(11);
    }

    let restore = unsafe { &mut *core::ptr::addr_of_mut!(RESTORE_CTX) };
    // Snapshot clean fx state first so we know mxcsr_mask and have a valid default if fp_ptr == 0.
    unsafe {
        linux_fxsave(restore.fx.as_mut_ptr());
    }
    let allowed = {
        let m = u32::from_le_bytes(restore.fx[28..32].try_into().unwrap());
        if m == 0 { 0xffbf } else { m }
    };
    if fp_ptr != 0 {
        if !copy_from_user(&mut restore.fx, fp_ptr as usize) {
            exit_with_signal(11);
        }
        let mxcsr = u32::from_le_bytes(restore.fx[24..28].try_into().unwrap());
        if mxcsr & !allowed != 0 {
            exit_with_signal(11);
        }
    }

    for i in 0..16 {
        restore.gregs[i] = general[i];
    }
    restore.rip = general[16];
    const USER_FLAGS: u64 = 0x0025_4dd5; // STATUS | TF | DF | NT | RF | AC | ID
    restore.rflags = (orig_rflags & !USER_FLAGS) | (general[17] & USER_FLAGS);

    let l = local_mut(pid, tid);
    l.mask = saved_mask;
    sync_mask_to_kernel(tid, saved_mask);

    // Restore FP state before checking for newly-unblocked signals so a chained
    // signal delivery snapshots the restored FP state rather than the handler's.
    unsafe {
        linux_fxrstor(restore.fx.as_ptr());
    }

    // If unblocking signals made a pending event deliverable, deliver it right now
    // before returning to the interrupted context.
    if has_pending_event() {
        let tctx = unsafe { &mut *linux_trap_ctx_ptr() };
        tctx.r8 = restore.gregs[0];
        tctx.r9 = restore.gregs[1];
        tctx.r10 = restore.gregs[2];
        tctx.r11 = restore.gregs[3];
        tctx.r12 = restore.gregs[4];
        tctx.r13 = restore.gregs[5];
        tctx.r14 = restore.gregs[6];
        tctx.r15 = restore.gregs[7];
        tctx.rdi = restore.gregs[8];
        tctx.rsi = restore.gregs[9];
        tctx.rbp = restore.gregs[10];
        tctx.rbx = restore.gregs[11];
        tctx.rdx = restore.gregs[12];
        tctx.rax = restore.gregs[13];
        tctx.rcx = restore.gregs[14];
        tctx.rsp = restore.gregs[15];
        tctx.rip = restore.rip;
        tctx.rflags = restore.rflags;
        tctx.cs_ss = 0;
        tctx.err_code = 0;
        tctx.trapno = 0;
        tctx.addr = 0;
        tctx.sig = 0;
        tctx.si_code = 0;
        tctx.tid = tid;
        tctx.pid = pid;
        linux_deliver_events(tctx as *mut TrapContext);
    }

    unsafe {
        linux_restore_context(restore as *mut RestoreContext);
    }
}

/// Entry point from Ring 0 for synchronous hardware faults (`sig != 0`) and
/// preemptive async events (`sig == 0`). Ring 0 wrote the 192-byte `TrapContext`
/// into `IPC_VA[0..192]` and entered with `RSP = __linux_rt_stack_top`.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn linux_sigtrap_dispatch() -> ! {
    unsafe {
        let restore = &mut *core::ptr::addr_of_mut!(RESTORE_CTX);
        zero_bytes(&mut restore.fx);
        linux_fxsave(restore.fx.as_mut_ptr());

        let tctx = &mut *linux_trap_ctx_ptr();
        crate::linux_uaccess_copy(
            (tctx as *mut TrapContext) as *mut u8,
            ipc_va() as *const u8,
            core::mem::size_of::<TrapContext>(),
        );

        linux_deliver_events(tctx as *mut TrapContext);

        // Event was ignored/blocked: restore interrupted user context cleanly.
        restore.gregs = [
            tctx.r8, tctx.r9, tctx.r10, tctx.r11, tctx.r12, tctx.r13, tctx.r14, tctx.r15,
            tctx.rdi, tctx.rsi, tctx.rbp, tctx.rbx, tctx.rdx, tctx.rax, tctx.rcx, tctx.rsp,
        ];
        restore.rip = tctx.rip;
        restore.rflags = tctx.rflags;
        linux_restore_context(restore as *mut RestoreContext);
    }
}
