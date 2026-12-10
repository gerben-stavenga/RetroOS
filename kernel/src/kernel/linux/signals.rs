//! Linux x86-64 signal frames, masks and rt_sigreturn ABI.
use arch_abi::eflags;
use super::{LinuxState, async_io, high_memory, thread, vdso};
use crate::Regs;
use alloc::{collections::BTreeMap, vec::Vec};

const UNBLOCKABLE: u64 = (1 << 8) | (1 << 18);
const SA_RESTORER: u64 = 0x04000000;
const SA_ONSTACK: u64 = 0x08000000;
const SA_NODEFER: u64 = 0x40000000;
const SA_RESETHAND: u64 = 0x80000000;
const UC: usize = 8;
const MC: usize = UC + 40;
const MASK: usize = UC + 296;
const INFO: usize = UC + 304;
const FP: usize = 440;
const FRAME_SIZE: usize = FP + 512;

#[derive(Clone, Copy, Default)]
struct Action {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}
#[derive(Clone, Copy, Default)]
struct Local {
    mask: u64,
    saved_wait_mask: Option<u64>,
    stack: u64,
    size: u64,
}
/// pselect installs its mask atomically with entering the wait. Keep the
/// original mask for normal completion or the signal frame's rt_sigreturn.
pub(super) fn begin_wait(state: &mut State, tid: i32, mask: Option<u64>) {
    if let Some(mask) = mask {
        let local = state.locals.entry(tid).or_default();
        assert!(local.saved_wait_mask.is_none());
        local.saved_wait_mask = Some(local.mask);
        local.mask = mask & !UNBLOCKABLE;
    }
}
pub(super) fn finish_wait(state: &mut State, tid: i32) {
    if let Some(local) = state.locals.get_mut(&tid)
        && let Some(mask) = local.saved_wait_mask.take() { local.mask = mask; }
}
#[derive(Clone)]
struct Frame {
    tid: i32,
    base: u64,
    regs: Regs,
}
#[derive(Clone)]
pub(super) struct State {
    actions: [Action; 65],
    locals: BTreeMap<i32, Local>,
    frames: Vec<Frame>,
    pub(super) delivery_count: u32,
}
impl Default for State {
    fn default() -> Self {
        Self {
            actions: [Action::default(); 65],
            locals: BTreeMap::new(),
            frames: Vec::new(),
            delivery_count: 0,
        }
    }
}
/// A nonzero guest range in either user window: below the compat kernel or
/// in the long-mode high half (Go's heap and goroutine stacks live there).
fn valid(ptr: u64, len: u64) -> bool {
    ptr != 0 && high_memory::range(ptr, len)
}
fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}
fn on_stack(local: Local, rsp: u64) -> bool {
    local.size != 0 && rsp.wrapping_sub(local.stack) < local.size
}
pub(super) fn inherit(state: &mut State, parent: i32, child: i32) {
    let mask = state.locals.get(&parent).map_or(0, |local| local.mask);
    state.locals.insert(
        child,
        Local {
            mask,
            ..Local::default()
        },
    );
}
pub(super) fn fork(state: &State, parent: i32, child: i32) -> State {
    let mut copy = State {
        actions: state.actions,
        ..State::default()
    };
    copy.locals.insert(
        child,
        state.locals.get(&parent).copied().unwrap_or_default(),
    );
    copy.frames = state
        .frames
        .iter()
        .filter(|frame| frame.tid == parent)
        .map(|frame| Frame {
            tid: child,
            ..frame.clone()
        })
        .collect();
    copy
}
pub(super) fn exec(state: &State, parent: i32, process: i32) -> State {
    let mut copy = State::default();
    for (new, old) in copy.actions.iter_mut().zip(&state.actions) {
        if old.handler == 1 {
            *new = *old;
        }
    }
    inherit(&mut copy, process, process);
    copy.locals.get_mut(&process).unwrap().mask =
        state.locals.get(&parent).map_or(0, |local| local.mask);
    copy
}
/// IPC primitive for Ring-3 `rt_sigaction` (zero `GuestBytes`).
pub(super) fn sigaction_ipc<A: crate::Core>(
    machine: &mut A,
    linux: &mut LinuxState,
    sig: usize,
    has_new: bool,
) -> i32 {
    if sig == 0 || sig > 64 || (has_new && matches!(sig, 9 | 19)) {
        return -22;
    }
    let state = &mut linux.signals;
    let new = if has_new {
        let ipc = machine.ipc();
        Some(Action {
            handler: word(ipc, 0),
            flags: word(ipc, 8),
            restorer: word(ipc, 16),
            mask: word(ipc, 24) & !UNBLOCKABLE,
        })
    } else {
        None
    };
    let old = state.actions[sig];
    let ipc = machine.ipc();
    for (i, value) in [old.handler, old.flags, old.restorer, old.mask].iter().enumerate() {
        put(ipc, i * 8, &value.to_le_bytes());
    }
    if let Some(action) = new {
        state.actions[sig] = action;
    }
    0
}

/// IPC primitive for Ring-3 `rt_sigprocmask` (zero `GuestBytes`).
pub(super) fn sigprocmask_ipc<A: crate::Core>(
    machine: &mut A,
    kt: &thread::KernelThread<A>,
    linux: &mut LinuxState,
    how: u32,
    has_new: bool,
) -> i32 {
    if has_new && how > 2 {
        return -22;
    }
    let tid = async_io::current_id(&linux.async_io, kt.tid);
    let new = if has_new { Some(word(machine.ipc(), 0)) } else { None };
    let local = linux.signals.locals.entry(tid).or_default();
    let old = local.mask;
    machine.ipc()[0..8].copy_from_slice(&old.to_le_bytes());
    if let Some(mask) = new {
        local.mask = match how {
            0 => local.mask | mask,
            1 => local.mask & !mask,
            _ => mask,
        } & !UNBLOCKABLE;
    }
    0
}

/// IPC primitive for Ring-3 `sigaltstack` (zero `GuestBytes`).
pub(super) fn sigaltstack_ipc<A: crate::Core>(
    machine: &mut A,
    kt: &thread::KernelThread<A>,
    linux: &mut LinuxState,
    has_new: bool,
    new_flags: u32,
) -> i32 {
    let tid = async_io::current_id(&linux.async_io, kt.tid);
    let ipc = machine.ipc();
    let new_stack = word(ipc, 0);
    let new_size = word(ipc, 8);
    let user_rsp = word(ipc, 16);
    let old = linux.signals.locals.get(&tid).copied().unwrap_or_default();
    let active = on_stack(old, user_rsp);
    let new = if has_new {
        if active {
            return -1;
        }
        if new_flags != 0 && new_flags != 2 {
            return -22;
        }
        if new_flags == 0 && new_size < 2048 {
            return -12;
        }
        if new_flags == 0 && !high_memory::range(new_stack, new_size) {
            return -14;
        }
        Some(if new_flags == 2 {
            Local {
                mask: old.mask,
                ..Local::default()
            }
        } else {
            Local { stack: new_stack, size: new_size, ..old }
        })
    } else {
        None
    };
    let old_flags = if old.size == 0 { 2u32 } else { u32::from(active) };
    let ipc = machine.ipc();
    put(ipc, 0, &old.stack.to_le_bytes());
    put(ipc, 8, &old.size.to_le_bytes());
    put(ipc, 16, &old_flags.to_le_bytes());
    if let Some(local) = new {
        linux.signals.locals.insert(tid, local);
    }
    0
}

/// IPC primitive for Ring-3 `rt_sigreturn` (zero `GuestBytes`).
pub(super) fn sigreturn_ipc<A: crate::Core>(
    machine: &mut A,
    kt: &thread::KernelThread<A>,
    linux: &mut LinuxState,
    regs: &mut Regs,
    has_fp: bool,
) -> thread::KernelAction {
    let tid = async_io::current_id(&linux.async_io, kt.tid);
    let state = &mut linux.signals;
    let base = word(machine.ipc(), 960);
    let Some(index) = state.frames.iter().rposition(|frame| frame.tid == tid) else {
        return thread::KernelAction::Exit(-11);
    };
    if state.frames[index].base != base {
        return thread::KernelAction::Exit(-11);
    }
    let mut general = [0u64; 23];
    let saved_mask;
    {
        let ipc = machine.ipc();
        for (i, value) in general.iter_mut().enumerate() {
            *value = word(ipc, MC + i * 8);
        }
        saved_mask = word(ipc, MASK);
    }
    if !valid(general[16], 1) || !valid(general[15], 1) {
        return thread::KernelAction::Exit(-11);
    }
    let mut fx = machine.clean_fx_template();
    if has_fp {
        let Some(bytes) = A::fx_state_bytes_mut(&mut fx) else {
            return thread::KernelAction::Exit(-11);
        };
        let allowed = u32::from_le_bytes(bytes[28..32].try_into().unwrap());
        let allowed = if allowed == 0 { 0xffbf } else { allowed };
        bytes.copy_from_slice(&machine.ipc()[1024..1024 + 512]);
        let mxcsr = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
        if mxcsr & !allowed != 0 {
            return thread::KernelAction::Exit(-11);
        }
    }
    let original = state.frames.remove(index).regs;
    *regs = original;
    regs.r8 = general[0];
    regs.r9 = general[1];
    regs.r10 = general[2];
    regs.r11 = general[3];
    regs.r12 = general[4];
    regs.r13 = general[5];
    regs.r14 = general[6];
    regs.r15 = general[7];
    regs.rdi = general[8];
    regs.rsi = general[9];
    regs.rbp = general[10];
    regs.rbx = general[11];
    regs.rdx = general[12];
    regs.rax = general[13];
    regs.rcx = general[14];
    regs.frame.rsp = general[15];
    regs.frame.rip = general[16];
    const USER_FLAGS: u64 = (eflags::STATUS_MASK | eflags::TF_FLAG | eflags::DF_FLAG
        | eflags::NT_FLAG | eflags::RF_FLAG | eflags::AC_FLAG | eflags::ID_FLAG) as u64;
    regs.frame.rflags = (original.frame.rflags & !USER_FLAGS) | (general[17] & USER_FLAGS);
    state.locals.entry(tid).or_default().mask = saved_mask & !UNBLOCKABLE;
    machine.switch_fx(&mut fx);
    thread::KernelAction::Done
}

pub(super) fn deliver_fault<A: crate::Core>(
    machine: &mut A,
    linux: &mut LinuxState,
    process: i32,
    regs: &mut Regs,
    addr: u64,
) -> bool {
    deliver(
        machine,
        linux,
        process,
        regs,
        11,
        if regs.err_code & 1 == 0 { 1 } else { 2 },
        addr,
    )
}

pub(super) fn debug_state(linux: &LinuxState, process: i32) {
    let action = linux.signals.actions[17];
    crate::compact_dbg_println!("[LINUX SIGCHLD] pid={} handler={:#x} flags={:#x} frames={}",
        process, action.handler, action.flags, linux.signals.frames.len());
    for (&tid, local) in &linux.signals.locals {
        crate::compact_dbg_println!("[LINUX SIGMASK] pid={} tid={} mask={:#x}", process, tid, local.mask);
    }
}

pub(super) fn handler(linux: &LinuxState, signal: usize) -> u64 { linux.signals.actions[signal].handler }

pub(super) fn disposition(linux: &LinuxState, tid: i32, signal: usize) -> Option<bool> {
    let local = linux.signals.locals.get(&tid).copied().unwrap_or_default();
    if local.mask & (1 << (signal - 1)) != 0 {
        return None;
    }
    Some(linux.signals.actions[signal].handler == 1)
}

pub(super) fn deliver<A: crate::Core>(
    machine: &mut A,
    linux: &mut LinuxState,
    process: i32,
    regs: &mut Regs,
    signal: usize,
    code: i32,
    addr: u64,
) -> bool {
    deliver_frame(machine, linux, process, regs, signal, code, addr, 0)
}

/// `status` is siginfo's si_status slot (offset 24); only SIGCHLD sets it.
#[allow(clippy::too_many_arguments)]
fn deliver_frame<A: crate::Core>(
    machine: &mut A,
    linux: &mut LinuxState,
    process: i32,
    regs: &mut Regs,
    signal: usize,
    code: i32,
    addr: u64,
    status: i32,
) -> bool {
    if regs.mode() != crate::UserMode::Mode64 || linux.vdso_base == 0 {
        return false;
    }
    let fault = signal == 11 && matches!(code, 1 | 2);
    let tid = async_io::current_id(&linux.async_io, process);
    let state = &mut linux.signals;
    let action = state.actions[signal];
    let local = state.locals.get(&tid).copied().unwrap_or_default();
    if action.handler <= 1
        || !valid(action.handler, 1)
        || action.flags & SA_RESTORER == 0
        || !valid(action.restorer, 1)
        || local.mask & (1 << (signal - 1)) != 0
    {
        return false;
    }
    let using_alt =
        action.flags & SA_ONSTACK != 0 && local.size != 0 && !on_stack(local, regs.frame.rsp);
    let top = if using_alt {
        local.stack + local.size
    } else {
        regs.frame.rsp
    };
    let Some(base) = top
        .checked_sub((128 + FRAME_SIZE + 64) as u64)
        .map(|p| (p & !63) + 8)
    else {
        return false;
    };
    if !valid(base, FRAME_SIZE as u64)
        || ((using_alt || on_stack(local, regs.frame.rsp)) && base < local.stack)
    {
        return false;
    }
    // Snapshot without disturbing the live floating point state.
    let mut fx = machine.clean_fx_template();
    machine.switch_fx(&mut fx);
    let image = A::fx_state_bytes(&fx).copied();
    machine.switch_fx(&mut fx);
    let Some(image) = image else {
        return false;
    };
    // Build the whole frame here and copy it out once: the frame may sit on a
    // high-half alternate stack that plain machine.write cannot reach.
    let mut frame = [0u8; FRAME_SIZE];
    put(&mut frame, 0, &action.restorer.to_le_bytes());
    put(&mut frame, UC + 16, &local.stack.to_le_bytes());
    let ss_flags = if local.size == 0 { 2 } else { u32::from(on_stack(local, regs.frame.rsp)) };
    put(&mut frame, UC + 24, &ss_flags.to_le_bytes());
    put(&mut frame, UC + 32, &local.size.to_le_bytes());
    let general = [
        regs.r8,
        regs.r9,
        regs.r10,
        regs.r11,
        regs.r12,
        regs.r13,
        regs.r14,
        regs.r15,
        regs.rdi,
        regs.rsi,
        regs.rbp,
        regs.rbx,
        regs.rdx,
        regs.rax,
        regs.rcx,
        regs.frame.rsp,
        regs.frame.rip,
        regs.frame.rflags,
        regs.frame.cs | (regs.frame.ss << 48),
        if fault { regs.err_code } else { 0 },
        if fault { 14 } else if signal == 4 && code == 2 { 6 } else { 0 },
        local.saved_wait_mask.unwrap_or(local.mask),
        if fault { addr } else { 0 },
    ];
    for (index, value) in general.iter().enumerate() {
        put(&mut frame, MC + index * 8, &value.to_le_bytes());
    }
    put(&mut frame, MC + 184, &(base + FP as u64).to_le_bytes());
    put(&mut frame, MASK, &local.saved_wait_mask.unwrap_or(local.mask).to_le_bytes());
    put(&mut frame, INFO, &(signal as i32).to_le_bytes());
    put(&mut frame, INFO + 8, &code.to_le_bytes());
    put(&mut frame, INFO + 16, &addr.to_le_bytes());
    if matches!(code, 0 | -6) && !fault {
        put(&mut frame, INFO + 20, &super::environment::identity().0.to_le_bytes());
    }
    put(&mut frame, INFO + 24, &status.to_le_bytes());
    put(&mut frame, FP, &image);
    let ipc = machine.ipc();
    ipc[0..FRAME_SIZE].copy_from_slice(&frame);
    put(ipc, 960, &base.to_le_bytes());
    put(ipc, 968, &action.handler.to_le_bytes());
    put(ipc, 976, &(signal as u64).to_le_bytes());
    put(ipc, 984, &(base + INFO as u64).to_le_bytes());
    put(ipc, 992, &(base + UC as u64).to_le_bytes());
    state.frames.push(Frame {
        tid,
        base,
        regs: *regs,
    });
    state.delivery_count = state.delivery_count.wrapping_add(1);
    state.locals.entry(tid).or_default().saved_wait_mask = None;
    state.locals.entry(tid).or_default().mask = (local.mask
        | action.mask
        | if action.flags & SA_NODEFER == 0 {
            1 << (signal - 1)
        } else {
            0
        })
        & !UNBLOCKABLE;
    if action.flags & SA_RESETHAND != 0 {
        state.actions[signal] = Action::default();
    }
    let (entry_rip, entry_rsp) = vdso::sigdeliver_rip_rsp(linux.vdso_base);
    regs.frame.rip = entry_rip;
    regs.frame.rsp = entry_rsp;
    regs.frame.rflags &= !u64::from(eflags::TF_FLAG | eflags::DF_FLAG); // clear TF and DF on handler entry
    true
}

pub(super) fn deliver_child_exit<A: crate::Core>(
    machine: &mut A, linux: &mut LinuxState, process: i32, regs: &mut Regs,
    child: i32, exit_code: i32,
) -> bool {
    let signaled = (-64..0).contains(&exit_code);
    let status = if signaled { -exit_code } else { exit_code & 0xff };
    deliver_frame(machine, linux, process, regs, 17, if signaled { 2 } else { 1 }, child as u64, status)
}
