//! Raw async signal/event queue, `PR_[GS]ET_PDEATHSIG`, and process/thread signaling.
//!
//! Ring 0 owns only the raw pending event queue and coarse routing hints
//! (`ignored`, `blocked` bitmasks synced from Ring-3 `lib/linux/signals.rs`).
//! All `sigaction` dispositions, `rt_sigframe` building, and `rt_sigreturn`
//! live in Ring 3.
use super::*;
use alloc::collections::BTreeMap;

const DEFAULT_IGNORED: u64 = (1 << 16) | (1 << 17) | (1 << 22) | (1 << 27);

pub(super) struct State {
    owner: i32,
    settings: BTreeMap<i32, u8>,
    pending: u64,
    directed: BTreeMap<(i32, u8), i32>,
    senders: BTreeMap<u8, i32>,
    child_exit_code: Option<i32>,
    stopped: bool,
    ignored: u64,
    blocked: BTreeMap<i32, u64>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            owner: 0,
            settings: BTreeMap::new(),
            pending: 0,
            directed: BTreeMap::new(),
            senders: BTreeMap::new(),
            child_exit_code: None,
            stopped: false,
            ignored: DEFAULT_IGNORED,
            blocked: BTreeMap::new(),
        }
    }
}

impl State {
    #[inline]
    pub fn is_ignored(&self, signal: usize) -> bool {
        self.ignored & (1u64 << (signal - 1)) != 0
    }
    #[inline]
    pub fn is_blocked(&self, tid: i32, signal: usize) -> bool {
        self.blocked.get(&tid).copied().unwrap_or(0) & (1u64 << (signal - 1)) != 0
    }
    pub fn set_blocked(&mut self, tid: i32, mask: u64) {
        self.blocked.insert(tid, mask);
    }
    pub fn set_ignored(&mut self, ignored: u64) {
        self.ignored = ignored;
    }
    pub fn set_stopped(&mut self, stopped: bool) {
        self.stopped = stopped;
    }
    pub fn inherit_blocked(&mut self, parent: i32, child: i32) {
        let mask = self.blocked.get(&parent).copied().unwrap_or(0);
        self.blocked.insert(child, mask);
    }
    pub fn retire(&mut self, caller: i32) {
        self.settings.remove(&caller);
        self.blocked.remove(&caller);
        self.directed.retain(|&(target, _), _| target != caller);
    }
    pub fn fork(&self, parent: i32, child: i32) -> Self {
        let mut state = Self {
            owner: child,
            ignored: self.ignored,
            ..Self::default()
        };
        let mask = self.blocked.get(&parent).copied().unwrap_or(0);
        state.blocked.insert(child, mask);
        state
    }
    pub fn exec(&self, caller: i32, process: i32, exec_ign: u64, exec_mask: u64) -> Self {
        let mut state = Self {
            owner: process,
            pending: self.pending,
            senders: self.senders.clone(),
            child_exit_code: self.child_exit_code,
            ignored: DEFAULT_IGNORED | exec_ign,
            ..Self::default()
        };
        state.blocked.insert(process, exec_mask);
        state.directed = self.directed.iter().filter_map(|(&(target, signal), &sender)|
            (target == caller).then_some(((process, signal), sender))).collect();
        if let Some(&signal) = self.settings.get(&caller) {
            state.settings.insert(process, signal);
        }
        state
    }
}

pub(super) fn prctl_ipc<A: crate::Core>(
    kt: &thread::KernelThread<A>,
    linux: &mut LinuxState,
    option: u32,
    arg1: u64,
    ipc: &mut [u8],
) -> i32 {
    let caller = async_io::current_id(&linux.async_io, kt.tid);
    match option {
        1 => {
            if arg1 > 64 { return -EINVAL; }
            linux.parent_death.owner = kt.tid;
            linux.parent_death.settings.insert(caller, arg1 as u8);
            0
        }
        2 => {
            let signal = u32::from(*linux.parent_death.settings.get(&caller).unwrap_or(&0));
            ipc[0..4].copy_from_slice(&signal.to_ne_bytes());
            0
        }
        _ => -EINVAL,
    }
}

pub(super) fn debug_state(linux: &LinuxState, process: i32) {
    crate::compact_dbg_println!(
        "[LINUX SIGNALS] pid={} pending={:#x} directed={} stopped={} ignored={:#x} sigchld_target={}",
        process,
        linux.parent_death.pending,
        linux.parent_death.directed.len(),
        linux.parent_death.stopped,
        linux.parent_death.ignored,
        target(linux, 17).unwrap_or(-1),
    );
}

fn target(linux: &LinuxState, signal: usize) -> Option<i32> {
    async_io::signal_target(&linux.async_io, linux.parent_death.owner, |id| {
        !linux.parent_death.is_blocked(id, signal)
    })
}

pub(super) fn stopped(linux: &LinuxState) -> bool { linux.parent_death.stopped }

pub(super) fn due(linux: &LinuxState) -> bool {
    if linux.parent_death.directed.keys().any(|&(id, signal)|
        (!linux.parent_death.stopped || matches!(signal, 9 | 18))
            && !linux.parent_death.is_blocked(id, signal as usize))
    {
        return true;
    }
    if linux.parent_death.pending == 0 {
        return false;
    }
    (1..=64).any(|signal| {
        linux.parent_death.pending & (1 << (signal - 1)) != 0
            && (!linux.parent_death.stopped || signal == 9 || signal == 18)
            && target(linux, signal).is_some()
    })
}

/// Returns true if the specific thread `tid` has a deliverable async event
/// (including an expired `itimer` SIGALRM) right now.
pub(super) fn has_deliverable_for(linux: &LinuxState, now: u64, tid: i32) -> bool {
    if linux.alarm.is_due(now)
        && !linux.parent_death.is_blocked(tid, 14)
        && !linux.parent_death.is_ignored(14)
    {
        return true;
    }
    if linux.parent_death.directed.keys().any(|&(id, signal)| {
        id == tid
            && (!linux.parent_death.stopped || matches!(signal, 9 | 18))
            && !linux.parent_death.is_blocked(tid, signal as usize)
    }) {
        return true;
    }
    if linux.parent_death.pending == 0 {
        return false;
    }
    (1..=64).any(|signal| {
        linux.parent_death.pending & (1 << (signal - 1)) != 0
            && (!linux.parent_death.stopped || signal == 9 || signal == 18)
            && !linux.parent_death.is_blocked(tid, signal)
    })
}

fn queue<A: crate::Core>(task: &mut thread::Thread<A>, signal: u8, sender: i32) {
    let thread::Personality::Linux(linux) = &mut task.personality else { return; };
    linux.parent_death.owner = task.kernel.tid;
    let signal = signal as usize;
    // A continue cancels pending stops even when it is blocked/ignored;
    // conversely a newly generated stop cancels a pending continue.
    if signal == 18 {
        linux.parent_death.pending &= !((1 << 18) | (1 << 19) | (1 << 20) | (1 << 21));
        linux.parent_death.directed.retain(|&(_, sig), _| !matches!(sig, 19..=22));
    }
    if matches!(signal, 19..=22) {
        linux.parent_death.pending &= !(1 << 17);
        linux.parent_death.directed.retain(|&(_, sig), _| sig != 18);
    }
    if signal == 17 { linux.parent_death.child_exit_code = None; }
    if signal == 18 && linux.parent_death.stopped {
        linux.parent_death.stopped = false;
        async_io::wake_signal(&mut task.kernel, &mut linux.async_io, linux.parent_death.owner);
    }
    if linux.parent_death.is_ignored(signal) {
        thread::refresh_cpu_hash(task);
        return;
    }
    linux.parent_death.pending |= 1 << (signal - 1);
    linux.parent_death.senders.insert(signal as u8, sender);
    if (!linux.parent_death.stopped || signal == 9) && let Some(id) = target(linux, signal) {
        async_io::wake_signal(&mut task.kernel, &mut linux.async_io, id);
    }
    thread::refresh_cpu_hash(task);
}

/// Process-directed kill, including signal zero liveness probes.
pub(crate) fn kill<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    caller: usize,
    regs: &mut Regs,
    pid: i32,
    signal: u8,
) -> Option<thread::KernelAction> {
    let mut found = false;
    for index in threads.active_ids() {
        let id = index as i32;
        let selected = match pid {
            0 => process_group::group(id) == process_group::group(caller as i32),
            -1 => index != caller && index != 1,
            n if n < -1 => n.checked_neg() == Some(process_group::group(id)),
            n => n == id,
        };
        if !selected || threads[index].kernel.state == thread::ThreadState::Unused
            || !matches!(threads[index].personality, thread::Personality::Linux(_))
        {
            continue;
        }
        crate::kernel::parallel::take_process(machine, threads, index);
        let task = &mut threads[index];
        found = true;
        if signal != 0 && task.kernel.state != thread::ThreadState::Zombie {
            queue(task, signal, caller as i32);
        }
    }
    regs.rax = if found { 0 } else { (-3i64) as u64 };
    None
}

/// Resolve Linux thread IDs across processes; tgkill also verifies the group.
pub(crate) fn kill_thread<A: crate::Core>(
    _machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    caller: usize,
    regs: &mut Regs,
    group: Option<i32>,
    target: i32,
    signal: u8,
) -> Option<thread::KernelAction> {
    let mut found = false;
    for tid in threads.active_ids() {
        let task = &mut threads[tid];
        if !matches!(task.kernel.state, thread::ThreadState::Ready | thread::ThreadState::Running | thread::ThreadState::Blocked)
            || group.is_some_and(|id| id != task.kernel.tid)
        {
            continue;
        }
        let thread::Personality::Linux(linux) = &mut task.personality else { continue; };
        if !async_io::has_thread(&linux.async_io, task.kernel.tid, target) { continue; }
        found = true;
        if signal == 0 { break; }
        if matches!(signal, 9 | 19) {
            queue(task, signal, caller as i32);
        } else {
            linux.parent_death.owner = task.kernel.tid;
            if signal == 18 {
                linux.parent_death.stopped = false;
                linux.parent_death.pending &= !((1 << 18) | (1 << 19) | (1 << 20) | (1 << 21));
                linux.parent_death.directed.retain(|&(_, sig), _| !matches!(sig, 19..=22));
                task.kernel.state = thread::ThreadState::Ready;
            }
            if matches!(signal, 20..=22) {
                linux.parent_death.pending &= !(1 << 17);
                linux.parent_death.directed.retain(|&(_, sig), _| sig != 18);
            }
            if !linux.parent_death.is_ignored(signal as usize) {
                linux.parent_death.directed.entry((target, signal)).or_insert(caller as i32);
                if !linux.parent_death.is_blocked(target, signal as usize) {
                    async_io::wake_signal(&mut task.kernel, &mut linux.async_io, target);
                }
            }
            thread::refresh_cpu_hash(task);
        }
        break;
    }
    regs.rax = if found { 0 } else { (-3i64) as u64 };
    None
}

/// Queue SIGCHLD after publishing a zombie so handlers can reap it.
pub(crate) fn child_exited<A: crate::Core>(parent: &mut thread::Thread<A>, child: i32, code: i32) {
    if !matches!(parent.kernel.state, thread::ThreadState::Ready | thread::ThreadState::Running | thread::ThreadState::Blocked) {
        return;
    }
    if let thread::Personality::Linux(linux) = &mut parent.personality {
        async_io::children_changed(&mut linux.async_io);
    }
    queue(parent, 17, child);
    if let thread::Personality::Linux(linux) = &mut parent.personality
        && linux.parent_death.pending & (1 << 16) != 0
    {
        linux.parent_death.child_exit_code = Some(code);
    }
}

/// Called with the task table, without activating any child's address space.
/// `creator=None` means all threads in the parent process are terminating.
pub(crate) fn parent_exited<A: crate::Core>(
    threads: &mut thread::ThreadTable<A>,
    process: usize,
    creator: Option<i32>,
) {
    let live_linux = |task: &thread::Thread<A>| matches!(task.personality, thread::Personality::Linux(_))
        && matches!(task.kernel.state, thread::ThreadState::Ready | thread::ThreadState::Running | thread::ThreadState::Blocked | thread::ThreadState::OnCpu);
    let mut adopt = -1;
    if process != 1 && threads.get(1).is_some_and(live_linux) {
        adopt = 1;
    } else if let thread::Personality::Linux(owner) = &threads[process].personality {
        let mut parent = threads[process].kernel.parent_tid;
        for _ in 0..thread::MAX_THREADS {
            let Some(task) = usize::try_from(parent).ok().and_then(|id| threads.get(id)) else { break; };
            if parent == process as i32 || !live_linux(task) { break; }
            let thread::Personality::Linux(linux) = &task.personality else { break; };
            if !owner.shares_terminal(linux) { break; }
            adopt = parent;
            parent = task.kernel.parent_tid;
        }
    }
    for tid in threads.active_ids() {
        let task = &mut threads[tid];
        if task.kernel.parent_tid != process as i32
            || matches!(task.kernel.state, thread::ThreadState::Unused | thread::ThreadState::Zombie)
        {
            continue;
        }
        if let thread::Personality::Linux(linux) = &mut task.personality {
            let matches = linux.parent_creator.is_some() && (creator.is_none() || linux.parent_creator == creator);
            if matches {
                let signals: alloc::vec::Vec<_> = linux.parent_death.settings.values().copied().filter(|&signal| signal != 0).collect();
                for signal in signals { queue(task, signal, process as i32); }
                if let thread::Personality::Linux(linux) = &mut task.personality { linux.parent_creator = None; }
            }
            if creator.is_none() {
                task.kernel.parent_tid = adopt;
                process_group::reparent(task.kernel.tid as usize, adopt);
                if let thread::Personality::Linux(linux) = &mut task.personality {
                    linux.parent_creator = (adopt >= 0).then_some(adopt);
                }
            }
        }
    }
}

pub(crate) fn notify_thread_exits<A: crate::Core>(threads: &mut thread::ThreadTable<A>, process: usize) {
    let exited = match &mut threads[process].personality {
        thread::Personality::Linux(linux) => async_io::take_exited(&mut linux.async_io),
        _ => return,
    };
    for id in exited { parent_exited(threads, process, Some(id)); }
}

/// Pop one deliverable async event for Ring-3 `lib/linux/signals.rs`.
/// Input: `IPC[0..8] = mask` (current thread's signal mask).
/// Output (when return value > 0): `IPC[0..4] = si_code`, `IPC[4..8] = sender`,
/// `IPC[8..12] = child_status`, `IPC[12..16] = uid`.
pub(super) fn poll_event_ipc<A: crate::Core>(
    machine: &mut A,
    linux: &mut LinuxState,
    tid: i32,
) -> i32 {
    let mask = u64::from_le_bytes(crate::kernel::memory::ipc(machine)[0..8].try_into().unwrap());
    linux.parent_death.set_blocked(tid, mask);

    // Check expired itimer (SIGALRM = 14) first.
    linux.alarm.expire(machine.now());
    if linux.alarm.pending() && (mask & (1u64 << 13) == 0) {
        linux.alarm.clear_pending();
        let ipc = crate::kernel::memory::ipc(machine);
        ipc[0..4].copy_from_slice(&128i32.to_le_bytes()); // SI_KERNEL
        ipc[4..8].copy_from_slice(&0i32.to_le_bytes());
        ipc[8..12].copy_from_slice(&0i32.to_le_bytes());
        ipc[12..16].copy_from_slice(&0u32.to_le_bytes());
        return 14;
    }

    if linux.parent_death.pending == 0 && linux.parent_death.directed.is_empty() {
        return 0;
    }

    let directed = linux.parent_death.directed.keys().find(|&&(target, signal)| {
        target == tid
            && (!linux.parent_death.stopped || matches!(signal, 9 | 18))
            && (mask & (1u64 << (signal - 1)) == 0)
    }).copied();

    let (signal, si_code, sender, status) = if let Some((target, signal)) = directed {
        let sender = linux.parent_death.directed.remove(&(target, signal)).unwrap();
        (signal as usize, -6i32, sender, 0i32) // SI_TKILL
    } else {
        let signal = (1..=64).find(|&signal| {
            linux.parent_death.pending & (1u64 << (signal - 1)) != 0
                && (!linux.parent_death.stopped || signal == 9 || signal == 18)
                && (mask & (1u64 << (signal - 1)) == 0)
        });
        let Some(signal) = signal else { return 0; };
        linux.parent_death.pending &= !(1u64 << (signal - 1));
        let sender = linux.parent_death.senders.remove(&(signal as u8)).unwrap_or(0);
        let (si_code, status) = if signal == 17 {
            if let Some(code) = linux.parent_death.child_exit_code.take() {
                let signaled = (-64..0).contains(&code);
                (if signaled { 2 } else { 1 }, if signaled { -code } else { code & 0xff })
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };
        (signal, si_code, sender, status)
    };

    let uid = super::environment::identity().0;
    let ipc = crate::kernel::memory::ipc(machine);
    ipc[0..4].copy_from_slice(&si_code.to_le_bytes());
    ipc[4..8].copy_from_slice(&sender.to_le_bytes());
    ipc[8..12].copy_from_slice(&status.to_le_bytes());
    ipc[12..16].copy_from_slice(&uid.to_le_bytes());
    signal as i32
}

/// Default signal handling for 32-bit Linux processes (no 64-bit rt_sigframe).
pub(super) fn poll_legacy_32<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    linux: &mut LinuxState,
) -> Option<thread::KernelAction> {
    linux.alarm.expire(machine.now());
    if linux.alarm.pending() {
        linux.alarm.clear_pending();
        if !linux.parent_death.is_ignored(14) {
            return Some(thread::KernelAction::Exit(-14));
        }
    }
    let tid = async_io::current_id(&linux.async_io, kt.tid);
    let signal = (1..=64).find(|&s| {
        linux.parent_death.pending & (1u64 << (s - 1)) != 0
            && (!linux.parent_death.stopped || s == 9 || s == 18)
            && !linux.parent_death.is_blocked(tid, s)
    })?;
    linux.parent_death.pending &= !(1u64 << (signal - 1));
    linux.parent_death.senders.remove(&(signal as u8));
    if signal == 17 { linux.parent_death.child_exit_code = None; }
    if linux.parent_death.is_ignored(signal) {
        return Some(thread::KernelAction::Done);
    }
    if matches!(signal, 19..=22) {
        linux.parent_death.stopped = true;
        kt.state = thread::ThreadState::Blocked;
        return Some(thread::KernelAction::Done);
    }
    Some(thread::KernelAction::Exit(-(signal as i32)))
}
