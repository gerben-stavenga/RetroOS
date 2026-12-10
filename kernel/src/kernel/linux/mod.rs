//! Linux personality — i386/x86_64 Linux syscall ABI.
//!
//! Sibling to the `dos` personality: the `dos` module implements the
//! DOS/DPMI personality, this one implements the Linux personality.
//! Linux `LinuxState` lives in `thread.rs` alongside `DosState` (mirroring
//! the DOS layout) and this module owns the syscall dispatch + handlers.
//!
//! INT 0x80, EAX = syscall number (Linux i386 numbering)
//! i386:   EBX=a0, ECX=a1, EDX=a2, ESI=a3, EDI=a4, EBP=a5
//! x86_64: RDI=a0, RSI=a1, RDX=a2, R10=a3, R8=a4, R9=a5
//! Return: EAX/RAX (negative = -errno)

macro_rules! linux_trace {
    ($($arg:tt)*) => {
        if crate::kernel::startup::trace_enabled() {
            $crate::compact_dbg_println!($($arg)*);
        }
    };
}

mod high_memory;
mod parent_death;
pub(crate) mod process_group;
pub(crate) use parent_death::{child_exited, parent_exited, notify_thread_exits};
pub(crate) use parent_death::{kill, kill_thread};
mod async_io;
pub(crate) mod environment;
mod file_mapping;
mod shared_mapping;
mod madvise;
mod splice;
mod tty;
mod time;
mod itimer;
mod vsyscall;
mod vdso;
mod system;
mod signals;
mod proc_fd;
mod script;
mod close_range;
mod select;
mod timerfd;

use crate::kernel::elf;
use crate::kernel::thread;
use crate::kernel::thread::{FdKind, PendingRead, PendingPoll, MAX_FDS};
use crate::kernel::vfs;
use crate::Regs;
use crate::compact_println;

// =============================================================================
// errno constants (positive values; returned as negative)
// =============================================================================

const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
const ENOEXEC: i32 = 8;
const EBADF: i32 = 9;
const ENOTSOCK: i32 = 88;
const EMFILE: i32 = 24;
const ECHILD: i32 = 10;
const ENOMEM: i32 = 12;
const EFAULT: i32 = 14;
const ENOTTY: i32 = 25;
const EINVAL: i32 = 22;
const ESPIPE: i32 = 29;
const EPIPE: i32 = 32;
const ENOSYS: i32 = 38;

pub fn repaint_console() { crate::kernel::term::mark_dirty(); }

pub fn try_signal_fault<A: crate::Core>(machine: &mut A, linux: &mut LinuxState,
    process: i32, regs: &mut Regs, addr: u64) -> bool {
    signals::deliver_fault(machine, linux, process, regs, addr)
}

/// One terminal presentation, independent of which Linux process runs in it.
pub const CONSOLE_ENDPOINT: crate::kernel::gui::EndpointId =
    crate::kernel::gui::EndpointId(u32::MAX - 1);
static CONSOLE_FOREGROUND: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

pub fn console_foreground<A: crate::Core>(threads: &thread::ThreadTable<A>) -> Option<usize> {
    let live_linux = |t: &thread::Thread<A>| matches!(t.personality, thread::Personality::Linux(_))
        && matches!(t.kernel.state, thread::ThreadState::Running
            | thread::ThreadState::Ready | thread::ThreadState::Blocked);
    let tid = CONSOLE_FOREGROUND.load(core::sync::atomic::Ordering::Relaxed);
    if threads.get(tid).is_some_and(live_linux) { return Some(tid); }
    threads.active_ids().filter(|&tid| tid != 0 && live_linux(&threads[tid])).last()
}

pub fn foreground_console(tid: usize) {
    CONSOLE_FOREGROUND.store(tid, core::sync::atomic::Ordering::Relaxed);
}

/// The interactive program can keep the terminal in raw mode while helpers
/// sharing its terminal take turns on the CPU.
pub(crate) fn console_kill_target<A: crate::Core>(threads: &thread::ThreadTable<A>, focused: usize) -> usize {
    let Some(thread::Personality::Linux(console)) = threads.get(focused).map(|task| &task.personality)
        else { return focused; };
    let owner = console.tty.lock().raw_owner().and_then(|tid| usize::try_from(tid).ok());
    owner.filter(|&tid| threads.get(tid).is_some_and(|task| {
        matches!(&task.personality, thread::Personality::Linux(linux) if linux.shares_terminal(console))
            && matches!(task.kernel.state, thread::ThreadState::Running | thread::ThreadState::Ready
                | thread::ThreadState::Blocked | thread::ThreadState::OnCpu)
            && !crate::kernel::sched::vfork_suspended(threads, tid)
    })).unwrap_or(focused)
}

/// Render the shared terminal into its packed shadow, composite the OSD, and
/// publish that completed frame through the focused Linux display.
pub fn render<A: crate::Core>(
    machine: &mut A,
    bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    display: &mut crate::kernel::display::Display,
    desktop: &mut crate::kernel::gui::Desktop,
    endpoint: crate::kernel::gui::EndpointId,
) {
    crate::kernel::term::present_on(machine, bios, display, desktop, endpoint);
}

/// Linux-specific thread state
pub struct LinuxState {
    alarm: itimer::Timer,
    parent_death: parent_death::State,
    pub(crate) parent_creator: Option<i32>,
    vfork_parent: Option<usize>,
    keyboard: alloc::sync::Arc<spin::Mutex<lib::keyboard::State>>,
    async_io: async_io::State,
    read_buffer: alloc::vec::Vec<u8>,
    signals: signals::State,
    tty: alloc::sync::Arc<spin::Mutex<tty::Console>>,
    pub heap_base: usize,
    pub heap_end: usize,
    pub mmap_cursor: usize,
    pub vdso_base: usize,
    pub vdso_size: usize,
    user_int_ldt: [u64; arch_abi::USER_INT_LDT_IDX + 1],
    high_mappings: high_memory::State,
    occupied_ranges: alloc::vec::Vec<(usize, usize)>,
    shared_mappings: shared_mapping::State,
    anonymous_mappings: madvise::Anonymous,
    pub tls_entry: i32,            // GDT index for TLS (13-15), -1 = none
    pub tls_base: u32,
    pub tls_limit: u32,
    pub tls_limit_in_pages: bool,
    pub pending_read: Option<PendingRead>,  // Blocked read on any fd kind
    pub pending_poll: Option<PendingPoll>,  // Blocked poll on a pollfd array
    pending_socket: Option<PendingSocket>,
    pending_select:Option<select::Request>,
    pending_flock: Option<(i32, u32)>,
    pub wait_status_ptr: u64,            // Deferred wait4 status write
    pub wait_exit_code: i32,
    waiting_child: Option<i32>,
    reap_child: Option<usize>,
    /// VFS-form cwd (lowercase, forward-slash, no leading/trailing slash).
    /// Linux personality stores cwd here; DOS personality stores it inside
    /// `DosState.dfs` in DOS-form (uppercase, backslash). KernelThread carries
    /// no cwd of its own — see CLAUDE notes on personality-owned state.
    pub cwd: [u8; vfs::PATH_KEY_MAX],
    pub cwd_len: usize,
    /// Permission mask inherited across fork and exec.
    creation_mask: u32,
    /// Path this process's image was loaded from — what `/proc/self/exe`
    /// resolves to. Set on each successful exec; preserved across the
    /// in-place ELF execve. Lets self-re-exec'ing binaries (busybox standalone
    /// shell) find themselves without a real /proc or any hardcoded path.
    pub exec_path: [u8; vfs::PATH_KEY_MAX],
    pub exec_path_len: usize,
}

impl Default for LinuxState {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxState {
    pub fn new() -> Self {
        LinuxState {
            creation_mask: 0o022,
            alarm: itimer::Timer::default(),
            parent_death: parent_death::State::default(),
            parent_creator: None,
            vfork_parent: None,
            keyboard: alloc::sync::Arc::new(spin::Mutex::new(lib::keyboard::State::new())),
            async_io: async_io::State::default(),
            read_buffer: alloc::vec::Vec::new(),
            signals: signals::State::default(),
            tty: alloc::sync::Arc::new(spin::Mutex::new(tty::Console::new())),
            heap_base: 0,
            heap_end: 0,
            mmap_cursor: crate::kernel::elf::USER_STACK_TOP - 0x0100_0000,
            vdso_base: 0,
            vdso_size: 0,
            user_int_ldt: [0; arch_abi::USER_INT_LDT_IDX + 1],
            high_mappings: high_memory::State::new(),
            occupied_ranges: alloc::vec::Vec::new(),
            shared_mappings: shared_mapping::State::default(),
            anonymous_mappings: madvise::Anonymous::default(),
            tls_entry: -1,
            tls_base: 0,
            tls_limit: 0,
            tls_limit_in_pages: false,
            pending_read: None,
            pending_poll: None,
            pending_socket: None,
            pending_select:None,
            pending_flock: None,
            wait_status_ptr: 0,
            wait_exit_code: 0,
            waiting_child: None,
            reap_child: None,
            cwd: [0; vfs::PATH_KEY_MAX],
            cwd_len: 0,
            exec_path: [0; vfs::PATH_KEY_MAX],
            exec_path_len: 0,
        }
    }

    /// Immutable task-table projection while an AP owns the real execution
    /// state. It owns no mappings or file descriptors. Cross-process mutations
    /// must first return the AP loan, never modify this projection.
    pub(crate) fn worker_snapshot(&self, snapshot: &mut Self) {
        snapshot.tty = self.tty.clone();
        snapshot.keyboard = self.keyboard.clone();
        snapshot.parent_creator = self.parent_creator;
        snapshot.vfork_parent = self.vfork_parent;
        snapshot.exec_path = self.exec_path;
        snapshot.exec_path_len = self.exec_path_len;
        snapshot.cwd = self.cwd;
        snapshot.cwd_len = self.cwd_len;
        async_io::publish_projection(&self.async_io, &mut snapshot.async_io);
    }
    pub(crate) fn has_exited_threads(&self) -> bool { async_io::has_exited(&self.async_io) }

    pub(crate) fn shares_terminal(&self, other: &Self) -> bool {
        alloc::sync::Arc::ptr_eq(&self.tty, &other.tty)
    }

    pub(crate) fn release_console_owner(&self, tid: i32) {
        self.tty.lock().release_owner(tid);
    }

    pub(crate) fn timer_due(&self, now: u64) -> bool { parent_death::due(self) || self.alarm_deadline(now).is_some_and(|end| end <= now) }
    pub(crate) fn expire_alarm(&mut self, now: u64) { self.alarm.expire(now); }
    pub(crate) fn alarm_deadline(&self, now: u64) -> Option<u64> {
        [self.alarm.deadline(), async_io::next_deadline(&self.async_io, now),
            self.pending_poll.as_ref().and_then(|poll| poll.deadline_ns),
            self.pending_select.as_ref().and_then(|request| request.deadline()),
            self.pending_socket.as_ref().and_then(|socket| socket.deadline)]
            .into_iter().flatten().min()
    }
    pub(crate) fn needs_io_poll(&self) -> bool {
        self.pending_poll.is_some() || self.pending_socket.is_some() || self.pending_select.is_some()
            || self.pending_flock.is_some()
            || async_io::needs_poll(&self.async_io)
    }
    pub(crate) fn has_blocked_work(&self) -> bool {
        self.pending_read.is_some() || self.pending_poll.is_some()
            || self.pending_socket.is_some() || self.pending_select.is_some()
            || self.pending_flock.is_some()
            || self.waiting_child.is_some()
            || async_io::parked(&self.async_io)
    }

    pub(crate) fn borrowed_space_owner(&self) -> Option<usize> { self.vfork_parent }
    pub(crate) fn has_deferred_resume(&self) -> bool {
        self.reap_child.is_some() && self.wait_status_ptr != 0
    }

    pub(crate) fn borrows_space_from(&self, parent: usize) -> bool {
        self.vfork_parent == Some(parent)
    }

    pub(crate) fn waits_for_child(&self, child: i32) -> bool {
        self.waiting_child.is_some_and(|pid| pid == -1 || pid == child)
    }

    pub(crate) fn child_wait_completed(&mut self, child: usize, code: i32) {
        self.waiting_child = None;
        self.wait_exit_code = code;
        self.reap_child = Some(child);
    }

    pub fn close_virtual_fds(&mut self) { self.async_io = async_io::State::default(); }

    /// Called only after this process's guest aliases have been removed.
    pub(crate) fn release_mappings<A: crate::Core>(&mut self, machine: &mut A) {
        self.shared_mappings.release(machine, 0, usize::MAX);
    }

    pub fn cwd_str(&self) -> &[u8] { &self.cwd[..self.cwd_len] }

    /// Path the running image was loaded from (`/proc/self/exe` target).
    pub fn exec_path_str(&self) -> &[u8] { &self.exec_path[..self.exec_path_len] }

    /// Record the load path on exec (truncated to the buffer if absurdly long).
    pub fn set_exec_path(&mut self, path: &[u8]) {
        let n = path.len().min(self.exec_path.len());
        self.exec_path[..n].copy_from_slice(&path[..n]);
        self.exec_path_len = n;
    }

    pub fn ldt(&self) -> &[u64] { &self.user_int_ldt }

    /// Called on every swap-in (whether or not we're refocusing): rebind
    /// per-thread CPU state and finalize a deferred wait4 status write.
    pub fn on_resume<A: crate::Core>(&mut self, machine: &mut A) {
        machine.load_ldt(&self.user_int_ldt);
        if self.tls_entry >= 0 {
            machine.set_tls_entry(
                self.tls_entry, self.tls_base,
                self.tls_limit, self.tls_limit_in_pages,
            );
        }
        if self.reap_child.is_some() && self.wait_status_ptr != 0 {
            machine.write::<i32>(self.wait_status_ptr, wait_status(self.wait_exit_code));
            self.wait_status_ptr = 0;
        }
    }

    /// Feed console input through the terminal settings shared by forked processes.
    pub fn process_key<A: crate::Core>(&mut self, _machine: &mut A, _fds: &[FdKind; MAX_FDS], key: crate::KeyEvent) {
        let mut keyboard = self.keyboard.lock();
        if !crate::kernel::keyboard::update_console(&mut keyboard, key) { return; }
        let event = crate::kernel::keyboard::event();
        let navigation = !((0x47..=0x53).contains(&event.scan) && event.length != 0);
        let sequence: &[u8] = match if navigation { event.scan } else { 0 } {
            0x48 => b"\x1b[A", 0x50 => b"\x1b[B", 0x4d => b"\x1b[C", 0x4b => b"\x1b[D",
            0x47 => b"\x1b[H", 0x4f => b"\x1b[F", 0x49 => b"\x1b[5~", 0x51 => b"\x1b[6~",
            0x52 => b"\x1b[2~", 0x53 => b"\x1b[3~",
            0x3b => b"\x1bOP", 0x3c => b"\x1bOQ", 0x3d => b"\x1bOR", 0x3e => b"\x1bOS",
            0x3f => b"\x1b[15~", 0x40 => b"\x1b[17~", 0x41 => b"\x1b[18~", 0x42 => b"\x1b[19~",
            0x43 => b"\x1b[20~", 0x44 => b"\x1b[21~", 0x57 => b"\x1b[23~", 0x58 => b"\x1b[24~",
            0x0f if crate::kernel::keyboard::key_down(0x2a) || crate::kernel::keyboard::key_down(0x36) => b"\x1b[Z",
            _ => b"",
        };
        {
            // Keyboard input belongs to the controlling console, even while
            // the CPU polls a helper whose stdin is redirected to an IPC pipe.
            let idx = thread::console_pipe();
            let mut tty = self.tty.lock();
            tty.set_column(lib::term::term().cursor_pos().0);
            let mut feed = |bytes: &[u8]| tty.input(bytes, |data| { crate::kernel::kpipe::write(idx, data); }, || crate::kernel::kpipe::write_eof(idx), |data| {
                for &byte in data { lib::term::put_utf8(byte); }
                crate::kernel::term::mark_dirty();
            });
            if !sequence.is_empty() { feed(sequence); return; }
            if keyboard.down(0x38,false) && !keyboard.altgr() && event.length != 0 {
                feed(b"\x1b");
            }
            for &character in event.characters() {
                let mut bytes = [0;4];
                let character = if character == '\n' { '\r' } else { character };
                feed(character.encode_utf8(&mut bytes).as_bytes());
            }
        }
    }
}

// =============================================================================
// Extracted syscall arguments (mode-independent)
// =============================================================================

#[derive(Clone, Copy)]
struct Args {
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
}

#[derive(Clone, Copy)]
struct PendingSocket {
    nr: u32,
    args: Args,
    mode64: bool,
    deadline: Option<u64>,
}

impl PendingSocket {
    fn step<A: crate::Core>(self, machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &mut LinuxState, regs: &mut Regs) -> Option<i64> {
        let result = if self.deadline.is_some_and(|end| crate::kernel::portio::now_ns() >= end) {
            SyscallResult::val(-110)
        } else if self.mode64 {
            dispatch_nr_64(machine, kt, linux, self.nr, &self.args, regs)
        } else {
            dispatch_nr(machine, kt, linux, self.nr, &self.args, regs)
        };
        (result.retval != -11).then_some(result.retval)
    }
}

/// Only native socket operations are retried here. Hosted sockets keep their
/// existing backend behavior; MSG_DONTWAIT and O_NONBLOCK return immediately.
fn blocking_socket_call<A: crate::Core>(
    machine: &mut A, kt: &thread::KernelThread<A>, nr: u32, args: Args, mode64: bool,
) -> Option<bool> {
    let (fd, flags, connect) = if !mode64 && nr == 102 {
        let mut raw = [0; 24];
        machine.copy_from(args.a1, &mut raw);
        let word = |i: usize| u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap());
        match args.a0 {
            3 => (word(0) as usize, 0, true),
            5 | 18 => (word(0) as usize, 0, false),
            9..=12 | 20 => (word(0) as usize, word(3), false),
            16 | 17 => (word(0) as usize,word(2),false),
            _ => return None,
        }
    } else {
        match (mode64, nr) {
            (false, 3 | 4 | 146) | (true, 0 | 1 | 20 | 43 | 288) => (args.a0 as usize, 0, false),
            (true, 42) => (args.a0 as usize, 0, true),
            (true, 44 | 45 | 307) | (false,345) => (args.a0 as usize, args.a3 as u32, false),
            (true,46 | 47) | (false, 370 | 372)=>(args.a0 as usize,args.a2 as u32,false),
            _ => return None,
        }
    };
    let thread::FdKind::Socket(h) = *kt.fds.get(fd)? else { return None };
    if !crate::kernel::net::local::is_local(h) && !net::native_backend() { return None; }
    if net::nonblocking(h) || flags & 0x40 != 0 { return None; }
    Some(connect)
}

/// Extract args from regs based on caller mode.
fn extract_args(regs: &Regs) -> Args {
    let is_64 = regs.mode() == crate::UserMode::Mode64;
    if is_64 {
        Args { a0: regs.rdi, a1: regs.rsi, a2: regs.rdx, a3: regs.r10, a4: regs.r8, a5: regs.r9 }
    } else {
        Args { a0: regs.rbx, a1: regs.rcx, a2: regs.rdx, a3: regs.rsi, a4: regs.rdi, a5: regs.rbp }
    }
}

// =============================================================================
// Dispatch
// =============================================================================

/// Syscall result: return value + optional switch target.
///
/// `action`, when set, is a lifecycle action (fork/exec/wait/yield/exit) the
/// loop's executor runs *after* this handler's `kt` borrow is released — so a
/// handler never mutates the thread table under its own borrow. It takes
/// precedence over `switch_to`. This brings the Linux dispatch up to the same
/// expressiveness the DOS handlers already have (they return `KernelAction`
/// directly).
pub struct SyscallResult {
    pub retval: i64,
    pub switch_to: Option<usize>,
    pub action: Option<thread::KernelAction>,
}

impl SyscallResult {
    fn val(v: i32) -> Self { Self { retval: v as i64, switch_to: None, action: None } }
    fn val64(v: i64) -> Self { Self { retval: v, switch_to: None, action: None } }
    /// Return `retval` and hand the loop a lifecycle action to execute.
    fn act(retval: i64, action: thread::KernelAction) -> Self {
        Self { retval, switch_to: None, action: Some(action) }
    }
}

/// Single entry point the event loop calls for the Linux personality.
/// Handles syscalls and delivers illegal instructions to a SIGILL handler.
/// `PageFault` is excluded — the loop handles it inline.
pub fn handle_event<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    linux: &mut LinuxState,
    regs: &mut Regs,
    kevent: crate::KernelEvent,
) -> thread::KernelAction {
    use crate::KernelEvent as KE;
    super::fs::processes::enter_process(kt.tid);
    match kevent {
        KE::Irq => { async_io::schedule(machine, kt, linux, regs, true); parent_death::poll(machine, kt, linux, regs).or_else(|| itimer::poll(machine, kt, linux, regs)).unwrap_or(thread::KernelAction::Done) },
        KE::SoftInt(3)
            if linux.vdso_base != 0
                && regs.frame.rip >= linux.vdso_base as u64
                && regs.frame.rip < (linux.vdso_base + linux.vdso_size) as u64 =>
        {
            handle_linux_rt_int3(machine, kt, linux, regs)
        }
        KE::Syscall if linux.vdso_base != 0 && vdso::handles_syscall64(regs.rax) => {
            let _sample = super::event_profile::SyscallScope::start(regs.rax as u32, true);
            vdso::enter_syscall64(machine, linux.vdso_base, kt.tid, regs);
            thread::KernelAction::Done
        }
        // 32-bit INT 0x80 enters linux-vdso32.so directly in Ring-3 via USER_INT_SEL;
        // 64-bit SYSCALL lands here when not yet redirected to linux-vdso.so.
        KE::Syscall => dispatch_action(machine, kt, linux, regs),
        KE::PageFault { .. } => unreachable!("PageFault handled in event loop"),
        _ => {
            // #UD → SIGILL (ILL_ILLOPN), #DB → SIGTRAP (TRAP_TRACE): both
            // code 2. TF belongs to the program; the kernel never sets it.
            let signal: i32 = match kevent { KE::Exception(6) => 4, KE::Exception(1) => 5, _ => 11 };
            let address = regs.frame.rip;
            if signal != 11 && signals::deliver(machine, linux, kt.tid, regs, signal as usize, 2, address) {
                return thread::KernelAction::Done;
            }
            crate::compact_dbg_println!("[LINUX] fatal {} at RIP={:#x} RSP={:#x} tid={} image={}",
                crate::FmtEvent(kevent), regs.frame.rip, regs.frame.rsp, kt.tid,
                core::str::from_utf8(linux.exec_path_str()).unwrap_or("?"));
            let mut bytes = [0u8; 32];
            if regs.frame.rsp >= high_memory::START
                && high_memory::copy_from(machine, regs.frame.rsp, &mut bytes) {
                for (index, word) in bytes.chunks_exact(8).enumerate() {
                    crate::compact_dbg_println!("[LINUX] stack+{}={:#x}", index * 8,
                        u64::from_le_bytes(word.try_into().unwrap()));
                }
            }
            thread::KernelAction::Exit(-signal)
        }
    }
}

fn handle_linux_rt_int3<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    linux: &mut LinuxState,
    regs: &mut Regs,
) -> thread::KernelAction {
    let nr = regs.rax as u32;
    let a1 = regs.rbx as u32;
    let a2 = regs.rcx as u32;
    let res: i32 = match nr {
        1 => {
            // SYS_LINUX_SYSINFO
            let uptime = (machine.now() / 1_000_000) / 1000;
            let total = crate::kernel::phys_mm::total_page_count() as u64;
            let free = crate::kernel::phys_mm::free_page_count() as u64;
            let tasks = system::task_count() as u32;
            let ipc = machine.ipc();
            ipc[0..8].copy_from_slice(&uptime.to_le_bytes());
            ipc[8..16].copy_from_slice(&total.to_le_bytes());
            ipc[16..24].copy_from_slice(&free.to_le_bytes());
            ipc[24..28].copy_from_slice(&tasks.to_le_bytes());
            0
        }
        2 => {
            // SYS_LINUX_STATFS: a1=0 path in IPC[0..a2], a1=1 fd=a2
            let stats = if a1 != 0 {
                match kt.fds.get(a2 as usize) {
                    Some(thread::FdKind::Vfs(handle)) => vfs::fstatfs(*handle),
                    Some(thread::FdKind::Dir { handle, .. }) => {
                        let mut path = [0; vfs::DIR_PATH_MAX];
                        vfs::dir_handle_path(*handle, &mut path)
                            .ok_or(-EBADF)
                            .and_then(|n| vfs::statfs(&path[..n]))
                    }
                    _ => Err(-EBADF),
                }
            } else {
                let len = (a2 as usize).min(vfs::PATH_KEY_MAX);
                let mut raw = [0u8; vfs::PATH_KEY_MAX];
                raw[..len].copy_from_slice(&machine.ipc()[..len]);
                let mut path = [0u8; vfs::PATH_KEY_MAX];
                vfs::statfs(resolve_path(&kt.fds[..], &raw[..len], linux.cwd_str(), &mut path))
            };
            match stats {
                Ok(s) => {
                    let ipc = machine.ipc();
                    for (i, v) in [
                        s.kind, s.block_size, s.blocks, s.free_blocks,
                        s.available_blocks, s.files, s.free_files, s.id,
                        s.name_max, s.block_size, s.flags,
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        ipc[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
                    }
                    0
                }
                Err(e) => e,
            }
        }
        3 => kt.tid,
        4 => {
            // SYS_LINUX_TIME: IPC[0..8] = monotonic ms, IPC[8..16] = realtime unix secs
            let mono_ms = machine.now() / 1_000_000;
            let realtime_sec = u64::from(crate::kernel::clock::rtc_unix_timestamp().unwrap_or(0));
            let ipc = machine.ipc();
            ipc[0..8].copy_from_slice(&mono_ms.to_le_bytes());
            ipc[8..16].copy_from_slice(&realtime_sec.to_le_bytes());
            0
        }
        5 => {
            // SYS_LINUX_GETRANDOM: fill IPC[0..a1] with cryptographic entropy
            let len = (a1 as usize).min(4096);
            let ipc = machine.ipc();
            match crate::kernel::random::fill(&mut ipc[..len]) {
                Ok(()) => len as i32,
                Err(_) => -11,
            }
        }
        6 => {
            // SYS_LINUX_YIELD
            async_io::schedule(machine, kt, linux, regs, true);
            if let Some(action) = parent_death::poll(machine, kt, linux, regs)
                .or_else(|| itimer::poll(machine, kt, linux, regs))
            {
                return action;
            }
            regs.rax = 0;
            return thread::KernelAction::Yield;
        }
        7 => {
            // SYS_LINUX_RECORD_LOCK
            use crate::kernel::fs::record_locks::Kind;
            let ipc = machine.ipc();
            let fd = u32::from_le_bytes(ipc[0..4].try_into().unwrap()) as usize;
            let cmd = u32::from_le_bytes(ipc[4..8].try_into().unwrap());
            let tw = u32::from_le_bytes(ipc[8..12].try_into().unwrap());
            let l_type = (tw & 0xffff) as u16;
            let l_whence = (tw >> 16) as u16;
            let l_start = i64::from_le_bytes(ipc[12..20].try_into().unwrap());
            let l_len = i64::from_le_bytes(ipc[20..28].try_into().unwrap());
            let handle = match kt.fds.get(fd) {
                Some(thread::FdKind::Vfs(h)) => *h,
                _ => -1,
            };
            if handle < 0 {
                -EBADF
            } else {
                let kind_opt = match l_type {
                    0 => Ok(Some(Kind::Read)),
                    1 => Ok(Some(Kind::Write)),
                    2 => Ok(None),
                    _ => Err(-EINVAL),
                };
                let res = kind_opt.and_then(|kind| {
                    let (offset, size) = vfs::record_lock_origin(handle)?;
                    let origin = match l_whence {
                        0 => 0i64,
                        1 => i64::from(offset),
                        2 => i64::from(size),
                        _ => return Err(-EINVAL),
                    };
                    let start = origin.checked_add(l_start).ok_or(-75)?;
                    let (start, end) = match l_len.cmp(&0) {
                        core::cmp::Ordering::Equal => (start, u64::MAX),
                        core::cmp::Ordering::Greater => (start, start.checked_add(l_len).ok_or(-75)? as u64),
                        core::cmp::Ordering::Less => (start.checked_add(l_len).ok_or(-75)?, start as u64),
                    };
                    if start < 0 {
                        return Err(-EINVAL);
                    }
                    let query = matches!(cmd, 5 | 12);
                    if query && kind.is_none() {
                        return Err(-EINVAL);
                    }
                    let conflict = vfs::record_lock(handle, kt.tid, kind, start as u64, end, query)?;
                    if query {
                        let ipc = machine.ipc();
                        if let Some(lock) = conflict {
                            ipc[0..4].copy_from_slice(&1u32.to_le_bytes());
                            ipc[4..8].copy_from_slice(&(if lock.kind == Kind::Read { 0u32 } else { 1u32 }).to_le_bytes());
                            ipc[8..12].copy_from_slice(&(lock.owner as u32).to_le_bytes());
                            ipc[12..20].copy_from_slice(&lock.start.to_le_bytes());
                            ipc[20..28].copy_from_slice(&lock.end.to_le_bytes());
                        } else {
                            ipc[0..4].copy_from_slice(&0u32.to_le_bytes());
                        }
                    }
                    Ok(0)
                });
                res.unwrap_or_else(|e| e)
            }
        }
        8 => {
            // SYS_LINUX_FCNTL: a1=fd, a2=cmd, a3=arg
            let args = Args { a0: a1 as u64, a1: a2 as u64, a2: regs.rdx as u32 as u64, a3: 0, a4: 0, a5: 0 };
            if regs.mode() == crate::UserMode::Mode64
                && let Some(r) = async_io::call(machine, kt, linux, regs, 72, &args)
            {
                r.retval as i32
            } else {
                sys_fcntl(kt, &args).retval as i32
            }
        }
        9 => {
            // SYS_LINUX_PREAD: a1=fd, a2=len (<=4096), a3=offset (u32)
            let fd = a1 as usize;
            let len = (a2 as usize).min(4096);
            let offset = regs.rdx as u32;
            match kt.fds.get(fd) {
                Some(thread::FdKind::Vfs(handle)) => {
                    let ipc = machine.ipc();
                    vfs::read_at_by_handle(*handle, offset, &mut ipc[..len])
                }
                _ => -EBADF,
            }
        }
        10 => {
            // SYS_LINUX_PWRITE: a1=fd, a2=len (<=4096), a3=offset (u32), IPC[0..len]=data
            let fd = a1 as usize;
            let len = (a2 as usize).min(4096);
            let offset = regs.rdx as u32;
            match kt.fds.get(fd) {
                Some(thread::FdKind::Vfs(handle)) => {
                    if matches!(vfs::handle_open_access(*handle), Some(vfs::OpenAccess::Read)) {
                        -EBADF
                    } else {
                        let mut buf = [0u8; 4096];
                        buf[..len].copy_from_slice(&machine.ipc()[..len]);
                        vfs::write_at_by_handle(*handle, offset, &buf[..len])
                    }
                }
                Some(thread::FdKind::PipeRead(_) | thread::FdKind::PipeWrite(_) | thread::FdKind::Socket(_)) => -ESPIPE,
                _ => -EBADF,
            }
        }
        11 => {
            // SYS_LINUX_WRITE_CHUNK: a1=fd, a2=len (<=4096), IPC[0..len]=data
            let fd = a1 as usize;
            let len = (a2 as usize).min(4096);
            let mut buf = [0u8; 4096];
            buf[..len].copy_from_slice(&machine.ipc()[..len]);
            let n = if regs.mode() == crate::UserMode::Mode64
                && async_io::is_descriptor(&linux.async_io, fd as i32)
            {
                async_io::write_descriptor_ipc(&mut linux.async_io, fd as i32, len, &buf[..len])
            } else {
                match kt.fds.get(fd).copied() {
                    Some(thread::FdKind::Vfs(handle)) => {
                        vfs::with_file_io(handle, len, |file| file.write(&buf[..len])).unwrap_or_else(|e| e)
                    }
                    Some(thread::FdKind::ConsoleOut) => {
                        for &b in &buf[..len] {
                            lib::term::put_utf8(b);
                            if fd == 2 || crate::kernel::startup::trace_enabled() {
                                lib::log::debug_byte(b);
                            }
                        }
                        terminal_responses(kt);
                        crate::kernel::term::mark_dirty();
                        len as i32
                    }
                    Some(thread::FdKind::PipeWrite(idx)) => {
                        let r = crate::kernel::kpipe::write(idx, &buf[..len]);
                        if r == -1 { -EPIPE } else { r }
                    }
                    Some(thread::FdKind::Socket(h)) => {
                        if len == 0 {
                            0
                        } else {
                            let r = net::sendto(h, &buf[..len], 0, &[]);
                            if r == -11 && !net::nonblocking(h) { -512 } else { r }
                        }
                    }
                    _ => -EBADF,
                }
            };
            if n >= 0 && regs.mode() == crate::UserMode::Mode64 {
                async_io::after_io(kt, linux, 1, &Args { a0: fd as u64, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 }, n as i64);
            }
            n
        }
        12 => {
            // SYS_LINUX_READ_CHUNK: a1=fd, a2=len (<=4096), a3=is_readv
            let fd = a1 as usize;
            let len = (a2 as usize).min(4096);
            let is_readv = regs.rdx as u32 != 0;
            if regs.mode() == crate::UserMode::Mode64 && async_io::is_descriptor(&linux.async_io, fd as i32) {
                if is_readv {
                    -95
                } else {
                    let now = machine.now();
                    let ipc = machine.ipc();
                    async_io::read_descriptor_ipc(&mut linux.async_io, fd as i32, len, now, ipc)
                }
            } else {
                let mut more = false;
                let n = match kt.fds.get(fd).copied() {
                    Some(thread::FdKind::Vfs(handle)) => {
                        if len == 0 {
                            0
                        } else {
                            let ipc = machine.ipc();
                            let r = vfs::read_by_handle(handle, &mut ipc[..len]);
                            if r == len as i32 && !is_readv {
                                more = true;
                            }
                            r
                        }
                    }
                    Some(thread::FdKind::PipeRead(pipe)) => {
                        if len == 0 {
                            0
                        } else if !crate::kernel::kpipe::has_data(pipe) {
                            if !crate::kernel::kpipe::has_writers(pipe) {
                                0
                            } else if crate::kernel::kpipe::nonblocking(pipe, false) {
                                -11
                            } else {
                                -512 // ERESTARTSYS_INTERNAL -> yield & retry in Ring-3
                            }
                        } else {
                            let ipc = machine.ipc();
                            match crate::kernel::kpipe::read_event(pipe, &mut ipc[..len]) {
                                Some(got) => got as i32,
                                None => -512,
                            }
                        }
                    }
                    Some(thread::FdKind::Socket(_)) if is_readv => -95,
                    Some(thread::FdKind::Socket(h)) => {
                        if len == 0 {
                            0
                        } else {
                            let ipc = machine.ipc();
                            let r = net::recvfrom(h, &mut ipc[..len], 0, &mut []);
                            if r == -11 && !net::nonblocking(h) { -512 } else { r }
                        }
                    }
                    Some(thread::FdKind::Dir { .. }) => -21,
                    _ => -EBADF,
                };
                if n >= 0 && regs.mode() == crate::UserMode::Mode64 {
                    async_io::after_io(
                        kt,
                        linux,
                        if is_readv { 19 } else { 0 },
                        &Args { a0: fd as u64, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 },
                        n as i64,
                    );
                }
                if more { n | (1 << 16) } else { n }
            }
        }
        13 => {
            // SYS_LINUX_ITIMER: a1=set, a2=has_new
            itimer::call_ipc(machine, linux, a1 != 0, a2 != 0)
        }
        14 => {
            // SYS_LINUX_SENDMSG: a1=fd, a2=data_len (<=3964), a3=flags
            // IPC[0..4]=addr_len, IPC[4..132]=addr, IPC[132..132+len]=data
            let flags = regs.rdx as u32 as i32;
            match sock_handle(kt, a1 as u64) {
                Err(e) => e,
                Ok(h) => {
                    let stream = match crate::kernel::net::socket_kind(h) {
                        Ok(kind) => kind == crate::kernel::net::SocketKind::Tcp
                            && (!crate::kernel::net::local::is_local(h)
                                || crate::kernel::net::local::socket_type(h) == Ok(1)),
                        Err(err) => return { regs.rax = (-net::errno(err)) as i64 as u64; thread::KernelAction::Done },
                    };
                    let ipc = machine.ipc();
                    let addr_len = (u32::from_le_bytes(ipc[0..4].try_into().unwrap()) as usize).min(128);
                    let mut addr = [0u8; 128];
                    addr[..addr_len].copy_from_slice(&ipc[4..4 + addr_len]);
                    let len = (a2 as usize).min(4096 - 132);
                    let mut data = [0u8; 4096 - 132];
                    data[..len].copy_from_slice(&ipc[132..132 + len]);
                    let r = net::sendto(h, &data[..len], flags, &addr[..addr_len]);
                    if r == -11 && !net::nonblocking(h) && (flags & 0x40) == 0 {
                        -512
                    } else if r >= 0 && stream {
                        r | (1 << 16)
                    } else {
                        r
                    }
                }
            }
        }
        15 => {
            // SYS_LINUX_RECVMSG: a1=fd, a2=cap (<=3952), a3=flags
            // Output: IPC[0..128]=addr, IPC[128..132]=addr_len, IPC[132..136]=orig_len,
            // IPC[136..140]=out_flags, IPC[144..144+copied]=payload
            let cap = (a2 as usize).min(4096 - 144);
            let flags = regs.rdx as u32;
            match sock_handle(kt, a1 as u64) {
                Err(e) => e,
                Ok(h) => {
                    let datagram = match crate::kernel::net::socket_kind(h) {
                        Ok(kind) => kind == crate::kernel::net::SocketKind::Udp,
                        Err(err) => return { regs.rax = (-net::errno(err)) as i64 as u64; thread::KernelAction::Done },
                    };
                    if !datagram && (flags & 0x20) != 0 {
                        -95
                    } else {
                        let mut bytes = alloc::vec![0u8; if datagram { 65536 } else { cap }];
                        let mut address = [0u8; 128];
                        let n = net::recvfrom(h, &mut bytes, (flags & !0x20) as i32, &mut address);
                        if n == -11 && !net::nonblocking(h) && (flags & 0x40) == 0 {
                            -512
                        } else if n < 0 {
                            n
                        } else {
                            let copied = (n as usize).min(cap);
                            let addr_len = net::address_length(h, true) as u32;
                            let out_flags: u32 = if (n as usize) > copied { 0x20 } else { 0 };
                            let orig_len: u32 = if datagram && (flags & 0x20) != 0 { n as u32 } else { copied as u32 };
                            let ipc = machine.ipc();
                            ipc[0..128].copy_from_slice(&address);
                            ipc[128..132].copy_from_slice(&addr_len.to_le_bytes());
                            ipc[132..136].copy_from_slice(&orig_len.to_le_bytes());
                            ipc[136..140].copy_from_slice(&out_flags.to_le_bytes());
                            ipc[144..144 + copied].copy_from_slice(&bytes[..copied]);
                            copied as i32
                        }
                    }
                }
            }
        }
        16 => signals::sigaction_ipc(machine, linux, a1 as usize, a2 != 0),
        17 => signals::sigprocmask_ipc(machine, kt, linux, a1, a2 != 0),
        18 => signals::sigaltstack_ipc(machine, kt, linux, a1 != 0, a2),
        19 => return signals::sigreturn_ipc(machine, kt, linux, regs, a1 != 0),
        20 => return thread::KernelAction::Exit(-11),
        0x100 => {
            // SYS_LINUX32_LEGACY: 32-bit syscall forwarded from Ring-3 linux-vdso32.so.
            let ipc = machine.ipc();
            let nr32 = u32::from_le_bytes(ipc[0..4].try_into().unwrap());
            let args = Args {
                a0: u32::from_le_bytes(ipc[4..8].try_into().unwrap()) as u64,
                a1: u32::from_le_bytes(ipc[8..12].try_into().unwrap()) as u64,
                a2: u32::from_le_bytes(ipc[12..16].try_into().unwrap()) as u64,
                a3: u32::from_le_bytes(ipc[16..20].try_into().unwrap()) as u64,
                a4: u32::from_le_bytes(ipc[20..24].try_into().unwrap()) as u64,
                a5: u32::from_le_bytes(ipc[24..28].try_into().unwrap()) as u64,
            };
            return dispatch_action_with(machine, kt, linux, regs, nr32, args);
        }
        _ => {
            return crate::kernel::os_syscall::dispatch(
                machine,
                kt,
                regs,
                None,
                |_, bytes| {
                    for &b in bytes {
                        lib::log::debug_byte(b);
                    }
                },
                |_, _, _, _, _, _| false,
            );
        }
    };
    regs.rax = res as i64 as u64;
    thread::KernelAction::Done
}

pub fn refresh_system_tasks<A: crate::Core>(threads: &thread::ThreadTable<A>, current: usize, ticks: u64) {
    let _sample = super::event_profile::FileIoScope::start(super::event_profile::TASK_SNAPSHOT, 0);
    crate::kernel::fs::processes::PROCESSES.publish(threads, current, ticks);
    system::refresh_tasks(threads);
}

/// Handle only recognized Linux legacy instruction-fetch entry points.
pub fn try_vsyscall<A: crate::Core>(machine: &mut A, regs: &mut Regs, address: u64, cpu: usize) -> bool {
    vsyscall::emulate(machine, regs, address, cpu)
}

/// Recover from a Ring-3 `#PF` inside `linux-vdso.so` / `linux-vdso32.so` uaccess helpers.
pub fn try_uaccess_fault(linux: &LinuxState, regs: &mut Regs) -> bool {
    vdso::try_uaccess_fault(linux.vdso_base, regs.mode() == crate::UserMode::Mode64, regs)
}

/// Complete a blocked thread's pending pipe read or poll, making it Ready
/// when data arrived. Called from the event loop slice (the thread is not
/// running; `regs` is its live frame).
pub fn complete_pending_io<A: crate::Core>(machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    linux: &mut LinuxState,
    regs: &mut Regs,
) {
    // Lifecycle actions must be dispatched by handle_event, never discarded
    // while polling a blocked process's inactive syscall.
    if parent_death::due(linux) { kt.state = thread::ThreadState::Ready; return; }
    if parent_death::stopped(linux) { kt.state = thread::ThreadState::Blocked; return; }
    if itimer::poll(machine, kt, linux, regs).is_some() { return; }
    if async_io::parked(&linux.async_io) {
        async_io::schedule(machine, kt, linux, regs, false);
        return;
    }
    if let Some((handle, operation)) = linux.pending_flock {
        let result = vfs::flock(handle, operation);
        if result != -11 {
            regs.rax = result as i64 as u64;
            linux.pending_flock = None;
            kt.state = thread::ThreadState::Ready;
        }
        return;
    }
    if let Some(request)=linux.pending_select {
        if let Some(result)=request.step(machine,kt) {regs.rax=result as i64 as u64;linux.pending_select=None;kt.state=thread::ThreadState::Ready;}
        return;
    }
    if let Some(pending) = linux.pending_socket.take() {
        if let Some(result) = pending.step(machine, kt, linux, regs) {
            regs.rax = result as u64;
            kt.state = thread::ThreadState::Ready;
        } else {
            linux.pending_socket = Some(pending);
        }
        return;
    }
    if let Some(ref pr) = linux.pending_read {
        if let thread::FdKind::PipeRead(idx) = pr.fd_kind {
            let (buf_ptr, buf_len) = (pr.buf_ptr, pr.buf_len);
            // buf_ptr is a GUEST virtual address — write through the
            // guest-memory API (the blocked thread stayed the running tid, so
            // its space is the active one). Deref'ing it as a host pointer
            // worked on metal (ring-1 shares the space) but scribbled the
            // host heap on the hosted backends — dash, which blocks inside
            // read() (busybox polls first), was the reproducer.
            let mut tmp = alloc::vec![0u8; buf_len];
            if let Some(n) = crate::kernel::kpipe::read_event(idx, &mut tmp) {
                regs.rax = if high_memory::copy_to(machine, buf_ptr, &tmp[..n]) { n as u64 } else { (-14i64) as u64 };
                linux.pending_read = None;
                kt.state = thread::ThreadState::Ready;
            }
        }
    } else if let Some(ref pp) = linux.pending_poll {
        let ready = run_poll(machine, kt, pp.fds_ptr, pp.nfds);
        if ready > 0 || pp.deadline_ns.is_some_and(|end| crate::kernel::portio::now_ns() >= end) {
            regs.rax = ready as u64;
            linux.pending_poll = None;
            kt.state = thread::ThreadState::Ready;
        }
    }
}

// ENOSYS is a normal feature-probe result. Keep one diagnostic per ABI/number
// instead of formatting and transmitting a line on every failed probe.
static UNIMPLEMENTED: [[core::sync::atomic::AtomicU32; 32]; 2] =
    [const { [const { core::sync::atomic::AtomicU32::new(0) }; 32] }; 2];
fn note_unimplemented(nr: u32, wide: bool) {
    use core::sync::atomic::Ordering;
    let bucket = nr as usize % 1024;
    let mask = 1 << (bucket % 32);
    if UNIMPLEMENTED[usize::from(wide)][bucket / 32].fetch_or(mask, Ordering::Relaxed) & mask == 0 {
        if wide { compact_println!("unimplemented x86_64 syscall {}", nr); }
        else { compact_println!("unimplemented syscall {}", nr); }
    }
}

/// Dispatch returning KernelAction.
pub fn dispatch_action<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &mut LinuxState, regs: &mut Regs) -> thread::KernelAction {
    let args = extract_args(regs);
    let nr = regs.rax as u32;
    dispatch_action_with(machine, kt, linux, regs, nr, args)
}

fn dispatch_action_with<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    linux: &mut LinuxState,
    regs: &mut Regs,
    nr: u32,
    args: Args,
) -> thread::KernelAction {
    let _sample = super::event_profile::SyscallScope::start(nr, regs.mode() == crate::UserMode::Mode64);

    let trace_call = crate::kernel::startup::trace_linux_syscall(nr, regs.mode() == crate::UserMode::Mode64);
    if trace_call {
        linux_trace!("[LINUX] syscall {} a0={:#x} a1={:#x} a2={:#x} tid={}",
            nr, args.a0, args.a1, args.a2, kt.tid);
    }

    let result = if regs.mode() == crate::UserMode::Mode64 {
        if let Some(result) = async_io::call(machine, kt, linux, regs, nr, &args) { result } else { dispatch_nr_64(machine, kt, linux, nr, &args, regs) }
    } else {
        dispatch_nr(machine, kt, linux, nr, &args, regs)
    };

    if regs.mode() == crate::UserMode::Mode64 {
        async_io::after_io(kt, linux, nr, &args, result.retval);
    }

    if result.retval == -11
        && let Some(connect) = blocking_socket_call(machine, kt, nr, args, regs.mode() == crate::UserMode::Mode64)
    {
        let pending = PendingSocket { nr, args,
            mode64: regs.mode() == crate::UserMode::Mode64,
            deadline: connect.then(|| crate::kernel::portio::now_ns().saturating_add(30_000_000_000)),
        };
        if regs.mode() == crate::UserMode::Mode64 {
            async_io::wait_socket(machine, kt, linux, regs, pending);
        } else {
            linux.pending_socket = Some(pending);
            kt.state = thread::ThreadState::Blocked;
        }
        return thread::KernelAction::Done;
    }
    if trace_call { linux_trace!("[LINUX] syscall {} => {}", nr, result.retval); }
    regs.rax = result.retval as u64;
    // A lifecycle action (if the handler asked for one) is executed by the loop
    // after this borrow releases; it wins over a plain switch.
    if let Some(action) = result.action {
        return action;
    }
    async_io::schedule(machine, kt, linux, regs, nr == 24);
    if let Some(action) = parent_death::poll(machine, kt, linux, regs).or_else(|| itimer::poll(machine, kt, linux, regs)) { return action; }
    match result.switch_to {
        Some(next) => thread::KernelAction::Switch(next),
        None => thread::KernelAction::Done,
    }
}

fn dispatch_nr<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &mut LinuxState, nr: u32, a: &Args, regs: &mut Regs) -> SyscallResult {
    let tid = kt.tid as usize;
    match nr {
        1   => sys_exit(machine, tid, a),
        2   => sys_fork(machine, kt, linux, a, regs),
        // read(3) / write(4) handled in Ring-3 linux-vdso32.so
        7   => sys_wait4(machine, kt, a, regs),
        5   => sys_open(machine, kt, linux, a),
        8   => sys_creat(machine, kt, linux, a),
        6   => sys_close(kt, a),
        10 | 40 => sys_path_mutation(machine, &kt.fds[..], linux,a,nr),
        9 => sys_link(machine, kt, linux, a, false),
        303 => sys_link(machine, kt, linux, a, true),
        38 => sys_rename(machine, &kt.fds[..], linux,a),
        37 => sys_kill(a),
        93 => if (a.a1 as i32) < 0 { SyscallResult::val(-EINVAL) } else { sys_ftruncate(kt,a) },
        11  => sys_execve(machine, kt, linux, a, regs),
        12  => sys_chdir(machine, &kt.fds[..], &mut kt.vcpu, linux, a),
        133 => sys_fchdir(kt, linux, a),
        // time(13) handled in Ring-3 linux-vdso32.so
        19  => sys_lseek(kt, a, false),
        20  => SyscallResult::val(kt.tid),
        // Identity is derived from the configured session home.
        24 | 49 => SyscallResult::val(environment::identity().0.min(65534) as i32),
        47 | 50 => SyscallResult::val(environment::identity().1.min(65534) as i32),
        // Init has no parent; other orphans are adopted by init.
        64  => SyscallResult::val(crate::kernel::fs::processes::parent_pid(kt.tid, kt.parent_tid)),
        // i386 getuid32/getgid32/geteuid32/getegid32.
        199 | 201 => SyscallResult::val(environment::identity().0 as i32),
        200 | 202 => SyscallResult::val(environment::identity().1 as i32),
        // setuid32/setgid32/setreuid32/setregid32/setresuid32/setresgid32 —
        // Fixed session identity; reject attempts to impersonate another user.
        203 | 204 | 208 | 210 | 213 | 214 => fixed_identity_change(a, nr),
        57 => sys_setpgid(kt, a),
        65 => SyscallResult::val(process_group::group(kt.tid)),
        66 => SyscallResult::val(process_group::setsid(kt.tid)),
        132 => SyscallResult::val(process_group::group(if a.a0 == 0 { kt.tid } else { a.a0 as i32 })),
        147 => SyscallResult::val(process_group::session(if a.a0 == 0 { kt.tid } else { a.a0 as i32 })),
        33  => sys_access(machine, &kt.fds[..], &mut kt.vcpu, linux, a),
        39 => sys_path_mutation(machine, &kt.fds[..], linux, a, 39),
        60 => sys_umask(linux, a),
        // statfs/fstatfs/statfs64/fstatfs64 handled in Ring-3 linux-vdso32.so
        296 => sys_mkdirat(machine, kt, linux, a),
        42  => sys_pipe(machine, kt, a, false),
        45  => sys_brk(machine, linux, a),
        54  => sys_ioctl(machine, kt, linux, a),
        // pread64(180) / pwrite64(181) / fcntl(55, 221) handled in Ring-3 linux-vdso32.so
        143 => sys_flock(kt, linux, a),
        144 => shared_mapping::msync(linux, a),
        118 | 148 => sys_fsync(kt, a),
        // sendmsg(370) / recvmsg(372) handled in Ring-3 linux-vdso32.so
        15 => sys_chmod(machine, &kt.fds[..], linux, a),
        94 => sys_fchmod(kt, a),
        306 => sys_fchmodat(machine, kt, linux, a, false),
        452 => sys_fchmodat(machine, kt, linux, a, true),
        301 => sys_unlinkat(machine, kt, linux, a),
        302 => sys_renameat(machine, kt, linux, a),
        41  => sys_dup(kt, a),
        63  => sys_dup2(kt, a),
        330 => sys_dup3(kt, a),
        83 => sys_symlink(machine, kt, linux, a, false),
        304 => sys_symlink(machine, kt, linux, a, true),
        85  => sys_readlink(machine, kt, linux, a),
        // Old i386 struct stat — 64-byte layout. busybox/uclibc still uses
        // these and falls back from stat64; without them mode comes back
        // zero and access(X_OK) reports "Permission denied".
        106 => sys_stat_old(machine, kt, linux, a, true),
        107 => sys_stat_old(machine, kt, linux, a, false),
        108 => sys_fstat_old(machine, kt, a),
        91  => sys_munmap(machine, linux, a),
        114 => sys_wait4(machine, kt, a, regs),
        120 => sys_clone(machine, kt, linux, a, regs),
        190 => sys_vfork(a),
        // uname(122) handled in Ring-3 linux-vdso32.so
        125 => sys_mprotect(machine, linux, a),
        140 => sys_llseek(machine, kt, a),
        // readv(145) / writev(146) handled in Ring-3 linux-vdso32.so
        158 => sys_sched_yield(kt, regs),
        162 => sys_nanosleep(),
        168 => sys_poll(machine, kt, linux, a, regs),
        174 => SyscallResult::val(0),
        175 => SyscallResult::val(0),
        183 => sys_getcwd(machine, &mut kt.vcpu, linux, a),
        186 => SyscallResult::val(0),
        192 => sys_mmap2(machine, kt, linux, a, (a.a5 as usize) << 12), // mmap2: offset in 4K pages
        195 => sys_stat64(machine, kt, linux, a, false, true),
        196 => sys_stat64(machine, kt, linux, a, false, false),
        197 => sys_fstat64(machine, kt, a, false),
        220 => sys_getdents64(machine, kt, linux, a),
        219 => madvise::call(machine, linux, a),
        238 => sys_thread_signal(a, false),
        226..=237 => sys_xattr(machine, kt, linux, a, nr - 226),
        240 => SyscallResult::val(0),
        243 => sys_set_thread_area(machine, kt, linux, a),
        252 => sys_exit(machine, tid, a),
        258 => SyscallResult::val(kt.tid),
        // clock_gettime/clock_getres/gettimeofday handled in Ring-3 linux-vdso32.so
        270 => sys_thread_signal(a, true),
        295 => sys_openat(machine, kt, linux, a),
        300 => sys_fstatat64(machine, kt, linux, a, false),
        305 => sys_readlinkat(machine, kt, linux, a),
        331 => sys_pipe(machine, kt, a, true),
        172 => parent_death::prctl(machine, kt, linux, a),
        // ugetrlimit(191) / prlimit64(340) handled in Ring-3 linux-vdso32.so
        436 => close_range::call(kt, linux, a),
        308 => select::call(machine,kt,linux,a,regs,false),
        413 => select::call(machine,kt,linux,a,regs,true),
        // sendmmsg(345) handled in Ring-3 linux-vdso32.so
        318 => vsyscall::getcpu(machine, a, kt.execution_cpu),
        // sysinfo(116) / getrandom(355) handled in Ring-3 linux-vdso32.so
        320 => sys_utimensat(machine, kt, linux, a, false),
        412 => sys_utimensat(machine, kt, linux, a, true),
        383 => sys_statx(machine, kt, linux, a),
        360 => sys_socketpair(machine, kt, a.a0, a.a1, a.a2, a.a3),
        102 => sys_socketcall(machine, kt, linux, a),
        _ => {
            note_unimplemented(nr, false);
            SyscallResult::val(-ENOSYS)
        }
    }
}

/// x86_64 syscall number table (different numbers, same implementations)
fn dispatch_nr_64<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &mut LinuxState, nr: u32, a: &Args, regs: &mut Regs) -> SyscallResult {
    let tid = kt.tid as usize;
    match nr {
        // read(0) / write(1) handled in Ring-3 linux-vdso.so
        2   => sys_open(machine, kt, linux, a),
        85  => sys_creat(machine, kt, linux, a),
        3   => sys_close(kt, a),
        4   => sys_stat64(machine, kt, linux, a, true, true),
        5   => sys_fstat64(machine, kt, a, true),
        6   => sys_stat64(machine, kt, linux, a, true, false),
        7   => sys_poll(machine, kt, linux, a, regs),
        8   => sys_lseek(kt, a, true),
        9   => high_memory::mmap(machine, kt, linux, a), // mmap: offset in bytes
        10  => if a.a0 >= high_memory::START { high_memory::change(machine, a, 1) } else { sys_mprotect(machine, linux, a) },
        11  => sys_munmap(machine, linux, a),
        12  => sys_brk(machine, linux, a),
        // rt_sigaction(13) / rt_sigprocmask(14) / rt_sigreturn(15) / sigaltstack(131) in Ring-3 linux-vdso.so
        16  => sys_ioctl(machine, kt, linux, a),
        // pread64(17) / pwrite64(18) / readv(19) / writev(20) handled in Ring-3 linux-vdso.so
        21  => sys_access(machine, &kt.fds[..], &mut kt.vcpu, linux, a),
        22  => sys_pipe(machine, kt, a, false),
        24  => sys_sched_yield(kt, regs),
        25  => sys_mremap(machine, linux, a),
        26  => shared_mapping::msync(linux, a),
        28  => madvise::call(machine, linux, a),
        // statfs/fstatfs handled in Ring-3 linux-vdso.so
        // fadvise64(221) is advisory.
        332 => sys_statx(machine, kt, linux, a),
        221 => SyscallResult::val(0),
        32  => sys_dup(kt, a),
        33  => sys_dup2(kt, a),
        292 => sys_dup3(kt, a),
        35  => sys_nanosleep(),
        // getitimer(36) / setitimer(38) handled in Ring-3 linux-vdso.so
        39  => SyscallResult::val(kt.tid),
        56  => sys_clone(machine, kt, linux, a, regs),
        57  => sys_fork(machine, kt, linux, a, regs),
        58  => sys_vfork(a),
        59  => sys_execve(machine, kt, linux, a, regs),
        60  => sys_exit(machine, tid, a),
        61  => sys_wait4(machine, kt, a, regs),
        // uname(63) / fcntl(72) handled in Ring-3 linux-vdso.so
        73 => sys_flock(kt, linux, a),
        74 | 75 => sys_fsync(kt, a),
        90 => sys_chmod(machine, &kt.fds[..], linux, a),
        91 => sys_fchmod(kt, a),
        268 => sys_fchmodat(machine, kt, linux, a, false),
        452 => sys_fchmodat(machine, kt, linux, a, true),
        263 => sys_unlinkat(machine, kt, linux, a),
        264 => sys_renameat(machine, kt, linux, a),
        79  => sys_getcwd(machine, &mut kt.vcpu, linux, a),
        80  => sys_chdir(machine, &kt.fds[..], &mut kt.vcpu, linux, a),
        81  => sys_fchdir(kt, linux, a),
        77 => sys_ftruncate(kt,a),
        82 => sys_rename(machine, &kt.fds[..], linux,a),
        95 => sys_umask(linux, a),
        258 => sys_mkdirat(machine, kt, linux, a),
        83 | 84 | 87 => sys_path_mutation(machine, &kt.fds[..], linux, a, match nr { 83 => 39, 84 => 40, _ => 10 }),
        88 => sys_symlink(machine, kt, linux, a, false),
        86 => sys_link(machine, kt, linux, a, false),
        265 => sys_link(machine, kt, linux, a, true),
        266 => sys_symlink(machine, kt, linux, a, true),
        89  => sys_readlink(machine, kt, linux, a),
        // gettimeofday(96) handled in Ring-3 linux-vdso.so
        102 | 107 => SyscallResult::val(environment::identity().0 as i32),
        104 | 108 => SyscallResult::val(environment::identity().1 as i32),
        105 | 106 | 113 | 114 | 117 | 119 => fixed_identity_change(a, nr),
        110 => SyscallResult::val(crate::kernel::fs::processes::parent_pid(kt.tid, kt.parent_tid)),
        109 => sys_setpgid(kt, a),
        111 => SyscallResult::val(process_group::group(kt.tid)),
        112 => SyscallResult::val(process_group::setsid(kt.tid)),
        121 => SyscallResult::val(process_group::group(if a.a0 == 0 { kt.tid } else { a.a0 as i32 })),
        124 => SyscallResult::val(process_group::session(if a.a0 == 0 { kt.tid } else { a.a0 as i32 })),
        62  => sys_kill(a),
        158 => sys_arch_prctl(machine, kt, linux, a, regs),
        200 => sys_thread_signal(a, false),
        188..=199 => sys_xattr(machine, kt, linux, a, nr - 188),
        // time(201) handled in Ring-3 linux-vdso.so
        202 => sys_futex(machine, kt, a),
        217 => sys_getdents64(machine, kt, linux, a),
        218 => SyscallResult::val(kt.tid),
        // clock_gettime(228) / clock_getres(229) handled in Ring-3 linux-vdso.so
        231 => sys_exit(machine, tid, a),
        234 => sys_thread_signal(a, true),
        257 => sys_openat(machine, kt, linux, a),
        262 => sys_fstatat64(machine, kt, linux, a, true),
        267 => sys_readlinkat(machine, kt, linux, a),
        269 => sys_faccessat(machine, &kt.fds[..], linux, a),
        273 => SyscallResult::val(0),       // set_robust_list — no threads share
        280 => sys_utimensat(machine, kt, linux, a, true),
        293 => sys_pipe(machine, kt, a, true),
        294 => SyscallResult::val(-ENOSYS), // inotify_init1: no filesystem event queue yet
        334 => SyscallResult::val(-ENOSYS), // rseq — glibc falls back cleanly
        439 => sys_faccessat(machine, &kt.fds[..], linux, a),
        // getrlimit(97) / prlimit64(302) handled in Ring-3 linux-vdso.so
        436 => close_range::call(kt, linux, a),
        309 => vsyscall::getcpu(machine, a, kt.execution_cpu),
        // sysinfo(99) / getrandom(318) handled in Ring-3 linux-vdso.so
        // Sockets (x86-64 direct numbering).
        41  => sys_socket(kt, a.a0, a.a1, a.a2),
        42  => sys_connect(machine, kt, linux, a.a0, a.a1, a.a2 as usize),
        43  => sys_accept(machine, kt, a.a0, a.a1, a.a2, 0),
        44  => sys_sendto(machine, kt, a.a0, a.a1, a.a2 as usize, a.a3, a.a4, a.a5 as usize),
        // sendmsg(46) / recvmsg(47) / sendmmsg(307) handled in Ring-3 linux-vdso.so
        270 => select::call(machine,kt,linux,a,regs,true),
        45  => sys_recvfrom(machine, kt, a.a0, a.a1, a.a2 as usize, a.a3, a.a4, a.a5),
        48  => sys_shutdown(kt, a.a0, a.a1),
        49  => sys_bind(machine, kt, linux, a.a0, a.a1, a.a2 as usize),
        50  => sys_listen(kt, a.a0, a.a1),
        51  => sys_getsockname(machine, kt, a.a0, a.a1, a.a2, false),
        52  => sys_getsockname(machine, kt, a.a0, a.a1, a.a2, true),
        53  => sys_socketpair(machine, kt, a.a0, a.a1, a.a2, a.a3),
        54  => sys_setsockopt(machine, kt, a.a0, a.a1, a.a2, a.a3, a.a4 as usize),
        55  => sys_getsockopt(machine, kt, a.a0, a.a1, a.a2, a.a3, a.a4),
        288 => sys_accept(machine, kt, a.a0, a.a1, a.a2, a.a3), // accept4
        _ => {
            note_unimplemented(nr, true);
            SyscallResult::val(-ENOSYS)
        }
    }
}

// =============================================================================
// Helpers: C string / path handling
// =============================================================================

/// Resolve a Linux path against `cwd` (leading `/` = absolute, stripped),
/// then follow a directory descriptor link the path continues below
/// (`/proc/self/fd/N/name`), as Linux path walk does.
pub fn resolve_path<'a>(fds: &[thread::FdKind], path: &[u8], cwd: &[u8], buf: &'a mut [u8]) -> &'a [u8] {
    let len = crate::kernel::exec::resolve_path(path, cwd, buf).len();
    let len = proc_fd::follow_directory_link(fds, buf, len);
    &buf[..len]
}

/// Copy a complete mutation path, rejecting overflow before touching the VFS.
fn mutation_path<A: crate::Core>(machine: &mut A, fds: &[thread::FdKind], pointer: u64, base: &[u8]) -> Result<alloc::vec::Vec<u8>, i32> {
    let mut raw = [0; vfs::PATH_KEY_MAX];
    let n = high_memory::copy_cstr(machine, pointer, &mut raw)?;
    if n == raw.len() { return Err(-36); }
    if n == 0 { return Err(-ENOENT); }
    if raw[0] != b'/' && base.len() + n + 1 >= vfs::PATH_KEY_MAX { return Err(-36); }
    let mut path = [0; vfs::PATH_KEY_MAX];
    Ok(resolve_path(fds, &raw[..n], base, &mut path).to_vec())
}

/// Change cwd. Validates directory exists. cwd/cwd_len are mutated in place.
pub fn do_chdir(fds: &[thread::FdKind], path: &[u8], cwd: &mut [u8; vfs::PATH_KEY_MAX], cwd_len: &mut usize) -> i32 {
    if path.is_empty() { return -ENOENT; }
    let required = if path[0] == b'/' { path.len() } else { cwd_len.saturating_add(path.len()).saturating_add(1) };
    if required >= vfs::PATH_KEY_MAX { return -36; }
    let mut buffer = [0; vfs::PATH_KEY_MAX];
    let resolved = resolve_path(fds, path, &cwd[..*cwd_len], &mut buffer);
    let Some(canonical) = vfs::canonical_path(resolved) else { return -ENOENT; };
    if !vfs::dir_exists(&canonical) {
        return if vfs::stat(&canonical, true).is_some() { -20 } else { -ENOENT };
    }
    if canonical.len() >= cwd.len() { return -36; }
    cwd[..canonical.len()].copy_from_slice(&canonical);
    *cwd_len = canonical.len();
    0
}

/// Read argv/envp before exec destroys the caller's address space. Bound both
/// strings and pointer storage, and reject oversized input instead of silently
/// truncating it (notably long shell commands passed as a single argument).
fn read_c_argv<A: crate::Core>(machine: &mut A, mut ptr: u64, wide: bool, budget: &mut usize) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, i32> {
    const MAX_STRING: usize = 32 * 4096; // Linux MAX_ARG_STRLEN, including NUL.
    let mut args = alloc::vec::Vec::new();
    if ptr == 0 { return Ok(args); }
    let word = if wide { 8 } else { 4 };
    loop {
        let mut pointer = [0u8; 8];
        if !high_memory::copy_from(machine, ptr, &mut pointer[..word]) { return Err(14); }
        let mut arg_ptr = u64::from_le_bytes(pointer);
        if arg_ptr == 0 { break; }
        // Charge eight bytes even for an i386 caller: it can exec an ELF64.
        *budget = budget.checked_sub(8).ok_or(7)?;
        let mut arg = alloc::vec::Vec::new();
        loop {
            let mut chunk = [0u8; 256];
            let count = chunk.len().min(4096 - (arg_ptr as usize & 4095))
                .min(MAX_STRING - arg.len()).min(*budget);
            if count == 0 { return Err(7); } // E2BIG, caller remains intact.
            if !high_memory::copy_from(machine, arg_ptr, &mut chunk[..count]) { return Err(14); }
            let length = chunk[..count].iter().position(|&byte| byte == 0);
            let copied = length.unwrap_or(count);
            arg.extend_from_slice(&chunk[..copied]);
            *budget -= copied + usize::from(length.is_some());
            if length.is_some() { break; }
            arg_ptr = arg_ptr.checked_add(count as u64).ok_or(14)?;
        }
        args.push(arg);
        ptr = ptr.checked_add(word as u64).ok_or(14)?;
    }
    Ok(args)
}

// =============================================================================
// Linux-style user stack setup
// =============================================================================

/// Set up the initial user stack in the SysV-i386 layout:
///   [argc] [argv[0]..argv[N-1]] [NULL] [envp[0]..envp[M-1]] [NULL] [auxv...] [AT_NULL]
///   [16 random bytes] [string pool]
///
/// For 64-bit: same layout with 8-byte slots.
pub(crate) fn setup_user_stack<A: crate::Core>(machine: &mut A, _vcpu: &mut Regs, args: &[alloc::vec::Vec<u8>], want_64: bool, extra_auxv: &[(usize, usize)], environment: Option<&[u8]>) -> usize {
    // Write one machine word (4 or 8 bytes, per client bitness) to the stack.
    fn write_word<A: crate::Core>(machine: &mut A, addr: usize, val: usize, want_64: bool) {
        if want_64 { machine.write::<u64>(addr as u64, val as u64); }
        else { machine.write::<u32>(addr as u64, val as u32); }
    }

    let stack_top = elf::USER_STACK_TOP;
    let word = if want_64 { 8usize } else { 4 };
    let mut sp = stack_top;

    // 1. Write NUL-terminated string data at top of stack
    // Environment strings first (they end up at higher addresses)
    let defaults = environment::initial(crate::kernel::dos::c_root().as_bytes(), lib::locale::current().posix);
    // execve supplies the caller's environment exactly, including an empty
    // one. Boot/cross-personality launches synthesize Linux conventions.
    let inherited: alloc::vec::Vec<&[u8]> = environment.map(|block|
        block.split(|&byte| byte == 0).take_while(|entry| !entry.is_empty()).collect()).unwrap_or_default();
    let default_strings: alloc::vec::Vec<&[u8]> = defaults.split(|&byte| byte == 0).take_while(|entry| !entry.is_empty()).collect();
    let env_strings = if environment.is_some() { inherited.as_slice() } else { default_strings.as_slice() };
    let mut env_addrs: alloc::vec::Vec<usize> = alloc::vec::Vec::with_capacity(env_strings.len());
    for &env in env_strings.iter().rev() {
        sp -= env.len() + 1;
        machine.copy_to(sp as u64, env);
        machine.write::<u8>((sp + env.len()) as u64, 0);
        env_addrs.push(sp);
    }
    env_addrs.reverse();

    // Argv strings
    let mut string_addrs: alloc::vec::Vec<usize> = alloc::vec::Vec::with_capacity(args.len());
    for arg in args.iter().rev() {
        sp -= arg.len() + 1; // +1 for NUL
        machine.copy_to(sp as u64, arg);
        machine.write::<u8>((sp + arg.len()) as u64, 0); // NUL terminator
        string_addrs.push(sp);
    }
    string_addrs.reverse();

    // 2. Write 16 bytes of "random" data for AT_RANDOM
    sp &= !(word - 1); // align
    sp -= 16;
    let random_addr = sp;
    for i in 0..4 {
        machine.write::<u32>((sp + i * 4) as u64, thread::prng() as u32);
    }

    // 3. Build the auxiliary vector. The caller supplies the dynamic-linker
    // entries (AT_PHDR/PHENT/PHNUM/BASE/ENTRY + the id/cap tags) in
    // `extra_auxv`; we append the ones needing stack-internal addresses
    // (AT_PAGESZ, AT_RANDOM, AT_EXECFN) and the AT_NULL terminator. A static
    // exec also supplies its program headers so libc can discover PT_TLS.
    let mut auxv: alloc::vec::Vec<(usize, usize)> = alloc::vec::Vec::new();
    auxv.extend_from_slice(extra_auxv);
    let (uid, gid) = environment::identity();
    auxv.extend_from_slice(&[(11, uid as usize), (12, uid as usize), (13, gid as usize), (14, gid as usize)]);
    auxv.push((6, 4096));         // AT_PAGESZ
    auxv.push((25, random_addr)); // AT_RANDOM
    if let Some(&a0) = string_addrs.first() {
        auxv.push((31, a0));      // AT_EXECFN — argv[0] string
    }
    auxv.push((0, 0));            // AT_NULL terminator

    // 4. Compute total header size and align.
    // Layout from sp downward: argc, argv[0..N], NULL, envp[0..M], NULL, auxv.
    let header_words = 1 /*argc*/ + args.len() + 1 /*NULL*/
        + env_addrs.len() + 1 /*envp NULL*/
        + auxv.len() * 2;
    sp -= header_words * word;
    sp &= !0xF; // 16-byte align

    let base = sp;
    let mut pos = base;

    // argc
    write_word(machine, pos, args.len(), want_64);
    pos += word;
    // argv[0..N-1], NULL
    for &addr in &string_addrs {
        write_word(machine, pos, addr, want_64);
        pos += word;
    }
    write_word(machine, pos, 0, want_64);
    pos += word;
    // envp[0..M-1], NULL
    for &addr in &env_addrs {
        write_word(machine, pos, addr, want_64);
        pos += word;
    }
    write_word(machine, pos, 0, want_64);
    pos += word;
    // auxv (terminated by the AT_NULL already pushed)
    for (tag, val) in auxv {
        write_word(machine, pos, tag, want_64);
        write_word(machine, pos + word, val, want_64);
        pos += word * 2;
    }

    base // return sp
}

// =============================================================================
// ELF exec — called from kernel exec fan-out
// =============================================================================

/// Load an ELF binary into the current address space and initialize the thread.
/// Caller must have already cleaned/prepared the address space.
pub(crate) fn exec_elf_image_into<A: crate::Core>(machine: &mut A, threads: &mut thread::ThreadTable<A>, tid: usize, data: &crate::kernel::exec::ExecutableImage, path: &[u8], args: &[alloc::vec::Vec<u8>], environment: Option<&[u8]>) -> Result<(), i32> {
    exec_elf_source_into(machine, threads, tid, data, data.source.as_ref(), path, args, environment)
}

#[allow(clippy::too_many_arguments)]
fn exec_elf_source_into<A: crate::Core>(machine: &mut A, threads: &mut thread::ThreadTable<A>, tid: usize, data: &[u8], source: Option<&crate::kernel::exec::ExecutableFile>, path: &[u8], args: &[alloc::vec::Vec<u8>], environment: Option<&[u8]>) -> Result<(), i32> {
    // PIE main + dynamic linker load bases. Kept in the low user region
    // (< USER_STACK_TOP) so they don't need the high 64-bit VA range; ld.so
    // mmaps the shared libraries between these and the stack.
    const PIE_BASE: usize = 0x0800_0000;     // 128 MiB — main PIE load bias
    const INTERP_BASE: usize = 0x4000_0000;  // 1 GiB — dynamic-linker load bias

    // Refuse a 64-bit image the backend can't execute (ENOEXEC) — running
    // x86-64 code misdecoded as i386 is never useful. execve pre-checks this
    // before its point of no return; this catches direct/boot launches.
    if elf::is_class64(data) && !machine.user_64_supported() {
        return Err(ENOEXEC);
    }

    // Peek dynamic info before loading so we know whether to apply a bias and
    // whether to bring in the interpreter.
    let (is_pie, interp_path) = elf::dyn_info(data).map_err(|_| 8)?;

    let current = thread::get_thread(threads, tid).unwrap();

    foreground_console(tid);

    // Both static and dynamic PIE must stay clear of the low BIOS/VGA and
    // hosted trap-workspace mappings. Static musl relocates itself using auxv.
    let main_bias = if is_pie { PIE_BASE } else { 0 };
    let loaded = elf::load_elf_source(machine, data, main_bias, source).map_err(|_| 8)?;
    let want_64 = loaded.class == elf::ElfClass::Elf64;

    // Dynamic: load the interpreter (ld.so) at INTERP_BASE and build the full
    // auxv so it can self-relocate, relocate the program, and load its libs.
    // ld.so runs first, so the CPU entry is the interpreter's. Static: jump
    // straight to the program entry with a minimal auxv.
    let mut occupied_ranges = alloc::vec::Vec::new();
    let (cpu_entry, mut extra_auxv): (u64, alloc::vec::Vec<(usize, usize)>) = if let Some(ip) = &interp_path {
        // PT_INTERP is an absolute path in the (unified) root filesystem, e.g.
        // "/lib64/ld-linux-x86-64.so.2" → VFS "lib64/ld-linux-x86-64.so.2".
        let mut s: &[u8] = ip;
        while s.first() == Some(&b'/') { s = &s[1..]; }
        let interp_data = crate::kernel::exec::load_executable_resolved(s).map_err(|_| 8)?;
        let interp_loaded = elf::load_elf_source(machine, &interp_data, INTERP_BASE, interp_data.source.as_ref()).map_err(|_| 8)?;
        occupied_ranges.push((INTERP_BASE, interp_loaded.max_vaddr));
        let aux = alloc::vec![
            (3usize, loaded.phdr_vaddr),  // AT_PHDR
            (4, loaded.phentsize),        // AT_PHENT
            (5, loaded.phnum),            // AT_PHNUM
            (7, INTERP_BASE),             // AT_BASE — dynamic-linker load base
            (9, loaded.entry as usize),   // AT_ENTRY — program entry (biased)
            (16, 0),                      // AT_HWCAP
            (17, 100),                    // AT_CLKTCK
            (23, 0),                      // AT_SECURE
        ];
        (interp_loaded.entry, aux)
    } else {
        // Static libc also uses the program headers to discover PT_TLS.
        // Omitting these silently gives pthreads undersized TLS blocks.
        (loaded.entry, alloc::vec![
            (3, loaded.phdr_vaddr), (4, loaded.phentsize), (5, loaded.phnum),
            (9, loaded.entry as usize),
        ])
    };

    let mut user_int_ldt = [0u64; arch_abi::USER_INT_LDT_IDX + 1];
    let (vdso_base, vdso_size) = if want_64 {
        if let Some(base) = vdso::install64(machine, loaded.max_vaddr, &mut occupied_ranges) {
            if crate::kernel::platform::user_tsc_clock().is_some() {
                extra_auxv.push((33, base)); // AT_SYSINFO_EHDR
            }
            (base, vdso::IMAGE64_END)
        } else {
            (0, 0)
        }
    } else if let Some(base) = vdso::install32(machine, loaded.max_vaddr, &mut occupied_ranges, &mut user_int_ldt) {
        (base, vdso::IMAGE32_SIZE)
    } else {
        (0, 0)
    };

    process_group::exec(current.kernel.tid);
    let sp = setup_user_stack(machine, &mut current.kernel.vcpu, args, want_64, &extra_auxv, environment);
    if want_64 {
        thread::init_process_thread_64(current, cpu_entry, sp as u64);
    } else {
        thread::init_process_thread(current, cpu_entry as u32, sp as u32);
    }

    if let thread::Personality::Linux(l) = &mut current.personality {
        l.occupied_ranges = occupied_ranges;
        l.heap_base = loaded.max_vaddr;
        l.heap_end = loaded.max_vaddr;
        l.mmap_cursor = elf::USER_STACK_TOP - 0x0100_0000;
        l.vdso_base = vdso_base;
        l.vdso_size = vdso_size;
        l.user_int_ldt = user_int_ldt;
        l.on_resume(machine);
        l.high_mappings = high_memory::State::new();
        let canonical = vfs::canonical_path(path);
        l.set_exec_path(canonical.as_deref().unwrap_or(path));
    }

    Ok(())
}

// =============================================================================
// Syscall handlers
// =============================================================================

/// exit(1) / exit_group(252)
fn sys_exit<A: crate::Core>(_machine: &mut A, _tid: usize, a: &Args) -> SyscallResult {
    let code = a.a0 as u8 as i32;
    // exit_thread (zombie slot + parent wake + cleanup) runs in the executor's
    // Exit arm, after the kt borrow releases — not inline under it.
    SyscallResult::act(0, thread::KernelAction::Exit(code))
}

/// fork(2) — return a Fork action; `handle_fork` does the COW clone in the
/// executor after the kt borrow releases.
fn sys_fork<A: crate::Core>(_machine: &mut A, _kt: &mut thread::KernelThread<A>, _linux: &mut LinuxState, _a: &Args, _regs: &mut Regs) -> SyscallResult {
    SyscallResult::act(0, thread::KernelAction::Fork { on_done: fork_set_retval, child_stack: 0, shared_until_exec: false })
}

/// Share the live address space while the parent is suspended, until exec/exit.
fn sys_vfork(_a: &Args) -> SyscallResult {
    SyscallResult::act(0, thread::KernelAction::Fork {
        on_done: fork_set_retval, child_stack: 0, shared_until_exec: true,
    })
}

/// Process clone, including the CLONE_VM | CLONE_VFORK | SIGCHLD spawn mode.
fn sys_clone<A: crate::Core>(_machine: &mut A, _kt: &mut thread::KernelThread<A>, _linux: &mut LinuxState, a: &Args, _regs: &mut Regs) -> SyscallResult {
    let shared_until_exec = a.a0 == 0x4111;
    if a.a0 & 0x100 != 0 && !shared_until_exec { return SyscallResult::val(-EINVAL); }
    SyscallResult::act(0, thread::KernelAction::Fork { on_done: fork_set_retval, child_stack: a.a1 as usize, shared_until_exec })
}

/// Write a fork/clone return value (child tid, or -errno) into the parent's
/// live frame — the `Fork` action's `on_done` callback.
fn fork_set_retval(regs: &mut Regs, ret: i32) {
    regs.rax = ret as i64 as u64;
}

/// Identity switching is unsupported; allow only requests retaining the
/// session's real/effective/saved IDs, including the multi-ID keep sentinel.
fn fixed_identity_change(a: &Args, nr: u32) -> SyscallResult {
    let (uid, gid) = environment::identity();
    let id = if matches!(nr, 105 | 113 | 117 | 203 | 208 | 213) { uid } else { gid };
    let count = match nr { 105 | 106 | 213 | 214 => 1, 113 | 114 | 203 | 204 => 2, _ => 3 };
    let allowed = [a.a0, a.a1, a.a2][..count].iter()
        .all(|value| *value as u32 == id || (count != 1 && *value as u32 == u32::MAX));
    SyscallResult::val(if allowed { 0 } else { -1 }) // EPERM: no identity switching.
}

fn sys_setpgid<A: crate::Core>(kt: &thread::KernelThread<A>, a: &Args) -> SyscallResult {
    SyscallResult::val(process_group::setpgid(kt.tid, a.a0 as i32, a.a1 as i32))
}

fn sys_thread_signal(a: &Args, grouped: bool) -> SyscallResult {
    let group = grouped.then_some(a.a0 as i32);
    let target = if grouped { a.a1 } else { a.a0 } as i32;
    let signal = if grouped { a.a2 } else { a.a1 } as i32;
    if target <= 0 || group.is_some_and(|pid| pid <= 0) || !(0..=64).contains(&signal) {
        return SyscallResult::val(-EINVAL);
    }
    SyscallResult::act(0, thread::KernelAction::ThreadSignal { group, target, signal: signal as u8 })
}

fn sys_kill(a: &Args) -> SyscallResult {
    // Syscall arguments are C ints, including on the x86-64 ABI.
    let signal = a.a1 as i32;
    if !(0..=64).contains(&signal) { return SyscallResult::val(-EINVAL); }
    SyscallResult::act(0, thread::KernelAction::Signal { pid: a.a0 as i32, signal: signal as u8 })
}

/// Executor for `KernelAction::Fork`: COW-clone the current process. Runs in
/// the event loop after the handler's `kt`/`linux` borrow released, so it can
/// hold both the parent and the new child slot at once. `vcpu` is the live
/// (parent) frame. Returns the child tid to switch to (child runs first), or
/// None on failure (stay on the parent).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(crate) fn handle_fork<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    vcpu: &mut Regs,
    parent_tid: usize,
    child_stack: usize,
    shared_until_exec: bool,
    on_done: fn(&mut Regs, i32),
) -> Option<usize> {
    let mut child_root = A::AddressSpace::default();
    if !shared_until_exec { crate::kernel::memory::fork(machine, &mut child_root); }

    let child_tid = match thread::create_thread(threads, machine, Some(parent_tid), child_root, true) {
        Some(t) => t.kernel.tid as usize,
        None => { on_done(vcpu, -ENOMEM); return None; }
    };

    let (parent, child) = thread::get_two_threads(threads, parent_tid, child_tid);

    // Child resumes at the parent's fork() call site, returning 0.
    child.kernel.vcpu.regs = *vcpu;
    child.kernel.vcpu.regs.rax = 0;
    if child_stack != 0 {
        child.kernel.vcpu.regs.frame.rsp = child_stack as u64;
    }

    let mut snapshot = machine.clean_fx_template();
    machine.switch_fx(&mut snapshot);
    child.kernel.fx_state = snapshot;
    machine.switch_fx(&mut snapshot);
    parent.kernel.dup_all_fds(&mut child.kernel);
    if !shared_until_exec {
        parent.kernel.fork_pipes(machine, &mut child.kernel);
    }
    if let thread::Personality::Dos(pd) = &parent.personality {
        let child_space = core::mem::take(&mut child.kernel.vcpu.space);
        let parent_space = machine.activate(child_space);
        let child_dos = pd.fork_into(machine);
        child.kernel.vcpu.space = machine.activate(parent_space);
        child.personality = thread::Personality::Dos(child_dos);
    }
    if let (thread::Personality::Linux(pl), thread::Personality::Linux(cl)) =
        (&parent.personality, &mut child.personality)
    {
        cl.vfork_parent = shared_until_exec.then_some(parent_tid);
        cl.parent_creator = Some(async_io::current_id(&pl.async_io, parent.kernel.tid));
        cl.heap_base = pl.heap_base;
        cl.heap_end = pl.heap_end;
        cl.mmap_cursor = pl.mmap_cursor;
        cl.vdso_base = pl.vdso_base;
        cl.vdso_size = pl.vdso_size;
        cl.user_int_ldt = pl.user_int_ldt;
        cl.high_mappings = pl.high_mappings.clone();
        cl.occupied_ranges = pl.occupied_ranges.clone();
        cl.shared_mappings = pl.shared_mappings.fork();
        cl.anonymous_mappings = pl.anonymous_mappings.clone();
        cl.signals = signals::fork(&pl.signals, async_io::current_id(&pl.async_io, parent.kernel.tid), child.kernel.tid);
        cl.tls_entry = pl.tls_entry;
        cl.tls_base = pl.tls_base;
        cl.tls_limit = pl.tls_limit;
        cl.tls_limit_in_pages = pl.tls_limit_in_pages;
        cl.cwd = pl.cwd;
        cl.cwd_len = pl.cwd_len;
        cl.creation_mask = pl.creation_mask;
        cl.exec_path = pl.exec_path;
        cl.exec_path_len = pl.exec_path_len;
        cl.tty = pl.tty.clone();
        cl.keyboard = pl.keyboard.clone();
        cl.async_io = async_io::fork_state(&pl.async_io);
    }

    parent.kernel.state = if shared_until_exec { thread::ThreadState::Blocked } else { thread::ThreadState::Ready };
    if shared_until_exec {
        // Park the live shared space in the child. The ordinary switch will
        // save an empty space in the suspended parent, preserving one owner.
        child.kernel.vcpu.space = machine.activate(A::AddressSpace::default());
    }
    foreground_console(child_tid);
    on_done(vcpu, child_tid as i32);
    Some(child_tid)
}

/// Return the shared image to its suspended owner before child exec/exit
/// frees memory. A failed exec never reaches this point, so spawn's error
/// write remains visible in the parent's original address space.
pub(crate) fn release_vfork<A: crate::Core>(machine: &mut A, threads: &mut thread::ThreadTable<A>, tid: usize) {
    let parent_tid = match &mut threads[tid].personality {
        thread::Personality::Linux(linux) => linux.vfork_parent.take(),
        _ => None,
    };
    let Some(parent_tid) = parent_tid else { return; };
    let shared = machine.activate(A::AddressSpace::default());
    let (child, parent) = thread::get_two_threads(threads, tid, parent_tid);
    // The inherited CPU was required only while borrowing the parent's image.
    // An exec creates an independent process which the scheduler can balance.
    child.kernel.execution_cpu = usize::MAX;
    parent.kernel.vcpu.space = shared;
    if let (thread::Personality::Linux(cl), thread::Personality::Linux(pl)) = (&child.personality, &mut parent.personality) {
        pl.heap_base = cl.heap_base;
        pl.heap_end = cl.heap_end;
        pl.mmap_cursor = cl.mmap_cursor;
        pl.vdso_base = cl.vdso_base;
        pl.vdso_size = cl.vdso_size;
        pl.user_int_ldt = cl.user_int_ldt;
        pl.high_mappings = cl.high_mappings.clone();
        pl.occupied_ranges = cl.occupied_ranges.clone();
        let mappings = cl.shared_mappings.fork();
        pl.release_mappings(machine);
        pl.shared_mappings = mappings;
        pl.anonymous_mappings = cl.anonymous_mappings.clone();
    }
    parent.kernel.state = thread::ThreadState::Ready;
}

/// read(3)
/// Terminal queries reply through the same input endpoint as keyboard bytes.
fn terminal_responses<A: crate::Core>(kt: &thread::KernelThread<A>) {
    let mut reply = [0; 64];
    let n = lib::term::take_response(&mut reply);
    if let FdKind::PipeRead(pipe) = kt.fds[0] && n > 0 {
        crate::kernel::kpipe::write(pipe, &reply[..n]);
    }
}

/// open(5)
fn sys_open<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &LinuxState, a: &Args) -> SyscallResult {
    sys_open_from(machine, kt, linux, a, linux.cwd_str())
}

fn sys_creat<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &LinuxState, a: &Args) -> SyscallResult {
    sys_open(machine, kt, linux, &Args { a1: 0x241, a2: a.a1, ..*a }) // O_WRONLY | O_CREAT | O_TRUNC
}

fn sys_open_from<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &LinuxState, a: &Args, base: &[u8]) -> SyscallResult {
    const O_DIRECTORY: u32 = 0x10000;
    const O_TMPFILE_BIT: u32 = 0x400000;
    let flags = a.a1 as u32;
    let path_ptr = a.a0;
    let mut path_buf = [0u8; vfs::PATH_KEY_MAX];
    let path_len = match high_memory::copy_cstr(machine, path_ptr, &mut path_buf) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if path_len == path_buf.len() { return SyscallResult::val(-36); }
    if path_len == 0 { return SyscallResult::val(-ENOENT); }
    let path = &path_buf[..path_len];

    let mut buf = [0u8; vfs::PATH_KEY_MAX];
    let resolved = resolve_path(&kt.fds[..], path, base, &mut buf);

    if flags & O_TMPFILE_BIT != 0 {
        if flags & O_DIRECTORY == 0 || !matches!(flags & 3, 1 | 2) || flags & 0x40 != 0 {
            return SyscallResult::val(-EINVAL);
        }
        // The VFS cannot create an unnamed inode. Let callers fall back to
        // creating and unlinking a named file.
        return SyscallResult::val(if proc_fd::is_dir(resolved) || vfs::dir_exists(resolved) {
            -95 // EOPNOTSUPP
        } else if vfs::path_exists(resolved) {
            -20 // ENOTDIR
        } else {
            -ENOENT
        });
    }

    if let Some(result) = proc_fd::open_pipe(kt, resolved, a.a1 as u32) {
        return SyscallResult::val(result);
    }

    // Directories: the fd records WHICH directory was opened (dir-handle
    // table) so getdents64 lists it — `ls /path` opens an fd on /path.
    if proc_fd::is_dir(resolved) || vfs::dir_exists(resolved) {
        return match kt.alloc_fd(3) {
            Some(fd) => {
                let handle = vfs::open_dir_handle(resolved);
                if handle < 0 {
                    return SyscallResult::val(handle); // EMFILE
                }
                kt.fds[fd] = thread::FdKind::Dir { handle, next: 0 };
                linux_trace!("[LINUX] directory open {} fd={} handle={}",
                    core::str::from_utf8(resolved).unwrap_or("<non-UTF8>"), fd, handle);
                SyscallResult::val(fd as i32)
            }
            None => SyscallResult::val(-24), // EMFILE
        };
    }

    let exists = vfs::path_exists(resolved);
    if flags & 0xc0 == 0xc0 && exists { return SyscallResult::val(-17); } // O_CREAT|O_EXCL
    if !exists && flags & 0x40 == 0 { return SyscallResult::val(-ENOENT); }
    if flags & O_DIRECTORY != 0 {
        linux_trace!("[LINUX] open O_DIRECTORY rejected {}", core::str::from_utf8(resolved).unwrap_or("<non-UTF8>"));
        return SyscallResult::val(-20);
    } // O_DIRECTORY
    let handle = if !exists {
        vfs::create_to_handle_mode(resolved, a.a2 as u32 & 0o7777 & !linux.creation_mask)
    } else if flags & 0x200 != 0 {
        vfs::create_to_handle(resolved)
    } else {
        vfs::open_to_handle(resolved)
    };
    if handle < 0 { return SyscallResult::val(handle); }
    if !exists {
        let rc = vfs::set_handle_mode(handle, a.a2 as u32 & 0o7777 & !linux.creation_mask);
        if rc < 0 {
            vfs::close_vfs_handle(handle);
            vfs::delete(resolved);
            return SyscallResult::val(rc);
        }
    }
    let access = match flags & 3 {
        0 => vfs::OpenAccess::Read, 1 => vfs::OpenAccess::Write, _ => vfs::OpenAccess::ReadWrite,
    };
    let rc = vfs::configure_handle_access(handle, access);
    if rc < 0 {
        vfs::close_vfs_handle(handle);
        return SyscallResult::val(rc);
    }

    vfs::set_handle_append(handle, flags & 0x400 != 0);

    match kt.alloc_fd(3) {
        Some(fd) => {
            kt.fds[fd] = thread::FdKind::Vfs(handle);
            kt.cloexec.set(fd, flags & 0x80000 != 0);
            SyscallResult::val(fd as i32)
        }
        None => {
            vfs::close_vfs_handle(handle);
            SyscallResult::val(-24) // EMFILE
        }
    }
}

/// close(6)
fn sys_close<A: crate::Core>(kt: &mut thread::KernelThread<A>, a: &Args) -> SyscallResult {
    let fd = a.a0 as usize;
    if fd >= thread::MAX_FDS { return SyscallResult::val(-EBADF); }
    if kt.fds[fd].is_none() { return SyscallResult::val(-EBADF); }
    kt.close_fd(fd);
    SyscallResult::val(0)
}

// =============================================================================
// Sockets — hosted std::net or the native Ethernet/IP stack. Native blocking
// calls suspend through pending_socket while the event loop services the NIC.
// =============================================================================

mod socket;
use socket as net;

/// The i386 `socketcall(2)` multiplexer (nr 102): `a0` = subcall, `a1` = a
/// pointer to a packed array of native-word (32-bit here) arguments. x86-64
/// reaches the same shared handlers via direct syscalls.
fn sys_socketcall<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &LinuxState, a: &Args) -> SyscallResult {
    let call = a.a0 as u32;
    let argp = a.a1;
    let mut raw = [0u8; 24]; // up to 6 u32 args
    machine.copy_from(argp, &mut raw);
    let g = |i: usize| u32::from_le_bytes([raw[i*4], raw[i*4+1], raw[i*4+2], raw[i*4+3]]) as u64;
    match call {
        1  => sys_socket(kt, g(0), g(1), g(2)),
        2  => sys_bind(machine, kt, linux, g(0), g(1), g(2) as usize),
        3  => sys_connect(machine, kt, linux, g(0), g(1), g(2) as usize),
        4  => sys_listen(kt, g(0), g(1)),
        5  => sys_accept(machine, kt, g(0), g(1), g(2), 0),
        6  => sys_getsockname(machine, kt, g(0), g(1), g(2), false),
        7  => sys_getsockname(machine, kt, g(0), g(1), g(2), true),
        8  => sys_socketpair(machine, kt, g(0), g(1), g(2), g(3)),
        9  => sys_sendto(machine, kt, g(0), g(1), g(2) as usize, g(3), 0, 0),
        10 => sys_recvfrom(machine, kt, g(0), g(1), g(2) as usize, g(3), 0, 0),
        11 => sys_sendto(machine, kt, g(0), g(1), g(2) as usize, g(3), g(4), g(5) as usize),
        12 => sys_recvfrom(machine, kt, g(0), g(1), g(2) as usize, g(3), g(4), g(5)),
        13 => sys_shutdown(kt, g(0), g(1)),
        14 => sys_setsockopt(machine, kt, g(0), g(1), g(2), g(3), g(4) as usize),
        15 => sys_getsockopt(machine, kt, g(0), g(1), g(2), g(3), g(4)),
        18 => sys_accept(machine, kt, g(0), g(1), g(2), g(3)), // accept4
        _  => SyscallResult::val(-ENOSYS),
    }
}

/// Resolve an fd to its backend socket handle.
fn sock_handle<A: crate::Core>(kt: &thread::KernelThread<A>, fd: u64) -> Result<i32, i32> {
    let fd = fd as usize;
    if fd >= thread::MAX_FDS { return Err(-EBADF); }
    match kt.fds[fd] {
        thread::FdKind::Socket(h) => Ok(h),
        thread::FdKind::None => Err(-EBADF),
        _ => Err(-ENOTSOCK),
    }
}

/// Copy a `sockaddr` of `len` bytes from guest memory (capped).
fn read_sockaddr<A: crate::Core>(machine: &mut A, ptr: u64, len: usize) -> ([u8; 128], usize) {
    let n = len.min(128);
    let mut addr = [0u8; 128];
    if ptr != 0 && n > 0 { machine.copy_from(ptr, &mut addr[..n]); }
    (addr, n)
}

fn sys_socket<A: crate::Core>(kt: &mut thread::KernelThread<A>, domain: u64, ty: u64, proto: u64) -> SyscallResult {
    let h = net::socket(domain as i32, ty as i32, proto as i32, kt.tid);
    if h < 0 { return SyscallResult::val(h); }
    match kt.alloc_fd(3) {
        Some(fd) => {
            kt.fds[fd] = thread::FdKind::Socket(h);
            kt.cloexec.set(fd, ty & 0x80000 != 0);
            SyscallResult::val(fd as i32)
        }
        None => { net::close(h); SyscallResult::val(-EMFILE) }
    }
}

fn sys_socketpair<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, domain: u64, ty: u64, proto: u64, out: u64) -> SyscallResult {
    let (one, two) = match net::socketpair(domain as i32, ty as i32, proto as i32, kt.tid) {
        Ok(pair) => pair, Err(e) => return SyscallResult::val(e),
    };
    let Some(first) = kt.alloc_fd(0) else {
        net::close(one); net::close(two); return SyscallResult::val(-EMFILE);
    };
    kt.fds[first] = FdKind::Socket(one);
    let Some(second) = kt.alloc_fd(0) else {
        kt.fds[first] = FdKind::None;
        net::close(one); net::close(two); return SyscallResult::val(-EMFILE);
    };
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&(first as i32).to_le_bytes());
    bytes[4..].copy_from_slice(&(second as i32).to_le_bytes());
    if !high_memory::copy_to(machine, out, &bytes) {
        kt.fds[first] = FdKind::None;
        net::close(one); net::close(two); return SyscallResult::val(-EFAULT);
    }
    kt.fds[second] = FdKind::Socket(two);
    kt.cloexec.set(first, ty & 0x80000 != 0);
    kt.cloexec.set(second, ty & 0x80000 != 0);
    SyscallResult::val(0)
}

fn sys_connect<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &LinuxState, fd: u64, addr_ptr: u64, addr_len: usize) -> SyscallResult {
    let h = match sock_handle(kt, fd) { Ok(h) => h, Err(e) => return SyscallResult::val(e) };
    let (addr, n) = read_sockaddr(machine, addr_ptr, addr_len);
    SyscallResult::val(net::connect(&kt.fds[..], h, &addr[..n], kt.tid, linux))
}

fn sys_bind<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &LinuxState, fd: u64, addr_ptr: u64, addr_len: usize) -> SyscallResult {
    let h = match sock_handle(kt, fd) { Ok(h) => h, Err(e) => return SyscallResult::val(e) };
    let (addr, n) = read_sockaddr(machine, addr_ptr, addr_len);
    SyscallResult::val(net::bind(&kt.fds[..], h, &addr[..n], linux))
}

fn sys_listen<A: crate::Core>(kt: &mut thread::KernelThread<A>, fd: u64, backlog: u64) -> SyscallResult {
    let h = match sock_handle(kt, fd) { Ok(h) => h, Err(e) => return SyscallResult::val(e) };
    SyscallResult::val(net::listen(h, backlog as i32, kt.tid))
}

fn sys_accept<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, fd: u64, addr_ptr: u64, addrlen_ptr: u64, flags: u64) -> SyscallResult {
    if flags & !(0x800 | 0x80000) != 0 { return SyscallResult::val(-EINVAL); }
    let h = match sock_handle(kt, fd) { Ok(h) => h, Err(e) => return SyscallResult::val(e) };
    let mut addr = [0u8; 128];
    let nh = net::accept(h, &mut addr);
    if nh < 0 { return SyscallResult::val(nh); }
    write_sockaddr_out(machine, addr_ptr, addrlen_ptr, &addr, net::address_length(nh, true));
    match kt.alloc_fd(3) {
        Some(newfd) => {
            kt.fds[newfd] = thread::FdKind::Socket(nh);
            net::set_nonblocking(nh, flags & 0x800 != 0);
            kt.cloexec.set(newfd, flags & 0x80000 != 0);
            SyscallResult::val(newfd as i32)
        }
        None => { net::close(nh); SyscallResult::val(-EMFILE) }
    }
}

#[allow(clippy::too_many_arguments)]
fn sys_sendto<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, fd: u64, buf_ptr: u64, len: usize, flags: u64, addr_ptr: u64, addr_len: usize) -> SyscallResult {
    let h = match sock_handle(kt, fd) { Ok(h) => h, Err(e) => return SyscallResult::val(e) };
    let mut data = alloc::vec![0u8; len.min(65536)];
    machine.copy_from(buf_ptr, &mut data);
    let (addr, n) = read_sockaddr(machine, addr_ptr, addr_len);
    SyscallResult::val(net::sendto(h, &data, flags as i32, &addr[..n]))
}

#[allow(clippy::too_many_arguments)]
fn sys_recvfrom<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, fd: u64, buf_ptr: u64, len: usize, flags: u64, addr_ptr: u64, addrlen_ptr: u64) -> SyscallResult {
    let h = match sock_handle(kt, fd) { Ok(h) => h, Err(e) => return SyscallResult::val(e) };
    let mut data = alloc::vec![0u8; len.min(65536)];
    let mut addr = [0u8; 128];
    let n = net::recvfrom(h, &mut data, flags as i32, &mut addr);
    if n < 0 { return SyscallResult::val(n); }
    machine.copy_to(buf_ptr, &data[..n as usize]);
    write_sockaddr_out(machine, addr_ptr, addrlen_ptr, &addr, net::address_length(h, true));
    SyscallResult::val(n)
}

fn sys_setsockopt<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, fd: u64, level: u64, optname: u64, opt_ptr: u64, opt_len: usize) -> SyscallResult {
    let h = match sock_handle(kt, fd) { Ok(h) => h, Err(e) => return SyscallResult::val(e) };
    let (opt, n) = read_sockaddr(machine, opt_ptr, opt_len);
    SyscallResult::val(net::setsockopt(h, level as i32, optname as i32, &opt[..n]))
}

/// `getsockname` (peer=false) / `getpeername` (peer=true).
fn sys_getsockname<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, fd: u64, addr_ptr: u64, addrlen_ptr: u64, peer: bool) -> SyscallResult {
    let h = match sock_handle(kt, fd) { Ok(h) => h, Err(e) => return SyscallResult::val(e) };
    let mut addr = [0u8; 128];
    let r = if peer { net::getpeername(h, &mut addr) } else { net::getsockname(h, &mut addr) };
    if r < 0 { return SyscallResult::val(r); }
    write_sockaddr_out(machine, addr_ptr, addrlen_ptr, &addr, net::address_length(h, peer));
    SyscallResult::val(0)
}

fn sys_shutdown<A: crate::Core>(kt: &mut thread::KernelThread<A>, fd: u64, how: u64) -> SyscallResult {
    let h = match sock_handle(kt, fd) { Ok(h) => h, Err(e) => return SyscallResult::val(e) };
    SyscallResult::val(net::shutdown(h, how as i32))
}

fn sys_getsockopt<A: crate::Core>(machine: &mut A, kt: &thread::KernelThread<A>, fd: u64,
    level: u64, name: u64, value: u64, length: u64) -> SyscallResult
{
    let h = match sock_handle(kt, fd) { Ok(h) => h, Err(e) => return SyscallResult::val(e) };
    if crate::kernel::net::local::is_local(h) {
        if value == 0 || length == 0 { return SyscallResult::val(-14); }
        let bytes = match net::local_option(h, level as i32, name as i32) { Ok(bytes) => bytes, Err(error) => return SyscallResult::val(error) };
        let count = (machine.read::<u32>(length) as usize).min(bytes.len());
        machine.copy_to(value, &bytes[..count]); machine.write::<u32>(length, count as u32);
        return SyscallResult::val(0);
    }
    if !matches!((level,name),(1,4)|(0,11)) { return SyscallResult::val(-92); }
    if value == 0 || length == 0 { return SyscallResult::val(-14); }
    let capacity = machine.read::<u32>(length) as usize;
    let error=if level==0 {net::receive_errors(h)}else{net::socket_error(h)};
    if error < 0 { return SyscallResult::val(error); }
    machine.copy_to(value, &error.to_le_bytes()[..capacity.min(4)]);
    machine.write::<u32>(length, capacity.min(4) as u32);
    SyscallResult::val(0)
}

/// Write a 16-byte `sockaddr_in` back to the caller's `addr`/`addrlen`
/// out-params (both may be null). `addrlen` is `socklen_t` (32-bit).
fn write_sockaddr_out<A: crate::Core>(machine: &mut A, addr_ptr: u64, addrlen_ptr: u64, addr: &[u8], actual: usize) {
    if addr_ptr == 0 || addrlen_ptr == 0 { return; }
    let mut cap = [0u8; 4];
    machine.copy_from(addrlen_ptr, &mut cap);
    let cap = u32::from_le_bytes(cap) as usize;
    let n = cap.min(actual).min(addr.len());
    machine.copy_to(addr_ptr, &addr[..n]);
    machine.copy_to(addrlen_ptr, &(actual as u32).to_le_bytes());
}

/// execve(11)
fn sys_execve<A: crate::Core>(machine: &mut A, _kt: &mut thread::KernelThread<A>, linux: &mut LinuxState, a: &Args, regs: &mut Regs) -> SyscallResult {
    use crate::kernel::exec;

    let path_ptr = a.a0;

    let mut raw_path_buf = [0u8; vfs::PATH_KEY_MAX];
    let raw_path_len = match high_memory::copy_cstr(machine, path_ptr, &mut raw_path_buf) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if raw_path_len == raw_path_buf.len() { return SyscallResult::val(-36); }
    let raw_path = &raw_path_buf[..raw_path_len];
    linux_trace!("[LINUX] execve path={}", core::str::from_utf8(raw_path).unwrap_or("<non-UTF8>"));
    // Resolve /proc/self/exe to this process's own load path (tracked in
    // LinuxState.exec_path, set on every exec) — busybox's standalone-shell
    // mode re-execs itself that way, and we have no real /proc. Copy to the
    // kernel heap: `raw_path` borrows user memory that arch_user_clean() below
    // unmaps, and we use `path` after that (format detection + init_thread).
    let mut path: alloc::vec::Vec<u8> = if raw_path == b"/proc/self/exe" {
        if linux.exec_path_str().is_empty() { return SyscallResult::val(-ENOENT); }
        [b"/".as_slice(), linux.exec_path_str()].concat()
    } else {
        raw_path.to_vec()
    };

    // Read argv from caller's address space before we free it. Preserve the
    // caller's argv[0] — POSIX lets it differ from the load path, and busybox
    // launches as /bin/busybox with argv[0] = the applet name (sh/ls/…) to
    // select the applet. Format detection uses `path` (handed to init_thread)
    // rather than argv[0]; only synthesize argv[0] from the path if the caller
    // passed an empty argv.
    let wide = regs.mode() == crate::UserMode::Mode64;
    let mut budget = 2 * 1024 * 1024;
    let mut args = match read_c_argv(machine, a.a1, wide, &mut budget) {
        Ok(args) => args, Err(error) => return SyscallResult::val(-error),
    };
    let entries = match read_c_argv(machine, a.a2, wide, &mut budget) {
        Ok(entries) => entries, Err(error) => return SyscallResult::val(-error),
    };
    let mut environment = alloc::vec::Vec::new();
    for entry in entries { environment.extend_from_slice(&entry); environment.push(0); }
    if environment.is_empty() { environment.push(0); }
    environment.push(0);

    if args.is_empty() { args.push(path.clone()); }

    // Snapshot cwd up front — execve preserves it across the address-space
    // teardown, but `linux` borrows from the thread we're about to clobber.
    let cwd_snapshot: alloc::vec::Vec<u8> = linux.cwd_str().into();

    // Load file (resolves path against cwd)
    let mut resolved = [0; vfs::PATH_KEY_MAX];
    let mut buffer = match exec::load_executable_resolved(exec::resolve_path(&path, &cwd_snapshot, &mut resolved)) {
        Ok(b) => b,
        Err(error) => {
            linux_trace!("[LINUX] execve load failed errno={}", error);
            return SyscallResult::val(-error);
        }
    };

    path = [b"/".as_slice(), exec::resolve_path(&path, &cwd_snapshot, &mut resolved)].concat();

    // Scripts use their declared interpreter before the general DOS/native
    // format dispatch. Preserve the optional argument as one argv element.
    for depth in 0..=4 {
        let interpreter = match script::parse(&buffer) {
            Ok(Some(interpreter)) => interpreter,
            Ok(None) => break,
            Err(error) => return SyscallResult::val(-error),
        };
        if depth == 4 { return SyscallResult::val(-40); } // ELOOP
        let mut next = alloc::vec![interpreter.path.clone()];
        if let Some(argument) = interpreter.argument { next.push(argument); }
        next.push(path);
        next.extend(args.into_iter().skip(1));
        args = next;
        let resolved_interpreter = exec::resolve_path(&interpreter.path, &cwd_snapshot, &mut resolved);
        buffer = match exec::load_executable_resolved(resolved_interpreter) {
            Ok(buffer) => buffer,
            Err(error) => return SyscallResult::val(-error),
        };
        path = [b"/".as_slice(), resolved_interpreter].concat();
    }

    // A 64-bit ELF on a backend without 64-bit user execution must fail HERE,
    // before the point of no return, so the caller survives and can fall back
    // (shell.elf tries /bin/busybox after /bin/sh).
    if matches!(exec::detect_format(&buffer, &path), exec::BinaryFormat::Elf)
        && crate::kernel::elf::is_class64(&buffer)
        && !machine.user_64_supported()
    {
        return SyscallResult::val(-ENOEXEC);
    }

    let format = exec::detect_format(&buffer, &path);
    let mut cmdtail = if matches!(format, exec::BinaryFormat::MzExe | exec::BinaryFormat::Com) {
        if environment.len() > 32 * 1024 { return SyscallResult::val(-7); } // DOS environment capacity.
        let tail = dos_command_tail(&args);
        if tail.len() > 126 { return SyscallResult::val(-7); } // E2BIG: PSP command tail capacity.
        let mut resolved = [0; vfs::PATH_KEY_MAX];
        args[0] = exec::resolve_path(&path, &cwd_snapshot, &mut resolved).to_vec();
        tail
    } else { alloc::vec::Vec::new() };

    // COMMAND owns RETROOS.INI [launch] interpretation, DOS/32A wrapping and game
    // launch policy. Use the same process-replacing entry as CreateProcess;
    // keep direct DOS loading available on minimal systems without a shell.
    if matches!(format, exec::BinaryFormat::MzExe | exec::BinaryFormat::Com) {
        let launcher = [crate::kernel::dos::c_root().as_bytes(), b"RETROOS/COMMAND.COM"].concat();
        if !args[0].eq_ignore_ascii_case(&launcher) && let Ok(shell) = exec::load_file_resolved(&launcher) {
            let mut dos_path = [0; crate::kernel::dos::DFS_PATH_MAX];
            let n = crate::kernel::dos::vfs_to_dos(&args[0], &mut dos_path);
            let mut tail = b"/E ".to_vec();
            let quoted = dos_path[..n].contains(&b' ');
            if quoted { tail.push(b'"'); }
            tail.extend_from_slice(&dos_path[..n]);
            if quoted { tail.push(b'"'); }
            if !cmdtail.is_empty() { tail.push(b' '); tail.extend_from_slice(&cmdtail); }
            if tail.len() > 126 { return SyscallResult::val(-7); }
            cmdtail = tail;
            args = alloc::vec![launcher.clone()];
            path = launcher;
            buffer = shell.into();
        }
    }

    // File loaded — hand teardown + rebuild to the executor (`handle_exec`),
    // which runs off this handler's borrow so its in-place
    // init_thread/exit_thread/reg-reload don't alias `kt`. The point of no
    // return (drop symbols, close CLOEXEC, free pages, re-image) is the
    // executor's; until then execve still fails cleanly (the -ENOENT above).
    SyscallResult::act(0, thread::KernelAction::Exec {
        buffer, path, args, cmdtail, env: environment,
        cwd: cwd_snapshot, personality_name: Some(thread::PersonalityName::Linux), policy: Default::default(),
    })
}

/// Executor for `KernelAction::Exec`: re-image the current process in place.
/// Runs after the syscall handler's borrow releases, so its `get_thread`/
/// `init_thread`/`exit_thread` on `tid` are clean. Returns `None` (stay on the
/// re-imaged thread) or the next tid if the load fails and the thread exits.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(crate) fn handle_exec<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    threads: &mut thread::ThreadTable<A>,
    vcpu: &mut Regs,
    tid: usize,
    buffer: crate::kernel::exec::ExecutableImage,
    path: alloc::vec::Vec<u8>,
    args: alloc::vec::Vec<alloc::vec::Vec<u8>>,
    cmdtail: alloc::vec::Vec<u8>,
    env: alloc::vec::Vec<u8>,
    cwd: alloc::vec::Vec<u8>,
    personality_name: Option<thread::PersonalityName>,
    policy: crate::kernel::dos::LaunchPolicy,
    exiting_display: &mut Option<crate::kernel::display::ExitDisplay>,
    sb_handoff: &mut Option<crate::kernel::drivers::sb16::Sb16>,
    display: &mut Option<crate::kernel::display::Display>,
) -> Option<usize> {
    use crate::kernel::exec;
    let format = if personality_name == Some(thread::PersonalityName::Dos) {
        exec::detect_format_for_dos(&buffer, &path)
    } else {
        exec::detect_format(&buffer, &path)
    };

    // A DOS shell started through Win32 CreateProcess owns the display and
    // Sound Blaster while it replaces itself. Detach those resources before
    // exec_dos_into drops the old DosState, then bind them to the new image.
    let replacing_dos = matches!(
        thread::get_thread(threads, tid).unwrap().personality,
        thread::Personality::Dos(_)
    );
    let starting_dos = matches!(format, exec::BinaryFormat::MzExe | exec::BinaryFormat::Com);
    let focused_dos = (replacing_dos || starting_dos) && crate::kernel::focus::focused() == tid;
    let exec_display = if focused_dos {
        Some(match display.take() {
            Some(surface) => crate::kernel::display::DisplayHandoff::from_surface(surface),
            None => thread::get_thread(threads, tid).unwrap()
                .personality.release_display(machine, bios_workspace),
        })
    } else {
        None
    };
    let exec_sb = if focused_dos {
        thread::get_thread(threads, tid).unwrap().personality.release_sb(machine)
    } else {
        None
    };
    if exec_sb.is_some() {
        assert!(sb_handoff.is_none(), "stale SB handoff during DOS exec");
    }

    // Point of no return — drop symbols + close CLOEXEC fds.
    {
        let cur = thread::get_thread(threads, tid).unwrap();
        cur.kernel.close_cloexec();
        if let thread::Personality::Linux(linux) = &mut cur.personality { async_io::close_cloexec(&mut linux.async_io); }
    }

    let inherited_async = if matches!(format, exec::BinaryFormat::Elf) {
        match &thread::get_thread(threads, tid).unwrap().personality {
            thread::Personality::Linux(linux) => Some((async_io::exec_state(&linux.async_io), linux.tty.clone(), linux.keyboard.clone(),
                signals::exec(&linux.signals, async_io::current_id(&linux.async_io, tid as i32), tid as i32), linux.alarm,
                linux.parent_death.exec(async_io::current_id(&linux.async_io, tid as i32), tid as i32), linux.parent_creator, linux.creation_mask)),
            _ => None,
        }
    } else { None };

    release_vfork(machine, threads, tid);

    // Native protected-mode images need a clean address space; DOS handles
    // its own setup inside exec_dos_into.
    if matches!(format, exec::BinaryFormat::Elf | exec::BinaryFormat::Lx
        | exec::BinaryFormat::Ne | exec::BinaryFormat::Pe) {
        machine.free_user_pages();
        if let thread::Personality::Linux(linux) = &mut thread::get_thread(threads, tid).unwrap().personality {
            linux.release_mappings(machine);
        }
    }

    let exec_vga = match format {
        exec::BinaryFormat::Elf | exec::BinaryFormat::Lx | exec::BinaryFormat::Ne
            | exec::BinaryFormat::Pe => exec::ExecVga::None,
        _ => exec::ExecVga::Dos(crate::kernel::bios_display::DosVideo::Vga(
            crate::kernel::bios_display::EmulatedVga::initial_mode3())),
    };
    if exec::init_thread(machine, threads, tid, buffer, &path, args, cmdtail, env, cwd,
        personality_name, policy, exec_vga).is_err() {
        if let Some(handoff) = exec_display {
            *display = Some(handoff.into_surface(machine, bios_workspace));
        }
        if exec_sb.is_some() {
            *sb_handoff = exec_sb;
        }
        return Some(thread::exit_thread(
            threads, machine, bios_workspace, tid, -ENOEXEC, exiting_display, sb_handoff, display,
        ));
    }

    if let Some(inherited) = inherited_async
        && let thread::Personality::Linux(linux) = &mut thread::get_thread(threads, tid).unwrap().personality
    {
        (linux.async_io, linux.tty, linux.keyboard, linux.signals, linux.alarm, linux.parent_death, linux.parent_creator, linux.creation_mask) = inherited;
    }
    if let Some(handoff) = exec_display {
        let new = thread::get_thread(threads, tid).unwrap();
        if crate::kernel::osd::is_open()
            || matches!(new.personality, thread::Personality::Linux(_)
                | thread::Personality::Windows(_))
        {
            *display = Some(handoff.into_surface(machine, bios_workspace));
        } else {
            if starting_dos && !replacing_dos {
                new.personality.acquire_display_restore(machine, bios_workspace, handoff);
            } else {
                new.personality.acquire_display_replace(machine, bios_workspace, handoff);
            }
        }
    }
    if focused_dos {
        *sb_handoff = thread::get_thread(threads, tid).unwrap()
            .personality.adopt_sb(machine, exec_sb);
    }

    // Reload the live frame from the rebuilt stored frame; stay on this thread.
    (*vcpu) = thread::get_thread(threads, tid).unwrap().kernel.vcpu.regs;
    None
}


/// chdir(12)
fn sys_chdir<A: crate::Core>(machine: &mut A, fds: &[thread::FdKind], _vcpu: &mut Regs, linux: &mut LinuxState, a: &Args) -> SyscallResult {
    let mut path_buf = [0u8; vfs::PATH_KEY_MAX];
    let path_len = match high_memory::copy_cstr(machine, a.a0, &mut path_buf) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if path_len == path_buf.len() { return SyscallResult::val(-36); }
    let path = &path_buf[..path_len];
    SyscallResult::val(do_chdir(fds, path, &mut linux.cwd, &mut linux.cwd_len))
}

fn sys_fchdir<A: crate::Core>(kt: &thread::KernelThread<A>, linux: &mut LinuxState, a: &Args) -> SyscallResult {
    let handle = match kt.fds.get(a.a0 as usize) {
        Some(thread::FdKind::Dir { handle, .. }) => *handle,
        Some(thread::FdKind::None) | None => return SyscallResult::val(-EBADF),
        _ => return SyscallResult::val(-20),
    };
    let mut path = [0; vfs::DIR_PATH_MAX];
    let Some(n) = vfs::dir_handle_path(handle, &mut path) else { return SyscallResult::val(-EBADF); };
    let absolute = [b"/".as_slice(), &path[..n]].concat();
    SyscallResult::val(do_chdir(&kt.fds[..], &absolute, &mut linux.cwd, &mut linux.cwd_len))
}

/// lseek(19)
fn sys_rename<A: crate::Core>(machine: &mut A, fds: &[thread::FdKind], linux: &LinuxState, a: &Args) -> SyscallResult {
    let old = match mutation_path(machine, fds, a.a0, linux.cwd_str()) { Ok(path) => path, Err(error) => return SyscallResult::val(error) };
    let new = match mutation_path(machine, fds, a.a1, linux.cwd_str()) { Ok(path) => path, Err(error) => return SyscallResult::val(error) };
    SyscallResult::val(vfs::rename_replace(&old, &new))
}
/// renameat resolves each relative path against its own directory descriptor.
fn sys_renameat<A: crate::Core>(machine: &mut A, kt: &thread::KernelThread<A>, linux: &LinuxState, a: &Args) -> SyscallResult {
    let mut paths = [alloc::vec::Vec::new(), alloc::vec::Vec::new()];
    for (index, fd, pointer) in [(0, a.a0 as i32, a.a1), (1, a.a2 as i32, a.a3)] {
        let mut raw = [0; vfs::PATH_KEY_MAX];
        let n = match high_memory::copy_cstr(machine, pointer, &mut raw) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
        if n == raw.len() { return SyscallResult::val(-36); }
        if n == 0 { return SyscallResult::val(-ENOENT); }
        if raw[0] != b'/' && fd != -100 {
            match kt.fds.get(fd as usize) {
                Some(thread::FdKind::Dir { .. }) => {},
                Some(thread::FdKind::None) | None => return SyscallResult::val(-EBADF),
                _ => return SyscallResult::val(-20),
            }
        }
        let mut directory = [0; vfs::DIR_PATH_MAX];
        let base = at_base(kt, linux, fd, &mut directory);
        if raw[0] != b'/' && base.len() + n + 1 >= vfs::PATH_KEY_MAX { return SyscallResult::val(-36); }
        let mut resolved = [0; vfs::PATH_KEY_MAX];
        paths[index] = resolve_path(&kt.fds[..], &raw[..n], base, &mut resolved).to_vec();
    }
    SyscallResult::val(vfs::rename_replace(&paths[0], &paths[1]))
}

fn sys_path_mutation<A: crate::Core>(machine: &mut A, fds: &[thread::FdKind], linux: &LinuxState, a: &Args, nr: u32) -> SyscallResult {
    let path = match mutation_path(machine, fds, a.a0, linux.cwd_str()) { Ok(path) => path, Err(error) => return SyscallResult::val(error) };
    SyscallResult::val(match nr {39 => vfs::mkdir_mode(&path, a.a1 as u32 & 0o7777 & !linux.creation_mask),40 => vfs::rmdir(&path),_ => vfs::delete(&path)})
}
fn sys_umask(linux: &mut LinuxState, a: &Args) -> SyscallResult {
    let previous = linux.creation_mask;
    linux.creation_mask = a.a0 as u32 & 0o777;
    SyscallResult::val(previous as i32)
}

fn sys_mkdirat<A: crate::Core>(machine: &mut A, kt: &thread::KernelThread<A>, linux: &LinuxState, a: &Args) -> SyscallResult {
    let fd = a.a0 as i32;
    let mut raw = [0; vfs::PATH_KEY_MAX];
    let n = match high_memory::copy_cstr(machine, a.a1, &mut raw) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if n == raw.len() { return SyscallResult::val(-36); }
    if n == 0 { return SyscallResult::val(-ENOENT); }
    if raw[0] != b'/' && fd != -100 {
        match kt.fds.get(fd as usize) {
            Some(thread::FdKind::Dir { .. }) => {},
            Some(thread::FdKind::None) | None => return SyscallResult::val(-EBADF),
            _ => return SyscallResult::val(-20),
        }
    }
    let mut directory = [0; vfs::DIR_PATH_MAX];
    let base = at_base(kt, linux, fd, &mut directory);
    let path = match mutation_path(machine, &kt.fds[..], a.a1, base) { Ok(path) => path, Err(error) => return SyscallResult::val(error) };
    SyscallResult::val(vfs::mkdir_mode(&path, a.a2 as u32 & 0o7777 & !linux.creation_mask))
}

fn sys_ftruncate<A: crate::Core>(kt: &thread::KernelThread<A>, a: &Args) -> SyscallResult {
    if a.a1 > u64::from(u32::MAX) {return SyscallResult::val(-22);}
    match kt.fds.get(a.a0 as usize) {
        Some(thread::FdKind::Vfs(handle)) => SyscallResult::val(vfs::resize_by_handle(*handle,a.a1 as u32)),
        _ => SyscallResult::val(-EBADF),
    }
}

fn sys_lseek<A: crate::Core>(kt: &mut thread::KernelThread<A>, a: &Args, wide: bool) -> SyscallResult {
    let fd = a.a0 as usize;
    let offset = if wide { a.a1 as i64 } else { i64::from(a.a1 as i32) };
    let whence = a.a2 as i32;
    if fd >= thread::MAX_FDS { return SyscallResult::val(-EBADF); }
    match kt.fds[fd] {
        thread::FdKind::Vfs(handle) => {
            let result = vfs::seek64_by_handle(handle, offset, whence);
            SyscallResult::val64(if !wide && result > i64::from(i32::MAX) { -75 } else { result })
        },
        thread::FdKind::Dir { handle, next } => {
            let position = match (whence, offset) {
                (0, position) if position >= 0 => match u32::try_from(position) {
                    Ok(position) => position, Err(_) => return SyscallResult::val(-75),
                },
                (1, 0) => next,
                _ => return SyscallResult::val(-EINVAL),
            };
            kt.fds[fd] = thread::FdKind::Dir { handle, next: position };
            SyscallResult::val64(i64::from(position))
        }
        thread::FdKind::PipeRead(_) | thread::FdKind::PipeWrite(_) => SyscallResult::val(-ESPIPE),
        _ => SyscallResult::val(-EBADF),
    }
}

/// Console terminal settings use the same 36-byte Linux ABI for both client sizes.
fn sys_ioctl<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &mut LinuxState, a: &Args) -> SyscallResult {
    const TCGETS: u32 = 0x5401;
    const TCSETS: u32 = 0x5402;
    const TIOCGWINSZ: u32 = 0x5413;
    const TIOCSWINSZ: u32 = 0x5414;
    const TIOCGPGRP: u32 = 0x540F;
    const TIOCSPGRP: u32 = 0x5410;

    let fd = a.a0 as usize;
    let cmd = a.a1 as u32;
    let arg = a.a2;

    if fd >= thread::MAX_FDS { return SyscallResult::val(-EBADF); }
    let kind = kt.fds[fd];

    if kind.is_none() { return SyscallResult::val(-EBADF); }
    if cmd == 0x541b { // FIONREAD / TIOCINQ
        if arg == 0 || arg.checked_add(4).is_none_or(|end| end > 0xc0000000) { return SyscallResult::val(-EFAULT); }
        let count = match kind {
            FdKind::PipeRead(index) | FdKind::PipeWrite(index) => crate::kernel::kpipe::available_bytes(index) as i32,
            FdKind::Socket(handle) => match crate::kernel::net::available_bytes(handle) {
                Ok(count) => count,
                Err(error) => return SyscallResult::val(-net::errno(error)),
            },
            _ => return SyscallResult::val(-ENOTTY),
        };
        machine.write::<i32>(arg, count);
        return SyscallResult::val(0);
    }

    if cmd == 0x5421 { // FIONBIO shares flags with fcntl(F_SETFL).
        if arg == 0 || arg.checked_add(4).is_none_or(|end| end > 0xc0000000) { return SyscallResult::val(-EFAULT); }
        let enabled = machine.read::<i32>(arg) != 0;
        match kind {
            FdKind::Socket(h) => net::set_nonblocking(h, enabled),
            FdKind::PipeRead(index) => crate::kernel::kpipe::set_nonblocking(index, false, enabled),
            FdKind::PipeWrite(index) => crate::kernel::kpipe::set_nonblocking(index, true, enabled),
            _ => return SyscallResult::val(-ENOTTY),
        }
        return SyscallResult::val(0);
    }

    // Only console-attached fds are "ttys" for our purposes.
    let is_tty = match kind {
        thread::FdKind::ConsoleOut => true,
        thread::FdKind::PipeRead(pipe) | thread::FdKind::PipeWrite(pipe) => pipe == thread::console_pipe(),
        _ => false,
    };
    if !is_tty { return SyscallResult::val(-ENOTTY); }

    match cmd {
        TCGETS => {
            // The Linux kernel termios ABI is 36 bytes for both client sizes.
            if arg == 0 { return SyscallResult::val(-EFAULT); }
            machine.copy_to(arg, &linux.tty.lock().termios);
            SyscallResult::val(0)
        }
        TCSETS | 0x5403 | 0x5404 => {
            if arg == 0 { return SyscallResult::val(-EFAULT); }
            let mut settings = [0; 36];
            machine.copy_from(arg, &mut settings);
            let pipe = match kt.fds[0] { FdKind::PipeRead(i) => Some(i), _ => None };
            if cmd == 0x5404 && let Some(pipe) = pipe { crate::kernel::kpipe::discard(pipe); }
            let mut tty = linux.tty.lock();
            tty.configure(settings, cmd == 0x5404, |data| {
                if let Some(pipe) = pipe { crate::kernel::kpipe::write(pipe, data); }
            });
            tty.record_mode_owner(kt.tid);
            SyscallResult::val(0)
        },
        TIOCSWINSZ | TIOCSPGRP => SyscallResult::val(0), // accept and discard
        TIOCGWINSZ => {
            // struct winsize: ws_row, ws_col, ws_xpixel, ws_ypixel — 4×u16.
            if arg != 0 {
                machine.write::<u16>(arg, 25);       // ws_row
                machine.write::<u16>(arg + 2, 80);   // ws_col
                machine.write::<u16>(arg + 4, 0);
                machine.write::<u16>(arg + 6, 0);
            }
            SyscallResult::val(0)
        }
        TIOCGPGRP => {
            if arg != 0 {
                machine.write::<i32>(arg, process_group::group(kt.tid));
            }
            SyscallResult::val(0)
        }
        _ => SyscallResult::val(-ENOTTY),
    }
}

fn sys_symlink<A: crate::Core>(machine: &mut A, kt: &thread::KernelThread<A>, linux: &LinuxState, args: &Args, at: bool) -> SyscallResult {
    let mut target = [0; vfs::PATH_KEY_MAX];
    let target_len = match high_memory::copy_cstr(machine, args.a0, &mut target) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    let mut raw = [0; vfs::PATH_KEY_MAX];
    let raw_len = match high_memory::copy_cstr(machine, if at { args.a2 } else { args.a1 }, &mut raw) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if target_len == target.len() || raw_len == raw.len() { return SyscallResult::val(-36); }
    if target_len == 0 || raw_len == 0 { return SyscallResult::val(-ENOENT); }
    let dirfd = if at { args.a1 as i32 } else { -100 };
    if raw[0] != b'/' && dirfd != -100 {
        match kt.fds.get(dirfd as usize) {
            Some(thread::FdKind::Dir { .. }) => {},
            Some(thread::FdKind::None) | None => return SyscallResult::val(-EBADF),
            _ => return SyscallResult::val(-20),
        }
    }
    let mut directory = [0; vfs::DIR_PATH_MAX];
    let base = at_base(kt, linux, dirfd, &mut directory);
    if raw[0] != b'/' && base.len() + raw_len + 1 >= vfs::PATH_KEY_MAX { return SyscallResult::val(-36); }
    let mut path = [0; vfs::PATH_KEY_MAX];
    let resolved = resolve_path(&kt.fds[..], &raw[..raw_len], base, &mut path);
    SyscallResult::val(vfs::symlink(&target[..target_len], resolved))
}

fn readlink_at<A: crate::Core>(
    machine: &mut A,
    kt: &thread::KernelThread<A>,
    linux: &LinuxState,
    path_ptr: u64,
    base: &[u8],
    buf: u64,
    bufsz: usize,
) -> SyscallResult {
    let executable = linux.exec_path_str();
    if bufsz == 0 { return SyscallResult::val(-EINVAL); }
    let mut self_exe_buf = [0u8; vfs::PATH_KEY_MAX];
    let self_exe_len = match high_memory::copy_cstr(machine, path_ptr, &mut self_exe_buf) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    let is_self_exe = &self_exe_buf[..self_exe_len] == b"/proc/self/exe";
    if is_self_exe {
        if executable.is_empty() { return SyscallResult::val(-ENOENT); }
        let target = if executable.starts_with(b"/") { executable.to_vec() }
            else { [b"/".as_slice(), executable].concat() };
        let n = target.len().min(bufsz);
        if !high_memory::copy_to(machine, buf, &target[..n]) { return SyscallResult::val(-14); }
        return SyscallResult::val(n as i32);
    }

    let mut resolved_buf = [0u8; vfs::DIR_PATH_MAX];
    let resolved = resolve_path(&kt.fds[..], &self_exe_buf[..self_exe_len], base, &mut resolved_buf);
    linux_trace!("[LINUX] readlink path={} base={} resolved={}",
        core::str::from_utf8(&self_exe_buf[..self_exe_len]).unwrap_or("<non-UTF8>"),
        core::str::from_utf8(base).unwrap_or("<non-UTF8>"),
        core::str::from_utf8(resolved).unwrap_or("<non-UTF8>"));
    if let Some(target) = proc_fd::readlink(kt, linux, resolved) {
        let Some(target) = target else { return SyscallResult::val(-ENOENT); };
        let count = target.len().min(bufsz);
        if !high_memory::copy_to(machine, buf, &target[..count]) { return SyscallResult::val(-14); }
        return SyscallResult::val(count as i32);
    }
    if proc_fd::is_dir(resolved) { return SyscallResult::val(-EINVAL); }
    let mut target = [0u8; vfs::DIR_PATH_MAX];
    match vfs::readlink(resolved, &mut target[..bufsz.min(vfs::DIR_PATH_MAX)]) {
        Some(n) => {
            if !high_memory::copy_to(machine, buf, &target[..n]) { return SyscallResult::val(-14); }
            SyscallResult::val(n as i32)
        }
        // realpath uses ENOENT to reject a missing component, and EINVAL
        // to accept an existing component that is not a symbolic link.
        None => SyscallResult::val(if vfs::stat(resolved, false).is_some() { -EINVAL } else { -ENOENT }),
    }
}

/// readlink(85/89) — read the target without following the final component.
fn sys_readlink<A: crate::Core>(
    machine: &mut A,
    kt: &thread::KernelThread<A>,
    linux: &LinuxState,
    a: &Args,
) -> SyscallResult {
    readlink_at(
        machine,
        kt,
        linux,
        a.a0,
        linux.cwd_str(),
        a.a1,
        a.a2 as usize,
    )
}

/// readlinkat(267), with the same dirfd handling as the other `*at` calls.
fn sys_readlinkat<A: crate::Core>(
    machine: &mut A,
    kt: &thread::KernelThread<A>,
    linux: &LinuxState,
    a: &Args,
) -> SyscallResult {
    let mut dir_buf = [0u8; vfs::DIR_PATH_MAX];
    let base = at_base(kt, linux, a.a0 as i32, &mut dir_buf);
    readlink_at(
        machine,
        kt,
        linux,
        a.a1,
        base,
        a.a2,
        a.a3 as usize,
    )
}

/// access(33) — check file existence via VFS stat
fn sys_link<A: crate::Core>(machine: &mut A, kt: &thread::KernelThread<A>, linux: &LinuxState, a: &Args, at: bool) -> SyscallResult {
    let (old_dir, old_path, new_dir, new_path, flags) = if at { (a.a0 as i32, a.a1, a.a2 as i32, a.a3, a.a4) }
        else { (-100, a.a0, -100, a.a1, 0) };
    if flags & !0x400 != 0 { return SyscallResult::val(-EINVAL); }
    let mut resolve = |pointer, dirfd: i32| -> Result<alloc::vec::Vec<u8>, i32> {
        let mut path = [0; vfs::PATH_KEY_MAX];
        let n = high_memory::copy_cstr(machine, pointer, &mut path)?;
        if n == 0 { return Err(-ENOENT); }
        if n == path.len() { return Err(-36); }
        let mut directory = [0; vfs::DIR_PATH_MAX];
        let base = if path[0] == b'/' || dirfd == -100 { linux.cwd_str() } else {
            match kt.fds.get(dirfd as usize) {
                Some(thread::FdKind::Dir { handle, .. }) => {
                    let n = vfs::dir_handle_path(*handle, &mut directory).ok_or(-EBADF)?;
                    &directory[..n]
                },
                None | Some(thread::FdKind::None) => return Err(-EBADF),
                _ => return Err(-20),
            }
        };
        if path[0] != b'/' && base.len() + n + 1 >= vfs::PATH_KEY_MAX { return Err(-36); }
        let mut buffer = [0; vfs::PATH_KEY_MAX];
        Ok(resolve_path(&kt.fds[..], &path[..n], base, &mut buffer).to_vec())
    };
    let result = resolve(old_path, old_dir).and_then(|source|
        resolve(new_path, new_dir).map(|destination| vfs::hard_link(&source, &destination, flags & 0x400 != 0)));
    SyscallResult::val(result.unwrap_or_else(|error| error))
}

fn sys_access<A: crate::Core>(machine: &mut A, fds: &[thread::FdKind], _vcpu: &mut Regs, linux: &LinuxState, a: &Args) -> SyscallResult {
    access_at(machine, fds, linux, a.a0)
}

/// faccessat(269) / faccessat2(439) — path at a.a1; only AT_FDCWD dirfds are
/// honored (path resolves against cwd, which is faccessat's AT_FDCWD meaning).
/// Mode/flags are ignored like sys_access: existence = permission (single-user).
fn sys_faccessat<A: crate::Core>(machine: &mut A, fds: &[thread::FdKind], linux: &LinuxState, a: &Args) -> SyscallResult {
    const AT_FDCWD: i32 = -100;
    if a.a0 as i32 != AT_FDCWD {
        return SyscallResult::val(-EBADF);
    }
    access_at(machine, fds, linux, a.a1)
}

/// Existence check behind access/faccessat, including directories.
fn access_at<A: crate::Core>(machine: &mut A, fds: &[thread::FdKind], linux: &LinuxState, path_ptr: u64) -> SyscallResult {
    let mut path_buf = [0u8; vfs::PATH_KEY_MAX];
    let path_len = match high_memory::copy_cstr(machine, path_ptr, &mut path_buf) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if path_len == path_buf.len() { return SyscallResult::val(-36); }
    let path = &path_buf[..path_len];
    let mut buf = [0u8; vfs::PATH_KEY_MAX];
    let resolved = resolve_path(fds, path, linux.cwd_str(), &mut buf);
    SyscallResult::val(if proc_fd::is_dir(resolved) || vfs::stat(resolved, true).is_some() { 0 } else { -ENOENT })
}

/// brk(45)
fn sys_brk<A: crate::Core>(machine: &mut A, linux: &mut LinuxState, a: &Args) -> SyscallResult {
    if a.a0 > u32::MAX as u64 { return SyscallResult::val64(linux.heap_end as i64); }
    let addr = a.a0 as usize;

    if addr == 0 {
        // Query current brk
        return SyscallResult::val64(linux.heap_end as i64);
    }

    if addr < linux.heap_base { return SyscallResult::val64(linux.heap_end as i64); }
    if addr > linux.heap_end {
        // An internal guard page (musl malloc places one at the heap base)
        // does not obstruct growth beyond the current break. Reject a new
        // collision without moving the break: clamping can SHRINK a live
        // heap and let subsequent mmap allocations overwrite its metadata.
        let ceiling = linux.occupied_ranges.iter().filter(|(_, end)| *end > linux.heap_end)
            .map(|(start, _)| (*start).max(linux.heap_end)).min()
            .unwrap_or(linux.mmap_cursor).min(linux.mmap_cursor);
        if addr > ceiling { return SyscallResult::val64(linux.heap_end as i64); }
    }
    let new_end = addr;
    let old_page_end = linux.heap_end.div_ceil(4096) * 4096;
    let new_page_end = new_end.div_ceil(4096) * 4096;
    if new_page_end > old_page_end {
        linux.anonymous_mappings.add(old_page_end, new_page_end);
    } else {
        // Returning whole heap pages must discard their contents. Allocators
        // rely on newly grown brk pages being zero, including after a trim.
        // The retained partial page keeps its bytes, as on Linux.
        crate::kernel::memory::reset(machine, new_page_end / 4096, (old_page_end - new_page_end) / 4096);
        linux.anonymous_mappings.remove(new_page_end, old_page_end);
    }
    linux.heap_end = new_end;
    SyscallResult::val64(linux.heap_end as i64)
}

fn flock_handle<A: crate::Core>(kt: &thread::KernelThread<A>, args: &Args) -> Result<i32, i32> {
    match kt.fds.get(args.a0 as usize) {
        Some(thread::FdKind::Vfs(h)) => Ok(*h),
        _ => Err(-EBADF),
    }
}
fn sys_flock<A: crate::Core>(kt: &mut thread::KernelThread<A>, linux: &mut LinuxState, args: &Args) -> SyscallResult {
    let h = match flock_handle(kt, args) { Ok(h) => h, Err(e) => return SyscallResult::val(e) };
    if args.a1 > u32::MAX as u64 { return SyscallResult::val(-EINVAL); }
    let operation = args.a1 as u32;
    let result = vfs::flock(h, operation);
    if result == -11 && operation & 4 == 0 {
        linux.pending_flock = Some((h, operation));
        kt.state = thread::ThreadState::Blocked;
        SyscallResult::val(0)
    } else { SyscallResult::val(result) }
}
fn sys_fsync<A: crate::Core>(kt: &thread::KernelThread<A>, args: &Args) -> SyscallResult {
    SyscallResult::val(match kt.fds.get(args.a0 as usize) {
        Some(thread::FdKind::Vfs(h)) => vfs::sync_by_handle(*h),
        Some(thread::FdKind::Dir { handle, .. }) => vfs::sync_directory(*handle),
        Some(thread::FdKind::None) | None => -EBADF,
        _ => -EINVAL,
    })
}
fn sys_fchmod<A: crate::Core>(kt: &thread::KernelThread<A>, args: &Args) -> SyscallResult {
    let mode = args.a1 as u32 & 0o7777;
    let result = match kt.fds.get(args.a0 as usize) {
        Some(thread::FdKind::Vfs(h)) => vfs::set_handle_mode(*h, mode),
        Some(thread::FdKind::Dir { handle, .. }) => {
            let mut path = [0; vfs::DIR_PATH_MAX];
            match vfs::dir_handle_path(*handle, &mut path) {
                Some(n) => vfs::set_path_mode(&path[..n], mode), None => -EBADF,
            }
        }
        _ => -EBADF,
    };
    SyscallResult::val(result)
}
fn sys_unlinkat<A: crate::Core>(machine: &mut A, kt: &thread::KernelThread<A>, linux: &LinuxState, args: &Args) -> SyscallResult {
    if args.a2 & !0x200 != 0 { return SyscallResult::val(-EINVAL); }
    let mut raw = [0; vfs::PATH_KEY_MAX]; let n = match high_memory::copy_cstr(machine, args.a1, &mut raw) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if n == raw.len() { return SyscallResult::val(-36); }
    if n == 0 { return SyscallResult::val(-ENOENT); }
    let fd = args.a0 as i32;
    if raw.first() != Some(&b'/') && fd != -100
        && !matches!(kt.fds.get(fd as usize), Some(thread::FdKind::Dir { .. })) {
        return SyscallResult::val(-EBADF);
    }
    let mut base = [0; vfs::DIR_PATH_MAX];
    let path = match mutation_path(machine, &kt.fds[..], args.a1, at_base(kt, linux, fd, &mut base)) { Ok(path) => path, Err(error) => return SyscallResult::val(error) };
    SyscallResult::val(if args.a2 & 0x200 != 0 { vfs::rmdir(&path) } else { vfs::delete(&path) })
}
fn sys_chmod<A: crate::Core>(machine: &mut A, fds: &[thread::FdKind], linux: &LinuxState, args: &Args) -> SyscallResult {
    let path = match mutation_path(machine, fds, args.a0, linux.cwd_str()) { Ok(path) => path, Err(error) => return SyscallResult::val(error) };
    SyscallResult::val(vfs::set_path_mode(&path, args.a1 as u32 & 0o7777))
}

fn sys_fchmodat<A: crate::Core>(machine: &mut A, kt: &thread::KernelThread<A>, linux: &LinuxState, args: &Args, with_flags: bool) -> SyscallResult {
    let flags = if with_flags { args.a3 } else { 0 };
    if flags & !0x1100 != 0 { return SyscallResult::val(-EINVAL); }
    let mut raw = [0; vfs::PATH_KEY_MAX];
    let length = match high_memory::copy_cstr(machine, args.a1, &mut raw) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if length == raw.len() { return SyscallResult::val(-36); }
    if length == 0 {
        return if flags & 0x1000 != 0 {
            if args.a0 as i32 == -100 {
                SyscallResult::val(vfs::set_path_mode(linux.cwd_str(), args.a2 as u32 & 0o7777))
            } else {
                sys_fchmod(kt, &Args { a0: args.a0, a1: args.a2, ..*args })
            }
        } else { SyscallResult::val(-ENOENT) };
    }
    let fd = args.a0 as i32;
    if raw[0] != b'/' && fd != -100 {
        match kt.fds.get(fd as usize) {
            Some(thread::FdKind::Dir { .. }) => {},
            Some(thread::FdKind::None) | None => return SyscallResult::val(-EBADF),
            _ => return SyscallResult::val(-20),
        }
    }
    let mut directory = [0; vfs::DIR_PATH_MAX];
    let path = match mutation_path(machine, &kt.fds[..], args.a1, at_base(kt, linux, fd, &mut directory)) {
        Ok(path) => path, Err(error) => return SyscallResult::val(error),
    };
    if flags & 0x100 != 0 && vfs::stat(&path, false).is_some_and(|stat| stat.is_symlink) {
        return SyscallResult::val(-95); // Linux does not support chmod on the link itself.
    }
    SyscallResult::val(vfs::set_path_mode(&path, args.a2 as u32 & 0o7777))
}

/// fcntl(55) / fcntl64(221)
fn sys_fcntl<A: crate::Core>(kt: &mut thread::KernelThread<A>, a: &Args) -> SyscallResult {
    let fd = a.a0 as usize;
    let cmd = a.a1 as i32;
    if fd >= thread::MAX_FDS { return SyscallResult::val(-EBADF); }
    if kt.fds[fd].is_none() { return SyscallResult::val(-EBADF); }

    const F_DUPFD: i32 = 0;
    const F_GETFD: i32 = 1;
    const F_SETFD: i32 = 2;
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    const F_DUPFD_CLOEXEC: i32 = 1030;
    const FD_CLOEXEC: i32 = 1;

    match cmd {
        // Duplicate `fd` to the lowest free fd >= arg. dash saves its std fds
        // to 10+ this way at startup; without it dash bailed ("sh: 0: …").
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let minfd = a.a2 as usize;
            let newfd = match kt.alloc_fd(minfd.min(thread::MAX_FDS)) {
                Some(n) => n,
                None => return SyscallResult::val(-24), // EMFILE
            };
            let kind = kt.fds[fd];
            match kind {
                thread::FdKind::Vfs(handle) => vfs::add_vfs_ref(handle),
                thread::FdKind::PipeRead(idx) => crate::kernel::kpipe::add_reader(idx),
                thread::FdKind::PipeWrite(idx) => crate::kernel::kpipe::add_writer(idx),
                thread::FdKind::Socket(h) => net::add_ref(h),
                thread::FdKind::Lan(s) => crate::kernel::net::lan::add_ref(s),
                thread::FdKind::Serial { owner, .. } => crate::kernel::net::lan::serial_add_ref(owner),
                thread::FdKind::Floppy { .. } => {}
                thread::FdKind::Dir { handle, .. } => vfs::add_dir_ref(handle),
                thread::FdKind::ConsoleOut | thread::FdKind::None => {}
            }
            kt.fds[newfd] = kind;
            if cmd == F_DUPFD_CLOEXEC {
                kt.cloexec.set(newfd, true);
            } else {
                kt.cloexec.set(newfd, false);
            }
            SyscallResult::val(newfd as i32)
        }
        F_GETFD => {
            let cloexec = if kt.cloexec.contains(fd) { FD_CLOEXEC } else { 0 };
            SyscallResult::val(cloexec)
        }
        F_SETFD => {
            let arg = a.a2 as i32;
            if arg & FD_CLOEXEC != 0 {
                kt.cloexec.set(fd, true);
            } else {
                kt.cloexec.set(fd, false);
            }
            SyscallResult::val(0)
        }
        F_GETFL => SyscallResult::val(match kt.fds[fd] {
            // libc checks this when attaching a writable FILE to an existing
            // descriptor (for example sed's mkstemp -> fdopen path).
            FdKind::Vfs(handle) => vfs::handle_status_flags(handle),
            FdKind::PipeRead(index) => if crate::kernel::kpipe::nonblocking(index, false) { 0x800 } else { 0 },
            FdKind::PipeWrite(index) => 1 | if crate::kernel::kpipe::nonblocking(index, true) { 0x800 } else { 0 },
            thread::FdKind::Socket(h) => 2 | if net::nonblocking(h) { 0x800 } else { 0 },
            _ => 0,
        }),
        F_SETFL => {
            if let FdKind::Vfs(handle) = kt.fds[fd] {
                return SyscallResult::val(vfs::set_handle_append(handle, a.a2 & 0x400 != 0));
            }
            let enabled = a.a2 & 0x800 != 0;
            match kt.fds[fd] {
                FdKind::Socket(h) => net::set_nonblocking(h, enabled),
                FdKind::PipeRead(index) => crate::kernel::kpipe::set_nonblocking(index, false, enabled),
                FdKind::PipeWrite(index) => crate::kernel::kpipe::set_nonblocking(index, true, enabled),
                _ => {},
            }
            SyscallResult::val(0)
        }
        _ => SyscallResult::val(-EINVAL),
    }
}

/// munmap(91)
fn sys_munmap<A: crate::Core>(machine: &mut A, linux: &mut LinuxState, a: &Args) -> SyscallResult {
    if a.a0 >= high_memory::START { return high_memory::unmap(machine, linux, a); }
    if a.a0 > u32::MAX as u64 || a.a1 > u32::MAX as u64 { return SyscallResult::val(-EINVAL); }
    let addr = a.a0 as usize;
    let length = a.a1 as usize;
    if addr & 0xfff != 0 || length == 0 { return SyscallResult::val(-EINVAL); }
    let Some(end) = addr.checked_add(length).and_then(|v| v.checked_add(4095)).map(|v| v & !4095) else { return SyscallResult::val(-EINVAL); };
    if end > elf::USER_STACK_TOP { return SyscallResult::val(-EINVAL); }
    crate::kernel::memory::reset(machine, addr / 4096, (end - addr) / 4096);
    linux.shared_mappings.release(machine, addr, end);
    linux.anonymous_mappings.remove(addr, end);
    // Reuse a just-freed region at the current downward allocation frontier.
    if addr == linux.mmap_cursor { linux.mmap_cursor = end; }
    SyscallResult::val(0)
}

/// Negative kernel exit codes denote signal termination; user exit codes are
/// normalized to eight bits at the exit syscall boundary.
fn wait_status(code: i32) -> i32 { if (-64..0).contains(&code) { -code } else { (code & 0xff) << 8 } }

/// wait4(114) — return a Wait action; `handle_wait` does the child scan/reap
/// (or block) in the executor, off the parent's borrow.
fn sys_wait4<A: crate::Core>(_machine: &mut A, _kt: &mut thread::KernelThread<A>, a: &Args, _regs: &mut Regs) -> SyscallResult {
    let pid = a.a0 as i32;
    let status_ptr = a.a1;
    let options = a.a2 as i32;
    SyscallResult::act(0, thread::KernelAction::Wait { pid, status_ptr, options })
}

/// Executor for `KernelAction::Wait`. Runs after the handler's borrow released,
/// so it can scan/reap other threads. `vcpu` is the live (parent) frame.
///   - zombie ready: reap, write status to user mem, rax = child tid, stay.
///   - no children (-ECHILD): rax = -ECHILD, stay.
///   - children but none exited (EAGAIN): record the deferred status pointer,
///     block the parent, reschedule (woken when a child exits; `on_resume`
///     finalizes the status write + return value, as before).
#[inline(never)]
pub(crate) fn handle_wait<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    vcpu: &mut Regs,
    tid: usize,
    pid: i32,
    status_ptr: u64,
    options: i32,
) -> Option<usize> {
    let (child_tid, exit_code) = thread::waitpid(threads, machine, tid, pid);

    if child_tid >= 0 {
        if status_ptr != 0 {
            machine.write::<i32>(status_ptr, wait_status(exit_code));
        } else {
            crate::kernel::memory::ensure_ipc(machine);
            machine.ipc()[0..4].copy_from_slice(&exit_code.to_le_bytes());
        }
        vcpu.rax = child_tid as i64 as u64;
        return None;
    }

    if child_tid == -10 {
        vcpu.rax = (-ECHILD) as i64 as u64;
        return None;
    }

    // WNOHANG is a poll, not a request to park this process. In particular,
    // async child monitors must keep running to feed a live helper's pipes.
    // No result leaves the caller's status storage untouched.
    if options & 1 != 0 {
        vcpu.rax = 0;
        return None;
    }

    if vcpu.mode() == crate::UserMode::Mode64 {
        let task = &mut threads[tid];
        if let thread::Personality::Linux(linux) = &mut task.personality {
            async_io::wait_child(machine, &mut task.kernel, linux, vcpu, pid, status_ptr);
        }
        return None;
    }

    // EAGAIN — children exist but none exited. Record the deferred status
    // pointer, block, and reschedule.
    match &mut thread::get_thread(threads, tid).unwrap().personality {
        thread::Personality::Linux(linux) => {
            linux.wait_status_ptr = status_ptr;
            linux.waiting_child = Some(pid);
        }
        thread::Personality::Dos(dos) => {
            dos.waiting_child = Some(pid);
        }
        _ => {}
    }
    thread::block_thread(threads, tid);
    crate::kernel::sched::linux_blocked_successor(threads, tid, true)
        .or_else(|| thread::schedule(threads, tid))
}

/// Finalize child waits with the parent's root active, after the exit transaction.
pub(crate) fn reap_waited_child<A: crate::Core>(machine: &mut A, threads: &mut thread::ThreadTable<A>, parent: usize) {
    let child = match &mut threads[parent].personality {
        thread::Personality::Linux(linux) => linux.reap_child.take(),
        thread::Personality::Dos(dos) => dos.reap_child.take(),
        _ => None,
    };
    if let Some(child) = child
        && threads[child].kernel.state == thread::ThreadState::Zombie
        && threads[child].kernel.parent_tid == parent as i32 {
        thread::reap(threads, machine, child as i32);
    }
    let changed = match &mut threads[parent].personality {
        thread::Personality::Linux(linux) => async_io::take_child_changes(&mut linux.async_io),
        _ => false,
    };
    if !changed { return; }
    let mut cursor = 0;
    loop {
        let wait = match &threads[parent].personality {
            thread::Personality::Linux(linux) => async_io::next_child_wait(&linux.async_io, cursor),
            _ => None,
        };
        let Some((index, pid, status)) = wait else { break; };
        cursor = index + 1;
        let (child, code) = thread::peek_zombie_child(threads, parent, pid);
        if child == -11 { continue; }
        let mut result = child;
        if child >= 0 {
            if status != 0 && !high_memory::copy_to(machine, status, &wait_status(code).to_ne_bytes()) {
                result = -EFAULT;
            } else {
                thread::reap(threads, machine, child);
            }
        }
        let task = &mut threads[parent];
        if let thread::Personality::Linux(linux) = &mut task.personality {
            async_io::complete_child_wait(&mut linux.async_io, index, result);
        }
    }
}

/// Serial diagnostics only: inspect saved process state without switching roots.
pub(crate) fn debug_processes<A: crate::Core>(threads: &thread::ThreadTable<A>, active: usize) {
    let owner = match &threads[active].personality {
        thread::Personality::Linux(linux) => Some(linux),
        _ => None,
    };
    for tid in threads.active_ids().filter(|&tid| tid != 0) {
        let task = &threads[tid];
        if let thread::Personality::Linux(linux) = &task.personality {
            let state = match task.kernel.state {
                thread::ThreadState::Ready => "ready", thread::ThreadState::Running | thread::ThreadState::OnCpu => "running",
                thread::ThreadState::Blocked => "blocked", thread::ThreadState::Zombie => "zombie",
                thread::ThreadState::Unused => "unused",
            };
            crate::compact_dbg_println!("[LINUX TASK] tid={} comm={} state={} parent={} terminal_shared={} io={} parked={} read={} wait={} vfork_parent={} reap={}",
                tid, core::str::from_utf8(task.kernel.comm_str()).unwrap_or("?"), state, task.kernel.parent_tid,
                owner.is_some_and(|owner| owner.shares_terminal(linux)), linux.has_blocked_work(),
                async_io::parked(&linux.async_io), linux.pending_read.is_some(),
                linux.waiting_child.unwrap_or(-1), linux.vfork_parent.map_or(-1, |parent| parent as i32),
                linux.reap_child.map_or(-1, |child| child as i32));
            async_io::debug_waits(&task.kernel, &linux.async_io);
            signals::debug_state(linux, task.kernel.tid);
            parent_death::debug_state(linux, task.kernel.tid);
        }
    }
}

/// _llseek(140) — 64-bit lseek
fn sys_llseek<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, a: &Args) -> SyscallResult {
    let fd = a.a0 as usize;
    let offset_hi = a.a1 as u32;
    let offset_lo = a.a2 as u32;
    let result_ptr = a.a3;
    let whence = a.a4 as i32;

    if fd >= thread::MAX_FDS { return SyscallResult::val(-EBADF); }
    let handle = match kt.fds[fd] {
        thread::FdKind::Vfs(h) => h,
        thread::FdKind::PipeRead(_) | thread::FdKind::PipeWrite(_) => return SyscallResult::val(-ESPIPE),
        _ => return SyscallResult::val(-EBADF),
    };

    let offset = ((offset_hi as i64) << 32) | (offset_lo as i64);
    let r = vfs::seek64_by_handle(handle, offset, whence);
    if r < 0 { return SyscallResult::val64(r); }

    if result_ptr == 0 || !high_memory::copy_to(machine, result_ptr, &r.to_le_bytes()) { return SyscallResult::val(-14); }
    SyscallResult::val(0)
}

/// sched_yield(158)
fn sys_sched_yield<A: crate::Core>(_kt: &mut thread::KernelThread<A>, _regs: &mut Regs) -> SyscallResult {
    // Pure: just ask the loop to reschedule. The executor's `Yield` arm marks
    // this thread Ready, materializes the live frame, and picks the next thread
    // (`thread::yield_thread`) — none of which can run under the `kt` borrow.
    // The manual `kt.vcpu.regs = *regs` save the old body did was dead: the live
    // `ctx.regs` is authoritative and `switch_to` materializes it on the way out.
    SyscallResult::act(0, thread::KernelAction::Yield)
}

/// nanosleep(162) — stub: yield once
fn sys_nanosleep() -> SyscallResult {
    SyscallResult::val(0)
}

pub(super) fn fd_readiness<A:crate::Core>(kt:&thread::KernelThread<A>,fd:usize,events:i16)->i16 {
    const POLLIN:i16=1;const POLLOUT:i16=4;
    let mut revents=0;
    if fd < thread::MAX_FDS {
            match kt.fds[fd] {
                thread::FdKind::PipeRead(idx) => {
                    if (events & POLLIN) != 0 && crate::kernel::kpipe::has_data(idx) {
                        revents |= POLLIN;
                    }
                }
                thread::FdKind::ConsoleOut => {
                    if (events & POLLOUT) != 0 { revents |= POLLOUT; }
                }
                thread::FdKind::PipeWrite(_idx) => {
                    if (events & POLLOUT) != 0 { revents |= POLLOUT; }
                }
                thread::FdKind::Vfs(_) | thread::FdKind::Dir { .. } => {
                    if (events & POLLIN) != 0 { revents |= POLLIN; }
                    if (events & POLLOUT) != 0 { revents |= POLLOUT; }
                }
                // The native backend reports actual buffers/connection state;
                // hosted sockets retain their blocking backend behavior.
                thread::FdKind::Socket(h) => {
                    revents |= net::readiness(h, events);
                }
                thread::FdKind::Lan(_) | thread::FdKind::Serial { .. } | thread::FdKind::Floppy { .. } => {}
                thread::FdKind::None => {revents|=32;}
            }
        }
    else {revents|=32;}
    revents
}

/// Evaluate a pollfd[] array once, writing revents and returning the
/// number of fds with non-zero revents. Used by both sys_poll's first try
/// and the event-loop's pending-poll retry.
pub(crate) fn run_poll<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, fds_ptr: u64, nfds: usize) -> i32 {
    let mut ready = 0i32;
    for i in 0..nfds {
        let base = fds_ptr + (i * 8) as u64;
        let fd = machine.read::<i32>(base) as usize;
        if fd>i32::MAX as usize {machine.write::<i16>(base+6,0);continue;}
        let events = machine.read::<i16>(base + 4);
        let mut revents: i16 = 0;
        revents |= fd_readiness(kt,fd,events);
        machine.write::<i16>(base + 6, revents);
        if revents != 0 { ready += 1; }
    }
    ready
}

/// poll(168) — block until at least one monitored fd is ready (or timeout).
fn sys_poll<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &mut LinuxState, a: &Args, regs: &mut Regs) -> SyscallResult {
    let fds_ptr = a.a0;
    let nfds = a.a1 as usize;
    let timeout = a.a2 as i32;

    let ready = run_poll(machine, kt, fds_ptr, nfds);
    if ready > 0 || timeout == 0 {
        return SyscallResult::val(ready);
    }

    // Block in place. The event-loop blocked-drain re-runs run_poll once
    // bytes show up on the watched pipe(s). Same focus rules as sys_read:
    // don't yield, since console keystrokes only land in the focused
    // thread's pipe.
    kt.vcpu.regs = *regs;
    kt.state = thread::ThreadState::Blocked;
    linux.pending_poll = Some(thread::PendingPoll { fds_ptr, nfds, timeout_ms: timeout,
        deadline_ns: (timeout >= 0).then(|| crate::kernel::portio::now_ns().saturating_add(timeout as u64 * 1_000_000)),
    });
    SyscallResult { retval: 0, switch_to: None, action: None }
}

/// getcwd(183)
fn sys_getcwd<A: crate::Core>(machine: &mut A, _vcpu: &mut Regs, linux: &LinuxState, a: &Args) -> SyscallResult {
    let cwd = linux.cwd_str();
    // Linux includes the terminating NUL in the returned length.
    let len = cwd.len() + 2;
    if a.a1 < len as u64 { return SyscallResult::val(-34); } // ERANGE
    let mut path = alloc::vec![0u8; len];
    path[0] = b'/';
    path[1..len - 1].copy_from_slice(cwd);
    if !high_memory::copy_to(machine, a.a0, &path) {
        return SyscallResult::val(-14); // EFAULT
    }
    SyscallResult::val(len as i32)
}

/// futex(202) — minimal. Single-threaded clients only reach WAIT when a lock is
/// already held; correct behavior is EAGAIN when the word no longer matches.
fn sys_futex<A: crate::Core>(machine: &mut A, _kt: &mut thread::KernelThread<A>, a: &Args) -> SyscallResult {
    let uaddr = a.a0;
    let op = a.a1 as u32 & 0x7f; // strip FUTEX_PRIVATE_FLAG / CLOCK_REALTIME
    let val = a.a2 as u32;
    const FUTEX_WAIT: u32 = 0;
    const FUTEX_WAKE: u32 = 1;
    let cur = machine.read::<u32>(uaddr);
    match op {
        FUTEX_WAIT => if cur != val { SyscallResult::val(-11) } else { SyscallResult::val(0) }, // EAGAIN
        FUTEX_WAKE => SyscallResult::val(0),
        _ => SyscallResult::val(0),
    }
}

fn sys_mmap2<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &mut LinuxState, a: &Args, offset_bytes: usize) -> SyscallResult {
    const USER_END: u64 = crate::kernel::memory::USER_MAP_END;
    if a.a1 == 0 { return SyscallResult::val(-EINVAL); }
    let Some(rounded) = a.a1.checked_add(4095).map(|n| n & !4095) else { return SyscallResult::val(-ENOMEM) };
    if rounded > USER_END { return SyscallResult::val(-ENOMEM); }
    let length = a.a1 as usize;
    let alloc_size = rounded as usize;
    let flags = a.a3 as u32;
    let fd = a.a4 as i32;

    const MAP_ANONYMOUS: u32 = 0x20;
    const MAP_FIXED: u32 = 0x10;

    let file_handle = if flags & MAP_ANONYMOUS == 0 {
        match kt.fds.get(fd as usize) {
            Some(thread::FdKind::Vfs(handle)) => Some(*handle),
            _ => return SyscallResult::val(-EBADF),
        }
    } else { None };
    let shared = file_handle.is_some() && matches!(flags & 3, 1 | 3);
    if shared && let Err(error) = vfs::mapping::validate(file_handle.unwrap(), offset_bytes, alloc_size, a.a2 & 2 != 0) {
        return SyscallResult::val(error);
    }

    let base = if flags & MAP_FIXED != 0 {
        if a.a0 == 0 || a.a0 & 4095 != 0 { return SyscallResult::val(-EINVAL); }
        let Some(_end) = a.a0.checked_add(rounded).filter(|end| *end <= USER_END) else { return SyscallResult::val(-ENOMEM) };
        a.a0 as usize
    } else {
        let Some(base) = file_mapping::allocate_below(linux.mmap_cursor, linux.heap_end, alloc_size, &linux.occupied_ranges)
            else { return SyscallResult::val(-ENOMEM) };
        linux.mmap_cursor = base;
        base
    };

    // MAP_FIXED replaces existing user pages, including read-only ELF pages.
    // Clear the mappings first so filling the replacement cannot fault on an
    // old protection bit or modify a frame shared with a forked process.
    if shared {
        if let Err(error) = linux.shared_mappings.map(machine, file_handle.unwrap(), offset_bytes, base, alloc_size, a.a2) {
            return SyscallResult::val(error);
        }
        linux.anonymous_mappings.remove(base, base + alloc_size);
        if flags & MAP_FIXED != 0 { linux.occupied_ranges.push((base, base + alloc_size)); }
        return SyscallResult::val64(base as i64);
    }
    if flags & MAP_FIXED != 0 {
        crate::kernel::memory::reset(machine, base / 4096, alloc_size / 4096);
        linux.shared_mappings.release(machine, base, base + alloc_size);
        linux.anonymous_mappings.remove(base, base + alloc_size);
    }

    // File-backed pages share the kernel's file cache. Private writable
    // aliases start copy-on-write; cached contents survive process exit.
    if let Some(handle) = file_handle {
        if let Err(error) = vfs::mapping::map_private(machine, handle, offset_bytes, base, length, a.a2) {
            crate::kernel::memory::reset(machine, base / 4096, alloc_size / 4096);
            return SyscallResult::val(error);
        }
    } else if flags & MAP_FIXED == 0 {
        crate::kernel::memory::reset(machine, base / 4096, alloc_size / 4096);
    }

    if flags & MAP_FIXED != 0 { linux.occupied_ranges.push((base, base + alloc_size)); }
    if flags & MAP_ANONYMOUS != 0 && flags & 3 == 2 {
        linux.anonymous_mappings.add(base, base + alloc_size);
    }
    SyscallResult::val64(base as i64)
}

fn sys_mprotect<A: crate::Core>(machine: &mut A, linux: &LinuxState, a: &Args) -> SyscallResult {
    if a.a0 & 4095 != 0 || a.a2 & !7 != 0 { return SyscallResult::val(-EINVAL); }
    let Some(end) = a.a0.checked_add(a.a1).and_then(|n| n.checked_add(4095)).map(|n| n & !4095)
        .filter(|&n| n <= crate::kernel::memory::USER_MAP_END) else { return SyscallResult::val(-ENOMEM); };
    if let Err(error) = linux.shared_mappings.protect(a.a0 as usize, end as usize, a.a2 & 2 != 0) {
        return SyscallResult::val(error);
    }
    crate::kernel::memory::protect(machine, a.a0 as usize / 4096, (end - a.a0) as usize / 4096,
        a.a2 & 2 != 0, a.a2 & 4 != 0);
    SyscallResult::val(0)
}

/// mremap(i386 163 / x86-64 25) — glibc realloc's grow path for large chunks.
/// The mmap model is a bare downward bump with no per-mapping bookkeeping, so
/// growing is always a move: fresh anonymous region + content copy (requires
/// MREMAP_MAYMOVE, which glibc always passes). Shrinks keep the mapping —
/// over-mapped tails are harmless here.
fn sys_mremap<A: crate::Core>(machine: &mut A, linux: &mut LinuxState, a: &Args) -> SyscallResult {
    if a.a0 > u32::MAX as u64 || a.a1 > u32::MAX as u64 || a.a2 > u32::MAX as u64 { return SyscallResult::val(-ENOMEM); }
    const MREMAP_MAYMOVE: u32 = 1;
    let old_addr = a.a0 as usize;
    let old_len = a.a1 as usize;
    let new_len = a.a2 as usize;
    let flags = a.a3 as u32;
    if old_addr & 0xFFF != 0 || new_len == 0 {
        return SyscallResult::val(-EINVAL);
    }
    if linux.shared_mappings.intersects(old_addr, old_addr.saturating_add(old_len)) {
        return SyscallResult::val(-EINVAL);
    }
    if new_len <= old_len {
        return SyscallResult::val64(old_addr as i64);
    }
    if flags & MREMAP_MAYMOVE == 0 {
        return SyscallResult::val64(-ENOMEM as i64);
    }
    let alloc_size = new_len.div_ceil(0x1000) * 0x1000;
    let Some(base) = file_mapping::allocate_below(linux.mmap_cursor, linux.heap_end, alloc_size, &linux.occupied_ranges)
        else { return SyscallResult::val(-ENOMEM) };
    linux.mmap_cursor = base;
    machine.zero(base as u64, alloc_size);
    machine.copy_within(old_addr as u64,base as u64, old_len);
    if linux.anonymous_mappings.contains(old_addr, old_addr.saturating_add(old_len)) {
        linux.anonymous_mappings.add(base, base + alloc_size);
    }
    SyscallResult::val64(base as i64)
}

/// utimensat, including futimens' Linux null-path form. Persist changes in
/// the shared filesystem backend rather than accepting a metadata-only fake.
fn sys_utimensat<A: crate::Core>(machine: &mut A, kt: &thread::KernelThread<A>, linux: &LinuxState, a: &Args, wide: bool) -> SyscallResult {
    if a.a3 & !(0x100 | 0x1000) != 0 { return SyscallResult::val(-EINVAL); }
    let mut times = [Some(crate::kernel::clock::rtc_unix_timestamp().unwrap_or(0)); 2];
    if a.a2 != 0 {
        let stride = if wide { 16 } else { 8 };
        if a.a2.checked_add(2 * stride).is_none_or(|end| end > 0xc0000000) { return SyscallResult::val(-EFAULT); }
        for (index, value) in times.iter_mut().enumerate() {
            let pointer = a.a2 + (index * stride as usize) as u64;
            let (seconds, nanos) = if wide {
                (machine.read::<i64>(pointer), machine.read::<i64>(pointer + 8))
            } else {
                (i64::from(machine.read::<i32>(pointer)), i64::from(machine.read::<i32>(pointer + 4)))
            };
            match nanos {
                1_073_741_823 => {}, // UTIME_NOW
                1_073_741_822 => *value = None, // UTIME_OMIT
                0..=999_999_999 => match u32::try_from(seconds) {
                    Ok(seconds) => *value = Some(seconds),
                    Err(_) => return SyscallResult::val(-75),
                },
                _ => return SyscallResult::val(-EINVAL),
            }
        }
    }
    if times == [None, None] { return SyscallResult::val(0); }
    let fd = a.a0 as i32;
    let mut raw = [0; vfs::PATH_KEY_MAX];
    let length = if a.a1 == 0 { 0 } else { match high_memory::copy_cstr(machine, a.a1, &mut raw) { Ok(n) => n, Err(error) => return SyscallResult::val(error) } };
    if length == raw.len() { return SyscallResult::val(-36); }
    if a.a1 == 0 || (length == 0 && a.a3 & 0x1000 != 0 && fd >= 0) {
        let path = match kt.fds.get(fd as usize) {
            Some(thread::FdKind::Vfs(handle)) => vfs::file_path_by_handle(*handle),
            Some(thread::FdKind::Dir { handle, .. }) => {
                let mut directory = [0; vfs::DIR_PATH_MAX];
                vfs::dir_handle_path(*handle, &mut directory).map(|len| directory[..len].to_vec())
            },
            _ => None,
        };
        return SyscallResult::val(path.map_or(-EBADF, |path| vfs::set_times(&path, true, times[0], times[1])));
    }
    if length == 0 { return SyscallResult::val(-ENOENT); }
    if raw[0] != b'/' && fd != -100 && !matches!(kt.fds.get(fd as usize), Some(thread::FdKind::Dir { .. })) {
        return SyscallResult::val(-EBADF);
    }
    let mut directory = [0; vfs::DIR_PATH_MAX];
    let base = at_base(kt, linux, fd, &mut directory);
    if raw[0] != b'/' && base.len() + length + 1 >= vfs::PATH_KEY_MAX { return SyscallResult::val(-36); }
    let mut buffer = [0; vfs::PATH_KEY_MAX];
    let resolved = resolve_path(&kt.fds[..], &raw[..length], base, &mut buffer);
    SyscallResult::val(vfs::set_times(resolved, a.a3 & 0x100 == 0, times[0], times[1]))
}

/// Storage backends normally supply permissions only; device files also
/// supply their type so stat/fstat do not label them as regular files.
fn mode_with_type(mode: u16, default: u32) -> u32 {
    let mode = u32::from(mode);
    if mode & 0o170000 == 0 { mode | default } else { mode }
}

type OwnedStat = (proc_fd::Metadata, (u32, u32));

fn vfs_stat_owned(path: &[u8], follow_final: bool) -> Option<OwnedStat> {
    if proc_fd::is_dir(path) {
        return Some(((0o40500, 0, 0xf0000, None), path_ownership(path, follow_final)));
    }
    let (stat, owner) = vfs::stat_with_ownership(path, follow_final)?;
    let kind = if stat.is_symlink { 0o120000 } else if stat.is_dir { 0o040000 } else { 0o100000 };
    Some(((mode_with_type(stat.mode, kind), stat.size, stat.ino, stat.mtime),
        owner.unwrap_or_else(environment::identity)))
}

/// No mounted backend currently exposes extended attributes. Report the
/// filesystem capability error so tools can skip copying them, while still
/// validating the target object instead of claiming a missing syscall.
fn sys_xattr<A: crate::Core>(machine: &mut A, kt: &thread::KernelThread<A>, linux: &LinuxState, a: &Args, operation: u32) -> SyscallResult {
    if operation % 3 == 2 {
        return SyscallResult::val(match usize::try_from(a.a0).ok().and_then(|fd| kt.fds.get(fd)) {
            None | Some(thread::FdKind::None) => -EBADF,
            _ => -95,
        });
    }
    let mut path = [0; vfs::PATH_KEY_MAX];
    let length = match high_memory::copy_cstr(machine, a.a0, &mut path) {
        Ok(n) => n, Err(error) => return SyscallResult::val(error),
    };
    if length == path.len() { return SyscallResult::val(-36); }
    if length == 0 { return SyscallResult::val(-ENOENT); }
    let mut buffer = [0; vfs::PATH_KEY_MAX];
    let resolved = resolve_path(&kt.fds[..], &path[..length], linux.cwd_str(), &mut buffer);
    SyscallResult::val(if lookup_stat_owned(kt, linux, resolved, operation.is_multiple_of(3)).is_some() { -95 } else { -ENOENT })
}

fn lookup_stat_owned<A: crate::Core>(kt: &thread::KernelThread<A>, linux: &LinuxState,
    path: &[u8], follow_final: bool) -> Option<OwnedStat>
{
    match proc_fd::stat(kt, linux, path, follow_final) {
        Some(stat) => stat.map(|metadata| (metadata, path_ownership(path, follow_final))),
        None => vfs_stat_owned(path, follow_final),
    }
}

/// Base directory for `*at()` path resolution: a dirfd naming a directory
/// (via the dir-handle table) wins; AT_FDCWD / anything else = cwd.
fn at_base<'a, A: crate::Core>(
    kt: &thread::KernelThread<A>,
    linux: &'a LinuxState,
    dirfd: i32,
    buf: &'a mut [u8; vfs::DIR_PATH_MAX],
) -> &'a [u8] {
    if dirfd >= 0
        && (dirfd as usize) < thread::MAX_FDS
        && let thread::FdKind::Dir { handle, .. } = kt.fds[dirfd as usize]
        && let Some(n) = vfs::dir_handle_path(handle, buf)
    {
        return &buf[..n];
    }
    linux.cwd_str()
}

/// stat64(195) / lstat64(196)
fn sys_stat64<A: crate::Core>(machine: &mut A, kt: &thread::KernelThread<A>, linux: &LinuxState, a: &Args, want_64: bool, follow_final: bool) -> SyscallResult {
    let path_ptr = a.a0;
    let stat_buf = a.a1;
    let mut path_buf = [0u8; vfs::PATH_KEY_MAX];
    let path_len = match high_memory::copy_cstr(machine, path_ptr, &mut path_buf) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if path_len == path_buf.len() { return SyscallResult::val(-36); }
    let path = &path_buf[..path_len];

    let mut pbuf = [0u8; vfs::PATH_KEY_MAX];
    let resolved = resolve_path(&kt.fds[..], path, linux.cwd_str(), &mut pbuf);

    let stat = lookup_stat_owned(kt, linux, resolved, follow_final);
    match stat {
        Some(((mode, size, ino, mtime), owner)) => {
            SyscallResult::val(write_stat64(machine, stat_buf, mode, size, ino, mtime, owner, vfs::link_count(resolved, follow_final), want_64))
        }
        None => SyscallResult::val(-ENOENT),
    }
}

/// statx(x86-64 332 / i386 383) — the modern stat coreutils tries first.
/// Fills the basic-stats set from the same lookup as stat64.
fn sys_statx<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &LinuxState, a: &Args) -> SyscallResult {
    let dirfd = a.a0 as i32;
    let path_ptr = a.a1;
    let statx_buf = a.a4;
    let mut path_buf = [0u8; vfs::PATH_KEY_MAX];
    let path_len = match high_memory::copy_cstr(machine, path_ptr, &mut path_buf) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if path_len == path_buf.len() { return SyscallResult::val(-36); }
    let path = &path_buf[..path_len];

    // Empty path (AT_EMPTY_PATH): stat the fd itself.
    if path.is_empty() {
        let fd = dirfd as usize;
        if dirfd < 0 || fd >= thread::MAX_FDS {
            return SyscallResult::val(-EBADF);
        }
        let (mode, size, ino, mtime, owner) = match kt.fds[fd] {
            thread::FdKind::Vfs(h) => {
                let Some((stat, owner)) = vfs::handle_stat(h) else { return SyscallResult::val(-EBADF); };
                (mode_with_type(stat.mode, 0o100000), stat.size, stat.ino, stat.mtime,
                    owner.unwrap_or_else(environment::identity))
            }
            thread::FdKind::Dir { handle, .. } => {
                let mut path = [0; vfs::DIR_PATH_MAX];
                let Some(n) = vfs::dir_handle_path(handle, &mut path) else { return SyscallResult::val(-EBADF); };
                let Some(((mode, size, ino, mtime), owner)) = vfs_stat_owned(&path[..n], true) else { return SyscallResult::val(-ENOENT); };
                (mode, size, ino, mtime, owner)
            },
            thread::FdKind::None => return SyscallResult::val(-EBADF),
            _ => (0o20666, 0, 0, fd_mtime(kt, fd), fd_ownership(kt, fd)),
        };
        return SyscallResult::val(write_statx(machine, statx_buf, mode, size, ino, mtime, owner, fd_link_count(kt, fd)));
    }

    let mut dbuf = [0u8; vfs::DIR_PATH_MAX];
    let base = at_base(kt, linux, dirfd, &mut dbuf);
    let mut pbuf = [0u8; vfs::PATH_KEY_MAX];
    let resolved = resolve_path(&kt.fds[..], path, base, &mut pbuf);
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    let stat = lookup_stat_owned(kt, linux, resolved, a.a2 & AT_SYMLINK_NOFOLLOW == 0);
    match stat {
        Some(((mode, size, ino, mtime), owner)) => {
            SyscallResult::val(write_statx(machine, statx_buf, mode, size, ino, mtime, owner, vfs::link_count(resolved, a.a2 & AT_SYMLINK_NOFOLLOW == 0)))
        }
        None => SyscallResult::val(-ENOENT),
    }
}

/// Write a Linux `struct statx` (256 bytes) covering STATX_BASIC_STATS.
fn path_ownership(path: &[u8], follow_final: bool) -> (u32, u32) {
    vfs::ownership(path, follow_final).unwrap_or_else(environment::identity)
}

fn fd_ownership<A: crate::Core>(kt: &thread::KernelThread<A>, fd: usize) -> (u32, u32) {
    match kt.fds.get(fd) {
        Some(thread::FdKind::Vfs(handle)) => vfs::handle_ownership(*handle).unwrap_or_else(environment::identity),
        Some(thread::FdKind::Dir { handle, .. }) => {
            let mut path = [0; vfs::DIR_PATH_MAX];
            vfs::dir_handle_path(*handle, &mut path).map(|n| path_ownership(&path[..n], true))
                .unwrap_or_else(environment::identity)
        },
        _ => environment::identity(),
    }
}

/// Device number every VFS object reports. `stat` encodes it as a whole
/// `st_dev`; `statx` splits it into major/minor. Both must name the same
/// device, or callers that compare the two decide a path was replaced.
const VFS_DEV_MAJOR: u32 = 0;
const VFS_DEV_MINOR: u32 = 1;
/// Linux `new_encode_dev`: minor low byte, major, then the minor's high bits.
const VFS_DEV: u64 = (VFS_DEV_MINOR as u64 & 0xff) | ((VFS_DEV_MAJOR as u64) << 8)
    | ((VFS_DEV_MINOR as u64 & !0xff) << 12);

#[allow(clippy::too_many_arguments)]
fn write_statx<A: crate::Core>(machine: &mut A, buf: u64, mode: u32, size: u32, ino: u64, mtime: Option<u32>, owner: (u32, u32), nlink: u32) -> i32 {
    let mut bytes = [0u8; 256];
    let mut put = |offset: usize, value: u64, size: usize| bytes[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
    put(20, u64::from(owner.0), 4);
    put(24, u64::from(owner.1), 4);
    put(0, 0x71F | if mtime.is_some() { 0x40 } else { 0 }, 4);
    put(4, 4096, 4);
    put(16, u64::from(nlink), 4);
    put(28, u64::from(mode), 2);
    put(32, ino, 8);
    put(40, u64::from(size), 8);
    put(48, u64::from(size).div_ceil(512), 8);
    put(112, u64::from(mtime.unwrap_or(0)), 8);
    put(136, u64::from(VFS_DEV_MAJOR), 4);
    put(140, u64::from(VFS_DEV_MINOR), 4);
    if high_memory::copy_to(machine, buf, &bytes) { 0 } else { -EFAULT }
}

fn fd_link_count<A: crate::Core>(kt: &thread::KernelThread<A>, fd: usize) -> u32 {
    match kt.fds.get(fd) {
        Some(thread::FdKind::Vfs(handle)) => vfs::handle_link_count(*handle),
        Some(thread::FdKind::Dir { handle, .. }) => {
            let mut path = [0; vfs::DIR_PATH_MAX];
            vfs::dir_handle_path(*handle, &mut path).map_or(1, |n| vfs::link_count(&path[..n], true))
        },
        _ => 1,
    }
}

/// Shared VFS timestamp lookup for regular-file and directory descriptors.
fn fd_mtime<A: crate::Core>(kt: &thread::KernelThread<A>, fd: usize) -> Option<u32> {
    match kt.fds.get(fd)? {
        thread::FdKind::Dir { handle, .. } => {
            let mut path = [0; vfs::DIR_PATH_MAX];
            let len = vfs::dir_handle_path(*handle, &mut path)?;
            vfs::stat(&path[..len], true)?.mtime
        }
        thread::FdKind::Vfs(_) => vfs::handle_mtime(fd as i32, &kt.fds),
        _ => None,
    }
}

/// fstat64(197)
fn sys_fstat64<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, a: &Args, want_64: bool) -> SyscallResult {
    let fd = a.a0 as usize;
    let stat_buf = a.a1;

    if fd >= thread::MAX_FDS { return SyscallResult::val(-EBADF); }
    let nlink = fd_link_count(kt, fd);
    match kt.fds[fd] {
        thread::FdKind::ConsoleOut => {
            SyscallResult::val(write_stat64(machine, stat_buf, 0o20666, 0, 0, None, fd_ownership(kt, fd), nlink, want_64))
        }
        thread::FdKind::PipeRead(index) if index == thread::console_pipe() => {
            SyscallResult::val(write_stat64(machine, stat_buf, 0o20666, 0, 0, None, fd_ownership(kt, fd), nlink, want_64))
        }
        thread::FdKind::PipeRead(_) | thread::FdKind::PipeWrite(_) => {
            SyscallResult::val(write_stat64(machine, stat_buf, 0o10600, 0, 0, None, fd_ownership(kt, fd), nlink, want_64))
        }
        thread::FdKind::Vfs(handle) => {
            let Some((stat, owner)) = vfs::handle_stat(handle) else { return SyscallResult::val(-EBADF); };
            SyscallResult::val(write_stat64(machine, stat_buf, mode_with_type(stat.mode, 0o100000), stat.size,
                stat.ino, stat.mtime, owner.unwrap_or_else(environment::identity), nlink, want_64))
        }
        thread::FdKind::Dir { handle, .. } => {
            let mut path = [0; vfs::DIR_PATH_MAX];
            let Some(n) = vfs::dir_handle_path(handle, &mut path) else { return SyscallResult::val(-EBADF); };
            let Some(((mode, size, ino, mtime), owner)) = vfs_stat_owned(&path[..n], true) else { return SyscallResult::val(-ENOENT); };
            SyscallResult::val(write_stat64(machine, stat_buf, mode, size, ino, mtime, owner, nlink, want_64))
        }
        thread::FdKind::Socket(_) | thread::FdKind::Lan(_) | thread::FdKind::Serial { .. } | thread::FdKind::Floppy { .. } => {
            SyscallResult::val(write_stat64(machine, stat_buf, 0o140000 | 0o777, 0, 0, None, fd_ownership(kt, fd), nlink, want_64))
        }
        thread::FdKind::None => SyscallResult::val(-EBADF),
    }
}

/// fstatat64(300 / x86-64 262)
fn sys_fstatat64<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &LinuxState, a: &Args, want_64: bool) -> SyscallResult {
    let dirfd = a.a0 as i32;
    let path_ptr = a.a1;
    let stat_buf = a.a2;
    let mut path_buf = [0u8; vfs::PATH_KEY_MAX];
    let path_len = match high_memory::copy_cstr(machine, path_ptr, &mut path_buf) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if path_len == path_buf.len() { return SyscallResult::val(-36); }
    let path = &path_buf[..path_len];

    if path.is_empty() && a.a3 & 0x1000 != 0 && dirfd >= 0 {
        let fd_args = Args { a0: dirfd as u64, a1: a.a2, ..*a };
        return sys_fstat64(machine, kt, &fd_args, want_64);
    }

    // Resolve relative to the dirfd's directory (dir-handle table) — ls does
    // fstatat(dirfd_of_dir, entry_name) for every listing entry.
    let mut dbuf = [0u8; vfs::DIR_PATH_MAX];
    let base = at_base(kt, linux, dirfd, &mut dbuf);
    let mut pbuf = [0u8; vfs::PATH_KEY_MAX];
    let resolved = resolve_path(&kt.fds[..], path, base, &mut pbuf);
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    let stat = lookup_stat_owned(kt, linux, resolved, a.a3 & AT_SYMLINK_NOFOLLOW == 0);
    match stat {
        Some(((mode, size, ino, mtime), owner)) => {
            SyscallResult::val(write_stat64(machine, stat_buf, mode, size, ino, mtime, owner, vfs::link_count(resolved, a.a3 & AT_SYMLINK_NOFOLLOW == 0), want_64))
        }
        None => SyscallResult::val(-ENOENT),
    }
}

/// Write a minimal Linux stat struct to user memory. The layout differs by
/// client bitness: i386 `struct stat64` (96 bytes, st_mode@16, st_size@44) vs
/// x86-64 `struct stat` (144 bytes, st_mode@24, st_size@48). Getting this wrong
/// for a 64-bit client makes ld.so read st_mode/st_size from the wrong offsets
/// and reject a shared library as non-regular — so libc never maps.
#[allow(clippy::too_many_arguments)] // Explicit fields shared by two ABI layouts.
fn write_stat64<A: crate::Core>(machine: &mut A, buf: u64, mode: u32, size: u32, ino: u64, mtime: Option<u32>, owner: (u32, u32), nlink: u32, want_64: bool) -> i32 {
    let mut bytes = [0u8; 144];
    let mut put = |offset: usize, value: u64, size: usize| bytes[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
    put(0, VFS_DEV, 8);
    put(64, u64::from(size).div_ceil(512), 8);
    if want_64 {
        put(28, u64::from(owner.0), 4);
        put(32, u64::from(owner.1), 4);
        put(88, u64::from(mtime.unwrap_or(0)), 8);
        put(8, ino, 8);
        put(16, u64::from(nlink), 8);
        put(24, u64::from(mode), 4);
        put(48, u64::from(size), 8);
        put(56, 4096, 8);
    } else {
        put(24, u64::from(owner.0), 4);
        put(28, u64::from(owner.1), 4);
        put(72, u64::from(mtime.unwrap_or(0)), 4);
        put(12, ino, 4);
        put(16, u64::from(mode), 4);
        put(20, u64::from(nlink), 4);
        put(44, u64::from(size), 8);
        put(56, 4096, 4);
        put(88, ino, 8);
    }
    let length = if want_64 { 144 } else { 96 };
    if high_memory::copy_to(machine, buf, &bytes[..length]) { 0 } else { -EFAULT }
}

/// Write the old (pre-LFS) Linux i386 `struct stat` (newstat layout, 64 bytes).
/// Used by syscalls 106/107/108. uclibc's busybox falls back to these for
/// access/exec checks; without correct mode bits we get spurious EACCES.
fn write_stat_old<A: crate::Core>(machine: &mut A, buf: u64, mode: u32, size: u32, mtime: Option<u32>, owner: (u32, u32), nlink: u32) {
    machine.zero(buf, 64);
    machine.write::<u16>(buf + 12, owner.0.min(65534) as u16);
    machine.write::<u16>(buf + 14, owner.1.min(65534) as u16);
    machine.write::<u32>(buf + 40, mtime.unwrap_or(0)); // st_mtime
    machine.write::<u16>(buf + 0x08, mode as u16);          // st_mode
    machine.write::<u16>(buf + 0x0a, nlink as u16);         // st_nlink
    machine.write::<u32>(buf + 0x14, size);                 // st_size
    machine.write::<u32>(buf + 0x18, 4096);                 // st_blksize
    machine.write::<u32>(buf + 0x1c, size.div_ceil(512));   // st_blocks
}

/// stat(106) / lstat(107) — old struct stat layout.
fn sys_stat_old<A: crate::Core>(machine: &mut A, kt: &thread::KernelThread<A>, linux: &LinuxState, a: &Args, follow_final: bool) -> SyscallResult {
    let mut path_buf = [0u8; vfs::PATH_KEY_MAX];
    let path_len = match high_memory::copy_cstr(machine, a.a0, &mut path_buf) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if path_len == path_buf.len() { return SyscallResult::val(-36); }
    let path = &path_buf[..path_len];
    let stat_buf = a.a1;
    let mut pbuf = [0u8; vfs::PATH_KEY_MAX];
    let resolved = resolve_path(&kt.fds[..], path, linux.cwd_str(), &mut pbuf);
    let stat = lookup_stat_owned(kt, linux, resolved, follow_final);
    match stat {
        Some(((mode, size, _, mtime), owner)) => {
            write_stat_old(machine, stat_buf, mode, size, mtime, owner, vfs::link_count(resolved, follow_final));
            SyscallResult::val(0)
        }
        None => SyscallResult::val(-ENOENT),
    }
}

/// fstat(108) — old struct stat layout.
fn sys_fstat_old<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, a: &Args) -> SyscallResult {
    let fd = a.a0 as usize;
    let stat_buf = a.a1;
    if fd >= thread::MAX_FDS { return SyscallResult::val(-EBADF); }
    match kt.fds[fd] {
        thread::FdKind::ConsoleOut | thread::FdKind::PipeRead(_) | thread::FdKind::PipeWrite(_) => {
            write_stat_old(machine, stat_buf, 0o20666, 0, None, fd_ownership(kt, fd), 1); // S_IFCHR
            SyscallResult::val(0)
        }
        thread::FdKind::Vfs(handle) => {
            let Some((stat, owner)) = vfs::handle_stat(handle) else { return SyscallResult::val(-EBADF); };
            write_stat_old(machine, stat_buf, mode_with_type(stat.mode, 0o100000), stat.size,
                stat.mtime, owner.unwrap_or_else(environment::identity), vfs::handle_link_count(handle));
            SyscallResult::val(0)
        }
        thread::FdKind::Dir { handle, .. } => {
            let mut path = [0; vfs::DIR_PATH_MAX];
            let Some(n) = vfs::dir_handle_path(handle, &mut path) else { return SyscallResult::val(-EBADF); };
            let Some(((mode, size, _, mtime), owner)) = vfs_stat_owned(&path[..n], true) else { return SyscallResult::val(-ENOENT); };
            write_stat_old(machine, stat_buf, mode, size, mtime, owner, vfs::link_count(&path[..n], true));
            SyscallResult::val(0)
        }
        _ => SyscallResult::val(-EBADF),
    }
}

/// getdents64(220)
fn sys_getdents64<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &mut LinuxState, a: &Args) -> SyscallResult {
    let fd = a.a0 as usize;
    let dirp = a.a1;
    let count = a.a2 as usize;

    // The fd carries the directory identity (dir-handle table) and a per-fd
    // cursor. Without the cursor, every call would replay from index 0 and
    // the caller would loop forever.
    if fd >= thread::MAX_FDS { return SyscallResult::val(-EBADF); }
    let (handle, mut index) = match kt.fds[fd] {
        thread::FdKind::Dir { handle, next } => (handle, next as usize),
        thread::FdKind::None => return SyscallResult::val(-EBADF),
        _ => return SyscallResult::val(-20),
    };

    // The fd's recorded directory; a dead/unknown handle falls back to cwd
    // (the pre-table behavior for opendir(".")).
    let mut dir_buf = [0u8; vfs::DIR_PATH_MAX];
    let directory: &[u8] = match vfs::dir_handle_path(handle, &mut dir_buf) {
        Some(len) => &dir_buf[..len],
        None => {
            let cwd = linux.cwd_str();
            dir_buf[..cwd.len()].copy_from_slice(cwd);
            &dir_buf[..cwd.len()]
        },
    };
    if proc_fd::is_dir(directory) {
        let result = proc_fd::getdents(machine, kt, linux, &mut index, dirp, count);
        kt.fds[fd] = thread::FdKind::Dir { handle, next: index as u32 };
        return SyscallResult::val(result);
    }

    // Path-identified backends must hash the same resolved directory as
    // stat/open, including a native symlink pointing into another mount.
    let Some(canonical) = vfs::canonical_path(directory) else { return SyscallResult::val(-ENOENT); };
    let directory = canonical.as_slice();

    // Reuse the bounded read buffer. Faulting/copying user pages must happen
    // after releasing VFS, so page reclamation can acquire its cache lock.
    linux.read_buffer.resize(count.min(65536), 0);
    let output = &mut linux.read_buffer;
    let mut offset = 0usize;
    index = vfs::visit_directory(directory, index, |current, entry| {
        let name = &entry.name[..entry.name_len];
        let reclen = (19 + name.len() + 1 + 7) & !7;
        if offset + reclen > output.len() { return false; }
        let record = &mut output[offset..offset + reclen];
        record.fill(0);
        record[..8].copy_from_slice(&vfs::directory_entry_ino(directory, entry).to_le_bytes());
        record[8..16].copy_from_slice(&((current + 1) as u64).to_le_bytes());
        record[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
        record[18] = if entry.is_dir {
            4 // DT_DIR
        } else if entry.is_symlink {
            10 // DT_LNK
        } else if entry.mode & 0o170000 != 0 {
            ((entry.mode & 0o170000) >> 12) as u8
        } else {
            8 // DT_REG
        };
        record[19..19 + name.len()].copy_from_slice(name);
        offset += reclen;
        true
    });
    if !high_memory::copy_to(machine, a.a1, &output[..offset]) { return SyscallResult::val(-EFAULT); }

    if let thread::FdKind::Dir { handle, .. } = kt.fds[fd] {
        kt.fds[fd] = thread::FdKind::Dir { handle, next: index as u32 };
    }
    SyscallResult::val(offset as i32)
}

/// set_thread_area(243) — parse user_desc struct, set GDT TLS entry, save to LinuxState
fn sys_set_thread_area<A: crate::Core>(machine: &mut A, _kt: &mut thread::KernelThread<A>, linux: &mut LinuxState, a: &Args) -> SyscallResult {
    let u_info = a.a0;
    if u_info == 0 { return SyscallResult::val(-EFAULT); }

    // struct user_desc { entry_number: i32, base_addr: u32, limit: u32, flags: u32 }
    let entry_number = machine.read::<i32>(u_info);
    let base_addr = machine.read::<u32>(u_info + 4);
    let limit = machine.read::<u32>(u_info + 8);
    let flags = machine.read::<u32>(u_info + 12);
    let limit_in_pages = flags & (1 << 4) != 0;

    let idx = machine.set_tls_entry(entry_number, base_addr, limit, limit_in_pages);
    if idx < 0 { return SyscallResult::val(-ESRCH); }

    // Write back the allocated entry number
    machine.write::<i32>(u_info, idx);

    // Save TLS state for context-switch restore
    linux.tls_entry = idx;
    linux.tls_base = base_addr;
    linux.tls_limit = limit;
    linux.tls_limit_in_pages = limit_in_pages;

    SyscallResult::val(0)
}

/// arch_prctl(158) — x86_64 TLS via FS/GS base.
/// Stores the base in regs.fs/gs — arch layer writes MSR on return to user.
fn sys_arch_prctl<A: crate::Core>(machine: &mut A, _kt: &mut thread::KernelThread<A>, _linux: &mut LinuxState, a: &Args, regs: &mut Regs) -> SyscallResult {
    const ARCH_SET_GS: u64 = 0x1001;
    const ARCH_SET_FS: u64 = 0x1002;
    const ARCH_GET_FS: u64 = 0x1003;
    const ARCH_GET_GS: u64 = 0x1004;

    match a.a0 {
        ARCH_SET_FS => { regs.fs = a.a1; SyscallResult::val(0) }
        ARCH_SET_GS => { regs.gs = a.a1; SyscallResult::val(0) }
        ARCH_GET_FS => {
            let ptr = a.a1;
            if ptr != 0 { machine.write::<u64>(ptr, regs.fs); }
            SyscallResult::val(0)
        }
        ARCH_GET_GS => {
            let ptr = a.a1;
            if ptr != 0 { machine.write::<u64>(ptr, regs.gs); }
            SyscallResult::val(0)
        }
        _ => SyscallResult::val(-EINVAL),
    }
}

/// openat(295) — relative paths use the opened directory, even after chdir.
fn sys_openat<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, linux: &LinuxState, a: &Args) -> SyscallResult {
    let dirfd = a.a0 as i32;
    let mut path = [0; vfs::PATH_KEY_MAX];
    let length = match high_memory::copy_cstr(machine, a.a1, &mut path) { Ok(n) => n, Err(error) => return SyscallResult::val(error) };
    if length == path.len() { return SyscallResult::val(-36); }
    if length == 0 { return SyscallResult::val(-ENOENT); }
    if path[0] != b'/' && dirfd != -100 {
        match kt.fds.get(dirfd as usize) {
            Some(thread::FdKind::Dir { .. }) => {},
            Some(thread::FdKind::None) | None => return SyscallResult::val(-EBADF),
            _ => return SyscallResult::val(-20),
        }
    }
    let mut directory = [0; vfs::DIR_PATH_MAX];
    let base = at_base(kt, linux, dirfd, &mut directory);
    let shifted = Args { a0: a.a1, a1: a.a2, a2: a.a3, a3: 0, a4: 0, a5: 0 };
    sys_open_from(machine, kt, linux, &shifted, base)
}

/// pipe(42) / pipe2(359)
fn sys_pipe<A: crate::Core>(machine: &mut A, kt: &mut thread::KernelThread<A>, a: &Args, is_pipe2: bool) -> SyscallResult {
    let pipefd_ptr = a.a0;
    let flags = if is_pipe2 { a.a1 as u32 } else { 0 };
    const O_CLOEXEC: u32 = 0o2000000;

    let pipe_idx = match crate::kernel::kpipe::alloc() {
        Some(idx) => idx,
        None => return SyscallResult::val(-24), // EMFILE
    };

    let read_fd = match kt.alloc_fd(0) {
        Some(fd) => fd,
        None => {
            crate::kernel::kpipe::close_reader(pipe_idx);
            crate::kernel::kpipe::close_writer(pipe_idx);
            return SyscallResult::val(-24);
        }
    };
    kt.fds[read_fd] = thread::FdKind::PipeRead(pipe_idx);

    let write_fd = match kt.alloc_fd(0) {
        Some(fd) => fd,
        None => {
            kt.close_fd(read_fd);
            crate::kernel::kpipe::close_writer(pipe_idx);
            return SyscallResult::val(-24);
        }
    };
    kt.fds[write_fd] = thread::FdKind::PipeWrite(pipe_idx);
    crate::kernel::kpipe::set_nonblocking(pipe_idx, false, flags & 0x800 != 0);
    crate::kernel::kpipe::set_nonblocking(pipe_idx, true, flags & 0x800 != 0);

    if flags & O_CLOEXEC != 0 {
        kt.cloexec.set(read_fd, true); kt.cloexec.set(write_fd, true);
    }

    machine.write::<i32>(pipefd_ptr, read_fd as i32);
    machine.write::<i32>(pipefd_ptr + 4, write_fd as i32);
    SyscallResult::val(0)
}

/// dup shares the open description and clears close-on-exec on the new fd.
fn sys_dup<A: crate::Core>(kt: &mut thread::KernelThread<A>, a: &Args) -> SyscallResult {
    sys_fcntl(kt, &Args { a0: a.a0, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 })
}

/// dup2(63)
fn sys_dup2<A: crate::Core>(kt: &mut thread::KernelThread<A>, a: &Args) -> SyscallResult {
    let oldfd = a.a0 as usize;
    let newfd = a.a1 as usize;

    if oldfd >= thread::MAX_FDS || newfd >= thread::MAX_FDS {
        return SyscallResult::val(-EBADF);
    }

    if kt.fds[oldfd].is_none() { return SyscallResult::val(-EBADF); }

    if oldfd == newfd { return SyscallResult::val(newfd as i32); }

    if !kt.fds[newfd].is_none() {
        kt.close_fd(newfd);
    }

    let kind = kt.fds[oldfd];
    match kind {
        thread::FdKind::Vfs(handle) => vfs::add_vfs_ref(handle),
        thread::FdKind::PipeRead(idx) => crate::kernel::kpipe::add_reader(idx),
        thread::FdKind::PipeWrite(idx) => crate::kernel::kpipe::add_writer(idx),
        thread::FdKind::Socket(h) => net::add_ref(h),
        thread::FdKind::Lan(s) => crate::kernel::net::lan::add_ref(s),
        thread::FdKind::Serial { owner, .. } => crate::kernel::net::lan::serial_add_ref(owner),
        thread::FdKind::Floppy { .. } => {}
        thread::FdKind::Dir { handle, .. } => vfs::add_dir_ref(handle),
        thread::FdKind::ConsoleOut | thread::FdKind::None => {}
    }
    kt.fds[newfd] = kind;
    kt.cloexec.set(newfd, false);

    SyscallResult::val(newfd as i32)
}

/// dup3 replaces the destination and optionally sets close-on-exec.
fn sys_dup3<A: crate::Core>(kt: &mut thread::KernelThread<A>, a: &Args) -> SyscallResult {
    const O_CLOEXEC: u64 = 0x80000;
    if a.a0 as u32 == a.a1 as u32 || a.a2 & !O_CLOEXEC != 0 {
        return SyscallResult::val(-EINVAL);
    }
    let result = sys_dup2(kt, a);
    if result.retval >= 0 { kt.cloexec.set(result.retval as usize, a.a2 & O_CLOEXEC != 0); }
    result
}

/// DOS PSP command lines omit argv[0]; quote arguments containing whitespace.
fn dos_command_tail(args: &[alloc::vec::Vec<u8>]) -> alloc::vec::Vec<u8> {
    let mut tail = alloc::vec::Vec::new();
    for arg in args.iter().skip(1) {
        if !tail.is_empty() { tail.push(b' '); }
        let quoted = arg.is_empty() || arg.iter().any(|b| b.is_ascii_whitespace());
        if quoted { tail.push(b'"'); }
        tail.extend_from_slice(arg);
        if quoted { tail.push(b'"'); }
    }
    tail
}
