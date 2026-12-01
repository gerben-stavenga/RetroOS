//! Thread and process management
//!
//! Thread states: Unused, Running, Ready, Blocked, Zombie
//! TID 0 is the idle/init thread (never scheduled away from if no other threads)

#![forbid(unsafe_code)]

use crate::compact_println;
use crate::Regs;

// Re-export personality state types so `thread::DosState` / `thread::LinuxState` still works
pub use crate::kernel::dos::DosState;
pub use crate::kernel::linux::LinuxState;
pub use crate::kernel::os2::Os2State;
pub use crate::kernel::windows::WindowsState;

/// Maximum number of threads
pub const MAX_THREADS: usize = 1024;

/// Ordinary process descriptors. Async epoll/event handles start at 1024.
pub const MAX_FDS: usize = 1024;
/// Preserve legacy DOS allocation below its device sentinels at 98/99.
pub const MAX_DOS_FDS: usize = 64;
pub(crate) fn empty_fds() -> alloc::boxed::Box<[FdKind; MAX_FDS]> {
    alloc::vec![FdKind::None; MAX_FDS].into_boxed_slice().try_into().ok().expect("descriptor table length")
}
pub(crate) fn copy_fds(source: &[FdKind; MAX_FDS]) -> alloc::boxed::Box<[FdKind; MAX_FDS]> {
    let mut table = empty_fds();
    table.as_mut().copy_from_slice(source);
    table
}
pub const FD_SET_BYTES: usize = MAX_FDS / 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdSet([u64; MAX_FDS / 64]);
impl FdSet {
    pub const fn empty() -> Self { Self([0; MAX_FDS / 64]) }
    pub fn contains(&self, fd: usize) -> bool {
        fd < MAX_FDS && self.0[fd / 64] & (1u64 << (fd % 64)) != 0
    }
    pub fn set(&mut self, fd: usize, present: bool) {
        assert!(fd < MAX_FDS);
        let bit = 1u64 << (fd % 64);
        if present { self.0[fd / 64] |= bit; } else { self.0[fd / 64] &= !bit; }
    }
    pub fn from_le_bytes(bytes: &[u8]) -> Self {
        assert!(bytes.len() <= FD_SET_BYTES);
        let mut set = Self::empty();
        for (word, chunk) in set.0.iter_mut().zip(bytes.chunks(8)) {
            let mut value = [0; 8]; value[..chunk.len()].copy_from_slice(chunk);
            *word = u64::from_le_bytes(value);
        }
        set
    }
    pub fn to_le_bytes(self) -> [u8; FD_SET_BYTES] {
        let mut bytes = [0; FD_SET_BYTES];
        for (word, chunk) in self.0.into_iter().zip(bytes.chunks_mut(8)) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}

#[cfg(test)]
mod fd_set_tests {
    use super::*;
    #[test]
    fn flags_and_select_masks_cover_every_word_without_aliasing() {
        let mut set = FdSet::empty();
        for fd in [0, 31, 32, 63, 64, 127, 128, 511, 1023] { set.set(fd, true); }
        assert_eq!(FdSet::from_le_bytes(&set.to_le_bytes()), set);
        let copy = set;
        set.set(64, false);
        assert!(!set.contains(64) && set.contains(0) && copy.contains(64));
        assert!(!set.contains(MAX_FDS));
        let short = FdSet::from_le_bytes(&copy.to_le_bytes()[..12]);
        assert!(short.contains(64) && !short.contains(127));
    }
}

impl FdKind {
    fn retain(self) {
        match self {
            FdKind::Vfs(idx) => crate::kernel::vfs::add_vfs_ref(idx),
            FdKind::PipeRead(idx) => crate::kernel::kpipe::add_reader(idx),
            FdKind::PipeWrite(idx) => crate::kernel::kpipe::add_writer(idx),
            FdKind::Socket(h) => crate::kernel::net::add_ref(h),
            FdKind::Lan(s) => crate::kernel::net::lan::add_ref(s),
            FdKind::Serial { owner, .. } => crate::kernel::net::lan::serial_add_ref(owner),
            FdKind::Dir { handle, .. } => crate::kernel::vfs::add_dir_ref(handle),
            FdKind::ConsoleOut | FdKind::Floppy { .. } | FdKind::None => {}
        }
    }
    fn release(self) {
        match self {
            FdKind::Vfs(idx) => {
                crate::kernel::vfs::close_vfs_handle(idx);
            }
            FdKind::PipeRead(idx) => {
                crate::kernel::kpipe::close_reader(idx);
            }
            FdKind::PipeWrite(idx) => {
                crate::kernel::kpipe::close_writer(idx);
            }
            FdKind::Socket(h) => {
                crate::kernel::net::close(h);
            }
            FdKind::Lan(s) => {
                crate::kernel::net::lan::detach(s);
            }
            FdKind::Serial { owner, .. } => {
                crate::kernel::net::lan::serial_release(owner);
            }
            FdKind::Dir { handle, .. } => {
                crate::kernel::vfs::close_dir_handle(handle);
            }
            FdKind::ConsoleOut | FdKind::Floppy { .. } | FdKind::None => {}
        }
    }
}

/// Owns an extra reference to each suspended DOS parent's descriptor.
/// Drop also handles an EXEC chain abandoned by an OSD kill or failed session.
pub(crate) struct SavedFdTable {
    fds: alloc::boxed::Box<[FdKind; MAX_FDS]>,
    cloexec: FdSet,
}
impl SavedFdTable {
    pub(crate) fn capture<A: crate::Core>(thread: &KernelThread<A>) -> Self {
        let saved = Self { fds: copy_fds(&thread.fds), cloexec: thread.cloexec };
        for &fd in saved.fds.iter() { fd.retain(); }
        saved
    }
    pub(crate) fn restore<A: crate::Core>(mut self, thread: &mut KernelThread<A>) {
        thread.close_all_fds();
        core::mem::swap(&mut self.fds, &mut thread.fds);
        core::mem::swap(&mut self.cloexec, &mut thread.cloexec);
        // The parent references now live in the thread; this empty snapshot
        // drops without closing them or releasing their process locks.
    }
}
impl Drop for SavedFdTable {
    fn drop(&mut self) {
        for &fd in self.fds.iter() { fd.release(); }
    }
}

/// What a file descriptor refers to
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FdKind {
    /// Slot is free
    None,
    /// VFS file (index into global FILE_TABLE)
    Vfs(i32),
    /// Read end of a kernel pipe
    PipeRead(u8),
    /// Write end of a kernel pipe
    PipeWrite(u8),
    /// Console stdout/stderr (VGA putchar)
    ConsoleOut,
    /// Open directory (for opendir/getdents). `handle` names the directory in
    /// the VFS dir-handle table (-1 = unknown → getdents falls back to cwd);
    /// `next` is the next entry index to return — getdents64 advances it so a
    /// sequential reader sees each entry exactly once and EOF after the last.
    Dir { handle: i32, next: u32 },
    /// Network socket — the i32 is the backend socket handle (injected socket
    /// layer; hosted std::net punch-through).
    Socket(i32),
    /// Attached OSD LAN datagram session (`/dev/lan`).
    Lan(crate::kernel::net::lan::Session),
    /// Attached OSD null-modem serial cable (`/dev/serial`).
    Serial { owner: u64, epoch: u64 },
    /// Virtual floppy block device (`/dev/fd0`, `/dev/fd1`).
    Floppy { drive: u8, lba: u32 },
}

impl FdKind {
    pub fn is_none(&self) -> bool { matches!(self, FdKind::None) }
}

/// A pending blocked read — generalized from stdin-only to any fd
pub struct PendingRead {
    pub fd_kind: FdKind,   // what we're reading from (PipeRead or ConsoleOut won't happen)
    pub buf_ptr: u64,
    pub buf_len: usize,
}

/// A pending blocked poll — re-evaluated on each event-loop tick until any
/// monitored fd becomes ready or the timeout expires.
pub struct PendingPoll {
    pub fds_ptr: u64,    // user-space pointer to pollfd[]
    pub nfds: usize,
    pub timeout_ms: i32,   // -1 = infinite
    pub deadline_ns: Option<u64>,
}

/// Thread state
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ThreadState {
    Unused = 0,
    Running,
    /// Execution state is owned by an AP; this table row is metadata only.
    OnCpu,
    Ready,
    Blocked,
    Zombie,
}

/// What the OS personality wants the kernel to do.
/// Returned by the KernelEvent dispatch in `startup::event_loop`, by syscall
/// dispatch, and by DPMI INT/exception paths. The event loop acts on it —
/// personality code never touches scheduling.
// ForkExec carries the exec payload inline; it is constructed and consumed in
// the same event-loop turn (never stored), so the size gap to the unit variants
// doesn't cost per-thread memory — boxing it would only add an alloc on the hot
// fork/exec path.
#[allow(clippy::large_enum_variant)]
pub enum KernelAction {
    /// Nothing to do, continue current thread.
    Done,
    /// Finish the DOS shutdown request after releasing the personality borrow,
    /// while the scheduler has the display and BIOS workspace.
    Shutdown,
    /// Yield current thread to scheduler.
    Yield,
    /// Exit current thread with given code.
    Exit(i32),
    /// Fork/clone: COW-clone the current process in the executor (after the kt
    /// borrow releases). `child_stack` overrides the child's SP when nonzero
    /// (clone); 0 = plain fork. `on_done` writes the parent's return value
    /// (child tid, or -errno). `shared_until_exec` instead lends the live
    /// address space to the child while suspending the parent (vfork).
    Fork { on_done: fn(&mut crate::Regs, i32), child_stack: usize, shared_until_exec: bool },
    /// Switch to a specific thread (already resolved by caller).
    Switch(usize),
    /// Resume a suspended child owned by the current process.
    WakeChild(usize),
    /// ForkExec: fork a child, exec the given path.
    /// `cmdtail` is the raw DOS-style argument string (everything after the
    /// program name in the parent's PSP cmdline) — written verbatim to the
    /// child's PSP[0x80] so DOS programs see their args. Empty for callers
    /// that don't pass args.
    ForkExec {
        path: [u8; 164],
        path_len: usize,
        cmdtail: [u8; 128],
        cmdtail_len: usize,
        /// Optional VFS working directory for the new process. Empty inherits
        /// the parent cwd.
        cwd: [u8; 164],
        cwd_len: usize,
        /// Which personality's namespace `path` is in (the launcher's). `Some(Dos)`
        /// ⇒ `path` is a DOS path (resolved to VFS only for the read; used verbatim
        /// as the program name a DOS extender reopens). `None` ⇒ `path` is VFS-form
        /// (the generic default). Keeps this generic action free of DOS specifics —
        /// it's a tag, not a DOS path field.
        personality_name: Option<PersonalityName>,
        /// DOS launch overrides supplied by COMMAND.COM from RETROOS.INI [launch].
        policy: crate::kernel::dos::LaunchPolicy,
        on_error: fn(&mut crate::Regs, i32),
        on_success: fn(&mut crate::Regs, child_tid: i32),
    },
    /// Exec: replace the current process in place with a loaded binary. The
    /// handler reads path/argv from the (still-live) old address space and loads
    /// the file; the executor tears down + rebuilds, off the handler's borrow.
    Exec {
        buffer: crate::kernel::exec::ExecutableImage,
        path: alloc::vec::Vec<u8>,
        args: alloc::vec::Vec<alloc::vec::Vec<u8>>,
        cmdtail: alloc::vec::Vec<u8>,
        env: alloc::vec::Vec<u8>,
        cwd: alloc::vec::Vec<u8>,
        personality_name: Option<PersonalityName>,
        policy: crate::kernel::dos::LaunchPolicy,
    },
    /// wait4: reap a zombie child (or block until one exists). Run in the
    /// executor so the child-table scan/reap happens off the parent's borrow.
    Wait { pid: i32, status_ptr: u64, options: i32 },
    /// Deliver a Linux process signal after releasing the caller's borrow.
    Signal { pid: i32, signal: u8 },
    ThreadSignal { group: Option<i32>, target: i32, signal: u8 },
    /// DOS INT-31 synth op on a *child* thread (reap / waitpid probe). Run in
    /// the executor so the cross-thread table
    /// access happens off the caller's `dos`/`kt` borrow. The executor writes
    /// the AX/BX/CF result into the live frame.
    DosSynthChild { pid: i32, op: DosChildOp },
}

/// Which child-thread operation a `KernelAction::DosSynthChild` performs.
#[derive(Clone, Copy)]
pub enum DosChildOp {
    /// AH=05 SYNTH_REAP: recycle the zombie slot.
    Reap,
    /// AH=04 SYNTH_WAITPID: non-blocking exit probe.
    Waitpid,
}

/// OS personality — determines event loop dispatch and carries OS-specific state
/// The personality identity without its state — a lightweight tag for code that
/// needs to name "DOS" or "Linux" generically (e.g. which namespace a path is
/// in) without carrying a whole `DosState`/`LinuxState`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PersonalityName {
    Dos,
    Linux,
    Os2,
    Windows,
}

#[allow(clippy::large_enum_variant)] // see the note on Linux below
pub enum Personality<A: crate::Core> {
    /// DOS mode: VM86 (real mode) or DPMI (32-bit protected mode)
    Dos(alloc::boxed::Box<DosState<A>>),
    /// Linux userspace (32 or 64-bit, distinguished by CS descriptor).
    ///
    /// Inline rather than boxed, unlike `Dos`: at ~272 bytes it sets the
    /// enum's size, but a `Thread` holds exactly one `Personality` and threads
    /// are already heap-allocated, so boxing would buy an indirection on every
    /// syscall to save a few hundred bytes once per thread.
    Linux(LinuxState),
    /// Native 32-bit OS/2 LX userspace.
    Os2(Os2State),
    /// Native 32-bit Windows PE userspace.
    Windows(crate::kernel::windows::WindowsProcess<A>),
}

impl<A: crate::Core> Personality<A> {
    pub fn surface_buffer<'a>(
        &'a self,
        key: crate::kernel::gui::SurfaceKey,
        format: vga::PixelFormat,
    ) -> Option<crate::kernel::gui::PixelBuffer<'a>> {
        match self {
            Self::Os2(state) if key == crate::kernel::gui::SurfaceKey(1) => {
                crate::kernel::os2::surface_buffer(state)
            }
            Self::Windows(state) => {
                crate::kernel::windows::surface_buffer(state, key)
            }
            Self::Dos(state) if key == crate::kernel::gui::SurfaceKey(2) => {
                crate::kernel::dos::surface_buffer(state, format)
            }
            _ => None,
        }
    }

    /// Give the first running personality the boot display. Unlike a later
    /// materialization, Linux adopts the existing contents instead of
    /// repainting its shared console snapshot.
    pub fn adopt_display(
        &mut self,
        machine: &mut A,
        bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
        display: crate::kernel::display::Display,
    ) -> Option<crate::kernel::display::Display> {
        match self {
            Self::Dos(d) => {
                d.acquire_display_restore(
                    machine, bios_workspace,
                    crate::kernel::display::DisplayHandoff::Surface(display));
                None
            }
            Self::Linux(_) | Self::Os2(_) | Self::Windows(_) => {
                crate::kernel::linux::repaint_console();
                Some(display)
            }
        }
    }

    pub fn uses_compositor(&self) -> bool {
        matches!(self, Self::Linux(_) | Self::Os2(_) | Self::Windows(_))
            || matches!(self, Self::Dos(d) if !d.pc.vga.is_fullscreen())
    }

    pub fn physical_sb(&self) -> Option<(u16, Option<u8>, bool)> {
        match self {
            Self::Dos(dos) => dos.pc.audio.lock().sb.physical().map(|sb| (sb.base, sb.dma16, sb.has_ct1745())),
            Self::Linux(_) | Self::Os2(_) | Self::Windows(_) => None,
        }
    }

    pub fn set_physical_sb_master<A2: crate::Core>(&self, machine: &mut A2, raw: u8) -> bool {
        match self {
            Self::Dos(dos) => dos.pc.audio.lock().sb.set_physical_master(machine, raw),
            Self::Linux(_) | Self::Os2(_) | Self::Windows(_) => false,
        }
    }

    pub fn set_physical_sb_source<A2: crate::Core>(&self, machine: &mut A2,
        source: crate::kernel::osd::SbSource, level: u8) -> bool {
        match self {
            Self::Dos(dos) => dos.pc.audio.lock().sb.set_physical_source(machine, source, level),
            Self::Linux(_) | Self::Os2(_) | Self::Windows(_) => false,
        }
    }

    /// Hand this thread the machine's Sound Blaster, returning whatever it
    /// did not take. Moves with the console, and for the same reason: it is
    /// one piece of machine hardware and the owner is whoever the machine is
    /// currently showing. A Linux thread has no use for it and hands it
    /// straight back; so does a DOS thread on a machine running the card as
    /// the kernel mixer's sink, because there the sink never let it go and
    /// this is `None`.
    pub fn adopt_sb<A2>(
        &mut self,
        machine: &mut A2,
        card: Option<crate::kernel::drivers::sb16::Sb16>,
    ) -> Option<crate::kernel::drivers::sb16::Sb16>
    where
        A2: crate::Core,
    {
        match (self, card) {
            (Self::Dos(d), Some(card)) => {
                d.pc.audio.lock().sb.adopt_card(machine, &mut d.pc.dma, &mut d.pc.irq_lines, card);
                None
            }
            (_, card) => card,
        }
    }

    /// Take the card back off this thread, if it has it.
    pub fn release_sb<A2: crate::Core>(
        &mut self,
        machine: &mut A2,
    ) -> Option<crate::kernel::drivers::sb16::Sb16> {
        match self {
            Self::Dos(d) => d.pc.audio.lock().sb.release_card(machine, &mut d.pc.irq_lines),
            Self::Linux(_) | Self::Os2(_) | Self::Windows(_) => None,
        }
    }

    /// Out-focus hook: snapshot whatever state lives only in hardware (VGA
    /// framebuffer + register set, shared TTY console buffer).
    pub fn release_display(
        &mut self,
        machine: &mut A,
        bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    ) -> crate::kernel::display::DisplayHandoff {
        match self {
            Self::Dos(d) => d.release_display(machine, bios_workspace),
            Self::Linux(_) | Self::Os2(_) | Self::Windows(_) => panic!("composited display is owned by the event loop"),
        }
    }

    pub fn repaint_osd(&mut self) {
        match self {
            Self::Linux(_) => crate::kernel::linux::repaint_console(),
            Self::Os2(os2) => os2.repaint_osd(),
            Self::Windows(windows) => windows.repaint_osd(),
            Self::Dos(_) => {}
        }
    }

    /// In-focus hook: repaint the suspended screen state to hardware.
    /// Visual rematerialization only — CPU-binding side effects (LDT, TLS,
    /// deferred wait_status writeout) live in `on_resume` and run
    /// independently of focus changes.
    pub fn acquire_display_restore(
        &mut self,
        machine: &mut A,
        bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
        display: crate::kernel::display::DisplayHandoff,
    ) {
        match self {
            Self::Dos(d) => d.acquire_display_restore(machine, bios_workspace, display),
            Self::Linux(_) | Self::Os2(_) | Self::Windows(_) => panic!("composited personality cannot acquire a fullscreen display"),
        }
    }

    /// Attach a handoff whose current contents are authoritative. DOS binds
    /// the live adapter without replaying its recovery snapshot; a surface
    /// display is already value state, so Linux's ordinary attach is replace.
    pub fn acquire_display_replace(
        &mut self,
        machine: &mut A,
        _bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
        display: crate::kernel::display::DisplayHandoff,
    ) {
        match self {
            Self::Dos(d) => d.acquire_display_replace(machine, display),
            Self::Linux(_) | Self::Os2(_) | Self::Windows(_) => panic!("composited personality cannot acquire a fullscreen display"),
        }
    }

    /// Park device memory before another thread can overwrite the live store.
    pub fn on_suspend(&mut self, machine: &mut A) {
        crate::kernel::dos::planar::uninstall(machine);
        if let Self::Dos(d) = self {
            d.pc.audio.lock().sb.sb_suspend(machine);
            d.pc.vga.capture_address_space_vram();
        }
    }

    /// Swap-in hook: rebind per-thread CPU state. Called every time a thread
    /// becomes the running thread, regardless of whether it's also taking
    /// focus visually.
    pub fn ldt(&self) -> &[u64] {
        match self {
            Personality::Dos(d) => &d.ldt[..],
            Personality::Linux(l) => l.ldt(),
            Personality::Os2(o) => o.ldt(),
            Personality::Windows(w) => w.ldt(),
        }
    }

    pub fn on_resume(&mut self, machine: &mut A) {
        match self {
            Self::Dos(d) => d.on_resume(machine),
            Self::Linux(l) => l.on_resume(machine),
            Self::Os2(o) => o.on_resume(machine),
            Self::Windows(w) => w.on_resume(machine),
        }
    }

    /// Advance this thread's emulated devices to the current virtual time,
    /// before audio, display, input routing, and guest resume. DOS steps its
    /// PIT and services sound-device events; Linux currently has no virtual
    /// devices to advance. Runs once per event-loop iteration.
    #[inline(never)]
    pub fn advance_world(
        &mut self,
        machine: &mut A,
        now_ns: u64,
        dt_ns: u64,
        audio_pushed: u64,
    ) {
        match self {
            Self::Dos(dos) => {
                // Port-polling games can exit to the kernel hundreds of
                // thousands of times between adjacent millisecond ticks.
                // Display and output pumping are driven by clock wakeups, so
                // revisiting the timed devices when time did not advance
                // is pure per-exit overhead. Device service is not:
                // its latency contract is the slice (MI2 arms a one-byte DMA
                // probe and expects the completion back-to-back; a 1 ms
                // floor loses it — 35e3b27, regressed once by a full
                // early-out here).
                dos.sync_current_psp(machine);
                crate::kernel::dos::audio_service(
                    machine, dos, now_ns, dt_ns, audio_pushed);
            }
            Self::Os2(os2) => os2.advance_timers(now_ns),
            Self::Linux(_) | Self::Windows(_) => {}
        }
    }

    /// Personality-owned timer alarms. Polling blocked I/O is scheduled by
    /// the event loop separately, only while such requests exist.
    #[inline(never)]
    pub(crate) fn next_deadline(&self, now: u64, active: bool) -> Option<u64> {
        match self {
            Self::Dos(dos) => {
                [
                    Some(dos.pc.next_timer_ns).filter(|&end| end > now && end != u64::MAX),
                    dos.pc.event_deferred.then(|| now.saturating_add(200_000)),
                    dos.cpu_pacer.deadline(now).filter(|_| active),
                    dos.pc
                        .audio
                        .try_lock()
                        .map_or(Some(now.saturating_add(1_000_000)), |audio| {
                            audio.next_deadline(now)
                        })
                        .filter(|_| active),
                ]
                .into_iter()
                .flatten()
                .min()
            }
            Self::Linux(linux) => linux.alarm_deadline(now).filter(|&end| end > now),
            Self::Os2(os2) => os2.next_deadline(),
            Self::Windows(windows) => windows.next_deadline(now),
        }
    }

    pub(crate) fn timer_due(&self, now: u64) -> bool {
        matches!(self, Self::Linux(linux) if linux.timer_due(now))
    }
    pub(crate) fn needs_io_poll(&self) -> bool {
        match self {
            Self::Linux(linux) => linux.needs_io_poll(),
            Self::Windows(windows) => windows.needs_io_poll(),
            _ => false,
        }
    }
    #[inline(never)]
    pub(crate) fn advance_background_timers(&mut self, now: u64) {
        match self {
            Self::Dos(_) => {}
            Self::Os2(os2) => os2.advance_timers(now),
            Self::Linux(linux) => linux.expire_alarm(now),
            Self::Windows(_) => {},
        }
    }

    pub fn has_pending_message(&self) -> bool {
        matches!(self, Self::Os2(os2) if os2.has_pending_message())
    }

    /// Render compositor-owned personality state into the event loop's output.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub fn render(
        &mut self,
        machine: &mut A,
        bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
        regs: &Regs,
        now_ns: u64,
        display: &mut crate::kernel::display::Display,
        desktop: &mut crate::kernel::gui::Desktop,
        endpoint: crate::kernel::gui::EndpointId,
    ) {
        match self {
            Self::Dos(dos) => {
                crate::kernel::dos::render(
                    machine, bios, dos, regs, now_ns, display, desktop, endpoint,
                );
            }
            Self::Linux(_) => {
                crate::kernel::linux::render(machine, bios, display, desktop, endpoint)
            }
            Self::Os2(os2) => {
                crate::kernel::os2::render(machine, bios, os2, display, desktop, endpoint)
            }
            Self::Windows(windows) => {
                crate::kernel::windows::render(machine, bios, windows, display, desktop, endpoint)
            }
        }
    }

    /// Dispatch a kernel event produced by this thread's user code.
    pub fn handle_event(
        &mut self,
        machine: &mut A,
        bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
        kt: &mut KernelThread<A>,
        regs: &mut Regs,
        kevent: crate::KernelEvent,
    ) -> KernelAction {
        match self {
            Self::Dos(dos) => crate::kernel::dos::handle_event(machine, bios_display, kt, dos, regs, kevent),
            Self::Linux(linux) => crate::kernel::linux::handle_event(machine, kt, linux, regs, kevent),
            Self::Os2(os2) => crate::kernel::os2::handle_event(machine, kt, os2, regs, kevent),
            Self::Windows(windows) => crate::kernel::windows::handle_event(machine, bios_display, kt, windows, regs, kevent),
        }
    }

    /// A page fault at `addr` may be a VGA planar-trap access (A0000 is left
    /// unmapped while unchained graphics needs the planar write/read logic).
    /// Returns true if it was handled (resume the thread), false → real SEGV.
    /// Unified across backends: both deliver the PageFault, the kernel decodes.
    pub fn try_vga_fault(
        &mut self,
        machine: &mut A,
        regs: &mut Regs,
        addr: u32,
    ) -> bool {
        match self {
            Self::Dos(dos) => crate::kernel::dos::try_vga_fault(machine, dos, regs, addr),
            _ => false,
        }
    }

    /// Per-iteration slice work AFTER input routing: deliver queued IRQs to
    /// a runnable DOS guest; complete a blocked Linux thread's pending pipe
    /// read / poll (which may make it Ready again).
    pub fn after_input(
        &mut self,
        machine: &mut A,
        kt: &mut KernelThread<A>,
        regs: &mut Regs,
    ) {
        let blocked = kt.state == ThreadState::Blocked;
        match self {
            Self::Dos(dos) => {
                if !blocked {
                    crate::kernel::dos::raise_pending(machine, dos, regs);
                    crate::kernel::dos::prepare_user_tf(machine, dos, regs);
                }
            }
            Self::Linux(linux) => {
                if blocked {
                    crate::kernel::linux::complete_pending_io(machine, kt, linux, regs);
                }
            }
            Self::Windows(windows) => crate::kernel::windows::poll_threads(machine,kt,windows,regs),
            Self::Os2(_) => {}
        }
    }
}

/// Backward compat alias
pub type ThreadMode<A> = Personality<A>;

// `Regs::init_user_process[_64]` (canonical user-entry register state) moved
// into the shared `arch-abi` crate alongside `Regs` — the kernel can no longer
// add inherent impls to `Regs` (orphan rule), and that state is part of the
// backend-agnostic contract anyway.

/// Kernel-side thread state shared across all personalities.
/// Personality code receives `&mut KernelThread<A>` alongside its own `&mut DosState<A>`
/// or `&mut LinuxState`, giving clean split borrows with no wrapper hacks.
pub struct KernelThread<A: crate::Core> {
    pub tid: i32,
    pub pid: i32,
    pub priority: i32,
    pub parent_tid: i32,
    pub state: ThreadState,
    pub execution_cpu: usize,
    pub pending_event: Option<crate::KernelEvent>,
    pub pending_action: Option<KernelAction>,
    /// Process birth time in milliseconds since boot (unchanged by exec).
    pub time: u64,
    /// Register state + address-space handle for this thread's execution
    /// context. `vcpu.regs` is the saved CPU state, `vcpu.space` the page-table
    /// root. Bundled so the kernel manipulates one "thing to run" rather than
    /// two loosely-coupled fields (see arch::Vcpu).
    pub vcpu: crate::Vcpu<A>,
    pub fx_state: A::Fx,
    pub exit_code: i32,
    pub addr_hash: u64,
    pub cpu_hash: u64,
    pub fds: alloc::boxed::Box<[FdKind; MAX_FDS]>,
    // Descriptor flags cover the complete ordinary descriptor table.
    pub cloexec: FdSet,
    /// Short program name for the F12 switch picker (DOS has no stored image
    /// path the way Linux's `exec_path` does). Set from the launch path's
    /// basename at fork-exec; empty until then. NUL-padded.
    pub comm: [u8; 16],
    /// Root DOS PSP acting only as a command-launch helper. An EXEC child
    /// has a different PSP and may present its own window.
    pub launcher_psp: u16,
}

/// Thread control block = kernel state + OS personality
pub struct Thread<A: crate::Core> {
    pub kernel: KernelThread<A>,
    pub personality: Personality<A>,
}

impl<A: crate::Core> Thread<A> {
    /// Move the live CPU state into this thread, leaving an empty user space.
    pub fn materialize(&mut self, machine: &mut A, regs: Regs) {
        self.personality.on_suspend(machine);
        self.kernel.vcpu.regs = regs;
        let mut fx = machine.clean_fx_template();
        machine.switch_fx(&mut fx);
        self.kernel.fx_state = fx;
        self.kernel.vcpu.space = machine.activate(Default::default());
        self.kernel.cpu_hash = hash_regs(&regs);
    }

    /// Make this materialized thread the CPU's current context. Does not run it.
    pub fn resume(&mut self, machine: &mut A) -> Regs {
        crate::kernel::exec_ctx::verify_kernel_cpu_hash(&self.kernel, "resume");
        let mut fx = self.kernel.fx_state;
        machine.switch_fx(&mut fx);
        let _empty = machine.activate(core::mem::take(&mut self.kernel.vcpu.space));
        self.personality.on_resume(machine);
        self.kernel.vcpu.regs
    }

    /// Linux processes currently share one console and stdin endpoint. Its
    /// presentation identity stays stable across shell fork/exec and exit.
    pub fn window_endpoint(&self) -> crate::kernel::gui::EndpointId {
        if matches!(self.personality, Personality::Linux(_)) {
            crate::kernel::linux::CONSOLE_ENDPOINT
        } else {
            crate::kernel::gui::EndpointId(self.kernel.tid as u32)
        }
    }

    pub fn has_primary_window(&self) -> bool {
        !matches!(&self.personality, Personality::Dos(dos)
            if self.kernel.launcher_psp != 0
                && dos.current_psp == self.kernel.launcher_psp)
    }
}

/// FNV-1a hash of the words in the saved register image.
/// Used to detect whether a saved thread's CPU state is modified while
/// the thread is not running.
pub fn hash_regs(r: &Regs) -> u64 {
    let words = [
        r.gs, r.fs, r.es, r.ds,
        r.r15, r.r14, r.r13, r.r12, r.r11, r.r10, r.r9, r.r8,
        r.rdi, r.rsi, r.rbp, r.cr2, r.rbx, r.rdx, r.rcx, r.rax,
        r.int_num, r.err_code,
        r.frame.rip, r.frame.cs, r.frame.rflags, r.frame.rsp, r.frame.ss,
    ];
    let mut h: u64 = 0xcbf29ce484222325;
    for b in words.into_iter().flat_map(u64::to_ne_bytes) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Recompute a thread's cpu_hash after an out-of-band modification to cpu_state.
pub fn refresh_cpu_hash<A: crate::Core>(t: &mut Thread<A>) {
    t.kernel.cpu_hash = hash_regs(&t.kernel.vcpu.regs);
}

impl<A: crate::Core> KernelThread<A> {
    pub fn empty() -> Self {
        KernelThread {
            tid: 0,
            pid: 0,
            priority: 0,
            parent_tid: -1,
            state: ThreadState::Unused,
            execution_cpu: usize::MAX,
            pending_event: None,
            pending_action: None,
            time: 0,
            vcpu: crate::Vcpu::empty(),
            fx_state: Default::default(),
            exit_code: 0,
            addr_hash: 0,
            cpu_hash: 0,
            fds: empty_fds(),
            cloexec: FdSet::empty(),
            comm: [0; 16],
            launcher_psp: 0,
        }
    }

    /// Record the program's display name from a launch path (basename, NUL-padded).
    pub fn set_comm(&mut self, path: &[u8]) {
        self.comm = [0; 16];
        let base = basename(path);
        let n = base.len().min(self.comm.len());
        self.comm[..n].copy_from_slice(&base[..n]);
    }

    /// The recorded program name, empty if never set.
    pub fn comm_str(&self) -> &[u8] {
        let end = self.comm.iter().position(|&b| b == 0).unwrap_or(self.comm.len());
        &self.comm[..end]
    }

    /// Find a free fd slot (starting from `from`). Returns fd number or None.
    pub fn alloc_fd(&self, from: usize) -> Option<usize> {
        (from..MAX_FDS).find(|&i| self.fds[i].is_none())
    }

    /// Close a single fd, decrementing pipe/VFS refcounts as needed.
    pub fn close_fd(&mut self, fd: usize) {
        if fd >= MAX_FDS { return; }
        if let FdKind::Vfs(idx) = self.fds[fd] {
            crate::kernel::vfs::release_process_locks(idx, self.tid);
        }
        self.fds[fd].release();
        self.fds[fd] = FdKind::None;
        self.cloexec.set(fd, false);
    }

    /// Close all fds.
    pub fn close_all_fds(&mut self) {
        for i in 0..MAX_FDS {
            self.close_fd(i);
        }
    }

    /// Close only CLOEXEC fds (for execve).
    pub fn close_cloexec(&mut self) {
        let mask = self.cloexec;
        for i in 0..MAX_FDS {
            if mask.contains(i) {
                self.close_fd(i);
            }
        }
    }

    /// Duplicate fd table for fork. Increments refcounts on pipes and VFS handles.
    pub fn dup_all_fds(&self, dst: &mut Self) {
        dst.fds.as_mut().copy_from_slice(self.fds.as_ref());
        dst.cloexec = self.cloexec;
        for i in 0..MAX_FDS {
            dst.fds[i].retain();
        }
    }
}

impl<A: crate::Core> Thread<A> {
    pub fn empty() -> Self {
        Thread {
            kernel: KernelThread::empty(),
            personality: Personality::Linux(LinuxState::new()),
        }
    }

    /// Check if this thread is a DOS thread (VM86 or DPMI)
    pub fn is_dos(&self) -> bool {
        matches!(self.personality, Personality::Dos(_))
    }

    /// Check if this DOS thread has DPMI state active
    pub fn has_dpmi(&self) -> bool {
        matches!(&self.personality, Personality::Dos(dos) if dos.dpmi.is_some())
    }

    /// Get mutable reference to DosState (panics if not a DOS thread)
    pub fn dos_mut(&mut self) -> &mut DosState<A> {
        match &mut self.personality {
            Personality::Dos(dos) => dos,
            _ => panic!("dos_mut on non-DOS thread"),
        }
    }
}

/// Stable TID slots and their occupied-slot index, owned by the event loop.
/// Blocked, worker-owned and zombie tasks stay indexed until their slot is freed.
pub struct ThreadTable<A: crate::Core> {
    slots: alloc::vec::Vec<Thread<A>>,
    occupied: [u64; MAX_THREADS.div_ceil(64)],
}

impl<A: crate::Core> core::ops::Index<usize> for ThreadTable<A> {
    type Output = Thread<A>;
    fn index(&self, tid: usize) -> &Self::Output { &self.slots[tid] }
}
impl<A: crate::Core> core::ops::IndexMut<usize> for ThreadTable<A> {
    fn index_mut(&mut self, tid: usize) -> &mut Self::Output { &mut self.slots[tid] }
}

impl<A: crate::Core> ThreadTable<A> {
    pub fn get(&self, tid: usize) -> Option<&Thread<A>> { self.slots.get(tid) }

    /// Snapshot IDs so callers can mutate or reap tasks while traversing them.
    pub fn active_ids(&self) -> ActiveIds {
        ActiveIds { words: self.occupied, word: 0 }
    }

    /// Circular TID order, ending with `current` if it is still occupied.
    pub fn active_after(&self, current: usize) -> impl Iterator<Item = usize> + use<A> {
        self.active_ids().filter(move |&tid| tid > current)
            .chain(self.active_ids().filter(move |&tid| tid <= current))
    }

    fn occupy(&mut self, tid: usize) {
        assert_eq!(self.occupied[tid / 64] & (1 << (tid % 64)), 0);
        self.occupied[tid / 64] |= 1 << (tid % 64);
    }

    /// Called after releasing a slot's resources, including failed creation.
    pub(crate) fn release_slot(&mut self, tid: usize) {
        assert_ne!(tid, 0);
        self.slots[tid].kernel.state = ThreadState::Unused;
        self.occupied[tid / 64] &= !(1 << (tid % 64));
    }
}

pub struct ActiveIds {
    words: [u64; MAX_THREADS.div_ceil(64)],
    word: usize,
}
impl Iterator for ActiveIds {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        while self.word < self.words.len() {
            let bits = &mut self.words[self.word];
            if *bits != 0 {
                let tid = self.word * 64 + bits.trailing_zeros() as usize;
                *bits &= *bits - 1;
                return Some(tid);
            }
            self.word += 1;
        }
        None
    }
}

/// Console stdin kpipe index (shared by all Linux processes)
static CONSOLE_PIPE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

pub fn set_console_pipe(idx: u8) { CONSOLE_PIPE.store(idx, core::sync::atomic::Ordering::Relaxed); }
pub fn console_pipe() -> u8 { CONSOLE_PIPE.load(core::sync::atomic::Ordering::Relaxed) }

/// Check if threading system is initialized
pub fn is_initialized<A: crate::Core>(threads: &ThreadTable<A>) -> bool {
    !threads.slots.is_empty()
}

pub fn prng() -> u64 {
    /// PRNG state for random scheduling
    static SEED: spin::Mutex<u64> = spin::Mutex::new(0xcafe_babe_dead_beef);
    const A: u64 = 0xdead_beed;
    const C: u64 = 0x1234_5679;
    let mut seed = SEED.lock();
    *seed = A.wrapping_mul(*seed).wrapping_add(C);
    *seed
}


/// Get thread by TID. Borrow is tied to the task table.
pub fn get_thread<A: crate::Core>(threads: &mut ThreadTable<A>, tid: usize) -> Option<&mut Thread<A>> {
    if tid >= MAX_THREADS {
        return None;
    }
    let thread = &mut threads[tid];
    assert!(thread.kernel.state != ThreadState::OnCpu, "mutable access to a worker-owned process");
    if thread.kernel.state != ThreadState::Unused {
        Some(thread)
    } else {
        None
    }
}

/// Get mutable references to two different threads (for switch_to). Safe
/// `split_at_mut` — no aliasing, no `unsafe`.
pub fn get_two_threads<A: crate::Core>(threads: &mut ThreadTable<A>, a: usize, b: usize) -> (&mut Thread<A>, &mut Thread<A>) {
    assert!(a != b && a < MAX_THREADS && b < MAX_THREADS);
    assert!(threads[a].kernel.state != ThreadState::OnCpu && threads[b].kernel.state != ThreadState::OnCpu,
        "cross-process access without acquiring worker ownership");
    if a < b {
        let (lo, hi) = threads.slots.split_at_mut(b);
        (&mut lo[a], &mut hi[0])
    } else {
        let (lo, hi) = threads.slots.split_at_mut(a);
        (&mut hi[0], &mut lo[b])
    }
}

// Advance through process IDs instead of immediately reusing the lowest hole.
// Process wrappers reap a leader before issuing group cleanup; immediate reuse
// can turn that cleanup into a signal against a newly launched unrelated job.
static NEXT_PROCESS_SLOT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(1);
fn vacant_slot<A: crate::Core>(threads: &ThreadTable<A>) -> Option<usize> {
    use core::sync::atomic::Ordering;
    let start = NEXT_PROCESS_SLOT.load(Ordering::Relaxed);
    for offset in 0..MAX_THREADS - 1 {
        let tid = 1 + (start - 1 + offset) % (MAX_THREADS - 1);
        if threads[tid].kernel.state == ThreadState::Unused
            && !crate::kernel::linux::process_group::reserved(tid) {
            NEXT_PROCESS_SLOT.store(1 + tid % (MAX_THREADS - 1), Ordering::Relaxed);
            return Some(tid);
        }
    }
    None
}

/// Create a new thread with the given root page table.
pub fn create_thread<'a, A: crate::Core>(threads: &'a mut ThreadTable<A>, machine: &mut A, parent_tid: Option<usize>, root: A::AddressSpace, is_process: bool) -> Option<&'a mut Thread<A>> {
    let (parent_pid, parent_prio, parent_tidv) = match parent_tid {
        Some(tid) => {
            let p = &threads[tid].kernel;
            (p.pid, p.priority, p.tid)
        }
        None => (0, 0, -1),
    };
    let i = vacant_slot(threads)?;
    threads.occupy(i);
    let t = &mut threads[i];
    {
            crate::kernel::linux::process_group::create(i, parent_tidv);
            let k = &mut t.kernel;
            k.tid = i as i32;
            k.pid = if is_process { i as i32 } else { parent_pid };
            k.priority = parent_prio;
            k.parent_tid = parent_tidv;
            k.state = ThreadState::Ready;
            k.execution_cpu = usize::MAX;
            k.pending_event = None;
            k.pending_action = None;
            k.time = machine.now() / 1_000_000;
            k.vcpu = crate::Vcpu::new(Regs::empty(), root);
            k.fx_state = machine.clean_fx_template();
            k.exit_code = 0;
            k.addr_hash = 0;
            k.cpu_hash = 0;
            let mut linux = LinuxState::new();
            linux.parent_creator = (parent_tidv >= 0).then_some(parent_tidv);
            t.personality = Personality::Linux(linux);
            Some(t)
    }
}

/// Reserve the child record while leaving the current address space live.
/// The caller COW-forks that live space into the parent's now-parked slot;
/// this fresh child's empty slot then denotes the still-live address space.
pub fn reserve_live_child<'a, A: crate::Core>(
    threads: &'a mut ThreadTable<A>,
    machine: &mut A,
    parent_tid: usize,
) -> Option<&'a mut Thread<A>> {
    let (parent_prio, parent_tidv) = {
        let p = &threads[parent_tid].kernel;
        (p.priority, p.tid)
    };
    let i = vacant_slot(threads)?;
    threads.occupy(i);
    let t = &mut threads[i];
    {
            crate::kernel::linux::process_group::create(i, parent_tidv);
            let k = &mut t.kernel;
            k.tid = i as i32;
            k.pid = i as i32;
            k.priority = parent_prio;
            k.parent_tid = parent_tidv;
            k.state = ThreadState::Ready;
            k.execution_cpu = usize::MAX;
            k.pending_event = None;
            k.pending_action = None;
            k.time = machine.now() / 1_000_000;
            k.vcpu.regs = Regs::empty();
            k.fx_state = machine.clean_fx_template();
            k.exit_code = 0;
            k.addr_hash = 0;
            k.cpu_hash = 0;
            let mut linux = LinuxState::new();
            linux.parent_creator = (parent_tidv >= 0).then_some(parent_tidv);
            t.personality = Personality::Linux(linux);
            Some(t)
    }
}

/// Initialize a thread as a 32-bit user process
pub fn init_process_thread<A: crate::Core>(thread: &mut Thread<A>, entry: u32, stack: u32) {
    thread.kernel.vcpu.regs.init_user_process(entry, stack);
}

/// Initialize a thread as a 64-bit user process
pub fn init_process_thread_64<A: crate::Core>(thread: &mut Thread<A>, entry: u64, stack: u64) {
    thread.kernel.vcpu.regs.init_user_process_64(entry, stack);
}

/// Save CPU state to thread.
pub fn save_state<A: crate::Core>(thread: &mut Thread<A>, regs: &Regs) {
    thread.kernel.vcpu.regs = *regs;
}

/// Block a thread (waiting for child exit).
pub fn block_thread<A: crate::Core>(threads: &mut ThreadTable<A>, tid: usize) {
    threads[tid].kernel.state = ThreadState::Blocked;
}

pub fn unblock_thread<A: crate::Core>(threads: &mut ThreadTable<A>, tid: usize) {
    if tid < MAX_THREADS && threads[tid].kernel.state == ThreadState::Blocked {
        threads[tid].kernel.state = ThreadState::Ready;
    }
}

/// Yield a thread: save regs, mark Ready, schedule next.
pub fn yield_thread<A: crate::Core>(threads: &mut ThreadTable<A>, tid: usize, regs: &crate::Regs) -> Option<usize> {
    {
        let k = &mut threads[tid].kernel;
        k.vcpu.regs = *regs;
        k.state = ThreadState::Ready;
    }
    if matches!(threads[tid].personality, Personality::Linux(_)) {
        // Yield execution within the terminal, not visible focus back to a
        // ready DOS launcher or another application's console.
        crate::kernel::sched::linux_blocked_successor(threads, tid, false)
    } else {
        schedule(threads, tid)
    }
}

/// Set return value in thread's saved state
pub fn set_return<A: crate::Core>(thread: &mut Thread<A>, ret: i32) {
    thread.kernel.vcpu.regs.rax = ret as i64 as u64;
}

/// Schedule next thread (randomly selected from ready threads).
/// Returns Some(idx) if a switch is needed, None to stay with current.
pub fn schedule<A: crate::Core>(threads: &ThreadTable<A>, current_tid: usize) -> Option<usize> {
    let mut next_idx: usize = usize::MAX;
    let mut count = 0u64;

    for i in threads.active_ids().filter(|&tid| tid != 0) {
        let t = &threads[i];
        if i == current_tid {
            continue;
        }
        if t.kernel.state == ThreadState::Ready
            && !crate::kernel::sched::vfork_suspended(threads, i) {
            count += 1;
            if prng().is_multiple_of(count) {
                next_idx = i;
            }
        }
    }

    if next_idx == usize::MAX {
        // A worker-owned process is live even when no local row is Ready.
        // Switching acquires just this loan; never report AllDead while APs run.
        threads.active_ids().find(|&tid| tid != 0 && tid != current_tid
            && threads[tid].kernel.state == ThreadState::OnCpu
            && !crate::kernel::sched::vfork_suspended(threads, tid))
    } else {
        Some(next_idx)
    }
}

/// Borrow another thread's `DosState` for a swap-style operation.
/// Returns the target's DosState if the target is a DOS thread, else an errno.
pub fn with_target_dos<F: FnOnce(&mut DosState<A>) -> i32, A: crate::Core>(threads: &mut ThreadTable<A>, target_tid: i32, f: F) -> i32 {
    if target_tid < 0 || (target_tid as usize) >= MAX_THREADS { return -22; } // EINVAL
    let target = &mut threads[target_tid as usize];
    if target.kernel.state == ThreadState::Unused { return -3; } // ESRCH
    match &mut target.personality {
        Personality::Dos(d) => f(d),
        _ => -22, // target not DOS
    }
}

/// Last path component (after the final `/` or `\`). The name a picker shows.
pub fn basename(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/' || b == b'\\') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// Endpoint selected by the F12 window picker (a tid, or -1 when idle).
static SWITCH_TO: core::sync::atomic::AtomicIsize = core::sync::atomic::AtomicIsize::new(-1);

/// Ask to focus a specific thread (the F12 picker's selection).
pub fn request_switch_to(tid: usize) {
    SWITCH_TO.store(tid as isize, core::sync::atomic::Ordering::Relaxed);
}

/// Consume a pending targeted switch, if any.
pub fn take_switch_target() -> Option<usize> {
    let v = SWITCH_TO.swap(-1, core::sync::atomic::Ordering::Relaxed);
    if v >= 0 { Some(v as usize) } else { None }
}

/// Exit thread and schedule next.
/// Returns the TID of the next thread to run (falls back to thread 0/idle).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn exit_thread<A: crate::Core>(
    threads: &mut ThreadTable<A>,
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    tid: usize,
    exit_code: i32,
    exiting_display: &mut Option<crate::kernel::display::ExitDisplay>,
    sb_handoff: &mut Option<crate::kernel::drivers::sb16::Sb16>,
    event_display: &mut Option<crate::kernel::display::Display>,
) -> usize {
    crate::kernel::linux::parent_exited(threads, tid, None);
    // A DOS child may outlive its launcher. Drop that link before the
    // launcher's slot can be reaped and assigned to another task.
    for child_tid in threads.active_ids() {
        let child = &mut threads[child_tid];
        if child.kernel.parent_tid == tid as i32
            && matches!(child.personality, Personality::Dos(_))
        {
            child.kernel.parent_tid = -1;
        }
    }
    let parent_tid = threads[tid].kernel.parent_tid;
    let term_type = ((exit_code >> 8) & 0xFF) as u8;
    // A successful DOS child returns the live adapter to its DOS parent. The
    // parent's detached VGA is an error/background-switch recovery image, not
    // something to replay on the normal DOS EXEC return path. Ctrl-Break and
    // fault termination restore it; normal exit and TSR retain live VGA state.
    let return_dos_vga = matches!(term_type, 0x00 | 0x03)
        && matches!(threads[tid].personality, Personality::Dos(_))
        && parent_tid as usize != tid
        && threads.get(parent_tid as usize).is_some_and(|parent| {
            matches!(parent.personality, Personality::Dos(_))
                && matches!(parent.kernel.state, ThreadState::Ready | ThreadState::Running | ThreadState::Blocked)
        })
        && !crate::kernel::sched::vfork_suspended(threads, parent_tid as usize);

    // DOS EXEC return transfers the complete child VGA through the event loop;
    // the parked parent's recovery image remains in its own record until the
    // parent address space is active and can consume the replacement.
    if return_dos_vga {
        let child_was_focused = tid == crate::kernel::focus::focused();
        let child = &mut threads[tid];
        let Personality::Dos(child_dos) = &mut child.personality else { unreachable!() };
        let bios_video = crate::kernel::dos::BdaVideo::capture(machine);
        let video = child_dos.pc.vga.release_for_parent_replace();
        assert!(exiting_display.is_none(), "unconsumed exiting display");
        *exiting_display = Some(crate::kernel::display::ExitDisplay::DosReplace { video, bios_video });
        if child_was_focused {
            crate::kernel::focus::adopt(parent_tid as usize);
        }
    }

    // Tear down the dying thread (only touches threads[tid]).
    {
        let thread = &mut threads[tid];
        // Release the dying thread's display NOW — `arch_user_clean` below
        // unmaps 0xA0000, after which native VGA capture would fault. A normal
        // DOS parent adopts the unchanged live token; other successors restore
        // their own detached model.
        if tid == crate::kernel::focus::focused() && event_display.is_none() {
            let display = thread.personality.release_display(machine, bios_workspace);
            assert!(exiting_display.is_none(), "unconsumed exiting display");
            *exiting_display = Some(crate::kernel::display::ExitDisplay::Restore(display));
        }
        // The card outlives its holder: whatever the dying thread had goes
        // back into the handoff for the next owner, exactly as the display
        // token does. A thread that never had it yields `None`.
        if let Some(card) = thread.personality.release_sb(machine) {
            assert!(sb_handoff.is_none(), "unconsumed SB handoff");
            *sb_handoff = Some(card);
        }
        match &mut thread.personality {
            Personality::Dos(dos) => dos.on_exit(
                machine, &mut thread.kernel.vcpu, !return_dos_vga),
            Personality::Linux(linux) => {
                linux.release_console_owner(thread.kernel.tid);
                linux.close_virtual_fds();
            }
            Personality::Windows(windows) => windows.on_exit(machine, &mut thread.kernel.vcpu),
            Personality::Os2(_) => {}
        }
        thread.kernel.close_all_fds();
        thread.kernel.exit_code = exit_code;
    }

    crate::kernel::linux::release_vfork(machine, threads, tid);

    // Wake a matching child waiter. A parent blocked in a pipe read or poll
    // keeps that operation's return value; its I/O is completed after its
    // own address space is active again.
    let mut woke_parent = false;
    if parent_tid >= 0 && (parent_tid as usize) < MAX_THREADS && parent_tid as usize != tid {
        let (thread, parent) = get_two_threads(threads, tid, parent_tid as usize);
        let was_waiting = parent.kernel.state == ThreadState::Blocked
            && match &parent.personality {
                Personality::Linux(linux) => linux.waits_for_child(thread.kernel.tid),
                Personality::Os2(os2) => !os2.waiting_for_child().is_some_and(|pid| pid != thread.kernel.tid as u32 + 1),
                _ => true,
            };
        if was_waiting {
            parent.kernel.state = ThreadState::Ready;
            match &mut parent.personality {
                Personality::Dos(_) => {
                    parent.kernel.vcpu.regs.rax &= !0xFFFF;
                }
                Personality::Linux(linux) => {
                    parent.kernel.vcpu.regs.rax = thread.kernel.tid as u64;
                    // status_ptr was saved in sys_wait4 when parent blocked.
                    // Just set the exit code; the deferred write happens
                    // during thread switch when parent's address space is loaded.
                    linux.child_wait_completed(tid, exit_code);
                }
                Personality::Os2(os2) => {
                    parent.kernel.vcpu.regs.rax = if os2.waiting_for_child().is_some() { 0 } else { thread.kernel.tid as u64 };
                }
                Personality::Windows(_) => {}
            }
            refresh_cpu_hash(parent);
            woke_parent = true;
        }
        if let Personality::Dos(dos) = &mut parent.personality {
            // exit_code from the DOS personality already encodes termination
            // type in bits 8..15 and AL/vector in bits 0..7 — copy verbatim.
            dos.last_child_exit_status = exit_code as u16;
        }
        if let Personality::Windows(windows) = &mut parent.personality {
            windows.child_exited(thread.kernel.tid as u32 + 1, exit_code);
        }
        if let Personality::Os2(os2) = &mut parent.personality {
            os2.child_exited(thread.kernel.tid as u32 + 1, exit_code);
        }
    }

    machine.free_user_pages();
    if let Personality::Linux(linux) = &mut threads[tid].personality {
        linux.release_mappings(machine);
    }
    threads[tid].kernel.state = ThreadState::Zombie;
    // A Linux parent's waiters and SIGCHLD survive the child's exec into a
    // different personality (for example native Turbo C). Notify the parent
    // based on its personality, not the image the child exits from.
    if parent_tid >= 0 && (parent_tid as usize) < MAX_THREADS
        && parent_tid as usize != tid {
        crate::kernel::linux::child_exited(&mut threads[parent_tid as usize], tid as i32, exit_code);
    }
    crate::compact_dbg_println!("[mem] exit tid={} code={} free_pages={}",
        tid, exit_code, crate::kernel::phys_mm::free_page_count());

    // Hand focus back to the parent that spawned us — it's the natural caller
    // of wait4. Covers "parent was Blocked on wait4 and we just woke it" and
    // "parent is Ready but hasn't reached wait4 yet" (Rust Command::status:
    // fork stays on child, parent only reaches wait4 after we exit). If the
    // parent is gone/stuck, fall through to the regular scheduler.
    if parent_tid >= 0 && (parent_tid as usize) < MAX_THREADS
        && !crate::kernel::sched::vfork_suspended(threads, parent_tid as usize) {
        let parent_state = threads[parent_tid as usize].kernel.state;
        if woke_parent
            || matches!(parent_state, ThreadState::Ready | ThreadState::Running)
            || parent_state == ThreadState::Blocked
                && matches!(&threads[parent_tid as usize].personality,
                    Personality::Linux(linux) if linux.has_blocked_work())
        {
            return parent_tid as usize;
        }
    }
    schedule(threads, tid)
        .or_else(|| crate::kernel::sched::linux_blocked_successor(threads, tid, true))
        .unwrap_or(0)
}

/// Look for an exited child without reaping it. Returns (child_tid, exit_code)
/// if a matching zombie exists, -EAGAIN if children are alive but none exited,
/// -ECHILD if no children at all. The slot stays in `Zombie` state so the
/// caller can still inspect the child's per-personality state (e.g. DOS pulls
/// the final VGA snapshot via `with_target_dos`) before calling `reap`.
pub fn peek_zombie_child<A: crate::Core>(threads: &ThreadTable<A>, current_tid: usize, pid: i32) -> (i32, i32) {
    let current_tid = threads[current_tid].kernel.tid;
    let mut has_children = false;

    for tid in threads.active_ids().filter(|&tid| tid != 0) {
        let t = &threads[tid];
        let k = &t.kernel;
        if k.parent_tid == current_tid && k.state != ThreadState::Unused
            && (pid <= 0 || k.tid == pid) {
            has_children = true;
            if k.state == ThreadState::Zombie && (pid == -1 || k.tid == pid) {
                return (k.tid, k.exit_code);
            }
        }
    }

    if has_children { (-11, 0) } else { (-10, 0) }
}

/// Recycle a Zombie thread slot. No-op if the tid isn't a zombie.
pub fn reap<A: crate::Core>(threads: &mut ThreadTable<A>, machine: &mut A, tid: i32) {
    if tid < 0 || (tid as usize) >= MAX_THREADS { return; }
    {
        let t = &mut threads[tid as usize];
        if t.kernel.state == ThreadState::Zombie {
            // Release everything the zombie still holds — the address-space
            // object (interp: host VA reservation + page bookkeeping; metal:
            // no-op, frames went back at exit) and the personality state
            // (VGA planes + suspend snapshot, LDT, DOS bookkeeping). A slot
            // must hold no resources once Unused: anyone learning the tid is
            // free has, by contract, nothing left to collect from it.
            machine.destroy_space(&mut t.kernel.vcpu.space);
            t.personality = Personality::Linux(LinuxState::new());
            crate::kernel::linux::process_group::reap(tid as usize);
            threads.release_slot(tid as usize);
        }
    }
}

/// Reap every zombie. The event loop calls this before returning: its
/// contract is "no thread resources survive the loop" — callers (the DN
/// restart loop, the cmdline sequence) never inherit zombies to clean up.
pub fn reap_all_zombies<A: crate::Core>(threads: &mut ThreadTable<A>, machine: &mut A) {
    for i in threads.active_ids().filter(|&tid| tid != 0) {
        if threads[i].kernel.state == ThreadState::Zombie {
            reap(threads, machine, i as i32);
        }
    }
}

/// Atomic peek + reap. Returns (child_tid, exit_code) or the peek error code.
/// Use when there's no per-personality state to grab from the zombie (the
/// only current caller is Linux sys_wait4, which has nothing to retrieve
/// once the parent has the exit code).
pub fn waitpid<A: crate::Core>(threads: &mut ThreadTable<A>, machine: &mut A, current_tid: usize, pid: i32) -> (i32, i32) {
    let r = peek_zombie_child(threads, current_tid, pid);
    if r.0 >= 0 { reap(threads, machine, r.0); }
    r
}

/// Print a SEGV diagnostic for a thread. Halts forever if the faulting
/// thread is init (pid 0) — no parent to escalate to. The caller is
/// expected to dispatch `KernelAction::Exit(-11)` against the faulting
/// `tid` so `exit_thread` does the regular cleanup (parent wake,
/// `last_child_exit_status`, `arch_user_clean`, personality `on_exit`).
pub fn signal_thread<A: crate::Core>(thread: &Thread<A>, fault_address: usize) {
    if thread.kernel.pid == 0 {
        compact_println!("\x1b[91mSEGV in init at {:#x}\x1b[0m", fault_address);
        loop { core::hint::spin_loop(); }
    }
    compact_println!("SEGV in thread {} at {:#x} rip={:#x} cs={:#x} rsp={:#x} ss={:#x} fl={:#x} rax={:#x} rbx={:#x} rcx={:#x}",
        thread.kernel.tid, fault_address,
        thread.kernel.vcpu.regs.frame.rip, thread.kernel.vcpu.regs.frame.cs,
        thread.kernel.vcpu.regs.frame.rsp, thread.kernel.vcpu.regs.frame.ss,
        thread.kernel.vcpu.regs.frame.rflags,
        thread.kernel.vcpu.regs.rax, thread.kernel.vcpu.regs.rbx, thread.kernel.vcpu.regs.rcx);
}

/// Build the task table with stable slots and only init/idle occupied.
pub fn init_threading<A: crate::Core>() -> ThreadTable<A> {
    let mut slots = alloc::vec::Vec::with_capacity(MAX_THREADS);
    for _ in 0..MAX_THREADS {
        slots.push(Thread::empty());
    }
    let mut threads = ThreadTable { slots, occupied: [0; MAX_THREADS.div_ceil(64)] };
    threads.occupy(0);
    // Thread 0 is the init/idle thread (uses boot page directory).
    threads[0].kernel.tid = 0;
    threads[0].kernel.pid = 0;
    threads[0].kernel.priority = 0;
    threads[0].kernel.parent_tid = -1;
    threads[0].kernel.state = ThreadState::Running;
    // root stays empty — idle thread doesn't use user pages
    threads
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_ids_skip_holes_and_reach_the_last_slot() {
        let expected = [0, 1, 63, 64, 511, MAX_THREADS - 1];
        let mut words = [0; MAX_THREADS.div_ceil(64)];
        for tid in expected { words[tid / 64] |= 1 << (tid % 64); }
        let mut ids = ActiveIds { words, word: 0 };
        for tid in expected { assert_eq!(ids.next(), Some(tid)); }
        assert_eq!(ids.next(), None);
        assert_eq!(ids.next(), None);
        assert_eq!(ActiveIds { words: [0; MAX_THREADS.div_ceil(64)], word: 0 }.next(), None);
    }

    #[test]
    fn abandoned_parent_table_releases_its_references() {
        let pipe = crate::kernel::kpipe::alloc().unwrap();
        let mut fds = empty_fds();
        fds[0] = FdKind::PipeRead(pipe);
        fds[0].retain(); // Suspended parent plus the active child's copy.
        let parent = SavedFdTable { fds: copy_fds(&fds), cloexec: FdSet::empty() };
        fds[0].release(); // Child closes its inherited endpoint.
        assert_eq!(crate::kernel::kpipe::write(pipe, b"x"), 1);
        drop(parent); // Session abort must also release the suspended table.
        assert_eq!(crate::kernel::kpipe::write(pipe, b"x"), -1);
        crate::kernel::kpipe::close_writer(pipe);
    }
}
