//! Scheduling policy — who runs next.
//!
//! Linux processes sharing a terminal take turns at bounded quanta, including
//! polling blocked peers so a UI can wake while helpers run. Other application
//! groups retain foreground execution. Exit, yield, explicit switches and the
//! F12 picker also choose a successor.

use crate::Regs;
use crate::kernel::thread;

/// A vfork parent has lent its live address space to its child. Signals can
/// make it Ready, but neither user execution nor kernel I/O polling is safe
/// until release_vfork returns that space. Apply this to every selector,
/// including the child-exit shortcut and explicit window selection.
pub(crate) fn vfork_suspended<A: crate::Core>(threads: &thread::ThreadTable<A>, tid: usize) -> bool {
    threads.active_ids().any(|id| matches!(&threads[id].personality,
        thread::Personality::Linux(linux) if linux.borrows_space_from(tid)))
}

/// A blocked Linux process may need a peer on its terminal to make progress.
/// Ready peers run first. Other blocked peers can be activated for kernel I/O
/// polling; their user code stays parked until the operation completes.
pub(crate) fn linux_blocked_successor<A: crate::Core>(
    threads: &thread::ThreadTable<A>, current: usize, poll_blocked: bool,
) -> Option<usize> {
    let thread::Personality::Linux(owner) = &threads[current].personality else { return None; };
    for blocked in [false, true] {
        if blocked && !poll_blocked { break; }
        for index in threads.active_after(current) {
            if index == 0 || index == current { continue; }
            let candidate = &threads[index];
            let thread::Personality::Linux(linux) = &candidate.personality else { continue; };
            if !owner.shares_terminal(linux) { continue; }
            let eligible = if blocked {
                candidate.kernel.state == thread::ThreadState::Blocked && linux.has_blocked_work()
            } else {
                matches!(candidate.kernel.state, thread::ThreadState::Ready | thread::ThreadState::Running)
            };
            if eligible && !vfork_suspended(threads, index) { return Some(index); }
        }
    }
    None
}

/// A helper doing CPU work must not starve its terminal's UI or a peer's
/// timed/descriptor wait. Visit ready and blocked peers in one round-robin
/// order: always preferring ready peers would starve a blocked UI whenever
/// two helpers remain runnable. Polling happens after activating that peer's
/// address space, so its saved user pointers are interpreted correctly.
pub(crate) fn linux_timeslice_successor<A: crate::Core>(
    threads: &thread::ThreadTable<A>, current: usize, cursor: &mut usize,
) -> Option<usize> {
    let owner = &threads[current];
    if !matches!(owner.kernel.state, thread::ThreadState::Ready | thread::ThreadState::Running) {
        return None;
    }
    let thread::Personality::Linux(owner) = &owner.personality else { return None; };
    // A blocked peer may immediately lend execution back to the same busy
    // helper. Remember the last peer inspected independently of that helper,
    // otherwise the first blocked ancestor is polled forever and the actual
    // UI later in the task table never receives input.
    let start = if threads.get(*cursor).is_some_and(|candidate|
        matches!(&candidate.personality, thread::Personality::Linux(linux) if owner.shares_terminal(linux)))
    { *cursor } else { current };
    let next = threads.active_after(start).find(|&index| {
        let candidate = &threads[index];
        let thread::Personality::Linux(linux) = &candidate.personality else { return false; };
        index != 0 && index != current && owner.shares_terminal(linux)
            && (matches!(candidate.kernel.state, thread::ThreadState::Ready | thread::ThreadState::Running)
                || candidate.kernel.state == thread::ThreadState::Blocked && linux.has_blocked_work())
            && !vfork_suspended(threads, index)
    });
    if let Some(next) = next { *cursor = next; }
    next
}

/// The scheduler's answer for this iteration.
pub enum Verdict {
    /// Keep running the current thread.
    Stay,
    /// Switch to this thread (focus follows, for now).
    Switch(usize),
    /// The current address space was retained and relabelled as this child;
    /// only the event-loop's ownership label changes.
    ContinueAs(usize),
    /// No runnable threads remain — the event loop is done.
    AllDead,
}

/// Decide what runs next, given what the personality asked for.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn verdict<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    threads: &mut thread::ThreadTable<A>,
    regs: &mut Regs,
    tid: usize,
    action: thread::KernelAction,
    exiting_display: &mut Option<crate::kernel::display::ExitDisplay>,
    sb_handoff: &mut Option<crate::kernel::drivers::sb16::Sb16>,
    display: &mut Option<crate::kernel::display::Display>,
) -> Verdict {
    match next_after(machine, bios_workspace, threads, regs, tid, action, exiting_display, sb_handoff, display) {
        Some(Verdict::Switch(0)) => Verdict::AllDead,
        Some(n) => n,
        None => Verdict::Stay,
    }
}

/// Map a personality action to the next thread to run. `None` = stay on
/// the current thread.
#[allow(clippy::too_many_arguments)]
fn next_after<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    threads: &mut thread::ThreadTable<A>,
    regs: &mut Regs,
    tid: usize,
    action: thread::KernelAction,
    exiting_display: &mut Option<crate::kernel::display::ExitDisplay>,
    sb_handoff: &mut Option<crate::kernel::drivers::sb16::Sb16>,
    display: &mut Option<crate::kernel::display::Display>,
) -> Option<Verdict> {
    match action {
        thread::KernelAction::Done => None,
        thread::KernelAction::Shutdown => shutdown(machine, bios_workspace, threads, tid, display),
        thread::KernelAction::Yield => thread::yield_thread(threads, tid, regs).map(Verdict::Switch),
        thread::KernelAction::Exit(code) => Some(Verdict::Switch(thread::exit_thread(
            threads, machine, bios_workspace, tid, code, exiting_display, sb_handoff, display,
        ))),
        thread::KernelAction::WakeChild(child) => {
            if let Some(target) = thread::get_thread(threads,child)
                && target.kernel.parent_tid == tid as i32
                && target.kernel.state == thread::ThreadState::Blocked {
                target.kernel.state=thread::ThreadState::Ready;
                if crate::kernel::focus::focused()==tid {crate::kernel::focus::adopt(child);}
            }
            None
        }
        thread::KernelAction::Switch(next) => Some(Verdict::Switch(next)),
        thread::KernelAction::ForkExec { path, path_len, cmdtail, cmdtail_len, cwd, cwd_len, personality_name, policy, on_error, on_success } => {
            crate::kernel::startup::handle_fork_exec(
                machine, bios_workspace, threads, regs, tid,
                &path[..path_len], &cmdtail[..cmdtail_len], &cwd[..cwd_len], personality_name, policy,
                on_error, on_success, sb_handoff, display,
            ).map(Verdict::ContinueAs)
        }
        thread::KernelAction::Fork { on_done, child_stack, shared_until_exec } => {
            crate::kernel::linux::handle_fork(machine, threads, regs, tid, child_stack, shared_until_exec, on_done)
                .map(Verdict::Switch)
        }
        thread::KernelAction::Exec { buffer, path, args, cmdtail, env, cwd, personality_name, policy } => {
            crate::kernel::os_syscall::handle_exec(
                machine, bios_workspace, threads, regs, tid, buffer, path, args, cmdtail, env,
                cwd, personality_name, policy,
                exiting_display, sb_handoff, display,
            ).map(Verdict::Switch)
        }
        thread::KernelAction::Wait { pid, status_ptr, options } => {
            crate::kernel::linux::handle_wait(machine, threads, regs, tid, pid, status_ptr, options)
                .map(Verdict::Switch)
        }
        thread::KernelAction::Signal { pid, signal } => {
            crate::kernel::linux::kill(machine, threads, tid, regs, pid, signal)
                .and_then(|action| next_after(machine, bios_workspace, threads, regs, tid,
                    action, exiting_display, sb_handoff, display))
        }
        thread::KernelAction::ThreadSignal { group, target, signal } => {
            crate::kernel::linux::kill_thread(machine, threads, tid, regs, group, target, signal)
                .and_then(|action| next_after(machine, bios_workspace, threads, regs, tid,
                    action, exiting_display, sb_handoff, display))
        }
    }
}

/// The DOS syscall cannot publish its farewell while it holds a personality
/// borrow. Here the active display and native BIOS workspace are both in hand.
fn shutdown<A: crate::Core>(
    machine: &mut A,
    bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    threads: &mut thread::ThreadTable<A>,
    tid: usize,
    display: &mut Option<crate::kernel::display::Display>,
) -> ! {
    use crate::kernel::bios_display::{DosVideo, FullscreenVga};
    use crate::kernel::platform::{Firmware, Host};

    crate::kernel::klog::sync_live();
    let sync_ok = crate::kernel::vfs::shutdown_all() == 0;

    let native_bios = crate::kernel::platform::get().firmware == Firmware::NativeBios;
    if native_bios {
        let cap = match &mut threads[tid].personality {
            thread::Personality::Dos(dos) => match &mut dos.pc.vga {
                DosVideo::Fullscreen(FullscreenVga::Native(native, _)) => Some(native.cap_mut()),
                DosVideo::Fullscreen(FullscreenVga::Surface(_, surface)) => surface.vga_capability_mut(),
                DosVideo::Detached(_) => display.as_mut().and_then(|surface| surface.vga_capability_mut()),
            },
            _ => None,
        };
        if let Some(cap) = cap {
            if let Err(error) = cap.guest_bios_set_mode(machine, bios, 3) {
                crate::compact_println!("SHUTDOWN: BIOS text mode failed: {:?}", error);
                lib::term::term().set_aperture(None);
            } else {
                lib::term::term().set_aperture(Some(crate::LOW_MEM_BASE + 0xB8000));
            }
        }
    }

    let mut screen_guard = lib::term::term();
    let screen = &mut *screen_guard;
    screen.clear();
    if sync_ok {
        crate::compact_screenln!(screen, "Storage synced. It is now safe to turn off your computer.");
    } else {
        crate::compact_screenln!(screen, "Storage sync failed. Check the disk before using it again.");
    }
    drop(screen_guard);
    if let thread::Personality::Dos(dos) = &mut threads[tid].personality
        && let DosVideo::Fullscreen(FullscreenVga::Surface(_, surface)) = &mut dos.pc.vga
    {
        crate::kernel::term::panic_present(surface);
    }
    if let Some(surface) = display.as_mut() {
        crate::kernel::term::panic_present(surface);
    }
    crate::kernel::drivers::hda::emergency_quiesce();
    if crate::kernel::platform::get().host == Host::Metal {
        machine.halt_forever();
    }
    machine.shutdown();
}

/// TID explicitly selected by the user via the F12 window picker, or `usize::MAX`.
/// Prevents a parked parent (e.g. a DOS shell that forked a child and immediately
/// enters `SYS_WAITPID` when resumed) from bouncing focus straight back to its child.
static EXPLICIT_FOCUS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(usize::MAX);

pub(crate) fn set_explicit_focus(tid: usize) {
    EXPLICIT_FOCUS.store(tid, core::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn clear_explicit_focus() {
    EXPLICIT_FOCUS.store(usize::MAX, core::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn take_explicit_focus(tid: usize) -> bool {
    EXPLICIT_FOCUS.swap(usize::MAX, core::sync::atomic::Ordering::Relaxed) == tid
}
