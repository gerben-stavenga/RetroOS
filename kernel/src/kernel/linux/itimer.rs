//! Wall-clock interval timers. Fork clears them; exec preserves them.
use super::{LinuxState, async_io, signals, thread};
use crate::Regs;

#[derive(Clone, Copy, Default)]
pub(super) struct Timer {
    deadline: Option<u64>,
    interval: u64,
    pending: bool,
}
impl Timer {
    pub(super) fn deadline(&self) -> Option<u64> { self.deadline }
    pub(super) fn expire(&mut self, now: u64) {
        if let Some(deadline) = self.deadline.filter(|&deadline| now >= deadline) {
            self.pending = true;
            self.deadline = (now - deadline)
                .checked_div(self.interval)
                .and_then(|missed| missed.checked_add(1))
                .and_then(|count| count.checked_mul(self.interval))
                .and_then(|advance| deadline.checked_add(advance));
        }
    }
}

/// IPC primitive for Ring-3 `getitimer`/`setitimer` (zero `GuestBytes`).
/// Input (when `has_new`): `IPC[0..8] = interval_ns`, `IPC[8..16] = value_ns`.
/// Output: `IPC[0..8] = old_interval_ns`, `IPC[8..16] = old_remaining_ns`.
pub(super) fn call_ipc<A: crate::Core>(
    machine: &mut A,
    linux: &mut LinuxState,
    set: bool,
    has_new: bool,
) -> i32 {
    let now = machine.now();
    let new = if set {
        let (interval, value) = if has_new {
            let ipc = machine.ipc();
            (
                u64::from_le_bytes(ipc[0..8].try_into().unwrap()),
                u64::from_le_bytes(ipc[8..16].try_into().unwrap()),
            )
        } else {
            (0, 0)
        };
        let deadline = if value == 0 {
            None
        } else {
            let Some(end) = now.checked_add(value) else {
                return -22;
            };
            Some(end)
        };
        Some((interval, deadline))
    } else {
        None
    };
    linux.alarm.expire(now);
    let old_interval = linux.alarm.interval;
    let old_remaining = linux.alarm.deadline.map_or(0, |end| end.saturating_sub(now));
    let ipc = machine.ipc();
    ipc[0..8].copy_from_slice(&old_interval.to_le_bytes());
    ipc[8..16].copy_from_slice(&old_remaining.to_le_bytes());
    if let Some((interval, deadline)) = new {
        linux.alarm.interval = interval;
        linux.alarm.deadline = deadline;
    }
    0
}

pub(super) fn poll<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    linux: &mut LinuxState,
    regs: &mut Regs,
) -> Option<thread::KernelAction> {
    linux.alarm.expire(machine.now());
    if !linux.alarm.pending {
        return None;
    }
    let tid = async_io::current_id(&linux.async_io, kt.tid);
    let ignored = signals::disposition(linux, tid, 14)?;
    if ignored {
        linux.alarm.pending = false;
        return None;
    }
    let was_blocked = kt.state == thread::ThreadState::Blocked;
    async_io::interrupt(kt, &mut linux.async_io, regs);
    if was_blocked {
        linux.pending_read = None;
        linux.pending_poll = None;
        linux.pending_socket = None;
        linux.pending_select = None;
        linux.pending_flock = None;
        linux.wait_status_ptr = 0;
        linux.waiting_child = None;
        regs.rax = (-4i64) as u64;
    }
    if !signals::deliver(machine, linux, kt.tid, regs, 14, 128, 0) {
        return Some(thread::KernelAction::Exit(-14));
    }
    linux.alarm.pending = false;
    Some(thread::KernelAction::Done)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn skips_missed_intervals() {
        let mut timer = Timer {
            deadline: Some(10),
            interval: 5,
            pending: false,
        };
        timer.expire(27);
        assert!(timer.pending);
        assert_eq!(timer.deadline, Some(30));
        timer.interval = 0;
        timer.expire(30);
        assert_eq!(timer.deadline, None);
    }
}
