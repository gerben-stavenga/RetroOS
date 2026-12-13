//! Wall-clock interval timers. Fork clears them; exec preserves them.
use super::LinuxState;

#[derive(Clone, Copy, Default)]
pub(super) struct Timer {
    deadline: Option<u64>,
    interval: u64,
    pending: bool,
}
impl Timer {
    pub(super) fn deadline(&self) -> Option<u64> { self.deadline }
    pub(super) fn pending(&self) -> bool { self.pending }
    pub(super) fn clear_pending(&mut self) { self.pending = false; }
    pub(super) fn is_due(&self, now: u64) -> bool {
        self.pending || self.deadline.is_some_and(|end| end <= now)
    }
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
            let ipc = crate::kernel::memory::ipc(machine);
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
    let ipc = crate::kernel::memory::ipc(machine);
    ipc[0..8].copy_from_slice(&old_interval.to_le_bytes());
    ipc[8..16].copy_from_slice(&old_remaining.to_le_bytes());
    if let Some((interval, deadline)) = new {
        linux.alarm.interval = interval;
        linux.alarm.deadline = deadline;
    }
    0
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
