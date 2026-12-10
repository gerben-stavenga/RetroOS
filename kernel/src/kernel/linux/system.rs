//! Linux task-count tracking for Ring-3 `sysinfo`.
use super::{async_io, thread};
use core::sync::atomic::{AtomicU16, Ordering};

static TASKS: AtomicU16 = AtomicU16::new(1);

pub(super) fn task_count() -> u16 {
    TASKS.load(Ordering::Relaxed)
}

/// The event loop owns the task table; publish a count without retaining a
/// pointer into it while a personality is handling a syscall.
pub(super) fn refresh_tasks<A: crate::Core>(threads: &thread::ThreadTable<A>) {
    let count: usize = threads
        .active_ids()
        .map(|tid| &threads[tid])
        .filter(|task| {
            !matches!(
                task.kernel.state,
                thread::ThreadState::Unused | thread::ThreadState::Zombie
            )
        })
        .map(|task| match &task.personality {
            thread::Personality::Linux(linux) => async_io::live_task_count(&linux.async_io),
            _ => 1,
        })
        .sum();
    TASKS.store(count.min(u16::MAX as usize) as u16, Ordering::Relaxed);
}
