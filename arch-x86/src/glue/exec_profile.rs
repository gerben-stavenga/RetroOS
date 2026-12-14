//! Volatile CPU-local counters shared across privilege transitions.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
use arch_abi::ExecutionProfile;

#[thread_local]
static ENABLED: AtomicBool = AtomicBool::new(false);
#[thread_local]
static PROFILE: UnsafeCell<ExecutionProfile> = UnsafeCell::new(ExecutionProfile {
    calls: 0,
    ring1: 0,
    policy_lookup: 0,
    policy_install: 0,
    bridge_in: 0,
    ring0_enter_frame_in: 0,
    ring0_enter_dispatch: 0,
    ring0_enter_frame_out: 0,
    guest: 0,
    ring0_exit_frame_in: 0,
    ring0_exit_dispatch: 0,
    ring0_exit_frame_out: 0,
    bridge_out: 0,
    decode: 0,
    user_fault_calls: 0,
    user_fault_cycles: 0,
    kernel_fault_calls: 0,
    kernel_fault_cycles: 0,
});
#[thread_local]
static LAST: UnsafeCell<u64> = UnsafeCell::new(0);


pub(crate) fn enabled() -> bool { ENABLED.load(Ordering::Relaxed) }
pub(crate) fn enable(value: bool) { ENABLED.store(value, Ordering::Relaxed) }
pub(crate) fn clear() { unsafe { PROFILE.get().write_volatile(ExecutionProfile::default()); } }

#[inline]
pub(crate) fn timestamp(now: u64) -> u64 {
    unsafe {
        let old = LAST.get().read_volatile();
        LAST.get().write_volatile(now);
        old
    }
}

#[inline]
pub(crate) fn add(offset: usize, value: u64) {
    // Every counter is a u64. The caller obtains its byte offset with offset_of!.
    assert!(offset <= core::mem::size_of::<ExecutionProfile>() - 8 && offset % 8 == 0);
    unsafe {
        let counter = PROFILE.get().byte_add(offset).cast::<u64>();
        counter.write_volatile(counter.read_volatile().wrapping_add(value));
    }
}

pub fn snapshot() -> ExecutionProfile { unsafe { PROFILE.get().read_volatile() } }
