//! Deterministic cycle accounting for the ring-1 ↔ ring-0 ↔ guest path.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
use arch_abi::{ExecutionProfile, ExecutionProfileStage};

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

#[inline]
fn profile_ptr() -> *mut ExecutionProfile { PROFILE.get() }
#[inline]
fn last_ptr() -> *mut u64 { LAST.get() }

#[inline]
pub(super) fn enabled() -> bool { ENABLED.load(Ordering::Relaxed) }

pub fn set(enabled: bool) {
    let was_enabled = ENABLED.load(Ordering::Relaxed);
    if enabled && !was_enabled {
        ENABLED.store(true, Ordering::Relaxed);
        unsafe {
            core::ptr::write_volatile(profile_ptr(), ExecutionProfile::default());
            core::ptr::write_volatile(last_ptr(), crate::x86::rdtsc());
        }
    } else if !enabled && was_enabled {
        time(ExecutionProfileStage::Ring1);
        ENABLED.store(false, Ordering::Relaxed);
    }
}

pub fn reset() {
    unsafe {
        core::ptr::write_volatile(profile_ptr(), ExecutionProfile::default());
        if enabled() { core::ptr::write_volatile(last_ptr(), crate::x86::rdtsc()); }
    }
}

#[inline]
pub fn begin() {
    if !enabled() { return; }
    unsafe {
        let calls = &raw mut (*profile_ptr()).calls;
        calls.write_volatile(calls.read_volatile().wrapping_add(1));
    }
    time(ExecutionProfileStage::Ring1);
}

/// Charge the interval since the preceding boundary to `stage` and make this
/// one timestamp the next boundary. Every interval therefore has one owner.
#[inline]
pub fn time(stage: ExecutionProfileStage) {
    if !enabled() { return; }
    let now = crate::x86::rdtsc();
    unsafe {
        let old = core::ptr::read_volatile(last_ptr());
        core::ptr::write_volatile(last_ptr(), now);
        let p = profile_ptr();
        let target = match stage {
            ExecutionProfileStage::Ring1 => &raw mut (*p).ring1,
            ExecutionProfileStage::PolicyLookup => &raw mut (*p).policy_lookup,
            ExecutionProfileStage::PolicyInstall => &raw mut (*p).policy_install,
            ExecutionProfileStage::BridgeIn => &raw mut (*p).bridge_in,
            ExecutionProfileStage::Ring0EnterFrameIn => &raw mut (*p).ring0_enter_frame_in,
            ExecutionProfileStage::Ring0EnterDispatch => &raw mut (*p).ring0_enter_dispatch,
            ExecutionProfileStage::Ring0EnterFrameOut => &raw mut (*p).ring0_enter_frame_out,
            ExecutionProfileStage::Guest => &raw mut (*p).guest,
            ExecutionProfileStage::Ring0ExitFrameIn => &raw mut (*p).ring0_exit_frame_in,
            ExecutionProfileStage::Ring0ExitDispatch => &raw mut (*p).ring0_exit_dispatch,
            ExecutionProfileStage::Ring0ExitFrameOut => &raw mut (*p).ring0_exit_frame_out,
            ExecutionProfileStage::Decode => &raw mut (*p).decode,
            ExecutionProfileStage::BridgeOut => &raw mut (*p).bridge_out,
        };
        target.write_volatile(target.read_volatile().wrapping_add(now.wrapping_sub(old)));
    }
}

pub fn snapshot() -> ExecutionProfile {
    unsafe { core::ptr::read_volatile(profile_ptr()) }
}

/// Nested fault-handler cost, without changing the exclusive phase ledger.
pub(super) struct FaultSample(Option<(bool, u64)>);
impl FaultSample {
    pub(super) fn start(user: bool) -> Self {
        Self(enabled().then(|| (user, crate::x86::rdtsc())))
    }
}
impl Drop for FaultSample {
    fn drop(&mut self) {
        let Some((user, start)) = self.0 else { return; };
        let elapsed = crate::x86::rdtsc().wrapping_sub(start);
        unsafe {
            let p = profile_ptr();
            let (calls, cycles) = if user {
                (&raw mut (*p).user_fault_calls, &raw mut (*p).user_fault_cycles)
            } else {
                (&raw mut (*p).kernel_fault_calls, &raw mut (*p).kernel_fault_cycles)
            };
            calls.write_volatile(calls.read_volatile().wrapping_add(1));
            cycles.write_volatile(cycles.read_volatile().wrapping_add(elapsed));
        }
    }
}
