//! Exclusive cycle accounting for Ring-1, Ring-0 and guest execution.
#![forbid(unsafe_code)]

pub use crate::glue::exec_profile::snapshot;
use crate::glue::exec_profile::{self as counters, enabled};
use arch_abi::{ExecutionProfile, ExecutionProfileStage};
use core::mem::offset_of;

pub fn set(active: bool) {
    match (enabled(), active) {
        (false, true) => {
            counters::enable(true);
            reset();
        }
        (true, false) => {
            time(ExecutionProfileStage::Ring1);
            counters::enable(false);
        }
        _ => {}
    }
}

pub fn reset() {
    counters::clear();
    if enabled() {
        counters::timestamp(crate::x86::rdtsc());
    }
}

#[inline]
pub fn begin() {
    if !enabled() {
        return;
    }
    counters::add(offset_of!(ExecutionProfile, calls), 1);
    time(ExecutionProfileStage::Ring1);
}

/// Charge the interval since the preceding boundary to `stage` and make this
/// one timestamp the next boundary. Every interval therefore has one owner.
#[inline]
pub fn time(stage: ExecutionProfileStage) {
    if !enabled() {
        return;
    }
    let now = crate::x86::rdtsc();
    let old = counters::timestamp(now);
    let target = match stage {
        ExecutionProfileStage::Ring1 => offset_of!(ExecutionProfile, ring1),
        ExecutionProfileStage::PolicyLookup => offset_of!(ExecutionProfile, policy_lookup),
        ExecutionProfileStage::PolicyInstall => offset_of!(ExecutionProfile, policy_install),
        ExecutionProfileStage::BridgeIn => offset_of!(ExecutionProfile, bridge_in),
        ExecutionProfileStage::Ring0EnterFrameIn => offset_of!(ExecutionProfile, ring0_enter_frame_in),
        ExecutionProfileStage::Ring0EnterDispatch => offset_of!(ExecutionProfile, ring0_enter_dispatch),
        ExecutionProfileStage::Ring0EnterFrameOut => offset_of!(ExecutionProfile, ring0_enter_frame_out),
        ExecutionProfileStage::Guest => offset_of!(ExecutionProfile, guest),
        ExecutionProfileStage::Ring0ExitFrameIn => offset_of!(ExecutionProfile, ring0_exit_frame_in),
        ExecutionProfileStage::Ring0ExitDispatch => offset_of!(ExecutionProfile, ring0_exit_dispatch),
        ExecutionProfileStage::Ring0ExitFrameOut => offset_of!(ExecutionProfile, ring0_exit_frame_out),
        ExecutionProfileStage::Decode => offset_of!(ExecutionProfile, decode),
        ExecutionProfileStage::BridgeOut => offset_of!(ExecutionProfile, bridge_out),
    };
    counters::add(target, now.wrapping_sub(old));
}

/// Nested fault-handler cost, without changing the exclusive phase ledger.
pub(crate) struct FaultSample(Option<(bool, u64)>);
impl FaultSample {
    pub(crate) fn start(user: bool) -> Self {
        Self(enabled().then(|| (user, crate::x86::rdtsc())))
    }
}
impl Drop for FaultSample {
    fn drop(&mut self) {
        let Some((user, start)) = self.0 else {
            return;
        };
        let elapsed = crate::x86::rdtsc().wrapping_sub(start);
        let (calls, cycles) = if user {
            (offset_of!(ExecutionProfile, user_fault_calls), offset_of!(ExecutionProfile, user_fault_cycles))
        } else {
            (offset_of!(ExecutionProfile, kernel_fault_calls), offset_of!(ExecutionProfile, kernel_fault_cycles))
        };
        counters::add(calls, 1);
        counters::add(cycles, elapsed);
    }
}
