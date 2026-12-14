//! Exclusive cycle accounting for Ring-1, Ring-0 and guest execution.
#![forbid(unsafe_code)]

use crate::glue::exec_profile::with_profile;
pub use crate::glue::exec_profile::snapshot;
use arch_abi::{ExecutionProfile, ExecutionProfileStage};

/// Per-CPU profiling state (safe data; only the TLS storage lives in `glue`).
pub(crate) struct ProfileCounters {
    enabled: bool,
    last: u64,
    profile: ExecutionProfile,
}

impl ProfileCounters {
    pub(crate) const fn new() -> Self {
        Self {
            enabled: false,
            last: 0,
            profile: ExecutionProfile {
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
            },
        }
    }

    pub(crate) fn snapshot(&self) -> ExecutionProfile { self.profile }

    fn set(&mut self, active: bool) {
        match (self.enabled, active) {
            (false, true) => {
                self.enabled = true;
                self.reset();
            }
            (true, false) => {
                self.time(ExecutionProfileStage::Ring1);
                self.enabled = false;
            }
            _ => {}
        }
    }

    fn reset(&mut self) {
        self.profile = ExecutionProfile::default();
        if self.enabled {
            self.last = crate::x86::rdtsc();
        }
    }

    #[inline]
    fn begin(&mut self) {
        if !self.enabled { return; }
        self.profile.calls = self.profile.calls.wrapping_add(1);
        self.time(ExecutionProfileStage::Ring1);
    }

    /// Charge the interval since the preceding boundary to `stage` and make this
    /// one timestamp the next boundary. Every interval therefore has one owner.
    #[inline]
    fn time(&mut self, stage: ExecutionProfileStage) {
        if !self.enabled { return; }
        let now = crate::x86::rdtsc();
        let delta = now.wrapping_sub(self.last);
        self.last = now;
        let slot = match stage {
            ExecutionProfileStage::Ring1 => &mut self.profile.ring1,
            ExecutionProfileStage::PolicyLookup => &mut self.profile.policy_lookup,
            ExecutionProfileStage::PolicyInstall => &mut self.profile.policy_install,
            ExecutionProfileStage::BridgeIn => &mut self.profile.bridge_in,
            ExecutionProfileStage::Ring0EnterFrameIn => &mut self.profile.ring0_enter_frame_in,
            ExecutionProfileStage::Ring0EnterDispatch => &mut self.profile.ring0_enter_dispatch,
            ExecutionProfileStage::Ring0EnterFrameOut => &mut self.profile.ring0_enter_frame_out,
            ExecutionProfileStage::Guest => &mut self.profile.guest,
            ExecutionProfileStage::Ring0ExitFrameIn => &mut self.profile.ring0_exit_frame_in,
            ExecutionProfileStage::Ring0ExitDispatch => &mut self.profile.ring0_exit_dispatch,
            ExecutionProfileStage::Ring0ExitFrameOut => &mut self.profile.ring0_exit_frame_out,
            ExecutionProfileStage::Decode => &mut self.profile.decode,
            ExecutionProfileStage::BridgeOut => &mut self.profile.bridge_out,
        };
        *slot = slot.wrapping_add(delta);
    }

    fn record_fault(&mut self, user: bool, elapsed: u64) {
        if user {
            self.profile.user_fault_calls = self.profile.user_fault_calls.wrapping_add(1);
            self.profile.user_fault_cycles = self.profile.user_fault_cycles.wrapping_add(elapsed);
        } else {
            self.profile.kernel_fault_calls = self.profile.kernel_fault_calls.wrapping_add(1);
            self.profile.kernel_fault_cycles = self.profile.kernel_fault_cycles.wrapping_add(elapsed);
        }
    }
}

pub fn set(active: bool) { with_profile(|p| p.set(active)); }
pub fn reset() { with_profile(ProfileCounters::reset); }
#[inline] pub fn begin() { with_profile(ProfileCounters::begin); }
#[inline] pub fn time(stage: ExecutionProfileStage) { with_profile(|p| p.time(stage)); }

/// Nested fault-handler cost, without changing the exclusive phase ledger.
pub(crate) struct FaultSample(Option<(bool, u64)>);
impl FaultSample {
    pub(crate) fn start(user: bool) -> Self {
        Self(with_profile(|p| p.enabled.then(|| (user, crate::x86::rdtsc()))))
    }
}
impl Drop for FaultSample {
    fn drop(&mut self) {
        let Some((user, start)) = self.0 else { return; };
        let elapsed = crate::x86::rdtsc().wrapping_sub(start);
        with_profile(|p| p.record_fault(user, elapsed));
    }
}
