use arch_abi::{ExecutionProfile, ExecutionProfileStage};

/// Per-CPU profiling state (safe data; only the TLS storage lives in `glue`).
pub struct ProfileCounters {
    pub enabled: bool,
    last: u64,
    profile: ExecutionProfile,
}

impl ProfileCounters {
    pub const fn new() -> Self {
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

    pub fn snapshot(&self) -> ExecutionProfile {
        self.profile
    }

    pub fn set(&mut self, clock: impl FnMut() -> u64, active: bool) {
        match (self.enabled, active) {
            (false, true) => {
                self.enabled = true;
                self.reset(clock);
            }
            (true, false) => {
                self.time(clock, ExecutionProfileStage::Ring1);
                self.enabled = false;
            }
            _ => {}
        }
    }

    pub fn reset(&mut self, mut clock: impl FnMut() -> u64) {
        self.profile = ExecutionProfile::default();
        if self.enabled {
            self.last = clock();
        }
    }

    #[inline]
    pub fn begin(&mut self, clock: impl FnMut() -> u64) {
        if !self.enabled {
            return;
        }
        self.profile.calls = self.profile.calls.wrapping_add(1);
        self.time(clock, ExecutionProfileStage::Ring1);
    }

    /// Charge the interval since the preceding boundary to `stage` and make this
    /// one timestamp the next boundary. Every interval therefore has one owner.
    #[inline]
    pub fn time(&mut self, mut clock: impl FnMut() -> u64, stage: ExecutionProfileStage) {
        if !self.enabled {
            return;
        }
        let now = clock();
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

    pub fn record_fault(&mut self, user: bool, elapsed: u64) {
        if user {
            self.profile.user_fault_calls = self.profile.user_fault_calls.wrapping_add(1);
            self.profile.user_fault_cycles = self.profile.user_fault_cycles.wrapping_add(elapsed);
        } else {
            self.profile.kernel_fault_calls = self.profile.kernel_fault_calls.wrapping_add(1);
            self.profile.kernel_fault_cycles = self.profile.kernel_fault_cycles.wrapping_add(elapsed);
        }
    }
}
