//! Execution profiling and address-space diagnostics.

/// Flat, exclusive cycle totals for one guest-entry path. Each elapsed
/// interval belongs to exactly one phase field, so those values may be summed.
/// Fault details are nested measurements, excluded from `total_cycles`.
/// Hosted backends may leave these counters zero.
#[derive(Clone, Copy, Default)]
pub struct ExecutionProfile {
    pub calls: u64,
    pub ring1: u64,
    pub policy_lookup: u64,
    pub policy_install: u64,
    pub bridge_in: u64,
    pub ring0_enter_frame_in: u64,
    pub ring0_enter_dispatch: u64,
    pub ring0_enter_frame_out: u64,
    pub guest: u64,
    pub ring0_exit_frame_in: u64,
    pub ring0_exit_dispatch: u64,
    pub ring0_exit_frame_out: u64,
    pub bridge_out: u64,
    pub decode: u64,
    pub user_fault_calls: u64,
    pub user_fault_cycles: u64,
    pub kernel_fault_calls: u64,
    pub kernel_fault_cycles: u64,
}

impl ExecutionProfile {
    pub fn total_cycles(&self) -> u64 {
        self.policy_lookup
            .wrapping_add(self.ring1)
            .wrapping_add(self.policy_install)
            .wrapping_add(self.bridge_in)
            .wrapping_add(self.ring0_enter_frame_in)
            .wrapping_add(self.ring0_enter_dispatch)
            .wrapping_add(self.ring0_enter_frame_out)
            .wrapping_add(self.guest)
            .wrapping_add(self.ring0_exit_frame_in)
            .wrapping_add(self.ring0_exit_dispatch)
            .wrapping_add(self.ring0_exit_frame_out)
            .wrapping_add(self.bridge_out)
            .wrapping_add(self.decode)
    }
}

#[derive(Clone, Copy)]
pub enum ExecutionProfileStage {
    Ring1,
    PolicyLookup,
    PolicyInstall,
    BridgeIn,
    Ring0EnterFrameIn,
    Ring0EnterDispatch,
    Ring0EnterFrameOut,
    Guest,
    Ring0ExitFrameIn,
    Ring0ExitDispatch,
    Ring0ExitFrameOut,
    BridgeOut,
    Decode,
}

/// Optional address-space diagnostics and deterministic execution profiling.
pub trait Diagnostics {
    /// Diagnostic snapshot of the active page tables. A nonzero expected hash
    /// requests a comparison and mismatch report. Returns zero if unsupported.
    fn check_address_space(&mut self, _expected: u64) -> u64 { 0 }

    /// Deterministic profiling for the kernel/arch/guest execution boundary.
    fn execution_profile_set(&mut self, _enabled: bool) {}

    /// Clear execution counters without changing whether recording is enabled.
    fn execution_profile_reset(&mut self) {}

    fn execution_profile_begin(&mut self) {}

    fn execution_profile_time(&mut self, _stage: ExecutionProfileStage) {}

    fn execution_profile(&self) -> ExecutionProfile {
        ExecutionProfile::default()
    }
}
