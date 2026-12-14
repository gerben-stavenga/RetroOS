pub use crate::glue::exec_profile::snapshot;
use crate::glue::exec_profile::with_profile;
use arch_abi::ExecutionProfileStage;
pub(crate) use arch_x86_core::exec_profile::ProfileCounters;
pub fn set(active: bool) {
    with_profile(|p| p.set(crate::x86::rdtsc, active));
}
pub fn reset() {
    with_profile(|p| p.reset(crate::x86::rdtsc));
}
#[inline]
pub fn begin() {
    with_profile(|p| p.begin(crate::x86::rdtsc));
}
#[inline]
pub fn time(stage: ExecutionProfileStage) {
    with_profile(|p| p.time(crate::x86::rdtsc, stage));
}

/// Nested fault-handler cost, without changing the exclusive phase ledger.
pub(crate) struct FaultSample(Option<(bool, u64)>);
impl FaultSample {
    pub(crate) fn start(user: bool) -> Self {
        Self(with_profile(|p| p.enabled.then(|| (user, crate::x86::rdtsc()))))
    }
}
impl Drop for FaultSample {
    fn drop(&mut self) {
        let Some((user, start)) = self.0 else {
            return;
        };
        let elapsed = crate::x86::rdtsc().wrapping_sub(start);
        with_profile(|p| p.record_fault(user, elapsed));
    }
}
