//! CPU-local storage cell for `crate::exec_profile::ProfileCounters`.
use crate::exec_profile::ProfileCounters;
use arch_abi::ExecutionProfile;
use core::cell::UnsafeCell;

#[thread_local]
static PROFILE: UnsafeCell<ProfileCounters> = UnsafeCell::new(ProfileCounters::new());

#[inline]
pub(crate) fn with_profile<R>(f: impl FnOnce(&mut ProfileCounters) -> R) -> R {
    unsafe { f(&mut *PROFILE.get()) }
}

pub fn snapshot() -> ExecutionProfile {
    with_profile(|p| p.snapshot())
}
