//! Single per-CPU logical state block (`CoreState`).
//!
//! All logical per-core state lives in one `#[thread_local] static CORE`.
//! Only hardware-register-addressed pages (`ROOT`, `PML4`, `TEMP_PAGE`,
//! `SCRATCH`, `GDT`, `TSS32`, `TSS64`, `SYSCALL_STACK`) and IRQ atomics
//! (`PENDING_IRQS`, `IRQ_CONTROLLER`) remain separate statics.

use core::cell::UnsafeCell;
use core::sync::atomic::AtomicBool;

use arch_abi::{ExecutionProfile, Regs};
use arch_abi::backend::PageSupply;
use arch_abi::page_supply::PageInput;

use crate::glue::x86::FxState;
use crate::paging::CpuPaging;

pub(crate) struct CoreState {
    pub(crate) core_id: u32,
    pub(crate) paging: CpuPaging,
    pub(crate) paging_borrowed: bool,
    pub(crate) paging_depth: u32,
    pub(crate) supply: PageSupply,
    pub(crate) input: PageInput,
    pub(crate) regs: Regs,
    pub(crate) execute_regs: *mut Regs,
    pub(crate) user_pf_handler: Option<(u32, u32, u32, u32, u32, u32)>,
    pub(crate) apic_id: Option<u32>,
    pub(crate) clean_fx: FxState,
    pub(crate) profile_enabled: AtomicBool,
    pub(crate) profile: ExecutionProfile,
    pub(crate) profile_last: u64,
}

impl CoreState {
    const fn new() -> Self {
        Self {
            core_id: 0,
            paging: CpuPaging::new(),
            paging_borrowed: false,
            paging_depth: 0,
            supply: PageSupply::new(),
            input: PageInput::new(),
            regs: Regs::empty(),
            execute_regs: core::ptr::null_mut(),
            user_pf_handler: None,
            apic_id: None,
            clean_fx: FxState::zeroed(),
            profile_enabled: AtomicBool::new(false),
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
            profile_last: 0,
        }
    }
}

#[thread_local]
static CORE: UnsafeCell<CoreState> = UnsafeCell::new(CoreState::new());

/// Raw pointer to the current core's `CoreState`. Callers must project to
/// disjoint fields (`&raw mut (*ptr()).field`) and never create overlapping `&mut`.
#[inline]
pub(crate) fn ptr() -> *mut CoreState {
    CORE.get()
}
