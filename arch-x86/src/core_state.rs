//! Pure per-CPU architectural state (`CoreState`).
//!
//! Exclusively borrowed as `&mut CoreState` once at the Ring-0 entry boundary
//! (`isr_handler`) and passed down explicitly. Zero `unsafe`, zero raw pointers,
//! zero TLS statics (the `#[thread_local]` cell lives in `glue`).

use arch_abi::Regs;

use crate::glue::x86::FxState;
use crate::paging::CpuPaging;

#[repr(C)]
pub(crate) struct CoreState<E = ()> {
    pub(crate) paging: CpuPaging<E>,
    pub(crate) ring1_regs: Regs,
    pub(crate) user_pf_handler: Option<(u32, u32, u32, u32, u32, u32)>,
    pub(crate) apic_id: Option<u32>,
    pub(crate) clean_fx: FxState,
}

impl<E> CoreState<E> {
    pub(crate) const fn new() -> Self {
        Self {
            paging: CpuPaging::new(),
            ring1_regs: Regs::empty(),
            user_pf_handler: None,
            apic_id: None,
            clean_fx: FxState::zeroed(),
        }
    }
}
