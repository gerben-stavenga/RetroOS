//! Pure per-CPU architectural state (`CoreState`).
//!
//! Exclusively borrowed as `&mut CoreState` once at the Ring-0 entry boundary
//! (`isr_handler`) and passed down explicitly. Zero `unsafe`, zero raw pointers,
//! zero TLS statics (the `#[thread_local]` cell lives in `glue`).

use arch_abi::backend::PageSupply;
use arch_abi::page_supply::PageInput;
use arch_abi::Regs;

use crate::cpu::CpuCapabilities;
use crate::paging::CpuPaging;
use crate::x86_defs::FxState;

pub(crate) type PfHandler = (u32, u32, u32, u32, u32, u32);

pub(crate) struct CoreState {
    pub(crate) paging: CpuPaging,
    pub(crate) supply: PageSupply,
    pub(crate) input: PageInput,
    pub(crate) ring1_regs: Regs,
    pub(crate) user_pf_handler: Option<PfHandler>,
    pub(crate) user_trap_config: arch_abi::UserTrapConfig,
    pub(crate) caps: Option<CpuCapabilities>,
    pub(crate) apic_id: Option<u32>,
    pub(crate) clean_fx: FxState,
}

impl CoreState {
    pub(crate) const fn new() -> Self {
        Self {
            paging: CpuPaging::new(),
            supply: PageSupply::new(),
            input: PageInput::new(),
            ring1_regs: Regs::empty(),
            user_pf_handler: None,
            user_trap_config: arch_abi::UserTrapConfig {
                handler32: None,
                handler64: None,
                softint_base: None,
                vcpu_va: None,
            },
            caps: None,
            apic_id: None,
            clean_fx: FxState::zeroed(),
        }
    }

    #[inline]
    pub(crate) fn caps(&self) -> &CpuCapabilities {
        self.caps.as_ref().expect("CPU capabilities not initialized")
    }
}
