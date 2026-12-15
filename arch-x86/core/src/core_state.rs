//! Pure per-CPU architectural state (`CoreState`).
//!
//! Exclusively borrowed as `&mut CoreState` once at the Ring-0 entry boundary
//! (`isr_handler`) and passed down explicitly. Zero `unsafe`, zero raw pointers,
//! zero TLS statics (the `#[thread_local]` cell lives in `glue`).

use arch_abi::Regs;
use arch_abi::backend::PageSupply;
use arch_abi::page_supply::PageInput;

use crate::cpu::CpuCapabilities;
use crate::paging::CpuPaging;

pub type PfHandler = (u32, u32, u32, u32, u32, u32);

pub struct CoreState {
    pub paging: CpuPaging,
    pub supply: PageSupply,
    pub input: PageInput,
    pub ring1_regs: Regs,
    pub user_pf_handler: Option<PfHandler>,
    pub user_trap_config: arch_abi::UserTrapConfig,
    pub caps: Option<CpuCapabilities>,
    pub apic_id: Option<u32>,
    pub clean_fx: [u8; 512],
}

impl CoreState {
    pub const fn new() -> Self {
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
            clean_fx: [0; 512],
        }
    }

    #[inline]
    pub fn caps(&self) -> &CpuCapabilities {
        match &self.caps {
            Some(caps) => caps,
            None => panic!("CPU capabilities not initialized"),
        }
    }
}
