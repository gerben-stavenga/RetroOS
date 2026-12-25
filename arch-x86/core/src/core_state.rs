//! Pure per-CPU architectural state (`CoreState`).
//!
//! Exclusively borrowed as `&mut CoreState` once at the Ring-0 entry boundary
//! (`isr_handler`) and passed down explicitly. Zero `unsafe`, zero raw pointers,
//! zero TLS statics (the `#[thread_local]` cell lives in `glue`).

use arch_abi::Regs;
use arch_ring0::PageSupply;
use arch_abi::page_supply::PageInput;

use crate::cpu::CpuCapabilities;
use crate::descriptors::GDT_ENTRIES;
use crate::paging::CpuPaging;
use crate::x86_defs::{FxState, Tss};


/// Machine-wide facts the BSP fixes during boot, before any AP starts, and
/// nobody writes afterwards. Reached through `Hardware::machine`.
pub struct Machine {
    pub caps: CpuCapabilities,
    pub idt32: [u64; crate::trap::IDT_ENTRIES],
    pub idt64: [[u64; 2]; crate::trap::IDT_ENTRIES],
    /// Kernel VA of the canonical kernel-half root page every CPU copies.
    pub kernel_root: usize,
    /// Kernel VA of the shared bootstrap kernel tables.
    pub kernel_tables: usize,
    /// Physical page of the PAE mode-toggle trampoline directory.
    pub trampoline_page: u64,
    /// End of the kernel heap; boot lowers it to reserve pages, then it is fixed.
    pub heap_end: usize,
}

impl Machine {
    /// The pre-boot placeholder the BSP overwrites.
    pub const fn empty() -> Self {
        Self {
            caps: CpuCapabilities::empty(),
            idt32: [0; crate::trap::IDT_ENTRIES],
            idt64: [[0; 2]; crate::trap::IDT_ENTRIES],
            kernel_root: 0,
            kernel_tables: 0,
            trampoline_page: 0,
            heap_end: crate::x86_defs::HEAP_END,
        }
    }
}

/// The single context every core function takes: the injected glue `hw` (a
/// zero-sized type on metal) and this CPU's state. The glue keeps one
/// `CoreState` per CPU and views it as `Core<H>`, so `hw` must stay zero-sized.
#[repr(C)]
pub struct Core<H> {
    pub hw: H,
    pub state: CoreState,
}

/// Everything this CPU owns, in one place: logical paging and supply state,
/// and the CPU-visible tables its GDTR, TR, `ESPFIX_SS` and
/// IA32_KERNEL_GS_BASE point at.
pub struct CoreState {
    pub paging: CpuPaging,
    pub supply: PageSupply,
    pub input: PageInput,
    pub ring1_regs: Regs,
    pub user_trap_config: arch_abi::UserTrapConfig,
    pub apic_id: Option<u32>,
    pub clean_fx: FxState,
    pub gdt: [u64; GDT_ENTRIES],
    pub tss32: Tss,
    pub tss64: Tss,
    /// The POP ESP slot for returns to 16-bit stacks; `ESPFIX_SS` is based here.
    pub espfix: [u32; 6],
    /// `[kernel_rsp, user_rsp]` that SYSCALL reaches through SWAPGS (entry.asm contract).
    pub syscall_stack: [u64; 2],
}

impl CoreState {
    pub const fn new() -> Self {
        Self {
            paging: CpuPaging::new(),
            supply: PageSupply::new(),
            input: PageInput::new(),
            ring1_regs: Regs::empty(),
            user_trap_config: arch_abi::UserTrapConfig {
                handler32: None,
                handler64: None,
            },
            apic_id: None,
            clean_fx: FxState::zeroed(),
            gdt: [0; GDT_ENTRIES],
            tss32: Tss::new(),
            tss64: Tss::new(),
            espfix: [0; 6],
            syscall_stack: [0; 2],
        }
    }
}

pub fn supply_pages_in<H: crate::hardware::Hardware<Slot = E>, E: crate::live_paging::Entry>(
    ctx: &mut Core<H>,
    mut pages: PageInput,
) -> (usize, PageInput) {
    let needed = ctx.state.supply.supply(&mut pages, &mut ctx.hw);
    (needed, pages)
}

/// Physical page-number ceiling imposed by the active x86 paging mode/CPU.
pub fn physical_page_limit_for<H: crate::hardware::Hardware>(ctx: &Core<H>) -> u64 {
    if ctx.state.paging.mode == crate::live_paging::CpuMode::Legacy {
        return (1u64 << 32) / crate::live_paging::PAGE_SIZE as u64;
    }
    (1u64 << ctx.hw.machine().caps.physical_address_bits()) / crate::live_paging::PAGE_SIZE as u64
}
