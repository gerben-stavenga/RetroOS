use crate::hardware::PageHardware;
use crate::live_paging as paging;
use arch_abi::backend::PageSupply;
use arch_abi::backend::page_supply_core::supply_pages_core;
use arch_abi::page_supply::PageInput;

pub fn supply_pages_in<H: PageHardware, E: paging::Entry>(
    hw: &mut H,
    supply: &mut PageSupply,
    _entries: &mut [E],
    mut pages: PageInput,
) -> (usize, PageInput) {
    let needed = supply_pages_core(&mut supply.core, &mut pages.0, hw);
    (needed, pages)
}

/// Physical page-number ceiling imposed by the active x86 paging mode/CPU.
pub fn physical_page_limit_for<H: PageHardware>(hw: &H, cpu: &paging::CpuPaging) -> u64 {
    if cpu.mode == paging::CpuMode::Legacy {
        return (1u64 << 32) / paging::PAGE_SIZE as u64;
    }
    (1u64 << hw.physical_bits()) / paging::PAGE_SIZE as u64
}
