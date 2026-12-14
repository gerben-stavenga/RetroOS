use crate::hardware::PageHardware;
use crate::live_paging as paging;
use arch_abi::backend::page_supply_core::supply_pages_core;
use arch_abi::backend::{PageSupply, SupplyMemOps};
use arch_abi::page_supply::PageInput;
pub(crate) struct EntrySupplyOps<E: paging::Entry, H>(core::marker::PhantomData<(E, H)>);

impl<E: paging::Entry, H: PageHardware> EntrySupplyOps<E, H> {
    fn swap_temp(page: u64) -> u64 {
        let old = H::swap_temp_entry(E::new(page, true, false)).page();
        H::invlpg(H::temp_address());
        old
    }
}

impl<E: paging::Entry, H: PageHardware> SupplyMemOps for EntrySupplyOps<E, H> {
    fn read_link(&mut self, page: u64) -> u64 {
        let saved = Self::swap_temp(page);
        let next = H::read_link();
        let _ = Self::swap_temp(saved);
        next
    }

    fn write_link(&mut self, page: u64, next: u64) {
        let saved = Self::swap_temp(page);
        H::write_link(next);
        let _ = Self::swap_temp(saved);
    }
}

pub fn supply_pages_in<H: PageHardware, E: paging::Entry>(
    supply: &mut PageSupply,
    _entries: &mut [E],
    mut pages: PageInput,
) -> (usize, PageInput) {
    let mut ops = EntrySupplyOps::<E, H>(core::marker::PhantomData);
    let needed = supply_pages_core(&mut supply.core, &mut pages.0, &mut ops);
    (needed, pages)
}

/// Physical page-number ceiling imposed by the active x86 paging mode/CPU.
pub fn physical_page_limit_for<H: PageHardware>(cpu: &paging::CpuPaging) -> u64 {
    if cpu.mode == paging::CpuMode::Legacy {
        return (1u64 << 32) / paging::PAGE_SIZE as u64;
    }
    (1u64 << H::physical_bits()) / paging::PAGE_SIZE as u64
}
