use crate::hardware::PageHardware;
use crate::live_paging as paging;
use arch_abi::backend::page_supply_core::supply_pages_core;
use arch_abi::backend::{PageSupply, SupplyMemOps};
use arch_abi::page_supply::PageInput;
pub(crate) struct EntrySupplyOps<'a, E: paging::Entry, H>(pub &'a mut [E], core::marker::PhantomData<H>);

impl<E: paging::Entry, H: PageHardware> SupplyMemOps for EntrySupplyOps<'_, E, H> {
    fn read_link(&mut self, page: u64) -> u64 {
        paging::with_frame::<H, _, _>(self.0, page, H::read_link)
    }

    fn write_link(&mut self, page: u64, next: u64) {
        paging::with_frame::<H, _, _>(self.0, page, || H::write_link(next));
    }
}

pub fn supply_pages_in<H: PageHardware, E: paging::Entry>(
    supply: &mut PageSupply,
    entries: &mut [E],
    mut pages: PageInput,
) -> (usize, PageInput) {
    let mut ops = EntrySupplyOps(entries, core::marker::PhantomData::<H>);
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
