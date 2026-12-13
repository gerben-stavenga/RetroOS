//! Ring-0 physical-frame operation handler (`arch_call::FRAME_OPERATION`).
//! Client stubs live in [`crate::calls`].
use crate::glue::paging;

#[repr(C)]
pub(crate) struct Request {
    pub(crate) operation: u32,
    pub(crate) frame: u64,
    pub(crate) address: usize,
    pub(crate) flags: u32,
    pub(crate) table: u64,
    pub(crate) result: u64,
}

fn copy_physical<E: paging::Entry>(cpu: &paging::CpuPaging, entries: &mut [E; paging::NUM_PAGES], physical: u64, buffer: *mut u8, len: usize, write: bool) -> bool {
    if len == 0 {
        return true;
    }
    let buffer_start = buffer as usize;
    let Some(buffer_end) = buffer_start.checked_add(len) else {
        return false;
    };
    let temp_start = paging::TEMP_PAGE.get() as usize;
    let temp_end = temp_start + paging::PAGE_SIZE;
    if buffer_start < 0xC000_0000 || (buffer_start < temp_end && buffer_end > temp_start) {
        return false;
    }
    let Some(phys_end) = physical.checked_add(len as u64) else {
        return false;
    };
    let end_page = phys_end.div_ceil(paging::PAGE_SIZE as u64);
    if (!cpu.is_pae() && end_page > (1 << 20)) || end_page > (1 << 40) {
        return false;
    }
    let mut physical = physical;
    let mut copied = 0usize;
    while copied < len {
        let page = physical / paging::PAGE_SIZE as u64;
        let offset = (physical % paging::PAGE_SIZE as u64) as usize;
        let amount = (len - copied).min(paging::PAGE_SIZE - offset);
        let saved = paging::temp_swap_in(entries, page);
        unsafe {
            let temp = paging::TEMP_PAGE.get().cast::<u8>().add(offset);
            if write {
                core::ptr::copy_nonoverlapping(buffer.add(copied), temp, amount);
            } else {
                core::ptr::copy_nonoverlapping(temp, buffer.add(copied), amount);
            }
        }
        let _ = paging::temp_swap_in(entries, saved);
        copied += amount;
        physical += amount as u64;
    }
    true
}

pub(crate) fn handle<E: paging::Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], request: &mut Request) {
    request.result = match request.operation {
        4 => {
            unsafe extern "C" {
                static _etext: u8;
                static _erodata: u8;
            }
            let rodata = (&raw const _etext as usize)..(&raw const _erodata as usize);
            let heap = paging::heap_base()..paging::heap_end();
            assert!(request.address & 4095 == 0
                && (heap.contains(&request.address) || rodata.contains(&request.address)));
            paging::physical_page_in(entries, request.address)
        }
        5 => paging::map_heap_page(core, entries, request.address, request.frame, request.table) as u64,
        6 | 7 => copy_physical(
            &core.paging,
            entries,
            request.frame,
            request.address as *mut u8,
            request.flags as usize,
            request.operation == 7,
        ) as u64,
        _ => 0,
    };
}
