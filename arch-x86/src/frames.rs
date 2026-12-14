//! Ring-0 physical-frame operation handler (`arch_call::FRAME_OPERATION`).
//! Client stubs live in [`crate::calls`].
#![forbid(unsafe_code)]
use crate::glue::window;
use crate::live_paging as paging;

#[repr(C)]
pub(crate) struct Request {
    pub(crate) operation: u32,
    pub(crate) frame: u64,
    pub(crate) address: usize,
    pub(crate) flags: u32,
    pub(crate) table: u64,
    pub(crate) result: u64,
}

fn copy_physical<E: paging::Entry>(cpu: &paging::CpuPaging, entries: &mut [E; paging::NUM_PAGES], physical: u64, buffer_start: usize, len: usize, write: bool) -> bool {
    if len == 0 {
        return true;
    }
    let Some(buffer_end) = buffer_start.checked_add(len) else {
        return false;
    };
    if !window::valid_buffer(buffer_start, buffer_end) {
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
        if !window::transfer(entries, page, offset, buffer_start + copied, amount, write) { return false; }
        copied += amount;
        physical += amount as u64;
    }
    true
}

pub(crate) fn handle<E: paging::Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], request: &mut Request) {
    request.result = match request.operation {
        4 => {
            let heap = paging::heap_base()..paging::heap_end();
            assert!(request.address & 4095 == 0
                && (heap.contains(&request.address) || window::rodata().contains(&request.address)));
            paging::physical_page_in(entries, request.address)
        }
        5 => paging::map_heap_page(core, entries, request.address, request.frame, request.table) as u64,
        6 | 7 => copy_physical(
            &core.paging,
            entries,
            request.frame,
            request.address,
            request.flags as usize,
            request.operation == 7,
        ) as u64,
        _ => 0,
    };
}
