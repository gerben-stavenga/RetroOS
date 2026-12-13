//! Physical-frame operations only; file identities and reclamation policy
//! belong to the kernel. Requests cross ring 1/0 with an explicit record.
use crate::glue::paging;
#[repr(C)]
pub(crate) struct Request { operation: u32, frame: u64, address: usize, flags: u32, table: u64, result: u64 }
fn invoke(operation: u32, frame: u64, address: usize, flags: u32) -> u64 {
    let mut request = Request { operation, frame, address, flags, table: 0, result: 0 };
    dispatch(&mut request);
    request.result
}
fn dispatch(request: &mut Request) {
    if crate::x86::cpl() == 0 {
        let cpu = unsafe { &mut (*crate::glue::core_ptr()).paging };
        if cpu.is_pae() {
            handle(cpu, unsafe { &mut *(paging::PAGE_TABLE_BASE as *mut [paging::Entry64; paging::NUM_PAGES]) }, request);
        } else {
            handle(cpu, unsafe { &mut *(paging::PAGE_TABLE_BASE as *mut [paging::Entry32; paging::NUM_PAGES]) }, request);
        }
    }
    else { unsafe { crate::calls::trap(crate::arch_call::FRAME_OPERATION as u32, request as *mut Request as u32, 0, 0, 0); } }
}

/// Install caller-owned resident heap storage. Returns whether the supplied
/// table frame was consumed. The data frame always remains kernel-owned.
pub fn map_heap_page(address: usize, frame: u64, table: u64) -> bool {
    let mut request = Request { operation: 5, frame, address, flags: 0, table, result: 0 };
    dispatch(&mut request);
    request.result != 0
}

pub fn copy_from_physical(physical: u64, destination: &mut [u8]) -> bool {
    let mut request = Request {
        operation: 6,
        frame: physical,
        address: destination.as_mut_ptr() as usize,
        flags: destination.len() as u32,
        table: 0,
        result: 0,
    };
    dispatch(&mut request);
    request.result != 0
}

pub fn copy_to_physical(physical: u64, source: &[u8]) -> bool {
    let mut request = Request {
        operation: 7,
        frame: physical,
        address: source.as_ptr() as usize,
        flags: source.len() as u32,
        table: 0,
        result: 0,
    };
    dispatch(&mut request);
    request.result != 0
}

pub fn read(page: u64, offset: usize, bytes: &mut [u8]) {
    assert!(copy_from_physical(page * 4096 + offset as u64, bytes));
}

pub fn write(page: u64, offset: usize, bytes: &[u8]) {
    assert!(copy_to_physical(page * 4096 + offset as u64, bytes));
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

pub fn physical(address: usize) -> u64 { invoke(4, 0, address, 0) }
pub(crate) fn handle<E: paging::Entry>(cpu: &mut paging::CpuPaging, entries: &mut [E; paging::NUM_PAGES], request: &mut Request) {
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
        5 => paging::map_heap_page(cpu, entries, request.address, request.frame, request.table) as u64,
        6 | 7 => copy_physical(
            cpu,
            entries,
            request.frame,
            request.address as *mut u8,
            request.flags as usize,
            request.operation == 7,
        ) as u64,
        _ => 0,
    };
}
