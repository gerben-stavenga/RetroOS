//! Ring-0 physical-frame operation handler (`arch_call::FRAME_OPERATION`).
//! Client stubs live in `arch_x86::calls`.
#![forbid(unsafe_code)]

use crate::core_state::Core;
use crate::hardware::Hardware;
use crate::live_paging as paging;

#[repr(C)]
pub struct Request {
    pub operation: u32,
    pub frame: u64,
    pub address: usize,
    pub flags: u32,
    pub table: u64,
    pub result: u64,
}

fn copy_physical<H: Hardware<Slot = E>, E: paging::Entry>(
    ctx: &mut Core<H>,
    physical: u64,
    buffer_start: usize,
    len: usize,
    write: bool,
) -> bool {
    if len == 0 {
        return true;
    }
    let Some(buffer_end) = buffer_start.checked_add(len) else {
        return false;
    };
    if !paging::valid_buffer::<H>(buffer_start, buffer_end) {
        return false;
    }
    let Some(phys_end) = physical.checked_add(len as u64) else {
        return false;
    };
    let end_page = phys_end.div_ceil(paging::PAGE_SIZE as u64);
    if (!ctx.state.paging.is_pae() && end_page > (1 << 20)) || end_page > (1 << 40) {
        return false;
    }
    let mut physical = physical;
    let mut copied = 0usize;
    while copied < len {
        let page = physical / paging::PAGE_SIZE as u64;
        let offset = (physical % paging::PAGE_SIZE as u64) as usize;
        let amount = (len - copied).min(paging::PAGE_SIZE - offset);
        if !paging::transfer(&mut ctx.hw, page, offset, buffer_start + copied, amount, write) {
            return false;
        }
        copied += amount;
        physical += amount as u64;
    }
    true
}

pub fn handle<H: Hardware<Slot = E>, E: paging::Entry>(
    ctx: &mut Core<H>,
    request: &mut Request,
) {
    request.result = match request.operation {
        4 => {
            let heap = H::heap_base()..ctx.hw.machine().heap_end;
            let (rodata_start, rodata_end) = H::rodata();
            let rodata = rodata_start..rodata_end;
            let in_heap = request.address >= heap.start && request.address < heap.end;
            let in_rodata = request.address >= rodata.start && request.address < rodata.end;
            assert!(request.address & 4095 == 0 && (in_heap || in_rodata));
            paging::physical_page_in(&mut ctx.hw, request.address)
        }
        5 => {
            let addr = request.address;
            assert!(addr.is_multiple_of(paging::PAGE_SIZE) && addr >= H::heap_base() && addr < ctx.hw.machine().heap_end);
            paging::map_supervisor(ctx, addr / paging::PAGE_SIZE, 1, request.frame, arch_abi::KernelMapMode::Cacheable, true, Some(request.table)) as u64
        }
        6 | 7 => copy_physical(ctx, request.frame, request.address, request.flags as usize, request.operation == 7) as u64,
        _ => 0,
    };
}
