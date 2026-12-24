//! Ring-3 extended-memory manager for `DOS.DLL`: shared pool + DPMI `0500h–0503h`,
//! XMS 3.0 (including UMBs), and EMS 4.0 (`INT 67h`).
//!
//! Backed solely by OS-agnostic kernel syscalls (`SYS_MMAP` anonymous,
//! `SYS_MUNMAP`, `SYS_MREMAP` move/alias, and `SYS_SYSINFO`). State lives in
//! `DLL_EXTMEM_ADDR` (`0xBF80_4000..0xBF80_7FFF`, zero-initialized per process).

use dos_abi::{
    EXTMEM_EMS_OWNER, EXTMEM_GENERAL_BASE, EXTMEM_GENERAL_LIMIT, EXTMEM_MAX_BLOCKS,
    EXTMEM_XMS_OWNER, MAX_PHYS_MAPPINGS, PHYS_MAP_FLOOR, PHYS_MAP_TOP,
};

use crate::irq::dos_data;
use crate::{
    EFLAGS_CF, SYS_MMAP, SYS_MMAP_PHYS, SYS_MUNMAP, SYS_SYSINFO, copy_flat_to_sel,
    flat_read_u8, flat_read_u16, flat_read_u32, flat_write_u8, flat_write_u16, flat_write_u32,
    os_syscall3, os_syscall5,
};

const PAGE: u32 = 4096;

static mut PHYS_NEXT: u32 = 0;

/// Allocate a fresh DPMI owner ID and MiB-aligned `mem_start` in `DosDllData::extmem`.
pub(crate) fn alloc_dpmi_owner() -> (u32, u32) {
    let base = dos_data().extmem.as_mut_ptr() as u32;
    let next = unsafe { flat_read_u32(base) }.max(3);
    let hw = unsafe { flat_read_u32(base + 4) }.max(EXTMEM_GENERAL_BASE);
    let start = hw
        .checked_add(0x000F_FFFF)
        .map(|n| n & !0x000F_FFFF)
        .unwrap_or(EXTMEM_GENERAL_LIMIT);
    unsafe {
        flat_write_u32(base, next.wrapping_add(1).max(3));
        flat_write_u32(base + 4, start);
    }
    (next, start)
}

/// Release all extended-memory blocks and physical mappings owned by `owner`.
pub(crate) fn release_owner(owner: u32) {
    let base = dos_data().extmem.as_mut_ptr() as u32;
    let mut n = (unsafe { flat_read_u32(base + 8) } as usize).min(EXTMEM_MAX_BLOCKS);
    let mut i = 0usize;
    while i < n {
        let slot = base + 16 + (i as u32) * 12;
        let blk_owner = unsafe { flat_read_u32(slot + 8) };
        if blk_owner == owner {
            let blk_base = unsafe { flat_read_u32(slot) };
            let blk_size = unsafe { flat_read_u32(slot + 4) };
            if blk_size > 0 {
                let _ = os_syscall3(SYS_MUNMAP, blk_base, blk_size, 0);
            }
            n -= 1;
            if i < n {
                let last = base + 16 + (n as u32) * 12;
                unsafe {
                    flat_write_u32(slot, flat_read_u32(last));
                    flat_write_u32(slot + 4, flat_read_u32(last + 4));
                    flat_write_u32(slot + 8, flat_read_u32(last + 8));
                }
            }
            let last = base + 16 + (n as u32) * 12;
            unsafe {
                flat_write_u32(last, 0);
                flat_write_u32(last + 4, 0);
                flat_write_u32(last + 8, 0);
            }
        } else {
            i += 1;
        }
    }
    unsafe { flat_write_u32(base + 8, n as u32) };

    let phys_base = dos_data().phys_map.as_mut_ptr() as u32;
    for idx in 0..MAX_PHYS_MAPPINGS {
        let slot = phys_base + (idx as u32) * 20;
        let pc = unsafe { flat_read_u32(slot + 12) };
        if pc != 0 && unsafe { flat_read_u32(slot + 16) } == owner {
            let vb = unsafe { flat_read_u32(slot + 8) };
            let _ = os_syscall3(SYS_MUNMAP, vb, pc.saturating_mul(PAGE), 0);
            for w in 0..5u32 {
                unsafe { flat_write_u32(slot + w * 4, 0) };
            }
        }
    }
}
const HOST_RESERVE: usize = 1024 * 1024 / PAGE as usize;
const CLIENT_PAGES: usize = 32 * 1024 * 1024 / PAGE as usize;
const MAX_DPMI_BLOCKS: usize = 256;

const XMS_BASE: u32 = 0x0012_0000;
const DIRECT_LIMIT: u32 = 0x0010_FFF0;
const MAX_XMS_HANDLES: usize = 16;

const UMA_BASE: usize = 0xC0;
const UMA_END: usize = 0xF0;
const UMA_PAGES: usize = UMA_END - UMA_BASE; // 48

const EMS_BASE_PAGE: usize = 0xD0;
const EMS_FRAME_SEG: u16 = (EMS_BASE_PAGE as u16) * 0x100; // 0xD000
const EMS_TOTAL_PAGES: u16 = 256;
const EMS_PAGE_BYTES: u32 = 16 * 1024;
const MAX_EMS_HANDLES: usize = 17; // 0 = OS, 1..=16 = apps

#[repr(C)]
#[derive(Clone, Copy)]
struct ExtMemBlock {
    base: u32,
    size: u32,
    owner: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct XmsHandle {
    base: u32,    // 0 = none (zero-length handle)
    size_kb: u32,
    lock_count: u8,
    active: u8,
    _pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EmsWindow {
    handle: u8,
    active: u8,
    logical: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EmsHandle {
    base: u32, // 0 = none (zero-page handle)
    pages: u16,
    active: u8,
    has_saved: u8,
    saved_map: [EmsWindow; 4],
}

#[repr(C)]
struct ExtMemState {
    // Header shared with kernel (`dpmi_enter` / `exec_return` during migration):
    next_owner: u32,
    general_high_water: u32,
    block_count: u32,
    _reserved: u32,
    blocks: [ExtMemBlock; EXTMEM_MAX_BLOCKS], // 512 * 12 = 6144 bytes (+0x0010..+0x1810)

    // XMS + UMB state:
    umb_inited: u32,
    umb_free_lo: u32,
    umb_free_hi: u32,
    umb_alloc_lo: u32,
    umb_alloc_hi: u32,
    umb_len: [u8; UMA_PAGES],
    xms_handles: [XmsHandle; MAX_XMS_HANDLES],

    // EMS state:
    ems_frame: [EmsWindow; 4],
    ems_handles: [EmsHandle; MAX_EMS_HANDLES],
    ems_pool_mapped: u8,
}

const _: () = assert!(core::mem::size_of::<ExtMemState>() <= 0x3C00);

#[inline(always)]
fn state() -> &'static mut ExtMemState {
    let s = unsafe { &mut *(dos_data().extmem.as_mut_ptr() as *mut ExtMemState) };
    if s.next_owner == 0 {
        s.next_owner = 3;
    }
    if s.general_high_water == 0 {
        s.general_high_water = EXTMEM_GENERAL_BASE;
    }
    if s.umb_inited == 0 {
        let ems_offset = EMS_BASE_PAGE - UMA_BASE;
        let free: u64 = ((1u64 << UMA_PAGES) - 1) & !(((1u64 << 16) - 1) << ems_offset);
        s.umb_free_lo = free as u32;
        s.umb_free_hi = (free >> 32) as u32;
        s.umb_alloc_lo = 0;
        s.umb_alloc_hi = 0;
        s.umb_inited = 1;
    }
    s
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ExtErr {
    BadSize,
    NoLinear,
    NoPhysical,
    NoSlots,
    BadHandle,
}

fn aligned_size(bytes: u32) -> Result<u32, ExtErr> {
    if bytes == 0 {
        return Err(ExtErr::BadSize);
    }
    bytes.checked_add(PAGE - 1).map(|n| n & !(PAGE - 1)).ok_or(ExtErr::NoLinear)
}

fn align_up(value: u32, alignment: u32) -> Option<u32> {
    value.checked_add(alignment - 1).map(|n| n & !(alignment - 1))
}

fn table_pages(pages: usize) -> usize {
    pages.div_ceil(512) + 8
}

fn free_host_pages() -> usize {
    let rc = os_syscall3(SYS_SYSINFO, 0, 0, 0);
    if rc > 0 { rc as usize } else { 0 }
}

fn usable_pages(free: usize) -> usize {
    let available = free.saturating_sub(HOST_RESERVE);
    available.saturating_sub(table_pages(available))
}

impl ExtMemState {
    fn blocks_slice(&self) -> &[ExtMemBlock] {
        let n = (self.block_count as usize).min(EXTMEM_MAX_BLOCKS);
        &self.blocks[..n]
    }

    fn owner_blocks(&self, owner: u32) -> usize {
        self.blocks_slice().iter().filter(|b| b.owner == owner).count()
    }

    fn owner_pages(&self, owner: u32) -> usize {
        self.blocks_slice()
            .iter()
            .filter(|b| b.owner == owner)
            .map(|b| (b.size / PAGE) as usize)
            .sum()
    }

    fn available_pages(&self) -> usize {
        let used: usize = self.blocks_slice().iter().map(|b| (b.size / PAGE) as usize).sum();
        CLIENT_PAGES.saturating_sub(used).min(usable_pages(free_host_pages()))
    }

    fn hole(&self, lower: u32, upper: u32, alignment: u32, wanted: Option<u32>) -> Option<(u32, u32)> {
        if lower >= upper || !alignment.is_power_of_two() {
            return None;
        }
        // Collect and insertion-sort overlapping blocks (no heap allocation).
        let mut ranges = [(0u32, 0u32); EXTMEM_MAX_BLOCKS];
        let mut count = 0usize;
        for b in self.blocks_slice() {
            if b.base < upper && b.base.saturating_add(b.size) > lower {
                let mut i = count;
                while i > 0 && ranges[i - 1].0 > b.base {
                    ranges[i] = ranges[i - 1];
                    i -= 1;
                }
                ranges[i] = (b.base, b.size);
                count += 1;
            }
        }
        let mut cursor = align_up(lower, alignment)?;
        let mut largest: Option<(u32, u32)> = None;
        for &(base, size) in &ranges[..count] {
            let end = base.min(upper);
            let length = end.saturating_sub(cursor);
            if let Some(w) = wanted {
                if w <= length {
                    return Some((cursor, length));
                }
            }
            if length > largest.map_or(0, |(_, n)| n) {
                largest = Some((cursor, length));
            }
            cursor = align_up(cursor.max(base.saturating_add(size)), alignment)?;
            if cursor >= upper {
                break;
            }
        }
        let length = upper.saturating_sub(cursor);
        if let Some(w) = wanted {
            if w <= length {
                return Some((cursor, length));
            }
            return None;
        }
        if length > largest.map_or(0, |(_, n)| n) {
            largest = Some((cursor, length));
        }
        largest
    }

    fn largest_bytes(&self, lower: u32, upper: u32, alignment: u32) -> u32 {
        let linear = self.hole(lower, upper, alignment.max(PAGE), None).map_or(0, |(_, n)| n);
        let avail = (self.available_pages().min(u32::MAX as usize / PAGE as usize) as u32) * PAGE;
        linear.min(avail)
    }

    fn allocate(
        &mut self,
        owner: u32,
        bytes: u32,
        alignment: u32,
        lower: u32,
        upper: u32,
    ) -> Result<u32, ExtErr> {
        let size = aligned_size(bytes)?;
        let n = (self.block_count as usize).min(EXTMEM_MAX_BLOCKS);
        if n >= EXTMEM_MAX_BLOCKS {
            return Err(ExtErr::NoSlots);
        }
        if (size / PAGE) as usize > self.available_pages() {
            return Err(ExtErr::NoPhysical);
        }
        let base = self
            .hole(lower, upper, alignment.max(PAGE), Some(size))
            .map(|(b, _)| b)
            .ok_or(ExtErr::NoLinear)?;
        let rc = os_syscall5(SYS_MMAP, base, size, 3, u32::MAX, 0);
        if rc < 0 {
            return Err(ExtErr::NoPhysical);
        }
        self.blocks[n] = ExtMemBlock { base, size, owner };
        self.block_count = (n + 1) as u32;
        if base >= EXTMEM_GENERAL_BASE {
            self.general_high_water = self.general_high_water.max(base.saturating_add(size));
        }
        Ok(base)
    }

    fn free(&mut self, owner: u32, base: u32) -> Result<(), ExtErr> {
        let n = (self.block_count as usize).min(EXTMEM_MAX_BLOCKS);
        let idx = (0..n)
            .find(|&i| self.blocks[i].owner == owner && self.blocks[i].base == base)
            .ok_or(ExtErr::BadHandle)?;
        let blk = self.blocks[idx];
        let last = n - 1;
        self.blocks[idx] = self.blocks[last];
        self.blocks[last] = ExtMemBlock { base: 0, size: 0, owner: 0 };
        self.block_count = last as u32;
        let _ = os_syscall3(SYS_MUNMAP, blk.base, blk.size, 0);
        Ok(())
    }

    fn resize(
        &mut self,
        owner: u32,
        base: u32,
        bytes: u32,
        alignment: u32,
        lower: u32,
        upper: u32,
    ) -> Result<u32, ExtErr> {
        let size = aligned_size(bytes)?;
        let n = (self.block_count as usize).min(EXTMEM_MAX_BLOCKS);
        let idx = (0..n)
            .find(|&i| self.blocks[i].owner == owner && self.blocks[i].base == base)
            .ok_or(ExtErr::BadHandle)?;
        let old = self.blocks[idx];
        if size == old.size {
            return Ok(old.base);
        }
        if size < old.size {
            let _ = os_syscall3(SYS_MUNMAP, old.base + size, old.size - size, 0);
            self.blocks[idx].size = size;
            return Ok(old.base);
        }
        let growth = size - old.size;
        if (growth / PAGE) as usize > self.available_pages() {
            return Err(ExtErr::NoPhysical);
        }
        let end = old.base.checked_add(size).filter(|&e| e <= upper);
        let in_place = old.base >= lower
            && end.is_some_and(|end| {
                !(0..n).any(|i| {
                    i != idx
                        && self.blocks[i].base < end
                        && self.blocks[i].base.saturating_add(self.blocks[i].size) > old.base
                })
            });
        let new_base = if in_place {
            old.base
        } else {
            self.hole(lower, upper, alignment.max(PAGE), Some(size))
                .map(|(b, _)| b)
                .ok_or(ExtErr::NoLinear)?
        };
        if new_base == old.base {
            let rc = os_syscall5(SYS_MMAP, new_base + old.size, growth, 3, u32::MAX, 0);
            if rc < 0 {
                return Err(ExtErr::NoPhysical);
            }
        } else {
            let rc = os_syscall5(SYS_MMAP, new_base, size, 3, u32::MAX, 0);
            if rc < 0 {
                return Err(ExtErr::NoPhysical);
            }
            unsafe {
                core::ptr::copy_nonoverlapping(
                    old.base as *const u8,
                    new_base as *mut u8,
                    old.size as usize,
                );
            }
            let _ = os_syscall3(SYS_MUNMAP, old.base, old.size, 0);
        }
        self.blocks[idx].base = new_base;
        self.blocks[idx].size = size;
        if new_base >= EXTMEM_GENERAL_BASE {
            self.general_high_water = self.general_high_water.max(new_base.saturating_add(size));
        }
        Ok(new_base)
    }
}

// ============================================================================
// DPMI 0500h–0503h — Linear Memory Management
// ============================================================================

fn dpmi_err(e: ExtErr) -> u16 {
    match e {
        ExtErr::BadSize => 0x8021,
        ExtErr::NoLinear => 0x8012,
        ExtErr::NoPhysical => 0x8013,
        ExtErr::NoSlots => 0x8016,
        ExtErr::BadHandle => 0x8023,
    }
}

pub(crate) fn handle_dpmi_mem(
    ax: u16,
    use32: bool,
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    esi: &mut u32,
    edi: &mut u32,
    es: u16,
    flags: &mut u32,
) -> bool {
    let owner = dos_data().dpmi_owner;
    let mem_start = dos_data().dpmi_mem_start;
    if owner == 0 {
        return false;
    }
    let st = state();
    match ax {
        0x0500 => {
            let free = st.available_pages().min(u32::MAX as usize) as u32;
            let max = if st.owner_blocks(owner) < MAX_DPMI_BLOCKS {
                st.largest_bytes(mem_start, EXTMEM_GENERAL_LIMIT, PAGE) / PAGE
            } else {
                0
            };
            let managed = st
                .owner_pages(owner)
                .saturating_add(free as usize)
                .min(u32::MAX as usize) as u32;
            let mut info = [u32::MAX; 12];
            info[0] = max * PAGE;
            info[1] = max;
            info[2] = max;
            info[4] = managed;
            info[5] = free;
            info[6] = managed;
            info[8] = 0;
            let dst_off = if use32 { *edi } else { *edi & 0xFFFF };
            unsafe { copy_flat_to_sel(info.as_ptr() as u32, es, dst_off, 48) };
            *flags &= !EFLAGS_CF;
            true
        }
        0x0501 => {
            let size = ((*ebx & 0xFFFF) << 16) | (*ecx & 0xFFFF);
            if st.owner_blocks(owner) >= MAX_DPMI_BLOCKS {
                *eax = (*eax & !0xFFFF) | 0x8016;
                *flags |= EFLAGS_CF;
                return true;
            }
            match st.allocate(owner, size, PAGE, mem_start, EXTMEM_GENERAL_LIMIT) {
                Ok(base) => {
                    *ebx = (*ebx & !0xFFFF) | ((base >> 16) & 0xFFFF);
                    *ecx = (*ecx & !0xFFFF) | (base & 0xFFFF);
                    *esi = (*esi & !0xFFFF) | ((base >> 16) & 0xFFFF);
                    *edi = (*edi & !0xFFFF) | (base & 0xFFFF);
                    *flags &= !EFLAGS_CF;
                }
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | dpmi_err(e) as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        0x0502 => {
            let handle = ((*esi & 0xFFFF) << 16) | (*edi & 0xFFFF);
            match st.free(owner, handle) {
                Ok(()) => *flags &= !EFLAGS_CF,
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | dpmi_err(e) as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        0x0503 => {
            let new_size = ((*ebx & 0xFFFF) << 16) | (*ecx & 0xFFFF);
            let handle = ((*esi & 0xFFFF) << 16) | (*edi & 0xFFFF);
            match st.resize(owner, handle, new_size, PAGE, mem_start, EXTMEM_GENERAL_LIMIT) {
                Ok(base) => {
                    *ebx = (*ebx & !0xFFFF) | ((base >> 16) & 0xFFFF);
                    *ecx = (*ecx & !0xFFFF) | (base & 0xFFFF);
                    *esi = (*esi & !0xFFFF) | ((base >> 16) & 0xFFFF);
                    *edi = (*edi & !0xFFFF) | (base & 0xFFFF);
                    *flags &= !EFLAGS_CF;
                }
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | dpmi_err(e) as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        0x0800 => {
            let physical = ((*ebx & 0xFFFF) << 16) | (*ecx & 0xFFFF);
            let size = ((*esi & 0xFFFF) << 16) | (*edi & 0xFFFF);
            let phys_map_base = dos_data().phys_map.as_mut_ptr() as u32;
            let mut free_slot = None;
            for i in 0..MAX_PHYS_MAPPINGS {
                let addr = phys_map_base + (i as u32) * 20;
                if unsafe { flat_read_u32(addr + 12) } == 0 {
                    free_slot = Some(addr);
                    break;
                }
            }
            let Some(slot_addr) = free_slot else {
                *eax = (*eax & !0xFFFF) | 0x8012;
                *flags |= EFLAGS_CF;
                return true;
            };
            let mut cursor = unsafe { core::ptr::read(core::ptr::addr_of!(PHYS_NEXT)) };
            if cursor == 0 {
                cursor = PHYS_MAP_TOP;
            }
            let layout = (|| -> Option<(u32, u32, u32)> {
                if size == 0 {
                    return None;
                }
                physical.checked_add(size - 1)?;
                let offset = physical & 0xFFF;
                let span = offset.checked_add(size)?;
                let page_count = span.checked_add(0xFFF)? >> 12;
                let bytes = page_count.checked_mul(0x1000)?;
                let virtual_base = cursor.checked_sub(bytes)? & !0xFFF;
                if virtual_base < PHYS_MAP_FLOOR {
                    return None;
                }
                Some((virtual_base, page_count, virtual_base.checked_add(offset)?))
            })();
            let Some((virtual_base, page_count, returned_linear)) = layout else {
                *eax = (*eax & !0xFFFF) | 0x8012;
                *flags |= EFLAGS_CF;
                return true;
            };
            let phys_aligned = physical & !0xFFF;
            let bytes = page_count.saturating_mul(0x1000);
            let is_voodoo_bar = crate::voodoo::enabled()
                && phys_aligned >= crate::voodoo::BAR_PHYS
                && phys_aligned.saturating_add(bytes)
                    <= crate::voodoo::BAR_PHYS.saturating_add(crate::voodoo::BAR_SIZE);
            let rc = if is_voodoo_bar {
                crate::voodoo::set_linear_base(returned_linear & !0xFFF);
                0
            } else {
                os_syscall5(
                    SYS_MMAP_PHYS,
                    physical,
                    size,
                    virtual_base,
                    page_count,
                    returned_linear,
                )
            };
            if rc != 0 {
                *eax = (*eax & !0xFFFF) | 0x8021;
                *flags |= EFLAGS_CF;
                return true;
            }
            unsafe {
                flat_write_u32(slot_addr, physical & !0xFFF);
                flat_write_u32(slot_addr + 4, returned_linear);
                flat_write_u32(slot_addr + 8, virtual_base);
                flat_write_u32(slot_addr + 12, page_count);
                flat_write_u32(slot_addr + 16, owner);
                core::ptr::write(core::ptr::addr_of_mut!(PHYS_NEXT), virtual_base);
            }
            *ebx = (*ebx & !0xFFFF) | ((returned_linear >> 16) & 0xFFFF);
            *ecx = (*ecx & !0xFFFF) | (returned_linear & 0xFFFF);
            *flags &= !EFLAGS_CF;
            true
        }
        0x0801 => {
            let returned_linear = ((*ebx & 0xFFFF) << 16) | (*ecx & 0xFFFF);
            let phys_map_base = dos_data().phys_map.as_mut_ptr() as u32;
            let mut found = None;
            for i in 0..MAX_PHYS_MAPPINGS {
                let addr = phys_map_base + (i as u32) * 20;
                let pc = unsafe { flat_read_u32(addr + 12) };
                if pc != 0
                    && unsafe { flat_read_u32(addr + 16) } == owner
                    && unsafe { flat_read_u32(addr + 4) } == returned_linear
                {
                    let vb = unsafe { flat_read_u32(addr + 8) };
                    found = Some((addr, vb, pc));
                    break;
                }
            }
            let Some((slot_addr, virtual_base, page_count)) = found else {
                *eax = (*eax & !0xFFFF) | 0x8021;
                *flags |= EFLAGS_CF;
                return true;
            };
            let _ = os_syscall3(SYS_MUNMAP, virtual_base, page_count * PAGE, 0);
            unsafe {
                flat_write_u32(slot_addr, 0);
                flat_write_u32(slot_addr + 4, 0);
                flat_write_u32(slot_addr + 8, 0);
                flat_write_u32(slot_addr + 12, 0);
                flat_write_u32(slot_addr + 16, 0);
            }
            *flags &= !EFLAGS_CF;
            true
        }
        _ => false,
    }
}

// ============================================================================
// XMS 3.0 + UMB Manager
// ============================================================================

fn xms_handle_idx(handle: u16) -> Option<usize> {
    handle.checked_sub(1).map(usize::from).filter(|&i| i < MAX_XMS_HANDLES)
}

fn xms_free_handles(st: &ExtMemState) -> usize {
    st.xms_handles.iter().filter(|h| h.active == 0).count()
}

fn xms_alloc_emb(st: &mut ExtMemState, size_kb: u32) -> Result<u16, u8> {
    let slot = st.xms_handles.iter().position(|h| h.active == 0).ok_or(0xA1u8)?;
    let base = if size_kb == 0 {
        0
    } else {
        let bytes = size_kb.checked_mul(1024).ok_or(0xA0u8)?;
        st.allocate(EXTMEM_XMS_OWNER, bytes, PAGE, XMS_BASE, EXTMEM_GENERAL_LIMIT)
            .map_err(|_| 0xA0u8)?
    };
    st.xms_handles[slot] = XmsHandle { base, size_kb, lock_count: 0, active: 1, _pad: [0; 2] };
    Ok((slot + 1) as u16)
}

fn xms_resize_emb(st: &mut ExtMemState, handle: u16, size_kb: u32) -> Result<(), u8> {
    let slot = xms_handle_idx(handle).ok_or(0xA2u8)?;
    let old = st.xms_handles[slot];
    if old.active == 0 {
        return Err(0xA2);
    }
    if old.lock_count != 0 {
        return Err(0xAB);
    }
    let base = match (old.base, size_kb) {
        (0, 0) => 0,
        (0, _) => {
            let bytes = size_kb.checked_mul(1024).ok_or(0xA0u8)?;
            st.allocate(EXTMEM_XMS_OWNER, bytes, PAGE, XMS_BASE, EXTMEM_GENERAL_LIMIT)
                .map_err(|_| 0xA0u8)?
        }
        (old_base, 0) => {
            st.free(EXTMEM_XMS_OWNER, old_base).map_err(|_| 0xA2u8)?;
            0
        }
        (old_base, _) => {
            let bytes = size_kb.checked_mul(1024).ok_or(0xA0u8)?;
            st.resize(EXTMEM_XMS_OWNER, old_base, bytes, PAGE, XMS_BASE, EXTMEM_GENERAL_LIMIT)
                .map_err(|_| 0xA0u8)?
        }
    };
    st.xms_handles[slot] = XmsHandle { base, size_kb, lock_count: 0, active: 1, _pad: [0; 2] };
    Ok(())
}

fn umb_avail(st: &ExtMemState) -> u64 {
    let free = ((st.umb_free_hi as u64) << 32) | (st.umb_free_lo as u64);
    let alloc = ((st.umb_alloc_hi as u64) << 32) | (st.umb_alloc_lo as u64);
    free & !alloc
}

fn umb_set_alloc(st: &mut ExtMemState, mask: u64, set: bool) {
    let cur = ((st.umb_alloc_hi as u64) << 32) | (st.umb_alloc_lo as u64);
    let next = if set { cur | mask } else { cur & !mask };
    st.umb_alloc_lo = next as u32;
    st.umb_alloc_hi = (next >> 32) as u32;
}

fn umb_largest(st: &ExtMemState) -> u16 {
    let avail = umb_avail(st);
    let mut largest = 0usize;
    let mut run = 0usize;
    for i in 0..UMA_PAGES {
        if avail & (1u64 << i) != 0 {
            run += 1;
            if run > largest {
                largest = run;
            }
        } else {
            run = 0;
        }
    }
    (largest as u16) * 0x100
}

fn umb_alloc(st: &mut ExtMemState, paragraphs: u16) -> Option<(u16, u16)> {
    let pages_needed = ((paragraphs as usize) * 16).div_ceil(0x1000);
    if pages_needed == 0 {
        return None;
    }
    let avail = umb_avail(st);
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for i in 0..UMA_PAGES {
        if avail & (1u64 << i) != 0 {
            if run_len == 0 {
                run_start = i;
            }
            run_len += 1;
            if run_len >= pages_needed {
                let mask = ((1u64 << pages_needed) - 1) << run_start;
                umb_set_alloc(st, mask, true);
                st.umb_len[run_start] = pages_needed as u8;
                let base_page = UMA_BASE + run_start;
                let _ = os_syscall3(SYS_MUNMAP, (base_page as u32) << 12, (pages_needed as u32) << 12, 0);
                return Some(((base_page as u16) * 0x100, (pages_needed as u16) * 0x100));
            }
        } else {
            run_len = 0;
        }
    }
    None
}

fn umb_free(st: &mut ExtMemState, segment: u16) -> bool {
    let page = (segment / 0x100) as usize;
    if !(UMA_BASE..UMA_END).contains(&page) || segment as usize != page * 0x100 {
        return false;
    }
    let offset = page - UMA_BASE;
    let count = st.umb_len[offset] as usize;
    if count == 0 {
        return false;
    }
    st.umb_len[offset] = 0;
    let mask = ((1u64 << count) - 1) << offset;
    umb_set_alloc(st, mask, false);
    let _ = os_syscall3(SYS_MUNMAP, (page as u32) << 12, (count as u32) << 12, 0);
    true
}

fn umb_resize(st: &mut ExtMemState, segment: u16, paragraphs: u16) -> Result<u16, u8> {
    let page = (segment / 0x100) as usize;
    if !(UMA_BASE..UMA_END).contains(&page) || segment as usize != page * 0x100 {
        return Err(0xB2);
    }
    let offset = page - UMA_BASE;
    let old_pages = st.umb_len[offset] as usize;
    if old_pages == 0 {
        return Err(0xB2);
    }
    let new_pages = (usize::from(paragraphs) * 16).div_ceil(0x1000);
    if new_pages == 0 {
        return Err(0xB0);
    }
    if new_pages == old_pages {
        return Ok((new_pages as u16) * 0x100);
    }
    if new_pages < old_pages {
        let released = old_pages - new_pages;
        let released_offset = offset + new_pages;
        let mask = ((1u64 << released) - 1) << released_offset;
        umb_set_alloc(st, mask, false);
        st.umb_len[offset] = new_pages as u8;
        let _ = os_syscall3(
            SYS_MUNMAP,
            ((UMA_BASE + released_offset) as u32) << 12,
            (released as u32) << 12,
            0,
        );
        return Ok((new_pages as u16) * 0x100);
    }
    let growth = new_pages - old_pages;
    let growth_offset = offset + old_pages;
    if growth_offset + growth > UMA_PAGES {
        return Err(0xB0);
    }
    let mask = ((1u64 << growth) - 1) << growth_offset;
    if umb_avail(st) & mask != mask {
        return Err(0xB0);
    }
    umb_set_alloc(st, mask, true);
    st.umb_len[offset] = new_pages as u8;
    let _ = os_syscall3(
        SYS_MUNMAP,
        ((UMA_BASE + growth_offset) as u32) << 12,
        (growth as u32) << 12,
        0,
    );
    Ok((new_pages as u16) * 0x100)
}

pub(crate) fn handle_xms(
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
    esi: &mut u32,
    ds: u16,
) {
    let ah = ((*eax >> 8) & 0xFF) as u8;
    let st = state();
    match ah {
        0x00 => {
            *eax = (*eax & !0xFFFF) | 0x0300;
            *ebx = (*ebx & !0xFFFF) | 0x0001;
            *edx &= !0xFFFF;
        }
        0x01 | 0x02 => {
            *eax &= !0xFFFF;
            *ebx = (*ebx & !0xFF) | 0x90;
        }
        0x03 | 0x05 => {
            *eax &= !0xFFFF;
            *ebx = (*ebx & !0xFF) | 0x82;
        }
        0x04 | 0x06 => {
            *eax = (*eax & !0xFFFF) | 1;
        }
        0x07 => {
            *eax &= !0xFFFF;
        }
        0x08 => {
            let cap_raw = crate::irq::dos_runtime().xms_report_limit;
            let report_limit = if cap_raw == 0 { u16::MAX } else { cap_raw };
            let physical = st.available_pages().saturating_mul(4).min(usize::from(report_limit)) as u16;
            let largest = (st.largest_bytes(XMS_BASE, EXTMEM_GENERAL_LIMIT, PAGE) / 1024)
                .min(u32::from(physical)) as u16;
            *eax = (*eax & !0xFFFF) | u32::from(largest);
            *edx = (*edx & !0xFFFF) | u32::from(physical);
            *ebx = (*ebx & !0xFF) | if physical == 0 { 0xA0 } else { 0 };
        }
        0x09 => {
            let size_kb = *edx & 0xFFFF;
            match xms_alloc_emb(st, size_kb) {
                Ok(h) => {
                    *eax = (*eax & !0xFFFF) | 1;
                    *edx = (*edx & !0xFFFF) | u32::from(h);
                }
                Err(e) => {
                    *eax &= !0xFFFF;
                    *edx &= !0xFFFF;
                    *ebx = (*ebx & !0xFF) | u32::from(e);
                }
            }
        }
        0x0A => {
            let handle = (*edx & 0xFFFF) as u16;
            let Some(slot) = xms_handle_idx(handle) else {
                *eax &= !0xFFFF;
                *ebx = (*ebx & !0xFF) | 0xA2;
                return;
            };
            let h = st.xms_handles[slot];
            if h.active == 0 {
                *eax &= !0xFFFF;
                *ebx = (*ebx & !0xFF) | 0xA2;
            } else if h.lock_count != 0 {
                *eax &= !0xFFFF;
                *ebx = (*ebx & !0xFF) | 0xAB;
            } else {
                if h.base != 0 {
                    let _ = st.free(EXTMEM_XMS_OWNER, h.base);
                }
                st.xms_handles[slot] = XmsHandle { base: 0, size_kb: 0, lock_count: 0, active: 0, _pad: [0; 2] };
                *eax = (*eax & !0xFFFF) | 1;
            }
        }
        0x0B => {
            let addr = ((ds as u32) << 4).wrapping_add(*esi & 0xFFFF);
            let length = unsafe { flat_read_u32(addr) };
            let src_handle = unsafe { flat_read_u16(addr + 4) };
            let src_offset = unsafe { flat_read_u32(addr + 6) };
            let dst_handle = unsafe { flat_read_u16(addr + 10) };
            let dst_offset = unsafe { flat_read_u32(addr + 12) };
            if length & 1 != 0 {
                *eax &= !0xFFFF;
                *ebx = (*ebx & !0xFF) | 0xA7;
                return;
            }
            let resolve = |handle: u16, offset: u32, bad_h: u8, bad_o: u8| -> Result<u32, u8> {
                if handle == 0 {
                    let seg = offset >> 16;
                    let disp = offset & 0xFFFF;
                    let a = (seg << 4).checked_add(disp).ok_or(bad_o)?;
                    let end = a.checked_add(length).ok_or(bad_o)?;
                    if end > DIRECT_LIMIT {
                        return Err(bad_o);
                    }
                    return Ok(a);
                }
                let slot = xms_handle_idx(handle).ok_or(bad_h)?;
                let blk = st.xms_handles[slot];
                if blk.active == 0 {
                    return Err(bad_h);
                }
                let end = offset.checked_add(length).ok_or(bad_o)?;
                let bytes = blk.size_kb.checked_mul(1024).ok_or(bad_o)?;
                if end > bytes {
                    return Err(bad_o);
                }
                if blk.base != 0 {
                    blk.base.checked_add(offset).ok_or(bad_o)
                } else if end == 0 {
                    Ok(0)
                } else {
                    Err(bad_o)
                }
            };
            let src = match resolve(src_handle, src_offset, 0xA3, 0xA4) {
                Ok(a) => a,
                Err(e) => {
                    *eax &= !0xFFFF;
                    *ebx = (*ebx & !0xFF) | u32::from(e);
                    return;
                }
            };
            let dst = match resolve(dst_handle, dst_offset, 0xA5, 0xA6) {
                Ok(a) => a,
                Err(e) => {
                    *eax &= !0xFFFF;
                    *ebx = (*ebx & !0xFF) | u32::from(e);
                    return;
                }
            };
            let overlaps = src < dst.saturating_add(length) && dst < src.saturating_add(length);
            if overlaps && src >= dst {
                *eax &= !0xFFFF;
                *ebx = (*ebx & !0xFF) | 0xA8;
                return;
            }
            if length > 0 {
                unsafe { core::ptr::copy(src as *const u8, dst as *mut u8, length as usize) };
            }
            *eax = (*eax & !0xFFFF) | 1;
        }
        0x0C => {
            let handle = (*edx & 0xFFFF) as u16;
            if let Some(slot) = xms_handle_idx(handle) && st.xms_handles[slot].active != 0 {
                let h = &mut st.xms_handles[slot];
                if h.lock_count == u8::MAX {
                    *eax &= !0xFFFF;
                    *ebx = (*ebx & !0xFF) | 0xAC;
                    return;
                }
                h.lock_count += 1;
                let addr = h.base;
                *edx = (*edx & !0xFFFF) | (addr >> 16);
                *ebx = (*ebx & !0xFFFF) | (addr & 0xFFFF);
                *eax = (*eax & !0xFFFF) | 1;
            } else {
                *eax &= !0xFFFF;
                *ebx = (*ebx & !0xFF) | 0xA2;
            }
        }
        0x0D => {
            let handle = (*edx & 0xFFFF) as u16;
            if let Some(slot) = xms_handle_idx(handle) && st.xms_handles[slot].active != 0 {
                let h = &mut st.xms_handles[slot];
                if h.lock_count == 0 {
                    *eax &= !0xFFFF;
                    *ebx = (*ebx & !0xFF) | 0xAA;
                } else {
                    h.lock_count -= 1;
                    *eax = (*eax & !0xFFFF) | 1;
                }
            } else {
                *eax &= !0xFFFF;
                *ebx = (*ebx & !0xFF) | 0xA2;
            }
        }
        0x0E => {
            let handle = (*edx & 0xFFFF) as u16;
            if let Some(slot) = xms_handle_idx(handle) && st.xms_handles[slot].active != 0 {
                let h = st.xms_handles[slot];
                let free_h = xms_free_handles(st) as u8;
                *ebx = (*ebx & !0xFFFF) | ((h.lock_count as u32) << 8) | (free_h as u32);
                *edx = (*edx & !0xFFFF) | (h.size_kb & 0xFFFF);
                *eax = (*eax & !0xFFFF) | 1;
            } else {
                *eax &= !0xFFFF;
                *ebx = (*ebx & !0xFF) | 0xA2;
            }
        }
        0x0F => {
            match xms_resize_emb(st, (*edx & 0xFFFF) as u16, *ebx & 0xFFFF) {
                Ok(()) => *eax = (*eax & !0xFFFF) | 1,
                Err(e) => {
                    *eax &= !0xFFFF;
                    *ebx = (*ebx & !0xFF) | u32::from(e);
                }
            }
        }
        0x88 => {
            let free = st.available_pages().saturating_mul(4).min(u32::MAX as usize) as u32;
            let largest = (st.largest_bytes(XMS_BASE, EXTMEM_GENERAL_LIMIT, PAGE) / 1024).min(free);
            *eax = largest;
            *edx = free;
            *ecx = XMS_BASE + (CLIENT_PAGES as u32 * PAGE) - 1;
            *ebx = (*ebx & !0xFF) | if free == 0 { 0xA0 } else { 0 };
        }
        0x89 => {
            match xms_alloc_emb(st, *edx) {
                Ok(h) => {
                    *eax = (*eax & !0xFFFF) | 1;
                    *edx = (*edx & !0xFFFF) | u32::from(h);
                }
                Err(e) => {
                    *eax &= !0xFFFF;
                    *edx &= !0xFFFF;
                    *ebx = (*ebx & !0xFF) | u32::from(e);
                }
            }
        }
        0x8E => {
            let handle = (*edx & 0xFFFF) as u16;
            if let Some(slot) = xms_handle_idx(handle) && st.xms_handles[slot].active != 0 {
                let h = st.xms_handles[slot];
                *eax = (*eax & !0xFFFF) | 1;
                *ebx = (*ebx & !0xFFFF) | (u32::from(h.lock_count) << 8);
                *ecx = (*ecx & !0xFFFF) | xms_free_handles(st) as u32;
                *edx = h.size_kb;
            } else {
                *eax &= !0xFFFF;
                *ebx = (*ebx & !0xFF) | 0xA2;
            }
        }
        0x8F => {
            match xms_resize_emb(st, (*edx & 0xFFFF) as u16, *ebx) {
                Ok(()) => *eax = (*eax & !0xFFFF) | 1,
                Err(e) => {
                    *eax &= !0xFFFF;
                    *ebx = (*ebx & !0xFF) | u32::from(e);
                }
            }
        }
        0x10 => {
            match umb_alloc(st, (*edx & 0xFFFF) as u16) {
                Some((seg, paras)) => {
                    *eax = (*eax & !0xFFFF) | 1;
                    *ebx = (*ebx & !0xFFFF) | u32::from(seg);
                    *edx = (*edx & !0xFFFF) | u32::from(paras);
                }
                None => {
                    let largest = umb_largest(st);
                    *eax &= !0xFFFF;
                    *ebx = (*ebx & !0xFF) | if largest > 0 { 0xB0 } else { 0xB1 };
                    *edx = (*edx & !0xFFFF) | u32::from(largest);
                }
            }
        }
        0x11 => {
            if umb_free(st, (*edx & 0xFFFF) as u16) {
                *eax = (*eax & !0xFFFF) | 1;
            } else {
                *eax &= !0xFFFF;
                *ebx = (*ebx & !0xFF) | 0xB2;
            }
        }
        0x12 => {
            match umb_resize(st, (*edx & 0xFFFF) as u16, (*ebx & 0xFFFF) as u16) {
                Ok(_) => *eax = (*eax & !0xFFFF) | 1,
                Err(0xB0) => {
                    *eax &= !0xFFFF;
                    *ebx = (*ebx & !0xFF) | 0xB0;
                    *edx = (*edx & !0xFFFF) | u32::from(umb_largest(st));
                }
                Err(e) => {
                    *eax &= !0xFFFF;
                    *ebx = (*ebx & !0xFF) | u32::from(e);
                }
            }
        }
        _ => {
            *eax &= !0xFFFF;
            *ebx = (*ebx & !0xFF) | 0x80;
        }
    }
}

// ============================================================================
// EMS 4.0 (INT 67h)
// ============================================================================

fn ems_alloc_pages(st: &ExtMemState) -> u16 {
    let mut used: u16 = 0;
    for h in &st.ems_handles {
        if h.active != 0 {
            used = used.saturating_add(h.pages);
        }
    }
    EMS_TOTAL_PAGES.saturating_sub(used)
}

fn ems_backing_addr(h: &EmsHandle, logical: u16) -> Option<u32> {
    if h.active == 0 || logical >= h.pages || h.base == 0 {
        return None;
    }
    Some(h.base + u32::from(logical) * EMS_PAGE_BYTES)
}

fn map_ems_window(window: usize, backing_addr: Option<u32>) {
    let frame_addr = ((EMS_BASE_PAGE + window * 4) as u32) << 12;
    if let Some(src) = backing_addr {
        let _ = os_syscall5(SYS_MMAP_PHYS, src, EMS_PAGE_BYTES, frame_addr, EMS_PAGE_BYTES >> 12, frame_addr);
    } else {
        let _ = os_syscall3(SYS_MUNMAP, frame_addr, EMS_PAGE_BYTES, 0);
    }
}

fn ems_alloc_pool(st: &mut ExtMemState, pages_needed: u16) -> Result<u32, ()> {
    let mut used = [false; EMS_TOTAL_PAGES as usize];
    for h in &st.ems_handles[1..MAX_EMS_HANDLES] {
        if h.active != 0 && h.base >= dos_abi::EMS_POOL_BASE {
            let start = ((h.base - dos_abi::EMS_POOL_BASE) / EMS_PAGE_BYTES) as usize;
            let end = (start + usize::from(h.pages)).min(used.len());
            for slot in &mut used[start..end] {
                *slot = true;
            }
        }
    }
    let need = usize::from(pages_needed);
    let mut run = 0usize;
    let mut found = None;
    for (idx, &busy) in used.iter().enumerate() {
        if busy {
            run = 0;
        } else {
            run += 1;
            if run == need {
                found = Some(idx + 1 - need);
                break;
            }
        }
    }
    let start_page = found.ok_or(())?;
    if st.ems_pool_mapped == 0 {
        let rc = os_syscall5(
            SYS_MMAP_PHYS,
            dos_abi::EMS_POOL_BASE,
            dos_abi::EMS_POOL_BYTES,
            dos_abi::EMS_POOL_BASE,
            dos_abi::EMS_POOL_BYTES >> 12,
            dos_abi::EMS_POOL_BASE,
        );
        if rc != 0 {
            return Err(());
        }
        st.ems_pool_mapped = 1;
    }
    let base = dos_abi::EMS_POOL_BASE + (start_page as u32) * EMS_PAGE_BYTES;
    unsafe {
        core::ptr::write_bytes(base as *mut u8, 0, need * EMS_PAGE_BYTES as usize);
    }
    Ok(base)
}

fn ems_map(st: &mut ExtMemState, window: usize, handle: u16, logical: u16) -> Result<(), u8> {
    if window >= 4 {
        return Err(0x8B);
    }
    if logical == 0xFFFF {
        map_ems_window(window, None);
        st.ems_frame[window] = EmsWindow { handle: 0, active: 0, logical: 0 };
        return Ok(());
    }
    let h = st.ems_handles.get(handle as usize).filter(|h| h.active != 0).ok_or(0x83u8)?;
    let addr = ems_backing_addr(h, logical).ok_or(0x8Au8)?;
    map_ems_window(window, Some(addr));
    st.ems_frame[window] = EmsWindow { handle: handle as u8, active: 1, logical };
    Ok(())
}

fn ems_restore(st: &mut ExtMemState, map: [EmsWindow; 4]) -> Result<(), u8> {
    for w in &map {
        if w.active != 0 {
            let h = st.ems_handles.get(w.handle as usize).filter(|h| h.active != 0).ok_or(0x83u8)?;
            ems_backing_addr(h, w.logical).ok_or(0x8Au8)?;
        }
    }
    for (window, entry) in map.iter().enumerate() {
        if entry.active != 0 {
            ems_map(st, window, u16::from(entry.handle), entry.logical)?;
        } else {
            ems_map(st, window, 0, 0xFFFF)?;
        }
    }
    Ok(())
}

fn ems_region_addr(st: &ExtMemState, desc: u32, length: u32) -> Result<u32, u8> {
    let kind = unsafe { flat_read_u8(desc) };
    let handle = unsafe { flat_read_u16(desc + 1) };
    let offset = u32::from(unsafe { flat_read_u16(desc + 3) });
    let page = u32::from(unsafe { flat_read_u16(desc + 5) });
    match kind {
        0 => {
            let addr = (page << 4) + offset;
            if addr.saturating_add(length) > 0x0010_0000 {
                return Err(0xA2);
            }
            Ok(addr)
        }
        1 => {
            let h = st.ems_handles.get(handle as usize).filter(|h| h.active != 0).ok_or(0x83u8)?;
            if offset >= EMS_PAGE_BYTES {
                return Err(0x95);
            }
            if page >= u32::from(h.pages) {
                return Err(0x8A);
            }
            let start = page * EMS_PAGE_BYTES + offset;
            if start.saturating_add(length) > u32::from(h.pages) * EMS_PAGE_BYTES {
                return Err(0x93);
            }
            if h.base == 0 {
                return Err(0x8A);
            }
            Ok(h.base + start)
        }
        _ => Err(0x98),
    }
}

fn ems_region_spans(st: &ExtMemState, mut addr: u32, mut len: u32, out: &mut [(u32, u32); 8]) -> usize {
    let mut n = 0usize;
    let frame = (EMS_BASE_PAGE as u32) << 12;
    let frame_end = frame + 4 * EMS_PAGE_BYTES;
    while len != 0 && n < out.len() {
        let (canonical, run) = if addr < frame {
            (addr, len.min(frame - addr))
        } else if addr < frame_end {
            let window = ((addr - frame) / EMS_PAGE_BYTES) as usize;
            let offset = (addr - frame) % EMS_PAGE_BYTES;
            let w = st.ems_frame[window];
            let canonical = if w.active != 0 {
                ems_backing_addr(&st.ems_handles[w.handle as usize], w.logical)
                    .map_or(addr, |b| b + offset)
            } else {
                addr
            };
            (canonical, len.min(EMS_PAGE_BYTES - offset))
        } else {
            (addr, len)
        };
        out[n] = (canonical, run);
        n += 1;
        addr += run;
        len -= run;
    }
    n
}

fn ems_move_region(st: &mut ExtMemState, al: u8, ds: u16, esi: u32) -> Result<(), u8> {
    if al > 1 {
        return Err(0x8F);
    }
    let desc = ((ds as u32) << 4).wrapping_add(esi & 0xFFFF);
    let length = unsafe { flat_read_u32(desc) };
    if length > 0x0010_0000 {
        return Err(0x96);
    }
    let src = ems_region_addr(st, desc + 4, length)?;
    let dst = ems_region_addr(st, desc + 11, length)?;
    let mut s_spans = [(0u32, 0u32); 8];
    let mut d_spans = [(0u32, 0u32); 8];
    let sn = ems_region_spans(st, src, length, &mut s_spans);
    let dn = ems_region_spans(st, dst, length, &mut d_spans);
    let overlap = s_spans[..sn]
        .iter()
        .any(|&(s, sl)| d_spans[..dn].iter().any(|&(d, dl)| s < d + dl && d < s + sl));
    let src_kind = unsafe { flat_read_u8(desc + 4) };
    let dst_kind = unsafe { flat_read_u8(desc + 11) };
    let overlap_status = if src_kind != dst_kind {
        0x94
    } else if al == 1 {
        0x97
    } else {
        0x92
    };
    if overlap && al == 1 {
        return Err(overlap_status);
    }
    if al == 0 && !overlap {
        if length > 0 {
            unsafe { core::ptr::copy(src as *const u8, dst as *mut u8, length as usize) };
        }
        return Ok(());
    }
    if al == 1 {
        // Non-overlapping exchange: swap in-place without a temporary buffer.
        for i in 0..length as usize {
            unsafe {
                let a = *((src as *const u8).add(i));
                let b = *((dst as *const u8).add(i));
                *((src as *mut u8).add(i)) = b;
                *((dst as *mut u8).add(i)) = a;
            }
        }
        return Ok(());
    }
    // Overlapping move (al == 0): use a temporary anonymous mmap buffer (<= 1 MiB)
    // so aliased page-frame windows are snapshotted cleanly.
    if length > 0 {
        let tmp_size = (length + PAGE - 1) & !(PAGE - 1);
        let tmp = st.allocate(EXTMEM_EMS_OWNER, tmp_size, PAGE, EXTMEM_GENERAL_BASE, EXTMEM_GENERAL_LIMIT)
            .map_err(|_| 0x88u8)?;
        // Use explicit guest-memory accesses: distinct linear addresses can
        // alias the same physical bytes, so ordinary memmove is insufficient.
        for i in 0..length {
            unsafe { flat_write_u8(tmp + i, flat_read_u8(src + i)) };
        }
        for i in 0..length {
            unsafe { flat_write_u8(dst + i, flat_read_u8(tmp + i)) };
        }
        let _ = st.free(EXTMEM_EMS_OWNER, tmp);
    }
    if overlap { Err(overlap_status) } else { Ok(()) }
}

pub(crate) fn handle_ems(
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
    esi: &mut u32,
    edi: &mut u32,
    ds: u16,
    es: u16,
) {
    // Hide EMS from DPMI clients (same policy as kernel ems.rs).
    if dos_data().dpmi_active != 0 {
        *eax = (*eax & !0xFF00) | 0x8000;
        return;
    }
    let ah = ((*eax >> 8) & 0xFF) as u8;
    let st = state();
    match ah {
        0x40 => *eax &= !0xFF00,
        0x41 => {
            *ebx = (*ebx & !0xFFFF) | u32::from(EMS_FRAME_SEG);
            *eax &= !0xFF00;
        }
        0x42 => {
            let free = ems_alloc_pages(st).min(
                st.available_pages().saturating_div(4).min(u16::MAX as usize) as u16,
            );
            *ebx = (*ebx & !0xFFFF) | u32::from(free);
            *edx = (*edx & !0xFFFF) | u32::from(EMS_TOTAL_PAGES);
            *eax &= !0xFF00;
        }
        0x43 => {
            let pages_needed = (*ebx & 0xFFFF) as u16;
            let slot = (1..MAX_EMS_HANDLES).find(|&i| st.ems_handles[i].active == 0);
            match slot {
                None => *eax = (*eax & !0xFF00) | 0x8500,
                Some(i) => {
                    if pages_needed > ems_alloc_pages(st) {
                        *eax = (*eax & !0xFF00) | 0x8800;
                    } else {
                        let res = if pages_needed == 0 {
                            Ok(0u32)
                        } else {
                            ems_alloc_pool(st, pages_needed)
                        };
                        match res {
                            Ok(base) => {
                                st.ems_handles[i] = EmsHandle {
                                    base,
                                    pages: pages_needed,
                                    active: 1,
                                    has_saved: 0,
                                    saved_map: [EmsWindow { handle: 0, active: 0, logical: 0 }; 4],
                                };
                                *edx = (*edx & !0xFFFF) | i as u32;
                                *eax &= !0xFF00;
                            }
                            Err(_) => *eax = (*eax & !0xFF00) | 0x8800,
                        }
                    }
                }
            }
        }
        0x44 => {
            let rc = ems_map(st, (*eax & 0xFF) as usize, (*edx & 0xFFFF) as u16, (*ebx & 0xFFFF) as u16);
            *eax = (*eax & !0xFF00) | (u32::from(rc.err().unwrap_or(0)) << 8);
        }
        0x45 => {
            let handle = (*edx & 0xFFFF) as usize;
            if handle != 0 && handle < MAX_EMS_HANDLES && st.ems_handles[handle].active != 0 {
                for w in 0..4 {
                    if st.ems_frame[w].active != 0 && st.ems_frame[w].handle == handle as u8 {
                        map_ems_window(w, None);
                        st.ems_frame[w] = EmsWindow { handle: 0, active: 0, logical: 0 };
                    }
                }
                st.ems_handles[handle].active = 0;
                st.ems_handles[handle].base = 0;
                st.ems_handles[handle].pages = 0;
                st.ems_handles[handle].has_saved = 0;
                *eax &= !0xFF00;
            } else {
                *eax = (*eax & !0xFF00) | 0x8300;
            }
        }
        0x46 => {
            *eax = (*eax & !0xFFFF) | 0x0040;
        }
        0x47 | 0x48 => {
            let handle = (*edx & 0xFFFF) as usize;
            let rc = if handle >= MAX_EMS_HANDLES || st.ems_handles[handle].active == 0 {
                Err(0x83u8)
            } else if ah == 0x47 {
                if st.ems_handles[handle].has_saved != 0 {
                    Err(0x8D)
                } else {
                    st.ems_handles[handle].saved_map = st.ems_frame;
                    st.ems_handles[handle].has_saved = 1;
                    Ok(())
                }
            } else if st.ems_handles[handle].has_saved == 0 {
                Err(0x8E)
            } else {
                let map = st.ems_handles[handle].saved_map;
                let r = ems_restore(st, map);
                if r.is_ok() {
                    st.ems_handles[handle].has_saved = 0;
                }
                r
            };
            *eax = (*eax & !0xFF00) | (u32::from(rc.err().unwrap_or(0)) << 8);
        }
        0x4B => {
            let count = st.ems_handles.iter().filter(|h| h.active != 0).count() as u32;
            *ebx = (*ebx & !0xFFFF) | count;
            *eax &= !0xFF00;
        }
        0x4C => {
            let handle = (*edx & 0xFFFF) as usize;
            if handle != 0 && handle < MAX_EMS_HANDLES && st.ems_handles[handle].active != 0 {
                *ebx = (*ebx & !0xFFFF) | u32::from(st.ems_handles[handle].pages);
                *eax &= !0xFF00;
            } else {
                *eax = (*eax & !0xFF00) | 0x8300;
            }
        }
        0x4D => {
            let mut addr = ((es as u32) << 4).wrapping_add(*edi & 0xFFFF);
            let mut count = 0u32;
            for i in 1..MAX_EMS_HANDLES {
                if st.ems_handles[i].active != 0 {
                    unsafe {
                        flat_write_u16(addr, i as u16);
                        flat_write_u16(addr + 2, st.ems_handles[i].pages);
                    }
                    addr += 4;
                    count += 1;
                }
            }
            *ebx = (*ebx & !0xFFFF) | count;
            *eax &= !0xFF00;
        }
        0x50 => {
            let sub = (*eax & 0xFF) as u8;
            let count = (*ecx & 0xFFFF) as usize;
            let handle = (*edx & 0xFFFF) as u16;
            let addr = ((ds as u32) << 4).wrapping_add(*esi & 0xFFFF);
            let rc = (|| -> Result<(), u8> {
                if sub > 1 {
                    return Err(0x8F);
                }
                for i in 0..count {
                    let logical = unsafe { flat_read_u16(addr + (i as u32) * 4) };
                    let physical = unsafe { flat_read_u16(addr + (i as u32) * 4 + 2) };
                    let window = if sub == 0 {
                        usize::from(physical)
                    } else {
                        let off = physical.checked_sub(EMS_FRAME_SEG).ok_or(0x8Bu8)?;
                        if off % 0x400 != 0 {
                            return Err(0x8B);
                        }
                        usize::from(off / 0x400)
                    };
                    ems_map(st, window, handle, logical)?;
                }
                Ok(())
            })();
            *eax = (*eax & !0xFF00) | (u32::from(rc.err().unwrap_or(0)) << 8);
        }
        0x51 => {
            let handle = (*edx & 0xFFFF) as usize;
            let new_count = (*ebx & 0xFFFF) as u16;
            if handle == 0 || handle >= MAX_EMS_HANDLES || st.ems_handles[handle].active == 0 {
                *eax = (*eax & !0xFF00) | 0x8300;
                return;
            }
            let old = st.ems_handles[handle];
            if new_count > old.pages.saturating_add(ems_alloc_pages(st)) {
                *eax = (*eax & !0xFF00) | 0x8800;
                return;
            }
            let mut mapped = [None; 4];
            for (window, slot) in mapped.iter_mut().enumerate() {
                if st.ems_frame[window].active != 0 && st.ems_frame[window].handle == handle as u8 {
                    let logical = st.ems_frame[window].logical;
                    map_ems_window(window, None);
                    st.ems_frame[window] = EmsWindow { handle: 0, active: 0, logical: 0 };
                    *slot = Some(logical);
                }
            }
            let changed = match (old.base, new_count) {
                (0, 0) => Ok(0u32),
                (0, _) => ems_alloc_pool(st, new_count).map_err(|()| ExtErr::NoPhysical),
                (_, 0) => Ok(0u32),
                (base, _) if new_count <= old.pages => Ok(base),
                (base, _) => {
                    // Temporarily mark this handle's current pages as busy while
                    // allocating a fresh run in the pool (or we can check in-place).
                    ems_alloc_pool(st, new_count)
                        .map(|new_base| {
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    base as *const u8,
                                    new_base as *mut u8,
                                    usize::from(old.pages) * EMS_PAGE_BYTES as usize,
                                );
                            }
                            new_base
                        })
                        .map_err(|()| ExtErr::NoPhysical)
                }
            };
            match changed {
                Ok(base) => {
                    st.ems_handles[handle].base = base;
                    st.ems_handles[handle].pages = new_count;
                    let updated = st.ems_handles[handle];
                    for (window, logical) in mapped.into_iter().enumerate() {
                        if let Some(l) = logical && let Some(addr) = ems_backing_addr(&updated, l) {
                            map_ems_window(window, Some(addr));
                            st.ems_frame[window] = EmsWindow { handle: handle as u8, active: 1, logical: l };
                        }
                    }
                    *eax &= !0xFF00;
                    *ebx = (*ebx & !0xFFFF) | u32::from(new_count);
                }
                Err(_) => {
                    for (window, logical) in mapped.into_iter().enumerate() {
                        if let Some(l) = logical {
                            map_ems_window(window, ems_backing_addr(&old, l));
                            st.ems_frame[window] = EmsWindow { handle: handle as u8, active: 1, logical: l };
                        }
                    }
                    *eax = (*eax & !0xFF00) | 0x8800;
                }
            }
        }
        0x57 => {
            let rc = ems_move_region(st, (*eax & 0xFF) as u8, ds, *esi);
            *eax = (*eax & !0xFF00) | (u32::from(rc.err().unwrap_or(0)) << 8);
        }
        0x58 => {
            if (*eax & 0xFF) == 0 {
                let base = ((es as u32) << 4).wrapping_add(*edi & 0xFFFF);
                for i in 0..4u32 {
                    let seg = EMS_FRAME_SEG + (i as u16) * 0x0400;
                    unsafe {
                        flat_write_u16(base + i * 4, seg);
                        flat_write_u16(base + i * 4 + 2, i as u16);
                    }
                }
            }
            *ecx = (*ecx & !0xFFFF) | 4;
            *eax &= !0xFF00;
        }
        _ => {
            *eax = (*eax & !0xFF00) | 0x8400;
        }
    }
}
