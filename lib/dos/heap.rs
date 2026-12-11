//! Minimal `SYS_MMAP`-backed heap allocator for Ring-3 `DOS.DLL` (used by
//! `sound::*` audio cards: GUS 1 MiB DRAM, OPL3, Sound Blaster, MIDI synth).
//!
//! Lazily maps 64 KiB chunks out of `0xBDA0_0000..0xBE00_0000` (6 MiB) so DOS
//! programs that never touch audio pay zero pages.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;

use crate::{SYS_MMAP, os_syscall5};

const HEAP_BASE: usize = 0xBDA0_0000;
const HEAP_LIMIT: usize = 0xBE00_0000;
const CHUNK_SIZE: usize = 64 * 1024;

struct BumpHeap {
    cursor: usize,
    mapped_end: usize,
}

struct DosAlloc(UnsafeCell<BumpHeap>);

// DOS.DLL runs single-threaded within its address space.
unsafe impl Sync for DosAlloc {}

#[global_allocator]
static ALLOC: DosAlloc = DosAlloc(UnsafeCell::new(BumpHeap {
    cursor: HEAP_BASE,
    mapped_end: HEAP_BASE,
}));

unsafe impl GlobalAlloc for DosAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let heap = unsafe { &mut *self.0.get() };
        let align = layout.align().max(8);
        let size = layout.size().max(1);
        let start = (heap.cursor + align - 1) & !(align - 1);
        let Some(end) = start.checked_add(size) else { return null_mut(); };
        if end > HEAP_LIMIT {
            return null_mut();
        }
        if end > heap.mapped_end {
            let grow = ((end - heap.mapped_end) + CHUNK_SIZE - 1) & !(CHUNK_SIZE - 1);
            let grow = grow.min(HEAP_LIMIT - heap.mapped_end);
            let rc = os_syscall5(SYS_MMAP, heap.mapped_end as u32, grow as u32, 3, u32::MAX, 0);
            if (rc as u32) != heap.mapped_end as u32 {
                return null_mut();
            }
            heap.mapped_end += grow;
        }
        heap.cursor = end;
        start as *mut u8
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Long-lived device allocations live for the lifetime of the DOS process.
    }
}
