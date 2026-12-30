//! Minimal static `.bss`-backed bump allocator for Ring-3 `DOS.DLL` (used by
//! `sound::*` audio cards: GUS 1 MiB DRAM, OPL3, Sound Blaster, MIDI synth,
//! and `voodoo::Card`).
//!
//! Because the kernel maps `DOS.DLL`'s `.bss` pages as COW of a single shared
//! zero page, untouched pages consume zero physical RAM until written, and the
//! PE linker guarantees this buffer cannot collide with any fixed VA mapping.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;

const HEAP_SIZE: usize = 6 * 1024 * 1024;

#[repr(align(4096))]
struct HeapStorage([u8; HEAP_SIZE]);

static mut HEAP_STORAGE: HeapStorage = HeapStorage([0; HEAP_SIZE]);

struct BumpHeap {
    cursor: usize,
}

struct DosAlloc(UnsafeCell<BumpHeap>);

// DOS.DLL runs single-threaded within its address space.
unsafe impl Sync for DosAlloc {}

#[global_allocator]
static ALLOCATOR: DosAlloc = DosAlloc(UnsafeCell::new(BumpHeap { cursor: 0 }));

unsafe impl GlobalAlloc for DosAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let h = unsafe { &mut *self.0.get() };
        let align = layout.align().max(8);
        let size = layout.size().max(1);
        let start = (h.cursor + align - 1) & !(align - 1);
        let Some(end) = start.checked_add(size) else {
            return null_mut();
        };
        if end > HEAP_SIZE {
            return null_mut();
        }
        h.cursor = end;
        unsafe { (*core::ptr::addr_of_mut!(HEAP_STORAGE)).0.as_mut_ptr().add(start) }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}
