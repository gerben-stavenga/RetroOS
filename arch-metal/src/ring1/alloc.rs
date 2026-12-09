//! Global allocator for bare-metal Ring-1 kernels.
//!
//! Wraps `lib::heap::Heap` and grows the mapped kernel heap window on demand
//! using page-allocation hooks supplied by the kernel during Ring-1 bring-up.
//! On hosted (`arch-interp`) builds, `std` supplies the global allocator instead.

use arch_abi::page_supply::OwnedPage;
use core::alloc::{GlobalAlloc, Layout};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct KernelHeap {
    heap: lib::heap::Heap,
    growing: AtomicBool,
    end: AtomicUsize,
    limit: AtomicUsize,
}

static ALLOC_PAGE: core::cell::SyncUnsafeCell<Option<fn() -> Option<OwnedPage>>> =
    core::cell::SyncUnsafeCell::new(None);
static FREE_PAGE: core::cell::SyncUnsafeCell<Option<fn(OwnedPage)>> =
    core::cell::SyncUnsafeCell::new(None);

#[global_allocator]
static ALLOCATOR: KernelHeap = KernelHeap {
    heap: lib::heap::Heap::new(),
    growing: AtomicBool::new(false),
    end: AtomicUsize::new(0),
    limit: AtomicUsize::new(0),
};

/// Configure the on-demand heap window and physical-page callbacks.
pub fn init(
    start: usize,
    limit: usize,
    alloc_page: fn() -> Option<OwnedPage>,
    free_page: fn(OwnedPage),
) {
    unsafe {
        *ALLOC_PAGE.get() = Some(alloc_page);
        *FREE_PAGE.get() = Some(free_page);
    }
    ALLOCATOR.end.store(start, Ordering::Relaxed);
    ALLOCATOR.limit.store(limit, Ordering::Relaxed);
    ALLOCATOR.heap.enable_small_cache();
}

/// Donate an already-mapped `[start, end)` virtual region directly to the heap.
///
/// # Safety
/// `[start, end)` must be mapped, writable, exclusively owned, and valid for
/// the lifetime of the kernel.
pub unsafe fn add_region(start: usize, end: usize) {
    unsafe { ALLOCATOR.heap.add_region(start, end); }
}

unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        use Ordering::{Acquire, Relaxed, Release};
        let result = unsafe { self.heap.alloc(layout) };
        if !result.is_null() {
            return result;
        }
        while self
            .growing
            .compare_exchange(false, true, Acquire, Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // Another CPU may have grown the heap while we waited.
        let mut result = unsafe { self.heap.alloc(layout) };
        if result.is_null() {
            let start = self.end.load(Relaxed);
            let ceiling = self.limit.load(Relaxed);
            let wanted = layout.size().saturating_add(layout.align()).max(16 * 1024);
            let limit = start.saturating_add(wanted).saturating_add(4095) & !4095;
            let limit = limit.min(ceiling);
            let alloc_page = unsafe { *ALLOC_PAGE.get() };
            let free_page = unsafe { *FREE_PAGE.get() };
            let mut end = start;
            let mut table = None;
            if let Some(alloc_page) = alloc_page {
                while start != 0 && end < limit {
                    if table.is_none() {
                        table = alloc_page();
                    }
                    let Some(spare) = table.as_ref() else { break; };
                    let Some(frame) = alloc_page() else { break; };
                    if crate::map_heap_page(end, frame.into_number(), spare.number()) {
                        table = None;
                    }
                    end += 4096;
                }
            }
            if let (Some(table), Some(free_page)) = (table, free_page) {
                free_page(table);
            }
            if end != start {
                unsafe { self.heap.add_region(start, end); }
                self.end.store(end, Relaxed);
                result = unsafe { self.heap.alloc(layout) };
            }
        }
        self.growing.store(false, Release);
        result
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { self.heap.dealloc(pointer, layout); }
    }
}
