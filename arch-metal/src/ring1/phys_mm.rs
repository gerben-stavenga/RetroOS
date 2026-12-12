//! Physical RAM allocator backed directly by `FrameOwnership` refcounts.
//!
//! There is no separate bitmap: a frame is free iff its `FrameOwnership`
//! refcount is `0`. Every live `Page` holds a refcount (`>= 1`), and dropping
//! it decrements the refcount back toward `0` (automatically freeing the frame
//! when the last owner drops it).
extern crate alloc;
use alloc::alloc::{alloc_zeroed, dealloc};
use arch_abi::PAGE_SIZE;
use arch_abi::page_supply::{FrameLayout, FrameOwnership, OwnedPage, PageInput, SUPPLY_CAPACITY};
use core::alloc::Layout;
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicUsize, Ordering};

#[path = "phys_mm/isa_dma.rs"]
mod isa_dma;
pub use isa_dma::{LowDmaMemory, install_low_dma_memory, dma_channel_buf};
pub fn contains_dma_channel_pages(first: u64, end: u64) -> bool {
    isa_dma::contains_channel_pages(first, end)
}

/// Move-only handle to one physical frame (`refcount >= 1` in `FrameOwnership`).
/// Dropping a `Page` decrements its refcount and frees the frame when it hits `0`.
#[must_use = "transfer or drop the owned page"]
#[repr(transparent)]
#[derive(Debug)]
pub struct Page(NonZeroU64);

impl Page {
    pub const fn number(&self) -> u64 { self.0.get() }

    /// Returns `true` if this `Page` is the sole remaining reference (`refcount == 1`).
    pub fn is_unique(&self) -> bool {
        with_pool(|pool| unsafe { pool.ownership.references(self.0.get()) == 1 })
    }

    /// Borrow as an `OwnedPage` for `Install::owned` (which retains its own refcount).
    pub fn as_owned(&self) -> &OwnedPage {
        // Safety: both `Page` and `OwnedPage` are `#[repr(transparent)]` over `NonZeroU64`.
        unsafe { &*(self as *const Page as *const OwnedPage) }
    }

    /// Transfer this live reference (`refcount == 1`) into a raw `OwnedPage`
    /// for `PageInput` / Ring-0 handoff without decrementing the refcount.
    pub fn into_owned(self) -> OwnedPage {
        let num = self.0.get();
        core::mem::forget(self);
        unsafe { OwnedPage::from_number(num) }
    }

    /// Reconstruct a `Page` from an `OwnedPage` returned by Ring 0 (`PageInput::take`),
    /// which still carries `refcount == 1`.
    pub fn from_owned(page: OwnedPage) -> Self {
        Self(NonZeroU64::new(page.into_number()).expect("owned page zero"))
    }

    /// Transfer the reference through a frame-number interface without dropping.
    pub fn into_number(self) -> u64 {
        let num = self.0.get();
        core::mem::forget(self);
        num
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        release_page_number(self.0.get());
    }
}

struct FramePool {
    layout: &'static FrameLayout,
    ownership: FrameOwnership,
    cursor: usize,
    total_pages: usize,
    free_pages: usize,
}

impl FramePool {
    fn new(
        layout: &'static FrameLayout,
        ownership: FrameOwnership,
        occupied: &[core::ops::Range<u64>],
    ) -> Self {
        let total = layout.frame_count();
        assert!(total != 0, "firmware supplied no usable RAM");
        for range in occupied {
            for frame in range.start..range.end {
                unsafe { ownership.pin_occupied(frame); }
            }
        }
        let free = unsafe { ownership.count_free() };
        Self {
            layout,
            ownership,
            cursor: 0,
            total_pages: total,
            free_pages: free,
        }
    }

    fn allocate(&mut self) -> Option<u64> {
        if self.free_pages == 0 || self.total_pages == 0 {
            return None;
        }
        let total = self.total_pages;
        let start = self.cursor % total;
        for step in 0..total {
            let idx = (start + step) % total;
            if unsafe { self.ownership.try_claim(idx) } {
                self.free_pages -= 1;
                self.cursor = (idx + 1) % total;
                return Some(self.layout.frame(idx));
            }
        }
        None
    }

    fn release(&mut self, page: u64) {
        if unsafe { self.ownership.release_shared(page) } {
            self.free_pages += 1;
            if let Some(idx) = self.layout.index(page) {
                self.cursor = idx;
            }
        }
    }

    fn allocate_contiguous(&mut self, count: usize, max_end_frame: u64) -> Option<u64> {
        if count == 0 || count > self.free_pages || count > self.total_pages {
            return None;
        }
        let mut run_start_idx = 0usize;
        let mut run_start_frame = 0u64;
        let mut run_len = 0usize;
        for idx in 0..self.total_pages {
            let frame = self.layout.frame(idx);
            if frame >= max_end_frame {
                break;
            }
            let is_free = unsafe { self.ownership.references(frame) == 0 };
            if !is_free {
                run_len = 0;
                continue;
            }
            if run_len == 0 || frame != run_start_frame + run_len as u64 {
                run_start_idx = idx;
                run_start_frame = frame;
                run_len = 1;
            } else {
                run_len += 1;
            }
            if run_len == count {
                // Claim all `count` frames atomically (`0 -> 1`).
                let mut claimed = 0usize;
                while claimed < count {
                    if !unsafe { self.ownership.try_claim(run_start_idx + claimed) } {
                        for i in 0..claimed {
                            let f = self.layout.frame(run_start_idx + i);
                            let _ = unsafe { self.ownership.release_shared(f) };
                        }
                        run_len = 0;
                        break;
                    }
                    claimed += 1;
                }
                if claimed == count {
                    self.free_pages -= count;
                    return Some(run_start_frame);
                }
            }
        }
        None
    }

    fn free_contiguous(&mut self, start_page: u64, count: usize) {
        for i in 0..count {
            self.release(start_page + i as u64);
        }
    }
}

static POOL: spin::Mutex<Option<FramePool>> = spin::Mutex::new(None);

fn with_pool<R>(operation: impl FnOnce(&mut FramePool) -> R) -> R {
    let mut pool = POOL.lock();
    operation(pool.as_mut().expect("physical allocator not initialized"))
}

fn release_page_number(page: u64) {
    with_pool(|pool| pool.release(page));
}

/// Install the finalized RAM layout and `FrameOwnership` refcount table,
/// permanently pinning any boot-occupied frames.
pub fn bootstrap(
    layout: &'static FrameLayout,
    ownership: FrameOwnership,
    occupied: &[core::ops::Range<u64>],
) {
    let pool = FramePool::new(layout, ownership, occupied);
    let mut slot = POOL.lock();
    assert!(slot.is_none(), "physical allocator already initialized");
    *slot = Some(pool);
}

// The kernel may donate an exclusively owned cached frame on exhaustion.
// No pool borrow survives the callback; it may release cache metadata.
static RECLAIM: spin::Mutex<Option<fn() -> Option<Page>>> = spin::Mutex::new(None);
pub fn set_reclaim(callback: fn() -> Option<Page>) { *RECLAIM.lock() = Some(callback); }

/// Heap growth cannot reclaim objects through the heap it is extending.
pub fn alloc_resident_page() -> Option<Page> {
    with_pool(|pool| pool.allocate())
        .map(|num| Page(NonZeroU64::new(num).expect("owned page zero")))
}

pub fn alloc_phys_page() -> Option<Page> {
    if let Some(page) = alloc_resident_page() { return Some(page); }
    let reclaim = (*RECLAIM.lock())?;
    reclaim()
}

/// Explicitly drop a `Page` (equivalent to `drop(page)`).
pub fn free_phys_page(page: Page) {
    drop(page);
}

/// Allocate physically contiguous DMA memory from the general pool.
///
/// Release with `free_phys_contig`. Pages are not zeroed.
pub fn alloc_phys_contig(num_pages: usize) -> Option<u64> {
    alloc_contig(num_pages)
}

/// Return a contiguous allocation to RAM.
///
/// # Safety
/// Every frame in the range must belong exclusively to the caller.
pub unsafe fn free_phys_contig(start_page: u64, num_pages: usize) {
    with_pool(|pool| pool.free_contiguous(start_page, num_pages));
}

/// PCI allocations remain below 4 GiB for devices with 32-bit DMA addresses.
/// This constraint does not apply to the general physical page allocator.
pub fn alloc_contig(num_pages: usize) -> Option<u64> {
    with_pool(|pool| pool.allocate_contiguous(num_pages, (1u64 << 32) / PAGE_SIZE as u64))
}

pub fn free_page_count() -> usize { with_pool(|pool| pool.free_pages) }
pub fn total_page_count() -> usize { with_pool(|pool| pool.total_pages) }

#[cfg(test)]
#[path = "phys_mm/tests.rs"]
mod tests;

/// Allocate a bounded batch. A short batch means the RAM pool is exhausted.
pub fn page_batch(count: usize) -> PageInput {
    assert!(count <= SUPPLY_CAPACITY);
    let mut pages = PageInput::new();
    for _ in 0..count {
        let Some(page) = alloc_phys_page() else { break; };
        pages.push(page.into_owned());
    }
    pages
}

/// Permanent host mapping of the RAM supplied at platform setup. Zero means
/// physical RAM has no direct view and shared buffers use the kernel heap.
static DIRECT_BASE: AtomicUsize = AtomicUsize::new(0);
static DIRECT_BYTES: AtomicUsize = AtomicUsize::new(0);

/// # Safety
/// The page-aligned mapping must remain writable for the lifetime of the kernel.
/// Call once, before any architecture or kernel memory allocation.
pub unsafe fn install_direct_ram(base: *mut u8, bytes: usize) {
    assert!(!base.is_null() && (base as usize).is_multiple_of(PAGE_SIZE));
    assert!(bytes.is_multiple_of(PAGE_SIZE));
    DIRECT_BASE.store(base as usize, Ordering::Release);
    DIRECT_BYTES.store(bytes, Ordering::Release);
}

/// Allocate and zero frames from directly mapped RAM.
fn alloc_direct_pages(count: usize) -> u64 {
    assert!(DIRECT_BASE.load(Ordering::Acquire) != 0 && count != 0, "direct RAM not initialized");
    let page = if count == 1 { alloc_phys_page().map(Page::into_number) } else { alloc_contig(count) }
        .expect("physical RAM exhausted");
    unsafe { core::ptr::write_bytes(direct_pointer(page), 0, count.checked_mul(PAGE_SIZE).unwrap()); }
    page
}

pub fn direct_pointer(page: u64) -> *mut u8 {
    let offset = usize::try_from(page).unwrap().checked_mul(PAGE_SIZE).unwrap();
    assert!(offset < DIRECT_BYTES.load(Ordering::Acquire));
    (DIRECT_BASE.load(Ordering::Acquire) + offset) as *mut u8
}

/// Translate a pointer within the caller's permanent hosted RAM view.
pub fn direct_frame(base: core::ptr::NonNull<u8>) -> u64 {
    let start = DIRECT_BASE.load(Ordering::Acquire);
    assert_ne!(start, 0, "direct RAM not initialized");
    let offset = (base.as_ptr() as usize).checked_sub(start).expect("pointer outside direct RAM");
    assert!(offset.is_multiple_of(PAGE_SIZE));
    assert!(offset.checked_add(PAGE_SIZE).is_some_and(|end| end <= DIRECT_BYTES.load(Ordering::Acquire)));
    (offset / PAGE_SIZE) as u64
}

pub fn alloc_shared_pages(count: usize) -> core::ptr::NonNull<u8> {
    assert!(count != 0);
    if DIRECT_BASE.load(Ordering::Acquire) != 0 {
        return core::ptr::NonNull::new(direct_pointer(alloc_direct_pages(count))).unwrap();
    }
    let layout = Layout::from_size_align(count.checked_mul(PAGE_SIZE).unwrap(), PAGE_SIZE).unwrap();
    core::ptr::NonNull::new(unsafe { alloc_zeroed(layout) })
        .unwrap_or_else(|| alloc::alloc::handle_alloc_error(layout))
}

/// # Safety
/// All aliases must be removed, and base/count must match a live allocation.
pub unsafe fn free_shared_pages(base: core::ptr::NonNull<u8>, count: usize) {
    let direct = DIRECT_BASE.load(Ordering::Acquire);
    if direct != 0 {
        let offset = (base.as_ptr() as usize).checked_sub(direct).unwrap();
        assert!(offset.is_multiple_of(PAGE_SIZE));
        assert!(offset.checked_add(count.checked_mul(PAGE_SIZE).unwrap()).unwrap() <= DIRECT_BYTES.load(Ordering::Acquire));
        unsafe { free_phys_contig((offset / PAGE_SIZE) as u64, count); }
    } else {
        unsafe { dealloc(base.as_ptr(), Layout::from_size_align(count.checked_mul(PAGE_SIZE).unwrap(), PAGE_SIZE).unwrap()); }
    }
}
