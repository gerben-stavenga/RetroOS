//! A loader-reserved, physically contiguous pool placed last in kernel BSS.
//! Minimal BSP setup reserves the shared kernel tables. Callers can reserve
//! other early storage before opening the tail to permanent low-memory storage.
//! AP TLS (including CR3 targets) and DMA consume this pool. AP stacks use
//! resident kernel heap mappings instead.
use arch_abi::page_supply::{FrameLayout, MemoryRegion};
use core::alloc::Layout;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

// Reservation capacity is independent of the pre-paging allocation ceiling.
// The tail can serve ISA DMA after flat segments/paging are established.
pub(crate) const BOOT_MARGIN: usize = 128 * 1024;
pub(crate) fn boot_limit() -> usize {
    (crate::glue::paging::KERNEL_BASE + crate::glue::paging::BOOT_IDENTITY_END
        - crate::glue::paging::kernel_phys()
        - BOOT_MARGIN)
        .min(pool_end())
}
// 0: unclaimed, 1: early reservations, 2: permanent allocations (including DMA).
static PHASE: AtomicU8 = AtomicU8::new(0);
static NEXT: AtomicUsize = AtomicUsize::new(0);
static POOL_START: AtomicUsize = AtomicUsize::new(0);
static POOL_END: AtomicUsize = AtomicUsize::new(0);

/// Configure the `[start, end)` virtual bounds of `.boot_pool` before boot allocations.
pub(crate) fn set_pool(start: usize, end: usize) {
    POOL_START.store(start, Ordering::Release);
    POOL_END.store(end, Ordering::Release);
}

pub(crate) fn pool_start() -> usize {
    POOL_START.load(Ordering::Acquire)
}
pub fn pool_end() -> usize {
    POOL_END.load(Ordering::Acquire)
}

/// End of the entire loader-reserved image, including unused pool capacity.
pub fn end() -> usize {
    unsafe extern "C" {
        static _end: u8;
    }
    (&raw const _end) as usize
}

#[derive(Debug, PartialEq, Eq)]
pub struct OutOfBootMemory;

fn allocation(
    next: usize,
    limit: usize,
    layout: Layout,
) -> Result<(usize, usize), OutOfBootMemory> {
    let at = next
        .checked_add(layout.align() - 1)
        .ok_or(OutOfBootMemory)?
        & !(layout.align() - 1);
    let end = at.checked_add(layout.size()).ok_or(OutOfBootMemory)?;
    if end > limit {
        return Err(OutOfBootMemory);
    }
    Ok((at, end))
}

/// Reserve the shared boot page tables before paging exists.
///
/// # Safety
/// BSP only, before claiming BootMemory or starting any AP. Returned addresses
/// are linked addresses, usable with the boot offset segments as well as paging.
pub(crate) unsafe fn allocate_bootstrap(layout: Layout) -> Result<*mut u8, OutOfBootMemory> {
    assert_eq!(PHASE.load(Ordering::Relaxed), 0);
    let next = NEXT.load(Ordering::Relaxed).max(pool_start());
    let (at, end) = allocation(next, boot_limit(), layout)?;
    NEXT.store(end, Ordering::Relaxed);
    Ok(at as *mut u8)
}

/// Complete conventional RAM pages below the firmware data at the top of low memory.
pub fn conventional_pages(conventional_end: usize, ebda: usize) -> usize {
    let ceiling = [conventional_end, ebda].into_iter()
        .filter(|&address| address >= arch_abi::PAGE_SIZE)
        .fold(0xa0000, usize::min);
    ceiling / arch_abi::PAGE_SIZE
}

/// The IVT/BDA and the upper PC memory area, including any page overlapping EBDA.
pub fn legacy_low_reservations(conventional_pages: usize) -> [(u64, u64); 2] {
    [(0, 1), (conventional_pages as u64, (0x100000 / arch_abi::PAGE_SIZE) as u64)]
}

pub struct BootMemory {
    next: usize,
}
impl BootMemory {
    /// Claim early reservations after minimal BSP arch initialization.
    /// The ELF loader has already reserved the entire pool as part of BSS.
    ///
    /// # Safety
    /// Call once on the BSP, before allocating permanent DMA buffers.
    pub unsafe fn new() -> Self {
        assert!(
            PHASE
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok(),
            "boot pool already claimed"
        );
        Self {
            next: NEXT.load(Ordering::Relaxed).max(pool_start()),
        }
    }
    pub fn allocate(&mut self, layout: Layout) -> Result<*mut u8, OutOfBootMemory> {
        let (at, next) = allocation(self.next, boot_limit(), layout)?;
        self.next = next;
        Ok(at as *mut u8)
    }
    /// Freeze the usable physical RAM layout in loader-reserved storage.
    pub fn frame_layout(
        &mut self,
        entries: impl Iterator<Item = MemoryRegion> + Clone,
        limit: u64,
        reservations: impl Iterator<Item = (u64, u64)>,
    ) -> Result<&'static FrameLayout, OutOfBootMemory> {
        let mut layout = FrameLayout::from_memory_map(entries, limit);
        for (first, end) in reservations {
            layout.exclude(first, end);
        }
        let address = self.allocate(Layout::new::<FrameLayout>())?.cast::<FrameLayout>();
        // The boot pool gives this object permanent, exclusive storage.
        // Later reservations advance past it.
        unsafe {
            address.write(layout);
            Ok(&*address)
        }
    }

    /// Preview a sequence including alignment, without consuming any storage.
    pub fn can_allocate(&self, layouts: &[Layout]) -> bool {
        let mut next = self.next;
        for &layout in layouts {
            let Ok((_, end)) = allocation(next, boot_limit(), layout) else {
                return false;
            };
            next = end;
        }
        true
    }
    /// Close early reservations. Remaining pool space can now
    /// supply DMA buffers and other permanent, contiguous low-memory storage.
    pub fn finish(self) {
        NEXT.store(self.next, Ordering::Relaxed);
        PHASE.store(2, Ordering::Release);
    }
}

/// Permanent allocation after early reservations have been closed. This never
/// uses the ordinary heap or the frame allocator. Exhaustion leaves the cursor
/// unchanged. The caller initializes the returned bytes before publishing them.
pub fn allocate_permanent(layout: Layout) -> Result<*mut u8, OutOfBootMemory> {
    if PHASE.load(Ordering::Acquire) != 2 {
        return Err(OutOfBootMemory);
    }
    let mut old = NEXT.load(Ordering::Relaxed);
    loop {
        let (at, next) = allocation(old, pool_end(), layout)?;
        match NEXT.compare_exchange_weak(old, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Ok(at as *mut u8),
            Err(now) => old = now,
        }
    }
}
