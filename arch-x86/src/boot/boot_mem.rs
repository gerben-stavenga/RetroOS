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

#[cfg(test)]
mod tests {
    use super::*;
    fn init_test_pool() {
        #[repr(align(4096))]
        struct TestPool([u8; 2 * 1024 * 1024]);
        static TEST_POOL: core::cell::SyncUnsafeCell<TestPool> =
            core::cell::SyncUnsafeCell::new(TestPool([0; 2 * 1024 * 1024]));
        let start = TEST_POOL.get() as usize;
        set_pool(start, start + 2 * 1024 * 1024);
    }
    #[test]
    fn ap_allocations_precede_permanent_allocations() {
        init_test_pool();
        let dma = Layout::from_size_align(131072, 131072).unwrap();
        assert_eq!(allocate_permanent(dma), Err(OutOfBootMemory));
        let tables = unsafe { allocate_bootstrap(Layout::from_size_align(16384, 4096).unwrap()) }
            .unwrap() as usize;
        assert_eq!(tables, pool_start());
        let mut boot = unsafe { BootMemory::new() };
        let ap = boot
            .allocate(Layout::from_size_align(65536, 4096).unwrap())
            .unwrap() as usize;
        assert!(ap >= tables + 16384);
        assert_eq!(allocate_permanent(dma), Err(OutOfBootMemory));
        let size = arch_abi::PAGE_SIZE as u64;
        let layout = boot.frame_layout(
            core::iter::once(MemoryRegion { base: 0, length: 260 * size, usable: true }),
            260,
            legacy_low_reservations(conventional_pages(0xa0000, 0x9fc00))
                .into_iter().chain([(257, 259)]),
        ).unwrap();
        assert!((layout as *const FrameLayout as usize) >= ap + 65536);
        assert_eq!(layout.frame_count(), 160);
        boot.finish();
        let channel = allocate_permanent(dma).unwrap() as usize;
        assert!(channel >= ap + 65536);
        assert_eq!(channel % 131072, 0);
        assert_eq!(layout.index(0), None);
        assert_eq!(layout.index(1), Some(0));
        assert_eq!(layout.index(0x9e), Some(157));
        assert_eq!(layout.index(0x9f), None);
        assert_eq!(layout.index(256), Some(158));
        assert_eq!(layout.index(257), None);
        assert_eq!(layout.index(259), Some(159));
        let next = NEXT.load(Ordering::Relaxed);
        assert_eq!(
            allocate_permanent(Layout::from_size_align(pool_end() - pool_start(), 1).unwrap()),
            Err(OutOfBootMemory)
        );
        assert_eq!(NEXT.load(Ordering::Relaxed), next);
    }
    #[test]
    fn preview_accounts_for_alignment_without_consuming() {
        init_test_pool();
        let memory = BootMemory {
            next: (boot_limit() & !131071) - 131072,
        };
        let dma = Layout::from_size_align(131072, 131072).unwrap();
        assert!(memory.can_allocate(&[dma]));
        assert!(!memory.can_allocate(&[Layout::new::<u8>(), dma]));
        assert_eq!(memory.next, (boot_limit() & !131071) - 131072);
    }
    #[test]
    fn alignment_and_exact_exhaustion() {
        let (_, next) = allocation(0x300000, 0x320000, Layout::new::<u8>()).unwrap();
        assert_eq!(
            allocation(
                next,
                0x320000,
                Layout::from_size_align(65536, 65536).unwrap()
            ),
            Ok((0x310000, 0x320000))
        );
        assert_eq!(
            allocation(0x320000, 0x320000, Layout::new::<u8>()),
            Err(OutOfBootMemory)
        );
    }
    #[test]
    fn dma_alignment_and_overflow() {
        assert_eq!(
            allocation(
                0x310001,
                0x340000,
                Layout::from_size_align(131072, 131072).unwrap()
            ),
            Ok((0x320000, 0x340000))
        );
        assert_eq!(
            allocation(
                usize::MAX - 1,
                usize::MAX,
                Layout::from_size_align(4, 4).unwrap()
            ),
            Err(OutOfBootMemory)
        );
    }
}
