use super::*;
use alloc::boxed::Box;
use arch_abi::page_supply::MemoryRegion;
extern crate std;
use std::sync::Mutex;

static TEST_LOCK: Mutex<()> = Mutex::new(());

// The tests hold TEST_LOCK and release their test frames before changing the pool.
fn reset_test_pool() {
    *POOL.lock() = None;
    *RECLAIM.lock() = None;
}

fn layout(entries: impl Iterator<Item = MemoryRegion> + Clone, limit: u64) -> &'static FrameLayout {
    let mut layout = FrameLayout::from_memory_map(entries, limit);
    layout.exclude(0, 0x100000 / PAGE_SIZE as u64);
    Box::leak(Box::new(layout))
}

fn test_bootstrap(layout: &'static FrameLayout, occupied: &[core::ops::Range<u64>]) {
    let storage = FrameOwnership::storage_layout(layout.frame_count());
    let counts = unsafe { alloc_zeroed(storage) };
    assert!(!counts.is_null());
    let counts = unsafe {
        core::slice::from_raw_parts(counts.cast::<arch_abi::backend::AtomicRefCount>(), layout.frame_count())
    };
    let ownership = FrameOwnership::from_slices(layout.regions(), counts, u64::MAX);
    bootstrap(layout, ownership, occupied);
}

#[test]
fn firmware_holes_high_ram_and_exhaustion() {
    let _guard = TEST_LOCK.lock().unwrap();
    reset_test_pool();
    let map = [
        MemoryRegion { base: 0, length: 0x100000, usable: true },
        // Integrated graphics/firmware has reserved the first 256 MiB.
        MemoryRegion { base: 0x100000, length: 0xff00000, usable: false },
        MemoryRegion { base: 0x10000000, length: 3 * 4096, usable: true },
        MemoryRegion { base: 0x1_0000_0000, length: 4096, usable: true },
    ];
    let occupied = [256..258];
    test_bootstrap(layout(map.into_iter(), 1 << 24), &occupied);
    assert_eq!(free_page_count(), 4);
    let first = alloc_phys_page().unwrap();
    let second = alloc_phys_page().unwrap();
    let third = alloc_phys_page().unwrap();
    let high = alloc_phys_page().unwrap();
    assert_eq!([first.number(), second.number(), third.number(), high.number()],
        [0x10000, 0x10001, 0x10002, 0x100000]);
    assert!(alloc_phys_page().is_none());
    // Dropping `second` releases its refcount back to 0 automatically.
    drop(second);
    let reused = alloc_phys_page().unwrap();
    assert_eq!(reused.number(), 0x10001);
    drop(reused);
    assert_eq!(alloc_phys_contig(1), Some(0x10001));
    unsafe { free_phys_contig(0x10001, 1); }
    assert_eq!(free_page_count(), 1);
    assert_eq!(alloc_phys_contig(usize::MAX), None);
    drop(first);
    drop(third);
    drop(high);
    assert_eq!(free_page_count(), 4);
}

#[test]
fn reclaimed_page_can_be_donated_once() {
    let _guard = TEST_LOCK.lock().unwrap();
    reset_test_pool();
    let small = [MemoryRegion { base: 0, length: 259 * 4096, usable: true }];
    test_bootstrap(layout(small.into_iter(), 1 << 24), &[256..258]);
    let page = alloc_phys_page().unwrap();
    assert_eq!(page.number(), 258);
    assert!(alloc_phys_page().is_none());
    assert_eq!(free_page_count(), 0);

    static DONATION: Mutex<Option<Page>> = Mutex::new(None);
    fn donate() -> Option<Page> { DONATION.lock().unwrap().take() }
    *DONATION.lock().unwrap() = Some(page);
    set_reclaim(donate);
    let page = alloc_phys_page().unwrap();
    assert_eq!(page.number(), 258);
    assert!(alloc_phys_page().is_none());
    drop(page);
    assert_eq!(free_page_count(), 1);

    let mut pages = page_batch(64);
    assert_eq!(pages.numbers(), &[258]);
    let page = Page::from_owned(pages.take().unwrap());
    assert_eq!(page.number(), 258);
    assert!(pages.is_empty());
    assert!(page_batch(1).is_empty());
    drop(page);
    assert_eq!(free_page_count(), 1);
}

#[test]
fn occupied_reservations_remain_pinned() {
    let _guard = TEST_LOCK.lock().unwrap();
    reset_test_pool();
    let first = 0x100u64;
    let reserved = first + 64;
    let bytes = (reserved + 2) * PAGE_SIZE as u64;
    let layout = layout(core::iter::once(MemoryRegion { base: 0, length: bytes, usable: true }), reserved + 2);
    let occupied = [reserved..reserved + 1];

    test_bootstrap(layout, &occupied);
    assert_eq!(free_page_count(), 65);
    assert_eq!(alloc_contig(64), Some(first));
    let frame = alloc_phys_page().unwrap();
    assert_eq!(frame.number(), reserved + 1);
    assert!(alloc_phys_page().is_none());
    drop(frame);
    unsafe { free_phys_contig(first, 64); }
    assert_eq!(free_page_count(), 65);
}

#[test]
fn direct_ram_reuses_contiguous_pages() {
    let _guard = TEST_LOCK.lock().unwrap();
    reset_test_pool();
    let bytes = 0x100000 + 16 * PAGE_SIZE;
    let storage = Layout::from_size_align(bytes, PAGE_SIZE).unwrap();
    let ram = unsafe { alloc_zeroed(storage) };
    let end = (bytes / PAGE_SIZE) as u64;
    let layout = layout(core::iter::once(MemoryRegion {
        base: 0, length: bytes as u64, usable: true,
    }), end);
    unsafe { install_direct_ram(ram, bytes); }
    test_bootstrap(layout, &[]);
    assert_eq!(total_page_count(), 16);
    let memory = alloc_shared_pages(16);
    let first = ((memory.as_ptr() as usize - ram as usize) / PAGE_SIZE) as u64;
    assert_eq!(free_page_count(), 0);
    unsafe { core::ptr::write_bytes(memory.as_ptr(), 0xa5, 16 * PAGE_SIZE); }
    unsafe { free_shared_pages(memory, 16); }
    assert_eq!(free_page_count(), 16);
    let reused = alloc_direct_pages(16);
    assert_eq!(reused, first);
    assert!(unsafe { core::slice::from_raw_parts(direct_pointer(reused), 16 * PAGE_SIZE) }.iter().all(|&b| b == 0));
    unsafe { free_phys_contig(reused, 16); }
    assert_eq!(free_page_count(), 16);
    DIRECT_BASE.store(0, Ordering::Release);
    DIRECT_BYTES.store(0, Ordering::Release);
    unsafe { dealloc(ram, storage); }
}
