//! Resident frame reference counts and explicitly donated per-CPU pages.
//! No allocator or reclaim operation crosses this boundary.
use core::sync::atomic::Ordering;
pub use crate::backend::page_supply_core::{FAULT_PAGES, SUPPLY_CAPACITY};
use crate::backend::page_supply::AtomicRefCount;
use crate::backend::page_supply_core::{BatchCore, FrameRegion, RefCount};

/// Owner-core reserve status on return from execution. Retired pages remain
/// owned by arch until transferred through `Memory::supply_pages`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupplyStatus {
    pub needed: usize,
    pub returned: usize,
}

fn region_index(regions: &[FrameRegion], page: u64) -> Option<usize> {
    crate::page_supply_core::region_index(regions, page)
}

/// Platform-supplied physical byte range. Reservations override usable RAM.
#[derive(Clone, Copy)]
pub struct MemoryRegion { pub base: u64, pub length: u64, pub usable: bool }

const MAX_REGIONS: usize = 256;

/// Boot-time layout of the managed RAM frames and their packed metadata indexes.
pub struct FrameLayout {
    regions: [FrameRegion; MAX_REGIONS],
    count: usize,
    pages: usize,
}

impl FrameLayout {
    pub const fn empty() -> Self {
        Self {
            regions: [FrameRegion { first: 0, end: 0, offset: 0 }; MAX_REGIONS],
            count: 0,
            pages: 0,
        }
    }

    pub fn from_memory_map(entries: impl Iterator<Item = MemoryRegion> + Clone, limit: u64) -> Self {
        let mut layout = Self::empty();
        let size = crate::PAGE_SIZE as u64;
        for entry in entries.clone().filter(|entry| entry.usable) {
            let first = entry.base.div_ceil(size).min(limit);
            let end = (entry.base.saturating_add(entry.length) / size).min(limit);
            layout.include(first, end);
        }
        for entry in entries.filter(|entry| !entry.usable) {
            let first = (entry.base / size).min(limit);
            let end = entry.base.saturating_add(entry.length).div_ceil(size).min(limit);
            layout.exclude(first, end);
        }
        layout
    }

    pub fn regions(&self) -> &[FrameRegion] {
        &self.regions[..self.count]
    }

    pub fn frame_count(&self) -> usize {
        self.pages
    }

    fn insert(&mut self, at: usize, region: FrameRegion) {
        assert!(self.count < MAX_REGIONS, "too many physical RAM regions");
        self.regions.copy_within(at..self.count, at + 1);
        self.regions[at] = region;
        self.count += 1;
    }

    fn remove(&mut self, at: usize) {
        self.regions.copy_within(at + 1..self.count, at);
        self.count -= 1;
    }

    fn include(&mut self, first: u64, end: u64) {
        if first >= end { return; }
        let at = self.regions[..self.count].partition_point(|r| r.first < first);
        self.insert(at, FrameRegion { first, end, offset: 0 });
        let mut i = 0;
        while i + 1 < self.count {
            if self.regions[i].end >= self.regions[i + 1].first {
                self.regions[i].end = self.regions[i].end.max(self.regions[i + 1].end);
                self.remove(i + 1);
            } else { i += 1; }
        }
        self.offsets();
    }

    /// Exclude a reserved physical frame range before publishing the layout.
    pub fn exclude(&mut self, first: u64, end: u64) {
        if first >= end { return; }
        let mut i = 0;
        while i < self.count {
            let region = self.regions[i];
            if first >= region.end || end <= region.first { i += 1; continue; }
            if first <= region.first && end >= region.end { self.remove(i); continue; }
            if first > region.first && end < region.end {
                self.regions[i].end = first;
                self.insert(i + 1, FrameRegion { first: end, ..region });
                i += 2;
            } else {
                self.regions[i].first = region.first.max(end);
                if first > region.first {
                    self.regions[i].first = region.first;
                    self.regions[i].end = first;
                }
                i += 1;
            }
        }
        self.offsets();
    }

    fn offsets(&mut self) {
        let mut offset = 0usize;
        for region in &mut self.regions[..self.count] {
            region.offset = offset;
            let length = usize::try_from(region.end - region.first)
                .expect("RAM metadata exceeds kernel address space");
            offset = offset.checked_add(length).expect("RAM metadata size overflow");
        }
        self.pages = offset;
    }

    pub fn index(&self, page: u64) -> Option<usize> {
        region_index(self.regions(), page)
    }

    pub fn frame(&self, index: usize) -> u64 {
        crate::page_supply_core::region_frame(self.regions(), self.pages, index)
            .expect("frame index out of bounds")
    }
}

/// Resident reference-count arena. Allocator bitmaps are separate.
/// Setup supplies the arena and region index; both remain resident while installed.
/// Stored count is the exact live reference count:
/// - `0`: unowned (free in allocator or sitting unused in supply/reserve)
/// - `1`: exclusively owned by one live mapping or cache holder
/// - `2 ..= RefCount::MAX - 1`: shared across that many live references
/// - `PERMANENT_SHARED` (`RefCount::MAX`): saturated/pinned (like `zero_page`)
#[derive(Clone, Copy)]
pub struct FrameOwnership {
    pub regions: *const FrameRegion,
    pub regions_len: usize,
    pub counts: *mut u8,
    pub active: usize,
    pub zero_page: u64,
}
// Copies only carry addresses. Access requires the caller to uphold the
// resident-storage contract, and shared counters are accessed atomically.
unsafe impl Send for FrameOwnership {}
unsafe impl Sync for FrameOwnership {}

impl FrameOwnership {
    /// Pair the frozen RAM layout with the caller's resident counters.
    ///
    /// # Safety
    /// Counters must be zero-initialized storage of `storage_layout` size and
    /// alignment and remain resident while copies of this descriptor are in use.
    pub unsafe fn from_layout(layout: &'static FrameLayout, counts: *mut u8, zero_page: u64) -> Self {
        let regions = layout.regions();
        Self {
            regions: regions.as_ptr(),
            regions_len: regions.len(),
            counts,
            active: layout.frame_count(),
            zero_page,
        }
    }

    /// Layout of the zero-initialized counter storage supplied at setup.
    pub fn storage_layout(frames: usize) -> core::alloc::Layout {
        let raw_bytes = frames
            .checked_mul(core::mem::size_of::<AtomicRefCount>())
            .expect("frame counter storage size overflow");
        let bytes = raw_bytes
            .checked_next_multiple_of(crate::PAGE_SIZE)
            .expect("frame counter storage size overflow");
        core::alloc::Layout::from_size_align(bytes, crate::PAGE_SIZE).unwrap()
    }

    pub const EMPTY: Self = Self { regions: core::ptr::null(), regions_len: 0,
        counts: core::ptr::null_mut(), active: 0,
        zero_page: u64::MAX };
    unsafe fn index(&self, page: u64) -> Option<usize> {
        if self.regions_len == 0 { return None; }
        let regions = unsafe { core::slice::from_raw_parts(self.regions, self.regions_len) };
        let index = region_index(regions, page)?;
        (index < self.active).then_some(index)
    }
    unsafe fn count(&self, index: usize) -> Option<&AtomicRefCount> {
        if self.counts.is_null() { return None; }
        Some(unsafe { &*self.counts.cast::<AtomicRefCount>().add(index) })
    }
    /// # Safety
    /// This descriptor and all referenced storage must be resident and valid.
    pub unsafe fn references(&self, page: u64) -> RefCount {
        let is_zero = page == self.zero_page;
        let idx = if is_zero { None } else { unsafe { self.index(page) } };
        let stored = match idx {
            Some(index) => unsafe { self.count(index) }.map_or(0, |c| c.load(Ordering::Acquire)),
            None => 0,
        };
        crate::page_supply_core::refcount_read(idx.is_some(), is_zero, stored)
    }
    /// Claim an unowned frame (`0 -> 1`) as exclusively owned.
    /// # Safety
    /// Metadata is resident; the caller holds exclusive transfer of an unowned frame.
    pub unsafe fn acquire(&self, page: u64) {
        if page == self.zero_page { return; }
        let Some(index) = (unsafe { self.index(page) }) else { return; };
        let Some(count) = (unsafe { self.count(index) }) else { return; };
        let prev = count.swap(1, Ordering::AcqRel);
        assert!(
            crate::page_supply_core::refcount_acquire(prev).is_some(),
            "double donation: acquired physical page already had refcount {}",
            prev,
        );
    }
    /// Add one shared reference (`n -> n + 1`, saturating at `PERMANENT_SHARED`).
    /// # Safety
    /// Metadata is resident; the caller owns a live reference (`>= 1`) to this page.
    pub unsafe fn retain(&self, page: u64) -> bool {
        if page == self.zero_page { return true; }
        let Some(index) = (unsafe { self.index(page) }) else { return false; };
        let Some(count) = (unsafe { self.count(index) }) else { return false; };
        let _ = count.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
            debug_assert!(old != 0, "retained unowned physical page");
            crate::page_supply_core::refcount_retain(old)
        });
        true
    }
    /// Drop one reference (`n -> n - 1`). Returns `true` iff the count reached `0`
    /// and the caller now holds the unowned frame to recycle or return to the pool.
    /// Permanently shared frames (`PERMANENT_SHARED`) behave like `zero_page`
    /// and are never decremented or freed.
    /// # Safety
    /// Metadata is resident; the caller owns the reference being released.
    pub unsafe fn release_shared(&self, page: u64) -> bool {
        if page == self.zero_page { return false; }
        let Some(index) = (unsafe { self.index(page) }) else { return false; };
        let Some(count) = (unsafe { self.count(index) }) else { return true; };
        let mut freed = false;
        let _ = count.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
            debug_assert!(old != 0, "double-free of physical page");
            let (next, was_freed) = crate::page_supply_core::refcount_release(old);
            freed = was_freed;
            next
        });
        freed
    }

    /// Permanently mark a frame as occupied (e.g. boot/kernel image) so it is
    /// never allocated, decremented, or freed.
    /// # Safety
    /// Metadata is resident; called during bootstrap before concurrent allocation.
    pub unsafe fn pin_occupied(&self, page: u64) {
        if page == self.zero_page { return; }
        let Some(index) = (unsafe { self.index(page) }) else { return; };
        let Some(count) = (unsafe { self.count(index) }) else { return; };
        count.store(crate::backend::PERMANENT_SHARED, Ordering::Release);
    }

    /// Try to claim a free frame slot by packed index (`0 -> 1`).
    /// # Safety
    /// Metadata is resident and `index < self.active`.
    pub unsafe fn try_claim(&self, index: usize) -> bool {
        if index >= self.active { return false; }
        let Some(count) = (unsafe { self.count(index) }) else { return false; };
        count.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Count how many tracked frames are currently free (`refcount == 0`).
    /// # Safety
    /// Metadata is resident.
    pub unsafe fn count_free(&self) -> usize {
        if self.counts.is_null() { return 0; }
        let mut free = 0usize;
        for index in 0..self.active {
            if let Some(count) = unsafe { self.count(index) }
                && count.load(Ordering::Acquire) == 0
            {
                free += 1;
            }
        }
        free
    }

    /// Release one shared reference, or keep `1` when this was the last owner.
    /// Returns `true` iff the frame was uniquely owned (`1`) and remains at `1`
    /// for recycling into a per-CPU reserve or return batch without becoming
    /// allocatable in `FrameOwnership`.
    /// # Safety
    /// Metadata is resident; the caller owns the reference being released.
    pub unsafe fn release_unless_unique(&self, page: u64) -> bool {
        if page == self.zero_page { return false; }
        let Some(index) = (unsafe { self.index(page) }) else { return false; };
        let Some(count) = (unsafe { self.count(index) }) else { return true; };
        let mut unique = false;
        let _ = count.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
            debug_assert!(old != 0, "double-free of physical page");
            if old == crate::backend::PERMANENT_SHARED || old == 0 {
                unique = false;
                None
            } else if old == 1 {
                unique = true;
                None
            } else {
                unique = false;
                Some(old - 1)
            }
        });
        unique
    }

}

/// One transferable reference to a physical page. The frame number is
/// public information; creating another owner requires proving ownership.
#[must_use = "transfer or release the owned page"]
#[repr(transparent)]
#[derive(Debug)]
pub struct OwnedPage(core::num::NonZeroU64);

impl OwnedPage {
    /// # Safety
    /// The caller transfers ownership of one live page reference. No other
    /// token may represent that same reference.
    pub unsafe fn from_number(number: u64) -> Self {
        Self(core::num::NonZeroU64::new(number).expect("owned page zero"))
    }

    pub const fn number(&self) -> u64 { self.0.get() }

    /// Transfer the reference through a frame-number interface.
    pub const fn into_number(self) -> u64 { self.number() }
}

/// Explicitly owned backing pages for one kernel-to-arch mapping operation.
pub struct PageInput(pub BatchCore);
impl PageInput {
    pub fn push(&mut self, page: OwnedPage) {
        self.0.push(page.into_number());
    }
    pub const fn new() -> Self { Self(BatchCore::new()) }
    pub fn take(&mut self) -> Option<OwnedPage> {
        // push() or the wire handoff transferred this reference into the batch.
        self.0.pop().map(|num| unsafe { OwnedPage::from_number(num) })
    }
    pub const fn len(&self) -> usize { self.0.len() }
    pub const fn is_empty(&self) -> bool { self.0.is_empty() }
    pub fn numbers(&self) -> &[u64] { &self.0.pages[..self.0.count] }

    pub fn into_raw_parts(self) -> ([u64; SUPPLY_CAPACITY], usize) {
        (self.0.pages, self.0.count)
    }

    /// # Safety
    /// The first `count` entries must each transfer one owned reference.
    pub unsafe fn from_raw_parts(pages: [u64; SUPPLY_CAPACITY], count: usize) -> Self {
        assert!(count <= SUPPLY_CAPACITY);
        Self(BatchCore { pages, count })
    }
}
impl Default for PageInput { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::backend::PERMANENT_SHARED;
    #[test]
    fn frame_ownership_uses_the_frozen_layout_across_gaps() {
        let size = crate::PAGE_SIZE as u64;
        let high = 1 << 20;
        let map = [
            MemoryRegion { base: 256 * size, length: 6 * size, usable: true },
            MemoryRegion { base: 258 * size, length: size, usable: false },
            MemoryRegion { base: high * size, length: 2 * size, usable: true },
        ];
        let mut layout = FrameLayout::from_memory_map(map.into_iter(), u64::MAX);
        layout.exclude(260, 261);
        let layout = std::boxed::Box::leak(std::boxed::Box::new(layout));
        let expected = [256, 257, 259, 261, high, high + 1];
        assert_eq!(layout.frame_count(), expected.len());
        for (index, frame) in expected.into_iter().enumerate() {
            assert_eq!(layout.frame(index), frame);
            assert_eq!(layout.index(frame), Some(index));
        }
        assert_eq!(layout.index(258), None);
        assert_eq!(layout.index(260), None);

        #[repr(align(4096))]
        struct Counters([RefCount; crate::PAGE_SIZE]);
        let mut counters = Counters([0; crate::PAGE_SIZE]);
        let ownership = unsafe { FrameOwnership::from_layout(layout, counters.0.as_mut_ptr().cast::<u8>(), 0) };
        assert_eq!(ownership.regions, layout.regions().as_ptr());
        assert!(!unsafe { ownership.retain(260) });
        unsafe { ownership.acquire(high + 1) };
        assert_eq!(unsafe { ownership.references(high + 1) }, 1);
        assert!(unsafe { ownership.retain(high + 1) });
        assert_eq!(&counters.0[..expected.len()], &[0, 0, 0, 0, 0, 2]);
    }

    #[test]
    fn concurrent_sharing_preserves_the_exclusive_owner() {
        let counts: [AtomicRefCount; 64] = core::array::from_fn(|_| AtomicRefCount::new(0));
        let region = [FrameRegion { first: 256, end: 320, offset: 0 }];
        let init = FrameOwnership { regions: region.as_ptr(), regions_len: 1,
            counts: counts.as_ptr().cast_mut().cast::<u8>(), active: 64,
            zero_page: 0 };
        unsafe { init.acquire(256) };
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let refs = FrameOwnership { regions: region.as_ptr(), regions_len: 1,
                        counts: counts.as_ptr().cast_mut().cast::<u8>(), active: 64,
                        zero_page: 0 };
                    for _ in 0..1000 {
                        assert!(unsafe { refs.retain(256) });
                        assert!(!unsafe { refs.release_shared(256) });
                    }
                    assert_eq!(unsafe { refs.references(0) }, PERMANENT_SHARED);
                    assert_eq!(unsafe { refs.references(255) }, PERMANENT_SHARED);
                });
            }
        });
        assert_eq!(counts[0].load(Ordering::Acquire), 1, "one exclusive owner remains");
        assert!(unsafe { init.release_shared(256) }, "final release frees the frame");
        assert_eq!(counts[0].load(Ordering::Acquire), 0, "frame is now unowned");
    }

    #[test]
    fn refcount_reclaims_after_more_than_255_references() {
        let counts = [AtomicRefCount::new(0)];
        let region = [FrameRegion { first: 100, end: 101, offset: 0 }];
        let refs = FrameOwnership {
            regions: region.as_ptr(), regions_len: 1,
            counts: counts.as_ptr().cast_mut().cast::<u8>(),
            active: 1, zero_page: 0,
        };
        unsafe { refs.acquire(100) };
        for _ in 0..1024 {
            assert!(unsafe { refs.retain(100) });
        }
        assert_eq!(unsafe { refs.references(100) }, 1025);
        for _ in 0..1024 {
            assert!(!unsafe { refs.release_shared(100) });
        }
        assert!(unsafe { refs.release_shared(100) });
        assert_eq!(unsafe { refs.references(100) }, 0);
        assert_eq!(FrameOwnership::storage_layout(1024).size(), crate::PAGE_SIZE);
        assert_eq!(FrameOwnership::storage_layout(1025).size(), 2 * crate::PAGE_SIZE);
    }

    #[test]
    fn refcount_saturates_to_permanent_shared() {
        let counts: [AtomicRefCount; 4] = core::array::from_fn(|_| AtomicRefCount::new(0));
        let region = [FrameRegion { first: 100, end: 104, offset: 0 }];
        let refs = FrameOwnership {
            regions: region.as_ptr(),
            regions_len: 1,
            counts: counts.as_ptr().cast_mut().cast::<u8>(),
            active: 4,
            zero_page: 0,
        };
        // Start just below the permanent-shared sentinel (`MAX - 1`).
        counts[0].store(PERMANENT_SHARED - 1, Ordering::Release);
        assert_eq!(unsafe { refs.references(100) }, PERMANENT_SHARED - 1);
        // One more retain transitions to `PERMANENT_SHARED` (`RefCount::MAX`).
        assert!(unsafe { refs.retain(100) });
        assert_eq!(unsafe { refs.references(100) }, PERMANENT_SHARED);
        // Further retains and releases are no-ops and never free the frame.
        assert!(unsafe { refs.retain(100) });
        assert_eq!(unsafe { refs.references(100) }, PERMANENT_SHARED);
        assert!(!unsafe { refs.release_shared(100) });
        assert_eq!(unsafe { refs.references(100) }, PERMANENT_SHARED);
    }
}
