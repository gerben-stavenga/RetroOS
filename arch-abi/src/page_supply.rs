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
    regions: &'static [FrameRegion],
    counts: &'static [AtomicRefCount],
    pub zero_page: u64,
}

impl FrameOwnership {
    /// Construct from static region and counter slices.
    pub const fn from_slices(
        regions: &'static [FrameRegion],
        counts: &'static [AtomicRefCount],
        zero_page: u64,
    ) -> Self {
        Self { regions, counts, zero_page }
    }

    /// Construct from a static region slice and a raw resident counter array.
    ///
    /// # Safety
    /// If `active > 0`, `counts` must be non-null, aligned to `AtomicRefCount`,
    /// point to `active` zero-initialized `AtomicRefCount` slots, and remain
    /// resident for `'static`.
    pub unsafe fn from_raw(
        regions: &'static [FrameRegion],
        counts: *mut u8,
        active: usize,
        zero_page: u64,
    ) -> Self {
        let counts = if active == 0 || counts.is_null() {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(counts.cast::<AtomicRefCount>(), active) }
        };
        Self { regions, counts, zero_page }
    }

    /// Pair the frozen RAM layout with the caller's resident counters.
    ///
    /// # Safety
    /// Counters must be zero-initialized storage of `storage_layout` size and
    /// alignment and remain resident for `'static`.
    pub unsafe fn from_layout(layout: &'static FrameLayout, counts: *mut u8, zero_page: u64) -> Self {
        unsafe { Self::from_raw(layout.regions(), counts, layout.frame_count(), zero_page) }
    }

    pub const fn regions(&self) -> &'static [FrameRegion] { self.regions }
    pub const fn counts(&self) -> &'static [AtomicRefCount] { self.counts }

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

    pub const EMPTY: Self = Self { regions: &[], counts: &[], zero_page: u64::MAX };

    fn index(&self, page: u64) -> Option<usize> {
        if self.regions.is_empty() { return None; }
        let index = region_index(self.regions, page)?;
        (index < self.counts.len()).then_some(index)
    }

    fn count(&self, index: usize) -> Option<&AtomicRefCount> {
        self.counts.get(index)
    }

    pub fn references(&self, page: u64) -> RefCount {
        let is_zero = page == self.zero_page;
        let idx = if is_zero { None } else { self.index(page) };
        let stored = match idx {
            Some(index) => self.count(index).map_or(0, |c| c.load(Ordering::Acquire)),
            None => 0,
        };
        crate::page_supply_core::refcount_read(idx.is_some(), is_zero, stored)
    }

    /// Claim an unowned frame (`0 -> 1`) as exclusively owned.
    pub fn acquire(&self, page: u64) {
        if page == self.zero_page { return; }
        let Some(index) = self.index(page) else { return; };
        let Some(count) = self.count(index) else { return; };
        let prev = count.swap(1, Ordering::AcqRel);
        assert!(
            crate::page_supply_core::refcount_acquire(prev).is_some(),
            "double donation: acquired physical page already had refcount {}",
            prev,
        );
    }

    /// Add one shared reference (`n -> n + 1`, saturating at `PERMANENT_SHARED`).
    pub fn retain(&self, page: u64) -> bool {
        if page == self.zero_page { return true; }
        let Some(index) = self.index(page) else { return false; };
        let Some(count) = self.count(index) else { return false; };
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
    pub fn release_shared(&self, page: u64) -> bool {
        if page == self.zero_page { return false; }
        let Some(index) = self.index(page) else { return false; };
        let Some(count) = self.count(index) else { return true; };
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
    pub fn pin_occupied(&self, page: u64) {
        if page == self.zero_page { return; }
        let Some(index) = self.index(page) else { return; };
        let Some(count) = self.count(index) else { return; };
        count.store(crate::backend::PERMANENT_SHARED, Ordering::Release);
    }

    /// Try to claim a free frame slot by packed index (`0 -> 1`).
    pub fn try_claim(&self, index: usize) -> bool {
        let Some(count) = self.count(index) else { return false; };
        count.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Count how many tracked frames are currently free (`refcount == 0`).
    pub fn count_free(&self) -> usize {
        self.counts.iter().filter(|c| c.load(Ordering::Acquire) == 0).count()
    }

    /// Release one shared reference, or keep `1` when this was the last owner.
    /// Returns `true` iff the frame was uniquely owned (`1`) and remains at `1`
    /// for recycling into a per-CPU reserve or return batch without becoming
    /// allocatable in `FrameOwnership`.
    pub fn release_unless_unique(&self, page: u64) -> bool {
        if page == self.zero_page { return false; }
        let Some(index) = self.index(page) else { return false; };
        let Some(count) = self.count(index) else { return true; };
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

        let counters = std::boxed::Box::leak(
            std::vec::from_elem(0u32, crate::PAGE_SIZE).into_boxed_slice(),
        );
        let ownership = unsafe { FrameOwnership::from_layout(layout, counters.as_mut_ptr().cast::<u8>(), 0) };
        assert_eq!(ownership.regions().as_ptr(), layout.regions().as_ptr());
        assert!(!ownership.retain(260));
        ownership.acquire(high + 1);
        assert_eq!(ownership.references(high + 1), 1);
        assert!(ownership.retain(high + 1));
        let values: std::vec::Vec<RefCount> = ownership.counts()[..expected.len()]
            .iter()
            .map(|c| c.load(Ordering::Acquire))
            .collect();
        assert_eq!(values, &[0, 0, 0, 0, 0, 2]);
    }

    #[test]
    fn concurrent_sharing_preserves_the_exclusive_owner() {
        let counts: &'static [AtomicRefCount] = std::boxed::Box::leak(
            std::boxed::Box::new(core::array::from_fn::<_, 64, _>(|_| AtomicRefCount::new(0))),
        );
        static REGION: [FrameRegion; 1] = [FrameRegion { first: 256, end: 320, offset: 0 }];
        let init = FrameOwnership::from_slices(&REGION, counts, 0);
        init.acquire(256);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let refs = FrameOwnership::from_slices(&REGION, counts, 0);
                    for _ in 0..1000 {
                        assert!(refs.retain(256));
                        assert!(!refs.release_shared(256));
                    }
                    assert_eq!(refs.references(0), PERMANENT_SHARED);
                    assert_eq!(refs.references(255), PERMANENT_SHARED);
                });
            }
        });
        assert_eq!(counts[0].load(Ordering::Acquire), 1, "one exclusive owner remains");
        assert!(init.release_shared(256), "final release frees the frame");
        assert_eq!(counts[0].load(Ordering::Acquire), 0, "frame is now unowned");
    }

    #[test]
    fn refcount_reclaims_after_more_than_255_references() {
        let counts: &'static [AtomicRefCount] =
            std::boxed::Box::leak(std::boxed::Box::new([AtomicRefCount::new(0)]));
        static REGION: [FrameRegion; 1] = [FrameRegion { first: 100, end: 101, offset: 0 }];
        let refs = FrameOwnership::from_slices(&REGION, counts, 0);
        refs.acquire(100);
        for _ in 0..1024 {
            assert!(refs.retain(100));
        }
        assert_eq!(refs.references(100), 1025);
        for _ in 0..1024 {
            assert!(!refs.release_shared(100));
        }
        assert!(refs.release_shared(100));
        assert_eq!(refs.references(100), 0);
        assert_eq!(FrameOwnership::storage_layout(1024).size(), crate::PAGE_SIZE);
        assert_eq!(FrameOwnership::storage_layout(1025).size(), 2 * crate::PAGE_SIZE);
    }

    #[test]
    fn refcount_saturates_to_permanent_shared() {
        let counts: &'static [AtomicRefCount] = std::boxed::Box::leak(
            std::boxed::Box::new(core::array::from_fn::<_, 4, _>(|_| AtomicRefCount::new(0))),
        );
        static REGION: [FrameRegion; 1] = [FrameRegion { first: 100, end: 104, offset: 0 }];
        let refs = FrameOwnership::from_slices(&REGION, counts, 0);
        // Start just below the permanent-shared sentinel (`MAX - 1`).
        counts[0].store(PERMANENT_SHARED - 1, Ordering::Release);
        assert_eq!(refs.references(100), PERMANENT_SHARED - 1);
        // One more retain transitions to `PERMANENT_SHARED` (`RefCount::MAX`).
        assert!(refs.retain(100));
        assert_eq!(refs.references(100), PERMANENT_SHARED);
        // Further retains and releases are no-ops and never free the frame.
        assert!(refs.retain(100));
        assert_eq!(refs.references(100), PERMANENT_SHARED);
        assert!(!refs.release_shared(100));
        assert_eq!(refs.references(100), PERMANENT_SHARED);
    }
}
