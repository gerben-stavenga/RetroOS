//! Resident frame reference counts and explicitly donated per-CPU pages.
//! No allocator or reclaim operation crosses this boundary.
use core::sync::atomic::Ordering;

pub type RefCount = u32;
pub type AtomicRefCount = core::sync::atomic::AtomicU32;

/// Sentinel value marking a permanently shared frame (like `zero_page`):
/// never promoted in place, never decremented, and never freed.
pub const PERMANENT_SHARED: RefCount = RefCount::MAX;

pub const FAULT_PAGES: usize = 6; // worst-case: 4-page 64-bit #PF or 2-page PAE CoW write in monitor (3 + 3)
pub const SUPPLY_CAPACITY: usize = 64;

#[derive(Clone, Copy)]
pub struct FrameRegion {
    pub first: u64,
    pub end: u64,
    pub offset: usize,
}

/// Owner-core reserve status on return from execution. Retired pages remain
/// owned by arch until transferred through `Memory::supply_pages`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupplyStatus {
    pub needed: usize,
    pub returned: usize,
}

fn region_index(regions: &[FrameRegion], page: u64) -> Option<usize> {
    let mut lo: usize = 0;
    let mut hi: usize = regions.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if regions[mid].end <= page {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let region = *regions.get(lo)?;
    if page < region.first {
        return None;
    }
    let delta = usize::try_from(page - region.first).ok()?;
    region.offset.checked_add(delta)
}

fn region_frame(regions: &[FrameRegion], total_pages: usize, index: usize) -> Option<u64> {
    if index >= total_pages || regions.is_empty() {
        return None;
    }
    let mut lo: usize = 0;
    let mut hi: usize = regions.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if regions[mid].offset <= index {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let region = regions[lo.checked_sub(1)?];
    Some(region.first + (index - region.offset) as u64)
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
        for entry in entries.clone() {
            if !entry.usable { continue; }
            let first = entry.base.div_ceil(size).min(limit);
            let end = (entry.base.saturating_add(entry.length) / size).min(limit);
            layout.include(first, end);
        }
        for entry in entries {
            if entry.usable { continue; }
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
        region_frame(self.regions(), self.pages, index)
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
        if page == self.zero_page { return PERMANENT_SHARED; }
        let Some(index) = self.index(page) else { return PERMANENT_SHARED; };
        self.count(index).map_or(0, |c| c.load(Ordering::Acquire))
    }

    /// Claim an unowned frame (`0 -> 1`) as exclusively owned.
    pub fn acquire(&self, page: u64) {
        if page == self.zero_page { return; }
        let Some(index) = self.index(page) else { return; };
        let Some(count) = self.count(index) else { return; };
        let prev = count.swap(1, Ordering::AcqRel);
        assert!(prev == 0, "double donation: acquired physical page already had refcount {}", prev);
    }

    /// Add one shared reference (`n -> n + 1`, saturating at `PERMANENT_SHARED`).
    pub fn retain(&self, page: u64) -> bool {
        if page == self.zero_page { return true; }
        let Some(index) = self.index(page) else { return false; };
        let Some(count) = self.count(index) else { return false; };
        let mut old = count.load(Ordering::Acquire);
        loop {
            debug_assert!(old != 0, "retained unowned physical page");
            if old == PERMANENT_SHARED || old == 0 { return true; }
            match count.compare_exchange_weak(old, old + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(cur) => old = cur,
            }
        }
    }

    /// Drop one reference (`n -> n - 1`). Returns `true` iff the count reached `0`
    /// and the caller now holds the unowned frame to recycle or return to the pool.
    pub fn release_shared(&self, page: u64) -> bool {
        if page == self.zero_page { return false; }
        let Some(index) = self.index(page) else { return false; };
        let Some(count) = self.count(index) else { return true; };
        let mut old = count.load(Ordering::Acquire);
        loop {
            debug_assert!(old != 0, "double-free of physical page");
            if old == PERMANENT_SHARED || old == 0 { return false; }
            let next = old - 1;
            match count.compare_exchange_weak(old, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return next == 0,
                Err(cur) => old = cur,
            }
        }
    }

    /// Permanently mark a frame as occupied (e.g. boot/kernel image) so it is
    /// never allocated, decremented, or freed.
    pub fn pin_occupied(&self, page: u64) {
        let Some(index) = self.index(page) else { return; };
        let Some(count) = self.count(index) else { return; };
        count.store(PERMANENT_SHARED, Ordering::Release);
    }

    /// Try to claim a free frame slot by packed index (`0 -> 1`).
    pub fn try_claim(&self, index: usize) -> bool {
        let Some(count) = self.count(index) else { return false; };
        count.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Count how many tracked frames are currently free (`refcount == 0`).
    pub fn count_free(&self) -> usize {
        let mut free = 0;
        for i in 0..self.counts.len() {
            if self.counts[i].load(Ordering::Acquire) == 0 { free += 1; }
        }
        free
    }

    /// Release one shared reference, or keep `1` when this was the last owner.
    /// Returns `true` iff the frame was uniquely owned (`1`) and remains at `1`
    /// for recycling into a per-CPU reserve or return batch without becoming
    /// allocatable in `FrameOwnership`.
    pub fn release_unless_unique(&self, page: u64) -> bool {
        if page == self.zero_page { return false; }
        let Some(index) = self.index(page) else { return false; };
        let Some(count) = self.count(index) else { return true; };
        let mut old = count.load(Ordering::Acquire);
        loop {
            debug_assert!(old != 0, "double-free of physical page");
            if old == PERMANENT_SHARED || old == 0 { return false; }
            if old == 1 { return true; }
            match count.compare_exchange_weak(old, old - 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return false,
                Err(cur) => old = cur,
            }
        }
    }
}

/// One transferable reference to a physical page. The frame number is
/// public information; creating another owner requires proving ownership.
#[must_use = "transfer or release the owned page"]
#[repr(transparent)]
#[derive(Debug)]
pub struct OwnedPage(core::num::NonZeroU64);

impl OwnedPage {
    /// Mint the token for one owned page reference. Only arch-abi itself and
    /// the backends (through `backend::owned_page`) hold references to mint.
    pub(crate) fn new(number: u64) -> Self {
        Self(core::num::NonZeroU64::new(number).expect("owned page zero"))
    }

    pub(crate) const fn number(&self) -> u64 { self.0.get() }

    /// Transfer the reference through a frame-number interface.
    pub(crate) const fn into_number(self) -> u64 { self.number() }
}

/// Explicitly owned backing pages for one kernel-to-arch mapping operation.
pub struct PageInput {
    pages: [u64; SUPPLY_CAPACITY],
    count: usize,
}
impl PageInput {
    pub const fn new() -> Self { Self { pages: [0; SUPPLY_CAPACITY], count: 0 } }
    pub fn push(&mut self, page: OwnedPage) {
        assert!(self.count < SUPPLY_CAPACITY);
        self.pages[self.count] = page.into_number();
        self.count += 1;
    }
    pub fn take(&mut self) -> Option<OwnedPage> {
        if self.count == 0 { return None; }
        self.count -= 1;
        Some(OwnedPage::new(self.pages[self.count]))
    }
    pub const fn len(&self) -> usize { self.count }
    pub const fn is_empty(&self) -> bool { self.count == 0 }
    pub(crate) fn numbers(&self) -> &[u64] { &self.pages[..self.count] }
    pub(crate) fn from_raw_parts(pages: [u64; SUPPLY_CAPACITY], count: usize) -> Self {
        assert!(count <= SUPPLY_CAPACITY);
        Self { pages, count }
    }
    pub fn into_raw_parts(self) -> ([u64; SUPPLY_CAPACITY], usize) {
        (self.pages, self.count)
    }
}
impl Default for PageInput { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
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

        let counts = std::boxed::Box::leak(
            (0..layout.frame_count()).map(|_| AtomicRefCount::new(0)).collect::<std::vec::Vec<_>>().into_boxed_slice(),
        );
        let ownership = FrameOwnership::from_slices(layout.regions(), counts, 0);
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
