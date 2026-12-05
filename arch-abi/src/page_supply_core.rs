//! Pure, self-contained core logic for physical frame reference counting,
//! managed RAM region indexing, and per-CPU donated page supply.
//!
//! Plain Rust with no unsafe code, raw pointers, atomics, or platform hooks.

pub type RefCount = u32;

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

/// Pure refcount read: unmanaged frames and `zero_page` always report
/// `PERMANENT_SHARED`; managed frames report their stored counter.
pub fn refcount_read(managed: bool, is_zero: bool, stored: RefCount) -> RefCount {
    if is_zero || !managed {
        PERMANENT_SHARED
    } else {
        stored
    }
}

/// Pure refcount transition for acquiring an unowned frame (`0 -> 1`).
/// Returns `None` on double donation (`old != 0`).
pub fn refcount_acquire(old: RefCount) -> Option<RefCount> {
    if old == 0 {
        Some(1)
    } else {
        None
    }
}

/// Pure refcount transition for retaining a shared reference (`n -> n + 1`,
/// saturating at `PERMANENT_SHARED`).
/// Returns `None` when the counter should remain unchanged (`PERMANENT_SHARED`
/// or invalid `0`).
pub fn refcount_retain(old: RefCount) -> Option<RefCount> {
    if old == PERMANENT_SHARED || old == 0 {
        None
    } else {
        Some(old + 1)
    }
}

/// Pure refcount transition for releasing one reference (`n -> n - 1`).
/// Returns `(next_stored, freed)`:
/// - `PERMANENT_SHARED` or `0` -> `(None, false)` (never decremented, never freed)
/// - `1` -> `(Some(0), true)` (last owner released; caller now holds the unowned frame)
/// - `2 ..= MAX - 1` -> `(Some(old - 1), false)`
pub fn refcount_release(old: RefCount) -> (Option<RefCount>, bool) {
    if old == PERMANENT_SHARED || old == 0 {
        (None, false)
    } else if old == 1 {
        (Some(0), true)
    } else {
        (Some(old - 1), false)
    }
}

/// Binary search over sorted, disjoint `FrameRegion`s mapping a physical page
/// number to its packed counter index.
pub fn region_index(regions: &[FrameRegion], page: u64) -> Option<usize> {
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
    if lo >= regions.len() {
        return None;
    }
    let region = regions[lo];
    if page < region.first {
        return None;
    }
    let delta = page - region.first;
    if delta > (usize::MAX as u64) {
        return None;
    }
    region.offset.checked_add(delta as usize)
}

/// Inverse of `region_index`: binary search mapping a packed counter index
/// (`0 .. total_pages`) back to its physical page number.
pub fn region_frame(regions: &[FrameRegion], total_pages: usize, index: usize) -> Option<u64> {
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
    if lo == 0 {
        return None;
    }
    let region = regions[lo - 1];
    Some(region.first + (index - region.offset) as u64)
}

/// Fixed-width donated-page stack (per-CPU fault reserve).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct ReserveCore {
    pub pages: [u64; SUPPLY_CAPACITY],
    pub count: u64,
}

impl ReserveCore {
    pub const fn new() -> Self {
        Self {
            pages: [0; SUPPLY_CAPACITY],
            count: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.count as usize
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn pop(&mut self) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        self.count -= 1;
        Some(self.pages[self.count as usize])
    }

    pub fn push(&mut self, page: u64) {
        assert!((self.count as usize) < SUPPLY_CAPACITY);
        self.pages[self.count as usize] = page;
        self.count += 1;
    }
}

/// Fixed-width donated-page batch (explicit per-operation input/output).
#[derive(Clone, Copy)]
pub struct BatchCore {
    pub pages: [u64; SUPPLY_CAPACITY],
    pub count: usize,
}

impl BatchCore {
    pub const fn new() -> Self {
        Self {
            pages: [0; SUPPLY_CAPACITY],
            count: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn pop(&mut self) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        self.count -= 1;
        Some(self.pages[self.count])
    }

    pub fn push(&mut self, page: u64) {
        assert!(self.count < SUPPLY_CAPACITY);
        self.pages[self.count] = page;
        self.count += 1;
    }
}

/// Per-CPU page-supply accounting and reserve/freelist state.
#[derive(Clone, Copy)]
pub struct SupplyCore {
    pub reserve: ReserveCore,
    pub returned_head: u64,
    pub returned_count: usize,
    pub fault_depth: usize,
    pub fault_pages_used: usize,
    pub fault_pages_current: usize,
    pub fault_pages_peak: usize,
}

impl SupplyCore {
    pub const fn new() -> Self {
        Self {
            reserve: ReserveCore::new(),
            returned_head: 0,
            returned_count: 0,
            fault_depth: 0,
            fault_pages_used: 0,
            fault_pages_current: 0,
            fault_pages_peak: 0,
        }
    }

    pub fn can_fault(&self) -> bool {
        self.fault_depth != 0 || self.reserve.len() >= FAULT_PAGES
    }

    pub fn fault_enter(&mut self) {
        if self.fault_depth == 0 {
            self.fault_pages_current = 0;
        }
        self.fault_depth += 1;
    }

    pub fn fault_exit(&mut self) {
        self.fault_depth -= 1;
        if self.fault_depth == 0 {
            if self.fault_pages_current > self.fault_pages_peak {
                self.fault_pages_peak = self.fault_pages_current;
            }
            assert!(self.fault_pages_current <= FAULT_PAGES);
        }
    }
}

/// Platform callbacks for freelist link access and atomic frame refcounts.
pub trait SupplyMemOps {
    fn read_link(&self, page: u64) -> u64;
    fn write_link(&mut self, page: u64, next: u64);
    fn acquire(&mut self, page: u64);
    fn release_shared(&mut self, page: u64) -> bool;
}

/// Refill the per-CPU fault reserve from `batch`, then drain retired pages from
/// `returned_head` into `batch` up to `SUPPLY_CAPACITY`.
/// Returns `needed = SUPPLY_CAPACITY - state.reserve.len()`.
pub fn supply_pages_core<O: SupplyMemOps>(
    state: &mut SupplyCore,
    batch: &mut BatchCore,
    ops: &O,
) -> usize {
    assert!(state.fault_depth == 0);
    while state.reserve.len() < SUPPLY_CAPACITY {
        match batch.pop() {
            Some(page) => state.reserve.push(page),
            None => break,
        }
    }
    while batch.len() < SUPPLY_CAPACITY && state.returned_head != 0 {
        let page = state.returned_head;
        let next = ops.read_link(page);
        state.returned_head = next;
        state.returned_count -= 1;
        batch.push(page);
    }
    SUPPLY_CAPACITY - state.reserve.len()
}

/// Consume one unowned page (from `reserve` during a fault, or from `input`
/// otherwise) and claim exclusive ownership (`0 -> 1`).
pub fn take_page_core<O: SupplyMemOps>(
    state: &mut SupplyCore,
    input: &mut BatchCore,
    ops: &mut O,
) -> Option<u64> {
    let num = if state.fault_depth != 0 {
        let page = match state.reserve.pop() {
            Some(p) => p,
            None => return None,
        };
        state.fault_pages_current += 1;
        state.fault_pages_used += 1;
        page
    } else {
        match input.pop() {
            Some(p) => p,
            None => return None,
        }
    };
    ops.acquire(num);
    Some(num)
}

/// Release one reference to `page`. If its refcount reaches `0`, recycle it
/// into `reserve` (when below capacity) or push it onto `returned_head`.
pub fn release_page_core<O: SupplyMemOps>(
    state: &mut SupplyCore,
    page: u64,
    ops: &mut O,
) {
    if !ops.release_shared(page) {
        return;
    }
    if state.reserve.len() < SUPPLY_CAPACITY {
        state.reserve.push(page);
        return;
    }
    ops.write_link(page, state.returned_head);
    state.returned_head = page;
    state.returned_count += 1;
}
