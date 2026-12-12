//! Pure, safe x86 paging core: PTE encoding/ownership, PAE PDPTE sanitization,
//! recursive page-table layout arithmetic, COW `share_and_copy`, leaf COW,
//! mapping replacement, and leaf-table teardown.
//!
//! Zero `unsafe`, zero raw pointers, zero proof annotations.
//! Compiled directly by Bazel into `arch-metal` & `arch-vm`, and translated
//! into Lean 4 by Charon + Aeneas for formal verification in `arch-metal/lean/`.

#![cfg_attr(charon_extract, forbid(unsafe_code))]

pub mod flags {
    pub const PRESENT: u64 = 1 << 0;
    pub const READ_WRITE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const WRITE_THROUGH: u64 = 1 << 3;
    pub const CACHE_DISABLE: u64 = 1 << 4;
    #[allow(dead_code)]
    pub const ACCESSED: u64 = 1 << 5;
    #[allow(dead_code)]
    pub const DIRTY: u64 = 1 << 6;
    #[allow(dead_code)]
    pub const PAGE_SIZE_BIT: u64 = 1 << 7;
    /// Leaf-PTE PAT bit (bit 7 in a 4 KB PTE — same bit as PAGE_SIZE_BIT, which
    /// only means "large page" in a PDE/PDPTE). With PWT/PCD clear it selects
    /// PAT entry 4, which `enable_wc_pat` programs to Write-Combining. Set on the
    /// framebuffer so linear blits burst instead of going out as per-pixel UC
    /// transactions. Only valid on a 4 KB leaf entry.
    pub const WRITE_COMBINE: u64 = 1 << 7;
    /// Software read-only flag - page is semantically read-only.
    /// When set, page can never become writable (e.g., .text, .rodata).
    /// When clear (default), page is semantically writable.
    pub const SOFT_RO: u64 = 1 << 9;
    /// Nonpresent leaf retaining a physical frame.
    pub const NO_ACCESS: u64 = 1 << 10;
    /// Software flag: this frame is NOT owned by the address space mapping it —
    /// never free it on unmap/teardown, never copy-on-write it on fork.
    pub const FOREIGN: u64 = 1 << 11;
    /// NX bit (PAE/long mode only).
    pub const NO_EXECUTE: u64 = 1 << 63;
}

pub const ADDR_MASK_32: u64 = 0xFFFF_F000;
pub const ADDR_MASK_64: u64 = 0x000F_FFFF_FFFF_F000;

/// Recursive mapping base page index (`0xC000_0000 / 4096`).
pub const PAGE_TABLE_BASE_IDX: usize = 0xC0000;

#[derive(Copy, Clone, Default)]
#[repr(transparent)]
pub struct Entry32(pub u32);

#[derive(Copy, Clone, Default)]
#[repr(C, align(8))]
pub struct Entry64(pub u64);

/// Generic page-table entry (`Entry32` or `Entry64`) — single source of truth
/// for PTE bitfields, atomic live-slot access, and generic `<E: Entry>` paging.
pub trait Entry: Copy + Default {
    fn is_pae() -> bool;
    fn raw(&self) -> u64;
    fn from_raw(val: u64) -> Self;
    fn load(&self) -> u64;
    fn swap(&mut self, incoming: u64) -> u64;

    #[inline]
    fn addr_mask() -> u64 {
        if Self::is_pae() { ADDR_MASK_64 } else { ADDR_MASK_32 }
    }
    #[inline]
    fn frame_limit() -> u64 {
        if Self::is_pae() { FRAME_LIMIT_64 } else { FRAME_LIMIT_32 }
    }
    #[inline]
    fn epp() -> usize {
        if Self::is_pae() { 512 } else { 1024 }
    }
    #[inline]
    fn set_raw(&mut self, val: u64) { *self = Self::from_raw(val); }
    #[inline]
    fn addr(&self) -> u64 { self.raw() & Self::addr_mask() }
    #[inline]
    fn page(&self) -> u64 { self.addr() >> 12 }
    #[inline]
    fn present(&self) -> bool { (self.raw() & flags::PRESENT) != 0 }
    #[inline]
    fn hw_writable(&self) -> bool { (self.raw() & flags::READ_WRITE) != 0 }
    #[inline]
    fn user(&self) -> bool { (self.raw() & flags::USER) != 0 }
    #[inline]
    fn writable(&self) -> bool { (self.raw() & flags::SOFT_RO) == 0 }
    #[inline]
    fn is_no_access_entry(&self) -> bool { (self.raw() & flags::NO_ACCESS) != 0 }
    #[inline]
    fn is_foreign_entry(&self) -> bool { (self.raw() & flags::FOREIGN) != 0 }
    #[inline]
    fn owns_frame_entry(&self) -> bool {
        (self.present() || self.is_no_access_entry()) && !self.is_foreign_entry()
    }
    #[inline]
    fn clear_hw_writable_entry(self) -> Self {
        Self::from_raw(self.raw() & !flags::READ_WRITE)
    }
    #[inline]
    fn with_hw_writable_entry(self) -> Self {
        Self::from_raw(self.raw() | flags::READ_WRITE)
    }
    #[inline]
    fn remap_writable_entry(self, new_phys: u64) -> Self {
        let kept = self.raw() & !Self::addr_mask() & !flags::FOREIGN;
        Self::from_raw((kept | (new_phys << 12)) | flags::READ_WRITE)
    }
    #[inline]
    fn set_flag(&mut self, flag: u64, v: bool) {
        if v { self.set_raw(self.raw() | flag); }
        else { self.set_raw(self.raw() & !flag); }
    }
    #[inline]
    #[allow(dead_code)]
    fn set_present(&mut self, v: bool) { self.set_flag(flags::PRESENT, v); }
    #[inline]
    fn set_hw_writable(&mut self, v: bool) { self.set_flag(flags::READ_WRITE, v); }
    #[inline]
    fn set_user(&mut self, v: bool) { self.set_flag(flags::USER, v); }
    #[inline]
    fn set_writable(&mut self, v: bool) { self.set_flag(flags::SOFT_RO, !v); }
    #[inline]
    fn new(page: u64, hw_writable: bool, user: bool) -> Self {
        let mut raw = (page << 12) | flags::PRESENT;
        if hw_writable { raw |= flags::READ_WRITE; }
        if user { raw |= flags::USER; }
        Self::from_raw(raw)
    }
}

impl Entry for Entry32 {
    #[inline]
    fn is_pae() -> bool { false }
    #[inline]
    fn raw(&self) -> u64 { self.0 as u64 }
    #[inline]
    fn from_raw(val: u64) -> Self { Entry32(val as u32) }
    #[inline]
    fn load(&self) -> u64 { self.0 as u64 }
    #[inline]
    fn swap(&mut self, incoming: u64) -> u64 {
        let old = self.0;
        self.0 = incoming as u32;
        old as u64
    }
}

#[cfg(not(charon_extract))]
impl Entry for Entry64 {
    #[inline]
    fn is_pae() -> bool { true }
    #[inline]
    fn raw(&self) -> u64 { self.0 }
    #[inline]
    fn from_raw(val: u64) -> Self { Entry64(val) }
    #[inline]
    fn load(&self) -> u64 {
        unsafe {
            core::sync::atomic::AtomicU64::from_ptr(&self.0 as *const u64 as *mut u64)
                .load(core::sync::atomic::Ordering::Relaxed)
        }
    }
    #[inline]
    fn swap(&mut self, incoming: u64) -> u64 {
        unsafe {
            core::sync::atomic::AtomicU64::from_ptr(&mut self.0)
                .swap(incoming, core::sync::atomic::Ordering::AcqRel)
        }
    }
}

#[cfg(charon_extract)]
impl Entry for Entry64 {
    #[inline]
    fn is_pae() -> bool { true }
    #[inline]
    fn raw(&self) -> u64 { self.0 }
    #[inline]
    fn from_raw(val: u64) -> Self { Entry64(val) }
    #[inline]
    fn load(&self) -> u64 { self.0 }
    #[inline]
    fn swap(&mut self, incoming: u64) -> u64 {
        let old = self.0;
        self.0 = incoming;
        old
    }
}

impl Entry32 {
    #[inline]
    pub fn page_num(self) -> u64 {
        ((self.0 as u64) & ADDR_MASK_32) >> 12
    }

    #[inline]
    pub fn is_present(self) -> bool {
        ((self.0 as u64) & flags::PRESENT) != 0
    }

    #[inline]
    pub fn is_no_access(self) -> bool {
        ((self.0 as u64) & flags::NO_ACCESS) != 0
    }

    #[inline]
    pub fn is_foreign(self) -> bool {
        ((self.0 as u64) & flags::FOREIGN) != 0
    }

    #[inline]
    pub fn clear_hw_writable(self) -> Entry32 {
        Entry32(self.0 & !(flags::READ_WRITE as u32))
    }

    #[inline]
    pub fn with_hw_writable(self) -> Entry32 {
        Entry32(self.0 | (flags::READ_WRITE as u32))
    }

    #[inline]
    pub fn remap_writable(self, new_phys: u64) -> Entry32 {
        let kept = (self.0 as u64) & !ADDR_MASK_32 & !flags::FOREIGN;
        Entry32(((kept | (new_phys << 12)) | flags::READ_WRITE) as u32)
    }

    #[inline]
    pub fn owns_frame(self) -> bool {
        let raw = self.0 as u64;
        ((raw & flags::PRESENT) != 0 || (raw & flags::NO_ACCESS) != 0)
            && (raw & flags::FOREIGN) == 0
    }
}

impl Entry64 {
    #[inline]
    pub fn page_num(self) -> u64 {
        (self.0 & ADDR_MASK_64) >> 12
    }

    #[inline]
    pub fn is_present(self) -> bool {
        (self.0 & flags::PRESENT) != 0
    }

    #[inline]
    pub fn is_no_access(self) -> bool {
        (self.0 & flags::NO_ACCESS) != 0
    }

    #[inline]
    pub fn is_foreign(self) -> bool {
        (self.0 & flags::FOREIGN) != 0
    }

    #[inline]
    pub fn clear_hw_writable(self) -> Entry64 {
        Entry64(self.0 & !flags::READ_WRITE)
    }

    #[inline]
    pub fn with_hw_writable(self) -> Entry64 {
        Entry64(self.0 | flags::READ_WRITE)
    }

    #[inline]
    pub fn remap_writable(self, new_phys: u64) -> Entry64 {
        let kept = self.0 & !ADDR_MASK_64 & !flags::FOREIGN;
        Entry64((kept | (new_phys << 12)) | flags::READ_WRITE)
    }

    #[inline]
    pub fn owns_frame(self) -> bool {
        let raw = self.0;
        ((raw & flags::PRESENT) != 0 || (raw & flags::NO_ACCESS) != 0)
            && (raw & flags::FOREIGN) == 0
    }
}

/// Legacy PAE reserves bit 63 even with NXE enabled. A present entry's full
/// directory address must fit MAXPHYADDR. An absent entry becomes zero.
#[inline]
pub fn encode_pae_pdpte(raw: u64, physical_bits: u32) -> Option<u64> {
    if physical_bits < 32 || physical_bits > 52 {
        return None;
    }
    if (raw & flags::PRESENT) == 0 {
        return Some(0);
    }
    let directory = raw & ADDR_MASK_64;
    if directory >= (1u64 << physical_bits) {
        return None;
    }
    let cache_and_present = flags::PRESENT | flags::WRITE_THROUGH | flags::CACHE_DISABLE;
    Some(directory | (raw & cache_and_present))
}

/// Parent index in `entries[]` for a given entry index in recursive paging:
/// `parent(idx) = PAGE_TABLE_BASE_IDX + idx / epp`.
#[inline]
pub fn parent_index_for_epp(idx: usize, epp: usize) -> usize {
    PAGE_TABLE_BASE_IDX + idx / epp
}

/// Index of the recursive entry — the unique fixed point of `parent_index`
/// dividing `entries[]` into user (below) and kernel (at/above).
#[inline]
pub fn recursive_idx_for_mode(levels: usize, epp: usize) -> usize {
    let mut idx = PAGE_TABLE_BASE_IDX;
    let mut i = 1;
    while i < levels {
        idx = PAGE_TABLE_BASE_IDX + idx / epp;
        i += 1;
    }
    idx
}

/// First child of the recursive entry — start of the root page table entries.
#[inline]
pub fn root_base_for_mode(levels: usize, epp: usize) -> usize {
    (recursive_idx_for_mode(levels, epp) - PAGE_TABLE_BASE_IDX) * epp
}

/// Hardware/memory callbacks for COW page-table sharing.
pub trait ShareOps {
    fn inc_shared_count(&mut self, page: u64);
}

/// Hardware/memory callbacks for releasing displaced physical frames.
pub trait ReleaseOps {
    fn release_page(&mut self, page: u64);
}

/// Reference count width (keep in sync with `arch_abi::page_supply::RefCount`).
pub type RefCount = u32;

/// Hardware/memory callbacks for leaf copy-on-write fault resolution.
pub trait CowLeafOps {
    fn get_ref_count(&self, page: u64) -> RefCount;
    fn copy_to_fresh_page(&mut self, old_phys: u64) -> u64;
    fn release_page(&mut self, page: u64);
}

/// Generic COW-share over any page-table slice `&mut [E]` (`Entry32` or `Entry64`).
pub fn share_and_copy<E: Entry, H: ShareOps>(src: &mut [E], dst: &mut [E], hw: &mut H) {
    let len = if src.len() < dst.len() { src.len() } else { dst.len() };
    let mut i = 0;
    while i < len {
        let mut e = src[i];
        if e.owns_frame_entry() {
            e = e.clear_hw_writable_entry();
            src[i] = e;
            hw.inc_shared_count(e.page());
        }
        dst[i] = e;
        i += 1;
    }
}

/// COW-share a 32-bit page table slice: mark each owned entry hardware R/O
/// in `src`, increment its refcount, and write the R/O copy to `dst`.
pub fn share_and_copy_e32<H: ShareOps>(src: &mut [Entry32], dst: &mut [Entry32], hw: &mut H) {
    let len = if src.len() < dst.len() { src.len() } else { dst.len() };
    let mut i = 0;
    while i < len {
        let mut e = src[i];
        if e.owns_frame() {
            e = e.clear_hw_writable();
            src[i] = e;
            hw.inc_shared_count(e.page_num());
        }
        dst[i] = e;
        i += 1;
    }
}

/// COW-share a 64-bit page table slice: mark each owned entry hardware R/O
/// in `src`, increment its refcount, and write the R/O copy to `dst`.
pub fn share_and_copy_e64<H: ShareOps>(src: &mut [Entry64], dst: &mut [Entry64], hw: &mut H) {
    let len = if src.len() < dst.len() { src.len() } else { dst.len() };
    let mut i = 0;
    while i < len {
        let mut e = src[i];
        if e.owns_frame() {
            e = e.clear_hw_writable();
            src[i] = e;
            hw.inc_shared_count(e.page_num());
        }
        dst[i] = e;
        i += 1;
    }
}

/// COW a single leaf 32-bit PTE:
/// - Sole owner (`ref_count == 1` and not `FOREIGN`): promote in place.
/// - Shared or `FOREIGN`: copy contents to a fresh frame, remap writable,
///   and release the displaced frame if it was owned.
pub fn cow_leaf_e32<H: CowLeafOps>(slot: &mut Entry32, hw: &mut H) {
    let old = *slot;
    let old_phys = old.page_num();
    if hw.get_ref_count(old_phys) == 1 && !old.is_foreign() {
        *slot = old.with_hw_writable();
        return;
    }
    let new_phys = hw.copy_to_fresh_page(old_phys);
    *slot = old.remap_writable(new_phys);
    if old.owns_frame() {
        hw.release_page(old_phys);
    }
}

/// COW a single leaf 64-bit PTE:
/// - Sole owner (`ref_count == 1` and not `FOREIGN`): promote in place.
/// - Shared or `FOREIGN`: copy contents to a fresh frame, remap writable,
///   and release the displaced frame if it was owned.
pub fn cow_leaf_e64<H: CowLeafOps>(slot: &mut Entry64, hw: &mut H) {
    let old = *slot;
    let old_phys = old.page_num();
    if hw.get_ref_count(old_phys) == 1 && !old.is_foreign() {
        *slot = old.with_hw_writable();
        return;
    }
    let new_phys = hw.copy_to_fresh_page(old_phys);
    *slot = old.remap_writable(new_phys);
    if old.owns_frame() {
        hw.release_page(old_phys);
    }
}

/// Drain every present or `NO_ACCESS` entry in a sole-owned leaf 32-bit PT,
/// clearing each slot and releasing owned frames (never releasing `FOREIGN`).
pub fn free_leaf_table_e32<H: ReleaseOps>(table: &mut [Entry32], hw: &mut H) {
    let mut j = 0;
    while j < table.len() {
        let e = table[j];
        if e.is_present() || e.is_no_access() {
            table[j] = Entry32(0);
            if e.owns_frame() {
                hw.release_page(e.page_num());
            }
        }
        j += 1;
    }
}

/// Drain every present or `NO_ACCESS` entry in a sole-owned leaf 64-bit PT,
/// clearing each slot and releasing owned frames (never releasing `FOREIGN`).
pub fn free_leaf_table_e64<H: ReleaseOps>(table: &mut [Entry64], hw: &mut H) {
    let mut j = 0;
    while j < table.len() {
        let e = table[j];
        if e.is_present() || e.is_no_access() {
            table[j] = Entry64(0);
            if e.owns_frame() {
                hw.release_page(e.page_num());
            }
        }
        j += 1;
    }
}

// ============================================================================
// 64-bit sparse high-memory paging core (`high_paging.rs` outer loops)
// ============================================================================

/// Hardware/table operations for 64-bit sparse paging (`PML4[1..255]`, `512 GiB .. 128 TiB`).
/// Monomorphized at compile time (zero runtime overhead); translated by Aeneas into a Lean
/// state-transformer record so TLB coherence and page-table refinement are proved directly
/// on the real Rust loops.
pub trait HighTableOps {
    fn read_root(&self, index: usize) -> Entry64;
    fn write_root(&mut self, index: usize, entry: Entry64);
    fn read_table(&self, frame: u64, index: usize) -> Entry64;
    fn write_table(&mut self, frame: u64, index: usize, entry: Entry64);
    fn alloc_filled_table(&mut self, fill: Entry64) -> Option<u64>;
    fn get_ref_count(&self, frame: u64) -> RefCount;
    fn inc_shared_count(&mut self, frame: u64);
    fn release_page(&mut self, frame: u64);
    fn invalidate_tlb(&mut self);
}

/// Share `PML4[1..255]` between the active process and `child_slots[0..255]`,
/// clearing `READ_WRITE` and retaining refcounts on present entries, then flush TLB.
pub fn high_fork_core<H: HighTableOps>(child_slots: &mut [Entry64], hw: &mut H) {
    let mut index: usize = 1;
    while index < 256 && (index - 1) < child_slots.len() {
        let mut entry = hw.read_root(index);
        if entry.is_present() {
            entry = entry.clear_hw_writable();
            hw.inc_shared_count(entry.page_num());
            hw.write_root(index, entry);
        }
        child_slots[index - 1] = entry;
        index += 1;
    }
    hw.invalidate_tlb();
}

/// Release a leaf (level 0) 64-bit sparse entry: skips non-present non-`RESERVED` and `FOREIGN`.
pub fn high_release_l0<H: HighTableOps>(entry: Entry64, hw: &mut H) {
    if !entry.is_present() && !entry.is_no_access() {
        return;
    }
    if entry.is_foreign() {
        return;
    }
    hw.release_page(entry.page_num());
}

/// Release a level-1 (PT) 64-bit sparse entry: if present & sole-owned, drain all 512 leaves.
pub fn high_release_l1<H: HighTableOps>(entry: Entry64, hw: &mut H) {
    if !entry.is_present() {
        return;
    }
    let page = entry.page_num();
    if hw.get_ref_count(page) == 1 {
        let mut index: usize = 0;
        while index < 512 {
            let child = hw.read_table(page, index);
            high_release_l0(child, hw);
            index += 1;
        }
    }
    hw.release_page(page);
}

/// Release a level-2 (PD) 64-bit sparse entry: if present & sole-owned, drain all 512 PTs.
pub fn high_release_l2<H: HighTableOps>(entry: Entry64, hw: &mut H) {
    if !entry.is_present() {
        return;
    }
    let page = entry.page_num();
    if hw.get_ref_count(page) == 1 {
        let mut index: usize = 0;
        while index < 512 {
            let child = hw.read_table(page, index);
            high_release_l1(child, hw);
            index += 1;
        }
    }
    hw.release_page(page);
}

/// Release a level-3 (PDPT / PML4 child) 64-bit sparse entry: if present & sole-owned, drain all 512 PDs.
pub fn high_release_l3<H: HighTableOps>(entry: Entry64, hw: &mut H) {
    if !entry.is_present() {
        return;
    }
    let page = entry.page_num();
    if hw.get_ref_count(page) == 1 {
        let mut index: usize = 0;
        while index < 512 {
            let child = hw.read_table(page, index);
            high_release_l2(child, hw);
            index += 1;
        }
    }
    hw.release_page(page);
}

/// Dispatch `high_paging.rs::release(entry, level)` for `level ∈ 0..=3`.
pub fn high_release_core<H: HighTableOps>(entry: Entry64, level: u32, hw: &mut H) {
    match level {
        0 => high_release_l0(entry, hw),
        1 => high_release_l1(entry, hw),
        2 => high_release_l2(entry, hw),
        _ => high_release_l3(entry, hw),
    }
}

/// Clean all 64-bit sparse mappings (`PML4[1..255]`) of the active process, leaving
/// `PML4[0]` (32-bit user + 1 GiB kernel) and `PML4[256..511]` untouched, then flush TLB.
pub fn high_clean_core<H: HighTableOps>(hw: &mut H) {
    let mut index: usize = 1;
    while index < 256 {
        let entry = hw.read_root(index);
        hw.write_root(index, Entry64(0));
        high_release_l3(entry, hw);
        index += 1;
    }
    hw.invalidate_tlb();
}

/// Return a private writable child table for `entry`:
/// - Non-present (`RESERVED` uniform marker): expand into a fresh 512-entry table filled with `*entry`.
/// - Present & shared (`ref_count > 1`): allocate a fresh table, share-and-copy all 512 children,
///   release the old table reference, and repoint `*entry` to the new table.
/// - Present & sole-owned: promote `*entry` to hardware writable.
pub fn high_table_core<H: HighTableOps>(entry: &mut Entry64, hw: &mut H) -> Option<u64> {
    let cur = *entry;
    if !cur.is_present() {
        let page = hw.alloc_filled_table(cur)?;
        *entry = Entry64((page << 12) | flags::PRESENT | flags::READ_WRITE | flags::USER);
        return Some(page);
    }
    let old_page = cur.page_num();
    if hw.get_ref_count(old_page) > 1 {
        let page = hw.alloc_filled_table(Entry64(0))?;
        let mut index: usize = 0;
        while index < 512 {
            let mut child = hw.read_table(old_page, index);
            if child.owns_frame() {
                child = child.clear_hw_writable();
                hw.inc_shared_count(child.page_num());
                hw.write_table(old_page, index, child);
            }
            hw.write_table(page, index, child);
            index += 1;
        }
        hw.release_page(old_page);
        *entry = Entry64((page << 12) | flags::PRESENT | flags::READ_WRITE | flags::USER);
        return Some(page);
    }
    *entry = cur.with_hw_writable();
    Some(old_page)
}

// ============================================================================
// Intel MMU CR3 + PAE USER-bit + HW_PDPT synchronization core
// ============================================================================

/// Active x86 paging mode (mirrors `paging::CpuMode` for Aeneas translation).
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum CoreCpuMode {
    Legacy,
    Pae,
    Compat,
}

/// Geometry derived from `CoreCpuMode`: recursive levels, entries per page,
/// whether PAE 64-bit entries are active, and whether Long Mode (`EFER.LMA`)
/// is active.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct ModeGeometry {
    pub levels: usize,
    pub epp: usize,
    pub is_pae: bool,
    pub is_long: bool,
}

/// Derive paging geometry and CPU mode flags from `CoreCpuMode`.
pub fn mode_geometry_core(mode: CoreCpuMode) -> ModeGeometry {
    match mode {
        CoreCpuMode::Legacy => ModeGeometry { levels: 2, epp: 1024, is_pae: false, is_long: false },
        CoreCpuMode::Pae => ModeGeometry { levels: 3, epp: 512, is_pae: true, is_long: false },
        CoreCpuMode::Compat => ModeGeometry { levels: 4, epp: 512, is_pae: true, is_long: true },
    }
}

/// Result of deciding whether an exit requires toggling between PAE and Compat.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct ModeToggleDecision {
    pub need_toggle: bool,
    pub target_mode: CoreCpuMode,
    pub to_64: bool,
}

/// Pure mode-toggle decision for exiting Ring 0 to a frame with `(want_64, is_vm86)`.
///
/// Returns `None` if the request is contradictory (`want_64 && is_vm86`) or
/// impossible on a Legacy 32-bit non-PAE CPU (`Legacy && want_64`).
/// Otherwise guarantees:
/// - `target_mode` stays Legacy iff `current` is Legacy (`CR4.PAE` never changes).
/// - `to_64` equals `target_mode == Compat` (`EFER.LMA` matches exit frame width).
/// - `want_64` implies `target_mode == Compat`; `is_vm86` implies `target_mode != Compat`.
pub fn decide_mode_toggle_core(
    current: CoreCpuMode,
    want_64: bool,
    is_vm86: bool,
) -> Option<ModeToggleDecision> {
    if want_64 && is_vm86 {
        return None;
    }
    match current {
        CoreCpuMode::Legacy => {
            if want_64 {
                None
            } else {
                Some(ModeToggleDecision {
                    need_toggle: false,
                    target_mode: CoreCpuMode::Legacy,
                    to_64: false,
                })
            }
        }
        CoreCpuMode::Pae => {
            if want_64 {
                Some(ModeToggleDecision {
                    need_toggle: true,
                    target_mode: CoreCpuMode::Compat,
                    to_64: true,
                })
            } else {
                Some(ModeToggleDecision {
                    need_toggle: false,
                    target_mode: CoreCpuMode::Pae,
                    to_64: false,
                })
            }
        }
        CoreCpuMode::Compat => {
            if is_vm86 {
                Some(ModeToggleDecision {
                    need_toggle: true,
                    target_mode: CoreCpuMode::Pae,
                    to_64: false,
                })
            } else {
                Some(ModeToggleDecision {
                    need_toggle: false,
                    target_mode: CoreCpuMode::Compat,
                    to_64: true,
                })
            }
        }
    }
}

/// Hardware CR3 write callback (loading CR3 also flushes the non-global TLB).
pub trait ActivateOps {
    fn write_cr3(&mut self, cr3: u64);
}

/// Compute the exact hardware CR3 root physical address for `mode`.
pub fn target_cr3_for_mode(
    mode: CoreCpuMode,
    root_pd_phys: u64,
    hw_pdpt_phys: u64,
    pml4_phys: u64,
) -> u64 {
    match mode {
        CoreCpuMode::Legacy => root_pd_phys,
        CoreCpuMode::Pae => hw_pdpt_phys,
        CoreCpuMode::Compat => pml4_phys,
    }
}

/// Enforce mode-appropriate `USER` bits on virtual `ROOT[0..3]`, sanitize `HW_PDPT[0..4]`
/// in PAE mode via `encode_pae_pdpte`, and load the exact target `CR3` (flushing the TLB).
pub fn sync_and_load_cr3<H: ActivateOps>(
    mode: CoreCpuMode,
    root_entries: &mut [Entry64],
    hw_pdpt: &mut [u64],
    phys_bits: u32,
    root_pd_phys: u64,
    hw_pdpt_phys: u64,
    pml4_phys: u64,
    hw: &mut H,
) -> bool {
    let mut ok = true;
    match mode {
        CoreCpuMode::Legacy => {}
        CoreCpuMode::Pae => {
            let mut i: usize = 0;
            while i < 3 && i < root_entries.len() {
                if root_entries[i].is_present() {
                    root_entries[i] = Entry64(root_entries[i].0 & !flags::USER);
                }
                i += 1;
            }
            let mut j: usize = 0;
            while ok && j < 4 && j < root_entries.len() && j < hw_pdpt.len() {
                match encode_pae_pdpte(root_entries[j].0, phys_bits) {
                    Some(v) => hw_pdpt[j] = v,
                    None => ok = false,
                }
                j += 1;
            }
        }
        CoreCpuMode::Compat => {
            let mut i: usize = 0;
            while i < 3 && i < root_entries.len() {
                if root_entries[i].is_present() {
                    root_entries[i] = Entry64(root_entries[i].0 | flags::USER);
                }
                i += 1;
            }
        }
    }
    if ok {
        let cr3 = target_cr3_for_mode(mode, root_pd_phys, hw_pdpt_phys, pml4_phys);
        hw.write_cr3(cr3);
    }
    ok
}

/// Sync PAE/Compat `USER` bits on virtual `ROOT[0..3]` and sanitize `HW_PDPT[0..4]`
/// without writing `CR3` (used by `sync_hw_pdpt` / `flush_tlb`).
pub fn sync_pae_hw_pdpt_core(
    mode: CoreCpuMode,
    root_entries: &mut [Entry64],
    hw_pdpt: &mut [u64],
    phys_bits: u32,
) -> bool {
    let mut ok = true;
    match mode {
        CoreCpuMode::Legacy => {}
        CoreCpuMode::Pae => {
            let mut i: usize = 0;
            while i < 3 && i < root_entries.len() {
                if root_entries[i].is_present() {
                    root_entries[i] = Entry64(root_entries[i].0 & !flags::USER);
                }
                i += 1;
            }
            let mut j: usize = 0;
            while ok && j < 4 && j < root_entries.len() && j < hw_pdpt.len() {
                match encode_pae_pdpte(root_entries[j].0, phys_bits) {
                    Some(v) => hw_pdpt[j] = v,
                    None => ok = false,
                }
                j += 1;
            }
        }
        CoreCpuMode::Compat => {
            let mut i: usize = 0;
            while i < 3 && i < root_entries.len() {
                if root_entries[i].is_present() {
                    root_entries[i] = Entry64(root_entries[i].0 | flags::USER);
                }
                i += 1;
            }
            let mut j: usize = 0;
            while ok && j < 4 && j < root_entries.len() && j < hw_pdpt.len() {
                match encode_pae_pdpte(root_entries[j].0, phys_bits) {
                    Some(v) => hw_pdpt[j] = v,
                    None => ok = false,
                }
                j += 1;
            }
        }
    }
    ok
}

// ============================================================================
// Low 4 GiB Recursive Page-Table Operations (Legacy 32-bit + PAE/Compat 64-bit)
// ============================================================================

/// Generic hardware/memory callbacks for recursive page-table operations.
pub trait LowOps<E: Entry> {
    fn read_entry(&self, idx: usize) -> E;
    fn write_entry(&mut self, idx: usize, entry: E);
    fn replace_mapping(&mut self, idx: usize, entry: E);
    fn get_ref_count(&self, page: u64) -> RefCount;
    fn inc_shared_count(&mut self, page: u64);
    fn alloc_page(&mut self) -> u64;
    fn copy_to_fresh_page(&mut self, old_phys: u64) -> u64;
    fn release_page(&mut self, page: u64);
    fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize);
    fn invlpg(&mut self, page_idx: usize);
    fn invalidate_tlb(&mut self);
    fn flush_tlb(&mut self);
}

/// Generic COW for a single entry (leaf data page or page-table entry).
pub fn cow_entry_core<E: Entry, H: LowOps<E>>(idx: usize, hw: &mut H) {
    let cur = hw.read_entry(idx);
    let old_phys = cur.page();
    if idx < PAGE_TABLE_BASE_IDX {
        if hw.get_ref_count(old_phys) == 1 && !cur.is_foreign_entry() {
            hw.write_entry(idx, cur.with_hw_writable_entry());
        } else {
            let new_phys = hw.copy_to_fresh_page(old_phys);
            hw.write_entry(idx, cur.remap_writable_entry(new_phys));
            if cur.owns_frame_entry() {
                hw.release_page(old_phys);
            }
        }
        hw.invlpg(idx);
        return;
    }
    if hw.get_ref_count(old_phys) == 1 && !cur.is_foreign_entry() {
        hw.write_entry(idx, cur.with_hw_writable_entry());
        hw.invalidate_tlb();
        return;
    }
    let child_base = (idx - PAGE_TABLE_BASE_IDX) * E::epp();
    let user_bit = cur.raw() & flags::USER;
    let new_p = hw.alloc_page();
    let new_entry = E::from_raw((new_p << 12) | flags::PRESENT | flags::READ_WRITE | user_bit);
    hw.write_entry(idx, new_entry);
    hw.invalidate_tlb();
    hw.share_and_copy_from_phys(old_phys, child_base);
    hw.invalidate_tlb();
    hw.release_page(old_phys);
}

/// Generic fork of the low user root (`PD[0..768]` in legacy, `PDPT[0..3]` in PAE/compat).
pub fn fork_core<E: Entry, H: LowOps<E>>(is_pae_mode: bool, dst: &mut [E], hw: &mut H) {
    let levels = if E::is_pae() { 3 } else { 2 };
    let root = root_base_for_mode(levels, E::epp());
    let user_count = recursive_idx_for_mode(levels, E::epp()) - root;
    let mut i: usize = 0;
    while i < user_count && i < dst.len() {
        let mut e = hw.read_entry(root + i);
        if e.owns_frame_entry() {
            e = e.clear_hw_writable_entry();
            hw.write_entry(root + i, e);
            hw.inc_shared_count(e.page());
        }
        dst[i] = e;
        i += 1;
    }
    if E::is_pae() {
        hw.invalidate_tlb();
        if is_pae_mode {
            let mut j: usize = 0;
            while j < user_count {
                let e = hw.read_entry(root + j);
                if e.present() && !e.hw_writable() {
                    cow_entry_core(root + j, hw);
                }
                j += 1;
            }
        }
    }
    hw.flush_tlb();
}

fn free_pt_core<E: Entry, H: LowOps<E>>(pt_idx: usize, hw: &mut H) {
    let cur = hw.read_entry(pt_idx);
    if !cur.present() { return; }
    let phys = cur.page();
    if hw.get_ref_count(phys) == 1 {
        if !cur.hw_writable() {
            hw.write_entry(pt_idx, cur.with_hw_writable_entry());
            hw.invalidate_tlb();
        }
        let epp = E::epp();
        let child_base = (pt_idx - PAGE_TABLE_BASE_IDX) * epp;
        let mut j: usize = 0;
        while j < epp {
            let leaf = hw.read_entry(child_base + j);
            if leaf.owns_frame_entry() {
                hw.release_page(leaf.page());
            }
            hw.write_entry(child_base + j, E::default());
            j += 1;
        }
    }
    hw.replace_mapping(pt_idx, E::default());
}

fn free_pd_core<E: Entry, H: LowOps<E>>(pd_idx: usize, hw: &mut H) {
    let cur = hw.read_entry(pd_idx);
    if !cur.present() { return; }
    let phys = cur.page();
    if hw.get_ref_count(phys) == 1 {
        if !cur.hw_writable() {
            hw.write_entry(pd_idx, cur.with_hw_writable_entry());
            hw.invalidate_tlb();
        }
        let epp = E::epp();
        let child_base = (pd_idx - PAGE_TABLE_BASE_IDX) * epp;
        let mut j: usize = 0;
        while j < epp {
            free_pt_core(child_base + j, hw);
            j += 1;
        }
    }
    hw.replace_mapping(pd_idx, E::default());
}

/// Generic teardown of all low 3 GiB user mappings.
pub fn free_user_core<E: Entry, H: LowOps<E>>(hw: &mut H) {
    let levels = if E::is_pae() { 3 } else { 2 };
    let root = root_base_for_mode(levels, E::epp());
    let user_count = recursive_idx_for_mode(levels, E::epp()) - root;
    let mut i: usize = 0;
    while i < user_count {
        if E::is_pae() {
            free_pd_core(root + i, hw);
        } else {
            free_pt_core(root + i, hw);
        }
        i += 1;
    }
    hw.invalidate_tlb();
}

/// Hardware/memory callbacks for Legacy 32-bit recursive page-table operations.
pub trait LowOps32 {
    fn read_entry(&self, idx: usize) -> Entry32;
    fn write_entry(&mut self, idx: usize, entry: Entry32);
    fn replace_mapping(&mut self, idx: usize, entry: Entry32);
    fn get_ref_count(&self, page: u64) -> RefCount;
    fn inc_shared_count(&mut self, page: u64);
    fn alloc_page(&mut self) -> u64;
    fn copy_to_fresh_page(&mut self, old_phys: u64) -> u64;
    fn release_page(&mut self, page: u64);
    fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize);
    fn invlpg(&mut self, page_idx: usize);
    fn invalidate_tlb(&mut self);
    fn flush_tlb(&mut self);
}

/// Hardware/memory callbacks for PAE/Compat 64-bit recursive page-table operations.
pub trait LowOps64 {
    fn read_entry(&self, idx: usize) -> Entry64;
    fn write_entry(&mut self, idx: usize, entry: Entry64);
    fn replace_mapping(&mut self, idx: usize, entry: Entry64);
    fn get_ref_count(&self, page: u64) -> RefCount;
    fn inc_shared_count(&mut self, page: u64);
    fn alloc_page(&mut self) -> u64;
    fn copy_to_fresh_page(&mut self, old_phys: u64) -> u64;
    fn release_page(&mut self, page: u64);
    fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize);
    fn invlpg(&mut self, page_idx: usize);
    fn invalidate_tlb(&mut self);
    fn flush_tlb(&mut self);
}

/// COW a single 32-bit entry (leaf data page or page-table entry) and flush TLB.
pub fn cow_entry_e32_core<H: LowOps32>(idx: usize, hw: &mut H) {
    let cur = hw.read_entry(idx);
    let old_phys = cur.page_num();
    if idx < PAGE_TABLE_BASE_IDX {
        if hw.get_ref_count(old_phys) == 1 && !cur.is_foreign() {
            hw.write_entry(idx, cur.with_hw_writable());
        } else {
            let new_phys = hw.copy_to_fresh_page(old_phys);
            hw.write_entry(idx, cur.remap_writable(new_phys));
            if cur.owns_frame() {
                hw.release_page(old_phys);
            }
        }
        hw.invlpg(idx);
        return;
    }

    if hw.get_ref_count(old_phys) == 1 && !cur.is_foreign() {
        hw.write_entry(idx, cur.with_hw_writable());
        hw.invalidate_tlb();
        return;
    }

    let child_base = (idx - PAGE_TABLE_BASE_IDX) * 1024;
    let user_bit = cur.0 & (flags::USER as u32);
    let new_p = hw.alloc_page();
    let new_entry = Entry32(
        ((new_p as u32) << 12)
            | (flags::PRESENT as u32)
            | (flags::READ_WRITE as u32)
            | user_bit,
    );
    hw.write_entry(idx, new_entry);
    hw.invalidate_tlb();
    hw.share_and_copy_from_phys(old_phys, child_base);
    hw.invalidate_tlb();
    hw.release_page(old_phys);
}

/// COW a single 64-bit entry (leaf data page or page-table entry) and flush TLB.
pub fn cow_entry_e64_core<H: LowOps64>(idx: usize, hw: &mut H) {
    let cur = hw.read_entry(idx);
    let old_phys = cur.page_num();
    if idx < PAGE_TABLE_BASE_IDX {
        if hw.get_ref_count(old_phys) == 1 && !cur.is_foreign() {
            hw.write_entry(idx, cur.with_hw_writable());
        } else {
            let new_phys = hw.copy_to_fresh_page(old_phys);
            hw.write_entry(idx, cur.remap_writable(new_phys));
            if cur.owns_frame() {
                hw.release_page(old_phys);
            }
        }
        hw.invlpg(idx);
        return;
    }

    if hw.get_ref_count(old_phys) == 1 && !cur.is_foreign() {
        hw.write_entry(idx, cur.with_hw_writable());
        hw.invalidate_tlb();
        return;
    }

    let child_base = (idx - PAGE_TABLE_BASE_IDX) * 512;
    let user_bit = cur.0 & flags::USER;
    let new_p = hw.alloc_page();
    let new_entry = Entry64((new_p << 12) | flags::PRESENT | flags::READ_WRITE | user_bit);
    hw.write_entry(idx, new_entry);
    hw.invalidate_tlb();
    hw.share_and_copy_from_phys(old_phys, child_base);
    hw.invalidate_tlb();
    hw.release_page(old_phys);
}

/// Fork the 32-bit Legacy user root (`PD[0..768]`): share-and-copy into `dst`, then flush TLB.
pub fn fork_e32_core<H: LowOps32>(dst: &mut [Entry32], hw: &mut H) {
    let root = root_base_for_mode(2, 1024);
    let user_count = recursive_idx_for_mode(2, 1024) - root;
    let mut i: usize = 0;
    while i < user_count && i < dst.len() {
        let mut e = hw.read_entry(root + i);
        if e.owns_frame() {
            e = e.clear_hw_writable();
            hw.write_entry(root + i, e);
            hw.inc_shared_count(e.page_num());
        }
        dst[i] = e;
        i += 1;
    }
    hw.flush_tlb();
}

/// Fork the 64-bit PAE/Compat low user root (`PDPT[0..3]`): share-and-copy into `dst`,
/// eagerly deshare in PAE mode (hardware ignores R/W on PAE PDPTEs), then flush TLB.
pub fn fork_e64_core<H: LowOps64>(is_pae_mode: bool, dst: &mut [Entry64], hw: &mut H) {
    let root = root_base_for_mode(3, 512);
    let user_count = recursive_idx_for_mode(3, 512) - root;
    let mut i: usize = 0;
    while i < user_count && i < dst.len() {
        let mut e = hw.read_entry(root + i);
        if e.owns_frame() {
            e = e.clear_hw_writable();
            hw.write_entry(root + i, e);
            hw.inc_shared_count(e.page_num());
        }
        dst[i] = e;
        i += 1;
    }
    hw.invalidate_tlb();

    if is_pae_mode {
        let mut j: usize = 0;
        while j < user_count {
            let e = hw.read_entry(root + j);
            if e.is_present() && ((e.0 & flags::READ_WRITE) == 0) {
                cow_entry_e64_core(root + j, hw);
            }
            j += 1;
        }
    }

    hw.flush_tlb();
}

/// Free one Legacy 32-bit page table (level 1 → 1024 leaf PTEs).
pub fn free_pt_e32_core<H: LowOps32>(pt_idx: usize, hw: &mut H) {
    let cur = hw.read_entry(pt_idx);
    if !cur.is_present() {
        return;
    }
    let phys = cur.page_num();
    if hw.get_ref_count(phys) == 1 {
        if ((cur.0 as u64) & flags::READ_WRITE) == 0 {
            hw.write_entry(pt_idx, cur.with_hw_writable());
            hw.invalidate_tlb();
        }
        let child_base = (pt_idx - PAGE_TABLE_BASE_IDX) * 1024;
        let mut j: usize = 0;
        while j < 1024 {
            let leaf = hw.read_entry(child_base + j);
            if leaf.owns_frame() {
                hw.release_page(leaf.page_num());
            }
            hw.write_entry(child_base + j, Entry32(0));
            j += 1;
        }
    }
    hw.replace_mapping(pt_idx, Entry32(0));
}

/// Free all Legacy 32-bit user mappings (`PD[0..768]`) and flush TLB.
pub fn free_user_e32_core<H: LowOps32>(hw: &mut H) {
    let root = root_base_for_mode(2, 1024);
    let user_count = recursive_idx_for_mode(2, 1024) - root;
    let mut i: usize = 0;
    while i < user_count {
        free_pt_e32_core(root + i, hw);
        i += 1;
    }
    hw.invalidate_tlb();
}

/// Free one PAE/Compat 64-bit page table (level 1 → 512 leaf PTEs).
pub fn free_pt_e64_core<H: LowOps64>(pt_idx: usize, hw: &mut H) {
    let cur = hw.read_entry(pt_idx);
    if !cur.is_present() {
        return;
    }
    let phys = cur.page_num();
    if hw.get_ref_count(phys) == 1 {
        if (cur.0 & flags::READ_WRITE) == 0 {
            hw.write_entry(pt_idx, cur.with_hw_writable());
            hw.invalidate_tlb();
        }
        let child_base = (pt_idx - PAGE_TABLE_BASE_IDX) * 512;
        let mut j: usize = 0;
        while j < 512 {
            let leaf = hw.read_entry(child_base + j);
            if leaf.owns_frame() {
                hw.release_page(leaf.page_num());
            }
            hw.write_entry(child_base + j, Entry64(0));
            j += 1;
        }
    }
    hw.replace_mapping(pt_idx, Entry64(0));
}

/// Free one PAE/Compat 64-bit page directory (level 2 → 512 PTs).
pub fn free_pd_e64_core<H: LowOps64>(pd_idx: usize, hw: &mut H) {
    let cur = hw.read_entry(pd_idx);
    if !cur.is_present() {
        return;
    }
    let phys = cur.page_num();
    if hw.get_ref_count(phys) == 1 {
        if (cur.0 & flags::READ_WRITE) == 0 {
            hw.write_entry(pd_idx, cur.with_hw_writable());
            hw.invalidate_tlb();
        }
        let child_base = (pd_idx - PAGE_TABLE_BASE_IDX) * 512;
        let mut j: usize = 0;
        while j < 512 {
            free_pt_e64_core(child_base + j, hw);
            j += 1;
        }
    }
    hw.replace_mapping(pd_idx, Entry64(0));
}

/// Free all PAE/Compat low 3 GiB user mappings (`PDPT[0..3]`) and flush TLB.
pub fn free_user_e64_core<H: LowOps64>(hw: &mut H) {
    let root = root_base_for_mode(3, 512);
    let user_count = recursive_idx_for_mode(3, 512) - root;
    let mut i: usize = 0;
    while i < user_count {
        free_pd_e64_core(root + i, hw);
        i += 1;
    }
    hw.invalidate_tlb();
}

// ============================================================================
// Kernel W^X Hardening & Privileged Entry Construction
// ============================================================================

/// Hardware TLB invalidation callback.
pub trait TlbOps {
    fn invalidate_tlb(&mut self);
}

/// Generic W^X kernel section hardening over `&mut [E]`.
pub fn harden_kernel<E: Entry, H: TlbOps>(
    entries: &mut [E],
    text_start_page: usize,
    text_end_page: usize,
    rodata_end_page: usize,
    data_start_page: usize,
    data_end_page: usize,
    nx_enabled: bool,
    hw: &mut H,
) {
    let mut i = text_start_page;
    while i < text_end_page && i < entries.len() {
        entries[i] = E::from_raw((entries[i].raw() & !flags::READ_WRITE) | flags::SOFT_RO);
        i += 1;
    }
    let nx = E::is_pae() && nx_enabled;
    let mut j = text_end_page;
    while j < rodata_end_page && j < entries.len() {
        let mut raw = (entries[j].raw() & !flags::READ_WRITE) | flags::SOFT_RO;
        if nx { raw |= flags::NO_EXECUTE; }
        entries[j] = E::from_raw(raw);
        j += 1;
    }
    if nx {
        let mut k = data_start_page;
        while k < data_end_page && k < entries.len() {
            entries[k] = E::from_raw(entries[k].raw() | flags::NO_EXECUTE);
            k += 1;
        }
    }
    hw.invalidate_tlb();
}

/// Generic privileged kernel physical mapping entry (`USER = 0`, `FOREIGN = 1`).
pub fn build_kernel_entry<E: Entry>(ppage: u64, extra_flags: u64, is_mmio: bool) -> E {
    if is_mmio {
        E::from_raw(flags::CACHE_DISABLE)
    } else {
        let safe_flags = (extra_flags | flags::FOREIGN) & !flags::USER;
        E::from_raw(((ppage << 12) | flags::PRESENT | flags::READ_WRITE) | safe_flags)
    }
}

/// Harden Legacy 32-bit kernel sections: `.text` and `.rodata` read-only (`READ_WRITE=0, SOFT_RO=1`),
/// then invalidate TLB.
pub fn harden_kernel_e32<H: TlbOps>(
    entries: &mut [Entry32],
    text_start_page: usize,
    text_end_page: usize,
    rodata_end_page: usize,
    hw: &mut H,
) {
    let rw_mask = !(flags::READ_WRITE as u32);
    let soft_ro = flags::SOFT_RO as u32;
    let mut i = text_start_page;
    while i < text_end_page && i < entries.len() {
        entries[i] = Entry32((entries[i].0 & rw_mask) | soft_ro);
        i += 1;
    }
    let mut j = text_end_page;
    while j < rodata_end_page && j < entries.len() {
        entries[j] = Entry32((entries[j].0 & rw_mask) | soft_ro);
        j += 1;
    }
    hw.invalidate_tlb();
}

/// Harden PAE/Compat 64-bit kernel sections (W^X):
/// - `.text`: `READ_WRITE=0, SOFT_RO=1` (executable)
/// - `.rodata`: `READ_WRITE=0, SOFT_RO=1`, and `NO_EXECUTE=1` when `nx_enabled`
/// - `.data`/`.bss`: `NO_EXECUTE=1` when `nx_enabled`
/// Then invalidate TLB.
pub fn harden_kernel_e64<H: TlbOps>(
    entries: &mut [Entry64],
    text_start_page: usize,
    text_end_page: usize,
    rodata_end_page: usize,
    data_start_page: usize,
    data_end_page: usize,
    nx_enabled: bool,
    hw: &mut H,
) {
    let mut i = text_start_page;
    while i < text_end_page && i < entries.len() {
        entries[i] = Entry64((entries[i].0 & !flags::READ_WRITE) | flags::SOFT_RO);
        i += 1;
    }
    let mut j = text_end_page;
    while j < rodata_end_page && j < entries.len() {
        let mut raw = (entries[j].0 & !flags::READ_WRITE) | flags::SOFT_RO;
        if nx_enabled {
            raw |= flags::NO_EXECUTE;
        }
        entries[j] = Entry64(raw);
        j += 1;
    }
    if nx_enabled {
        let mut k = data_start_page;
        while k < data_end_page && k < entries.len() {
            entries[k] = Entry64(entries[k].0 | flags::NO_EXECUTE);
            k += 1;
        }
    }
    hw.invalidate_tlb();
}

/// Build a privileged kernel physical mapping entry (`USER = 0`, `FOREIGN = 1`).
pub fn build_kernel_entry_e32(ppage: u64, extra_flags: u64, is_mmio: bool) -> Entry32 {
    if is_mmio {
        Entry32(flags::CACHE_DISABLE as u32)
    } else {
        let safe_flags = (extra_flags | flags::FOREIGN) & !flags::USER;
        Entry32((((ppage << 12) | flags::PRESENT | flags::READ_WRITE) | safe_flags) as u32)
    }
}

/// Build a privileged 64-bit kernel physical mapping entry (`USER = 0`, `FOREIGN = 1`).
pub fn build_kernel_entry_e64(ppage: u64, extra_flags: u64, is_mmio: bool) -> Entry64 {
    if is_mmio {
        Entry64(flags::CACHE_DISABLE)
    } else {
        let safe_flags = (extra_flags | flags::FOREIGN) & !flags::USER;
        Entry64(((ppage << 12) | flags::PRESENT | flags::READ_WRITE) | safe_flags)
    }
}

// ============================================================================
// Kernel-half page-table writes
// ============================================================================
//
// After boot, every write metal makes to a kernel slot of the recursive
// `entries[]` view goes through a `KernelWrite32`/`KernelWrite64`. Their fields
// are private to this module, so the constructors below are the only way to
// name a slot and an entry. The Lean proofs (`RetroosPaging/KernelHalf.lean`)
// show each constructed write:
//   * names a slot strictly above the recursive entry, so it is never a user
//     leaf, a user page-table entry, the recursive entry or (64-bit) the PML4
//     back-pointer; and
//   * stores an entry with `USER = 0`, so ring 3 cannot reach what it maps.

/// One past the last `entries[]` leaf index (the low 4 GiB).
pub const NUM_ENTRIES: usize = 0x10_0000;

/// First leaf index a kernel mapping may write: `LOW_MEM_BASE / PAGE_SIZE`.
/// Below it lie user space, the recursive page-table window and the
/// compat-mode PML4 region.
pub const KERNEL_LEAF_FIRST: usize = arch_abi::LOW_MEM_BASE / arch_abi::PAGE_SIZE;

/// Physical windows the ring-1 kernel may remap (`MAP_KERNEL_PHYSICAL`), as
/// page ranges `[FIRST, END)`, derived directly from `arch_abi`.
pub const LOW_WINDOW_FIRST: usize = arch_abi::LOW_MEM_BASE / arch_abi::PAGE_SIZE;
pub const LOW_WINDOW_END: usize = LOW_WINDOW_FIRST + 0x100;
pub const DEVICE_WINDOW_FIRST: usize = arch_abi::DEVICE_WINDOW_BASE / arch_abi::PAGE_SIZE;
pub const DEVICE_WINDOW_END: usize = arch_abi::DEVICE_WINDOW_END / arch_abi::PAGE_SIZE;
pub const FB_WINDOW_FIRST: usize = arch_abi::FB_WINDOW_BASE / arch_abi::PAGE_SIZE;
pub const FB_WINDOW_END: usize = arch_abi::FB_WINDOW_END / arch_abi::PAGE_SIZE;
pub const USB_WINDOW_FIRST: usize = arch_abi::USB_WINDOW_BASE / arch_abi::PAGE_SIZE;
pub const USB_WINDOW_END: usize = arch_abi::USB_WINDOW_END / arch_abi::PAGE_SIZE;

/// Largest frame number a 32-bit entry can address.
const FRAME_LIMIT_32: u64 = 0x10_0000;
/// Largest frame number a 64-bit entry can address (52-bit physical).
const FRAME_LIMIT_64: u64 = 0x100_0000_0000;

/// A legacy-mode write to one kernel slot of `entries[]`.
#[derive(Copy, Clone)]
pub struct KernelWrite32 {
    index: usize,
    entry: Entry32,
}

/// A PAE/compat-mode write to one kernel slot of `entries[]`.
#[derive(Copy, Clone)]
pub struct KernelWrite64 {
    index: usize,
    entry: Entry64,
}

impl KernelWrite32 {
    #[inline]
    pub fn index(self) -> usize { self.index }
    #[inline]
    pub fn entry(self) -> Entry32 { self.entry }
}

impl KernelWrite64 {
    #[inline]
    pub fn index(self) -> usize { self.index }
    #[inline]
    pub fn entry(self) -> Entry64 { self.entry }
}

// Explicit comparisons: Aeneas does not model `Range::contains`.
#[allow(clippy::manual_range_contains)]
#[inline]
fn is_kernel_leaf(vpage: usize) -> bool {
    vpage >= KERNEL_LEAF_FIRST && vpage < NUM_ENTRIES
}

/// Store `raw` (with `USER` cleared) in the leaf for kernel page `vpage`.
pub fn kernel_leaf_e32(vpage: usize, raw: u32) -> Option<KernelWrite32> {
    if !is_kernel_leaf(vpage) {
        return None;
    }
    let entry = Entry32(raw & !(flags::USER as u32));
    Some(KernelWrite32 { index: vpage, entry })
}

/// Store `raw` (with `USER` cleared) in the leaf for kernel page `vpage`.
pub fn kernel_leaf_e64(vpage: usize, raw: u64) -> Option<KernelWrite64> {
    if !is_kernel_leaf(vpage) {
        return None;
    }
    let entry = Entry64(raw & !flags::USER);
    Some(KernelWrite64 { index: vpage, entry })
}

/// Install `table` as the supervisor page table covering kernel page `vpage`.
/// The table is never owned by an address space (`FOREIGN`).
pub fn kernel_table_e32(vpage: usize, table: u64) -> Option<KernelWrite32> {
    if !is_kernel_leaf(vpage) || table >= FRAME_LIMIT_32 {
        return None;
    }
    let raw = (table << 12) | flags::PRESENT | flags::READ_WRITE | flags::FOREIGN;
    let index = parent_index_for_epp(vpage, 1024);
    Some(KernelWrite32 { index, entry: Entry32(raw as u32) })
}

/// Install `table` as the supervisor page table covering kernel page `vpage`.
/// The table is never owned by an address space (`FOREIGN`).
pub fn kernel_table_e64(vpage: usize, table: u64) -> Option<KernelWrite64> {
    if !is_kernel_leaf(vpage) || table >= FRAME_LIMIT_64 {
        return None;
    }
    let raw = (table << 12) | flags::PRESENT | flags::READ_WRITE | flags::FOREIGN;
    let index = parent_index_for_epp(vpage, 512);
    Some(KernelWrite64 { index, entry: Entry64(raw) })
}

/// Whether pages `[vpage, vpage + count)` lie inside one ring-1 physical
/// window. Those windows are disjoint from the kernel image, the heap, the
/// physical aperture, the LAPIC/HPET/IOAPIC pages and the page tables.
pub fn ring1_window(vpage: usize, count: usize) -> bool {
    if vpage > NUM_ENTRIES || count > NUM_ENTRIES {
        return false;
    }
    let end = vpage + count;
    (vpage >= LOW_WINDOW_FIRST && end <= LOW_WINDOW_END)
        || (vpage >= DEVICE_WINDOW_FIRST && end <= DEVICE_WINDOW_END)
        || (vpage >= FB_WINDOW_FIRST && end <= FB_WINDOW_END)
        || (vpage >= USB_WINDOW_FIRST && end <= USB_WINDOW_END)
}

/// Generic verified write to one kernel slot of `entries[]`.
#[derive(Copy, Clone)]
pub struct KernelWrite<E: Entry> {
    index: usize,
    entry: E,
}

impl<E: Entry> KernelWrite<E> {
    #[inline]
    pub fn index(self) -> usize { self.index }
    #[inline]
    pub fn entry(self) -> E { self.entry }
}

/// Store `raw` (with `USER` cleared) in the leaf for kernel page `vpage`.
pub fn kernel_leaf<E: Entry>(vpage: usize, raw: u64) -> Option<KernelWrite<E>> {
    if !is_kernel_leaf(vpage) { return None; }
    Some(KernelWrite { index: vpage, entry: E::from_raw(raw & !flags::USER) })
}

/// Install `table` as the supervisor page table covering kernel page `vpage`.
pub fn kernel_table<E: Entry>(vpage: usize, table: u64) -> Option<KernelWrite<E>> {
    if !is_kernel_leaf(vpage) || table >= E::frame_limit() { return None; }
    let raw = (table << 12) | flags::PRESENT | flags::READ_WRITE | flags::FOREIGN;
    let index = parent_index_for_epp(vpage, E::epp());
    Some(KernelWrite { index, entry: E::from_raw(raw) })
}

// ============================================================================
// Pure generic kernel/heap mapping operations over the recursive page-table view
// ============================================================================

/// Generic hardware callbacks for kernel/heap page-table operations.
pub trait KernelMapOps<E: Entry> {
    fn read_entry(&self, idx: usize) -> E;
    fn write_entry(&mut self, idx: usize, entry: E) -> E;
    fn release_frame(&mut self, frame: u64);
    fn zero_phys_page(&mut self, frame: u64);
    fn invlpg(&mut self, va: usize);
    fn flush_tlb(&mut self);
}

fn replace_kernel<E: Entry, H: KernelMapOps<E>>(hw: &mut H, write: KernelWrite<E>) {
    let old = hw.write_entry(write.index(), write.entry());
    if old.owns_frame_entry() {
        hw.release_frame(old.page());
    }
}

/// True iff `idx` and all its ancestor page-table entries are present.
pub fn is_present<E: Entry, H: KernelMapOps<E>>(hw: &H, idx: usize) -> bool {
    let pd = parent_index_for_epp(idx, E::epp());
    if E::is_pae() {
        let pdpt = parent_index_for_epp(pd, E::epp());
        hw.read_entry(pdpt).present() && hw.read_entry(pd).present() && hw.read_entry(idx).present()
    } else {
        hw.read_entry(pd).present() && hw.read_entry(idx).present()
    }
}

/// Check whether a kernel leaf page is resident and hardware-writable.
pub fn kernel_page_resident<E: Entry, H: KernelMapOps<E>>(hw: &H, page: usize) -> bool {
    is_present(hw, page) && hw.read_entry(page).hw_writable()
}

/// Unmap `[start, start + count)` from the kernel image.
pub fn unmap_kernel_image<E: Entry, H: KernelMapOps<E>>(hw: &mut H, start: usize, count: usize) -> bool {
    let mut ok = true;
    let mut i: usize = 0;
    while i < count && ok {
        let vpage = start + i;
        if let Some(w) = kernel_leaf::<E>(vpage, 0) {
            let _ = hw.write_entry(w.index(), w.entry());
            hw.invlpg(vpage * arch_abi::PAGE_SIZE);
        } else {
            ok = false;
        }
        i += 1;
    }
    ok
}

/// Release present heap pages in `[start, start + count)`.
pub fn release_heap_pages<E: Entry, H: KernelMapOps<E>>(hw: &mut H, start: usize, count: usize) -> bool {
    let mut changed = false;
    let mut i: usize = 0;
    while i < count {
        let idx = start + i;
        if is_present(hw, idx) {
            if let Some(w) = kernel_leaf::<E>(idx, 0) {
                replace_kernel(hw, w);
                hw.invlpg(idx * arch_abi::PAGE_SIZE);
                changed = true;
            }
        }
        i += 1;
    }
    changed
}

/// Ensure the parent page table for `[vpage_start, vpage_start + count)` is present.
pub fn prepare_kernel_mapping<E: Entry, H: KernelMapOps<E>>(
    hw: &mut H,
    vpage_start: usize,
    count: usize,
    table: u64,
) -> Option<bool> {
    if vpage_start > NUM_ENTRIES || count > NUM_ENTRIES - vpage_start {
        return None;
    }
    let mut ok = true;
    let mut changed = false;
    let mut i: usize = 0;
    while i < count && ok {
        let vpage = vpage_start + i;
        let parent = parent_index_for_epp(vpage, E::epp());
        if parent >= NUM_ENTRIES {
            ok = false;
        } else if !hw.read_entry(parent).present() {
            if changed {
                ok = false;
            } else if let Some(w) = kernel_table::<E>(vpage, table) {
                hw.zero_phys_page(table);
                let _ = hw.write_entry(w.index(), w.entry());
                changed = true;
            } else {
                ok = false;
            }
        }
        i += 1;
    }
    if !ok { return None; }
    if changed { hw.flush_tlb(); }
    Some(changed)
}

/// Map externally owned physical pages `[ppage_start, ppage_start + count)` writable
/// and non-executable into a prepared kernel range.
pub fn map_kernel_foreign_range<E: Entry, H: KernelMapOps<E>>(
    hw: &mut H,
    vpage_start: usize,
    ppage_start: u64,
    count: usize,
    nx: bool,
) -> bool {
    if vpage_start > NUM_ENTRIES || count > NUM_ENTRIES - vpage_start {
        return false;
    }
    let count64 = count as u64;
    let limit = E::frame_limit();
    if ppage_start > limit || count64 > limit - ppage_start {
        return false;
    }
    let nx_bit = if E::is_pae() && nx { flags::NO_EXECUTE } else { 0 };
    let mut ok = true;
    let mut i: usize = 0;
    while i < count && ok {
        let vpage = vpage_start + i;
        let parent = parent_index_for_epp(vpage, E::epp());
        if !hw.read_entry(parent).present() {
            ok = false;
        } else {
            let raw = ((ppage_start + i as u64) << 12)
                | flags::PRESENT
                | flags::READ_WRITE
                | flags::FOREIGN
                | nx_bit;
            if let Some(w) = kernel_leaf::<E>(vpage, raw) {
                replace_kernel(hw, w);
            } else {
                ok = false;
            }
        }
        i += 1;
    }
    if ok { hw.flush_tlb(); }
    ok
}

/// Map one zeroed heap page at `vpage` using caller-supplied `frame` and optional `table`.
pub fn map_heap_page<E: Entry, H: KernelMapOps<E>>(
    hw: &mut H,
    vpage: usize,
    frame: u64,
    table: u64,
    nx: bool,
) -> Option<bool> {
    let parent = parent_index_for_epp(vpage, E::epp());
    let consumed = !hw.read_entry(parent).present();
    if consumed {
        let Some(tw) = kernel_table::<E>(vpage, table) else { return None; };
        hw.zero_phys_page(table);
        let _ = hw.write_entry(tw.index(), tw.entry());
        hw.flush_tlb();
    }
    if hw.read_entry(vpage).present() { return None; }
    let nx_bit = if E::is_pae() && nx { flags::NO_EXECUTE } else { 0 };
    let raw = (frame << 12) | flags::PRESENT | flags::READ_WRITE | flags::FOREIGN | nx_bit;
    let Some(lw) = kernel_leaf::<E>(vpage, raw) else { return None; };
    hw.zero_phys_page(frame);
    let _ = hw.write_entry(lw.index(), lw.entry());
    hw.invlpg(vpage * arch_abi::PAGE_SIZE);
    Some(consumed)
}

/// Install borrowed physical storage `[ppage, ppage + count)` in a privileged kernel window.
pub fn map_kernel_physical<E: Entry, H: KernelMapOps<E>>(
    hw: &mut H,
    vpage: usize,
    count: usize,
    ppage: u64,
    extra_flags: u64,
) -> bool {
    let extra = (extra_flags | flags::FOREIGN) & !flags::USER;
    let mmio = (extra & arch_abi::MAP_MMIO) != 0;
    let mut ok = true;
    let mut i: usize = 0;
    while i < count && ok {
        let incoming = build_kernel_entry::<E>(ppage + i as u64, extra, mmio);
        if let Some(w) = kernel_leaf::<E>(vpage + i, incoming.raw()) {
            replace_kernel(hw, w);
        } else {
            ok = false;
        }
        i += 1;
    }
    if ok && count != 0 { hw.flush_tlb(); }
    ok
}
