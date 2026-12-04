//! Pure, safe x86 paging core: PTE encoding/ownership, PAE PDPTE sanitization,
//! recursive page-table layout arithmetic, COW `share_and_copy`, leaf COW,
//! mapping replacement, and leaf-table teardown.
//!
//! Zero `unsafe`, zero raw pointers, zero proof annotations.
//! Compiled directly by Bazel into `arch-metal` & `arch-vm`, and translated
//! into Lean 4 by Charon + Aeneas for formal verification in `arch-metal/lean/`.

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
#[repr(transparent)]
pub struct Entry64(pub u64);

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
pub type RefCount = u8;

/// Hardware/memory callbacks for leaf copy-on-write fault resolution.
pub trait CowLeafOps {
    fn get_ref_count(&self, page: u64) -> RefCount;
    fn copy_to_fresh_page(&mut self, old_phys: u64) -> u64;
    fn release_page(&mut self, page: u64);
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
