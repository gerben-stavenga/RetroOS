//! Pure, safe x86 paging core: PTE encoding/ownership, PAE PDPTE sanitization,
//! recursive page-table layout arithmetic, COW `share_and_copy`, leaf COW,
//! mapping replacement, and leaf-table teardown.
//!
//! Zero `unsafe`, zero raw pointers, zero proof annotations.
//! Compiled directly by Bazel into `arch-metal` & `arch-vm`, and translated
//! into Lean 4 by Charon + Aeneas for formal verification in `arch-x86/lean/`.
//!
//! ## Address space layout
//!
//! ```text
//! 0x00000000 - 0xBFFFFFFF  User space (3 GB, 3 root entries)
//! 0xC0000000 - 0xC07FFFFF  Recursive page tables (8 MB)
//! 0xC0800000 - 0xC09FFFFF  PML4 region (2 MB, compat mode only)
//! 0xC0A00000 - 0xC0AFFFFF  Low memory (1 MB, VGA/BIOS identity map)
//! 0xC0B00000 - ...         Kernel code/data
//! 512 GiB - 128 TiB        Sparse 64-bit user mappings (PML4[1..256])
//! ```
//!
//! ## Recursive mapping
//!
//! One entry in the root page table points back to itself, exposing the entire
//! hierarchy as a flat array at `0xC0000000`:
//! - `entries[i]` = page table entry for virtual page `i`
//! - `parent_index(i) = PAGE_TABLE_BASE_IDX + i / epp`
//!
//! The recursive entry is the fixed point of `parent_index` and divides
//! `entries[]` into user (below) and kernel (at/above). All operations — fork,
//! COW, free, fault handling — are generic over `<E: Entry>` (`epp = 1024` for
//! 32-bit legacy, `512` for 64-bit PAE/compat).
//!
//! ## Constant root & modes
//!
//! - **Legacy (i386, 2-level)**: `PD[0..767]` user PTs, `PD[768]` recursive,
//!   `PD[770]` kernel PT. `CR3 = PD phys`.
//! - **Compat (x86-64, 4-level)**: `PML4[0] -> PDPT`, `PML4[1..256]` sparse
//!   64-bit user trees (COW-shared on fork). `PDPT[0..2]` user PDs, `PDPT[3]`
//!   recursive, `PDPT[4]` PML4 back-pointer, `PDPT[5]` kernel PT. `CR3 = PML4`.
//! - **PAE (3-level)**: same virtual `PDPT` as compat, plus a separate 32-byte
//!   hardware PDPT in `CR3` (synced on context switch / TLB flush, with
//!   `PDPT[0..2]` deshared on fork because PAE hardware ignores R/W on PDPTEs).

#![cfg_attr(charon_extract, forbid(unsafe_code))]

pub(crate) mod flags {
    pub const PRESENT: u64 = 1 << 0;
    pub const READ_WRITE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const WRITE_THROUGH: u64 = 1 << 3;
    pub const CACHE_DISABLE: u64 = 1 << 4;
    pub const ACCESSED: u64 = 1 << 5;
    pub const DIRTY: u64 = 1 << 6;
    /// Leaf-PTE PAT bit (bit 7 in a 4 KB PTE). With PWT/PCD clear it selects
    /// PAT entry 4, which `enable_wc_pat` programs to Write-Combining.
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

pub(crate) const ADDR_MASK_32: u64 = 0xFFFF_F000;
pub(crate) const ADDR_MASK_64: u64 = 0x000F_FFFF_FFFF_F000;

/// Recursive mapping base page index (`0xC000_0000 / 4096`).
pub(crate) const PAGE_TABLE_BASE_IDX: usize = 0xC0000;

#[derive(Copy, Clone, Default)]
#[repr(transparent)]
pub(crate) struct Entry32(pub(crate) u32);

#[derive(Copy, Clone, Default)]
#[repr(C, align(8))]
pub(crate) struct Entry64(pub(crate) u64);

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
    fn set_present(&mut self, v: bool) { self.set_flag(flags::PRESENT, v); }
    #[inline]
    fn set_hw_writable(&mut self, v: bool) { self.set_flag(flags::READ_WRITE, v); }
    #[inline]
    fn new(page: u64, hw_writable: bool, user: bool) -> Self {
        let mut raw = (page << 12) | flags::PRESENT;
        if hw_writable { raw |= flags::READ_WRITE; }
        if user { raw |= flags::USER; }
        Self::from_raw(raw)
    }
    #[inline]
    fn from_ne_bytes(bytes: &[u8]) -> Self {
        if Self::is_pae() {
            Self::from_raw(u64::from_ne_bytes(bytes[..8].try_into().unwrap()))
        } else {
            Self::from_raw(u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as u64)
        }
    }
    #[inline]
    fn write_ne_bytes(self, bytes: &mut [u8]) {
        if Self::is_pae() {
            bytes[..8].copy_from_slice(&self.raw().to_ne_bytes());
        } else {
            bytes[..4].copy_from_slice(&(self.raw() as u32).to_ne_bytes());
        }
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
    pub(crate) fn page_num(self) -> u64 {
        ((self.0 as u64) & ADDR_MASK_32) >> 12
    }
}

impl Entry64 {
    #[inline]
    pub(crate) fn page_num(self) -> u64 {
        (self.0 & ADDR_MASK_64) >> 12
    }

    #[inline]
    pub(crate) fn is_present(self) -> bool {
        (self.0 & flags::PRESENT) != 0
    }

    #[inline]
    pub(crate) fn is_no_access(self) -> bool {
        (self.0 & flags::NO_ACCESS) != 0
    }

    #[inline]
    pub(crate) fn is_foreign(self) -> bool {
        (self.0 & flags::FOREIGN) != 0
    }

    #[inline]
    pub(crate) fn clear_hw_writable(self) -> Entry64 {
        Entry64(self.0 & !flags::READ_WRITE)
    }

    #[inline]
    pub(crate) fn with_hw_writable(self) -> Entry64 {
        Entry64(self.0 | flags::READ_WRITE)
    }

    #[inline]
    pub(crate) fn owns_frame(self) -> bool {
        let raw = self.0;
        ((raw & flags::PRESENT) != 0 || (raw & flags::NO_ACCESS) != 0)
            && (raw & flags::FOREIGN) == 0
    }
}

/// Legacy PAE reserves bit 63 even with NXE enabled. A present entry's full
/// directory address must fit MAXPHYADDR. An absent entry becomes zero.
#[inline]
pub(crate) fn encode_pae_pdpte(raw: u64, physical_bits: u32) -> Option<u64> {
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
pub(crate) fn parent_index_for_epp(idx: usize, epp: usize) -> usize {
    PAGE_TABLE_BASE_IDX + idx / epp
}

/// Index of the recursive entry — the unique fixed point of `parent_index`
/// dividing `entries[]` into user (below) and kernel (at/above).
#[inline]
pub(crate) fn recursive_idx_for_mode(levels: usize, epp: usize) -> usize {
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
pub(crate) fn root_base_for_mode(levels: usize, epp: usize) -> usize {
    (recursive_idx_for_mode(levels, epp) - PAGE_TABLE_BASE_IDX) * epp
}

use arch_abi::PAGE_SIZE;
use arch_abi::backend::{PageSupply, SupplyMemOps};
use arch_abi::page_supply::{FrameOwnership, PageInput};

/// Unified hardware/memory callbacks for low-4 GiB and kernel page-table operations.
/// Non-table hardware primitives required by the pure paging core.
/// The active recursive page-table slice `&mut [E]` is passed directly.
pub(crate) trait PagingOps<E: Entry> {
    fn publish_kernel_root(&mut self, slot: usize, entry: E);
    fn temp_swap_in<'a>(&'a mut self, entries: &mut [E], page: u64) -> (u64, &'a mut [u8; PAGE_SIZE]);
    fn invlpg(&mut self, page_idx: usize);
    fn invalidate_tlb(&mut self);
    fn flush_tlb(&mut self, cpu: &mut CpuPaging, entries: &mut [E]);
    fn write_cr3(&mut self, cr3: u64);
}

#[inline]
fn release_page_low<E: Entry, H: PagingOps<E>>(entries: &mut [E], supply: &mut PageSupply, hw: &mut H, page: u64) {
    struct LinkWriter<'a, E: Entry, H: PagingOps<E>>(&'a mut [E], &'a mut H);
    impl<E: Entry, H: PagingOps<E>> SupplyMemOps for LinkWriter<'_, E, H> {
        fn read_link(&mut self, _page: u64) -> u64 { unreachable!() }
        fn write_link(&mut self, page: u64, next: u64) {
            let (saved, buf) = self.1.temp_swap_in(self.0, page);
            buf[..8].copy_from_slice(&next.to_ne_bytes());
            let _ = self.1.temp_swap_in(self.0, saved);
        }
    }
    supply.release_page(page, &mut LinkWriter(entries, hw));
}

#[inline]
fn zero_phys_page_low<E: Entry, H: PagingOps<E>>(entries: &mut [E], hw: &mut H, frame: u64) {
    let (saved, buf) = hw.temp_swap_in(entries, frame);
    buf.fill(0);
    let _ = hw.temp_swap_in(entries, saved);
}

#[inline(never)]
fn copy_phys_page_low<E: Entry, H: PagingOps<E>>(entries: &mut [E], hw: &mut H, src: u64, dst: u64) {
    let mut tmp = [0u8; PAGE_SIZE];
    let (saved, buf) = hw.temp_swap_in(entries, src);
    tmp.copy_from_slice(buf);
    let (_, buf) = hw.temp_swap_in(entries, dst);
    buf.copy_from_slice(&tmp);
    let _ = hw.temp_swap_in(entries, saved);
}

#[inline]
fn share_and_copy_from_phys_low<E: Entry, H: PagingOps<E>>(
    entries: &mut [E],
    ownership: FrameOwnership,
    hw: &mut H,
    old_phys: u64,
    child_base: usize,
) {
    let n = E::epp();
    let sz = PAGE_SIZE / n;
    let (saved, buf) = hw.temp_swap_in(entries, old_phys);
    let mut i = 0;
    while i < n {
        let off = i * sz;
        let mut e = E::from_ne_bytes(&buf[off..off + sz]);
        if e.owns_frame_entry() {
            e = e.clear_hw_writable_entry();
            e.write_ne_bytes(&mut buf[off..off + sz]);
            ownership.retain(e.page());
        }
        entries[child_base + i] = e;
        i += 1;
    }
    let _ = hw.temp_swap_in(entries, saved);
}

#[inline]
#[must_use]
pub(crate) fn write_entry<E: Entry, H: PagingOps<E>>(entries: &mut [E], hw: &mut H, idx: usize, incoming: E) -> E {
    let (outgoing, root_slot) = write_live_entry(entries, idx, incoming);
    if let Some(slot) = root_slot {
        hw.publish_kernel_root(slot, incoming);
    }
    outgoing
}

/// Generic COW for a single leaf PTE (`Entry32` or `Entry64`):
/// - Sole owner (`ref_count == 1` and not `FOREIGN`): promote in place.
/// - Shared or `FOREIGN`: copy contents to a fresh frame, remap writable,
///   and release the displaced frame if it was owned.
fn cow_leaf<E: Entry, H: PagingOps<E>>(
    entries: &mut [E],
    supply: &mut PageSupply,
    input: &mut PageInput,
    hw: &mut H,
    idx: usize,
) {
    let old = entries[idx];
    let old_phys = old.page();
    if supply.ownership.references(old_phys) == 1 && !old.is_foreign_entry() {
        let _ = write_entry(entries, hw, idx, old.with_hw_writable_entry());
        return;
    }
    let new_phys = supply.take_page(input).expect("mapping has no supplied backing page");
    copy_phys_page_low(entries, hw, old_phys, new_phys);
    let _ = write_entry(entries, hw, idx, old.remap_writable_entry(new_phys));
    if old.owns_frame_entry() {
        release_page_low(entries, supply, hw, old_phys);
    }
}

/// Drain every present or `NO_ACCESS` entry in a sole-owned leaf PT (`Entry32` or `Entry64`),
/// clearing each slot and releasing owned frames (never releasing `FOREIGN`).
pub(crate) fn free_leaf_table<E: Entry, H: PagingOps<E>>(
    entries: &mut [E],
    supply: &mut PageSupply,
    hw: &mut H,
    child_base: usize,
    epp: usize,
) {
    let mut j = 0;
    while j < epp {
        let e = entries[child_base + j];
        if e.present() || e.is_no_access_entry() {
            let _ = write_entry(entries, hw, child_base + j, E::default());
            if e.owns_frame_entry() {
                release_page_low(entries, supply, hw, e.page());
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
pub(crate) trait HighTableOps {
    fn read_root(&self, index: usize) -> Entry64;
    fn write_root(&mut self, index: usize, entry: Entry64);
    fn temp_swap_in<'a>(&'a mut self, page: u64) -> (u64, &'a mut [u8; PAGE_SIZE]);
    fn invalidate_tlb(&mut self);
}

#[inline]
pub(crate) fn high_read_table<H: HighTableOps>(hw: &mut H, frame: u64, index: usize) -> Entry64 {
    let (saved, buf) = hw.temp_swap_in(frame);
    let off = index * 8;
    let entry = Entry64(u64::from_ne_bytes(buf[off..off + 8].try_into().unwrap()));
    let _ = hw.temp_swap_in(saved);
    entry
}

#[inline]
pub(crate) fn high_write_table<H: HighTableOps>(hw: &mut H, frame: u64, index: usize, entry: Entry64) {
    let (saved, buf) = hw.temp_swap_in(frame);
    let off = index * 8;
    buf[off..off + 8].copy_from_slice(&entry.0.to_ne_bytes());
    let _ = hw.temp_swap_in(saved);
}

#[inline]
pub(crate) fn high_fill_table<H: HighTableOps>(hw: &mut H, frame: u64, fill: Entry64) {
    let (saved, buf) = hw.temp_swap_in(frame);
    let bytes = fill.0.to_ne_bytes();
    let mut index = 0;
    while index < 512 {
        buf[index * 8..index * 8 + 8].copy_from_slice(&bytes);
        index += 1;
    }
    let _ = hw.temp_swap_in(saved);
}

#[inline(never)]
pub(crate) fn high_copy_phys_page<H: HighTableOps>(hw: &mut H, src: u64, dst: u64) {
    let mut tmp = [0u8; PAGE_SIZE];
    let (saved, buf) = hw.temp_swap_in(src);
    tmp.copy_from_slice(buf);
    let (_, buf) = hw.temp_swap_in(dst);
    buf.copy_from_slice(&tmp);
    let _ = hw.temp_swap_in(saved);
}

#[inline]
pub(crate) fn release_page_high<H: HighTableOps>(supply: &mut PageSupply, hw: &mut H, page: u64) {
    struct LinkWriter<'a, H: HighTableOps>(&'a mut H);
    impl<H: HighTableOps> SupplyMemOps for LinkWriter<'_, H> {
        fn read_link(&mut self, _page: u64) -> u64 { unreachable!() }
        fn write_link(&mut self, page: u64, next: u64) {
            let (saved, buf) = self.0.temp_swap_in(page);
            buf[..8].copy_from_slice(&next.to_ne_bytes());
            let _ = self.0.temp_swap_in(saved);
        }
    }
    supply.release_page(page, &mut LinkWriter(hw));
}

/// Share `PML4[1..255]` between the active process and `child_slots[0..255]`,
/// clearing `READ_WRITE` and retaining refcounts on present entries, then flush TLB.
pub(crate) fn high_fork_core<H: HighTableOps>(ownership: FrameOwnership, child_slots: &mut [Entry64], hw: &mut H) {
    let mut index: usize = 1;
    while index < 256 && (index - 1) < child_slots.len() {
        let mut entry = hw.read_root(index);
        if entry.is_present() {
            entry = entry.clear_hw_writable();
            ownership.retain(entry.page_num());
            hw.write_root(index, entry);
        }
        child_slots[index - 1] = entry;
        index += 1;
    }
    hw.invalidate_tlb();
}

/// Release a leaf (level 0) 64-bit sparse entry: skips non-present non-`RESERVED` and `FOREIGN`.
fn high_release_l0<H: HighTableOps>(supply: &mut PageSupply, entry: Entry64, hw: &mut H) {
    if !entry.is_present() && !entry.is_no_access() {
        return;
    }
    if entry.is_foreign() {
        return;
    }
    release_page_high(supply, hw, entry.page_num());
}

/// Release a level-1 (PT) 64-bit sparse entry: if present & sole-owned, drain all 512 leaves.
fn high_release_l1<H: HighTableOps>(supply: &mut PageSupply, entry: Entry64, hw: &mut H) {
    if !entry.is_present() {
        return;
    }
    let page = entry.page_num();
    if supply.ownership.references(page) == 1 {
        let mut index: usize = 0;
        while index < 512 {
            let child = high_read_table(hw, page, index);
            high_release_l0(supply, child, hw);
            index += 1;
        }
    }
    release_page_high(supply, hw, page);
}

/// Release a level-2 (PD) 64-bit sparse entry: if present & sole-owned, drain all 512 PTs.
fn high_release_l2<H: HighTableOps>(supply: &mut PageSupply, entry: Entry64, hw: &mut H) {
    if !entry.is_present() {
        return;
    }
    let page = entry.page_num();
    if supply.ownership.references(page) == 1 {
        let mut index: usize = 0;
        while index < 512 {
            let child = high_read_table(hw, page, index);
            high_release_l1(supply, child, hw);
            index += 1;
        }
    }
    release_page_high(supply, hw, page);
}

/// Release a level-3 (PDPT / PML4 child) 64-bit sparse entry: if present & sole-owned, drain all 512 PDs.
fn high_release_l3<H: HighTableOps>(supply: &mut PageSupply, entry: Entry64, hw: &mut H) {
    if !entry.is_present() {
        return;
    }
    let page = entry.page_num();
    if supply.ownership.references(page) == 1 {
        let mut index: usize = 0;
        while index < 512 {
            let child = high_read_table(hw, page, index);
            high_release_l2(supply, child, hw);
            index += 1;
        }
    }
    release_page_high(supply, hw, page);
}

/// Dispatch `high_paging.rs::release(entry, level)` for `level ∈ 0..=3`.
pub(crate) fn high_release_core<H: HighTableOps>(supply: &mut PageSupply, entry: Entry64, level: u32, hw: &mut H) {
    match level {
        0 => high_release_l0(supply, entry, hw),
        1 => high_release_l1(supply, entry, hw),
        2 => high_release_l2(supply, entry, hw),
        _ => high_release_l3(supply, entry, hw),
    }
}

/// Clean all 64-bit sparse mappings (`PML4[1..255]`) of the active process, leaving
/// `PML4[0]` (32-bit user + 1 GiB kernel) and `PML4[256..511]` untouched, then flush TLB.
pub(crate) fn high_clean_core<H: HighTableOps>(supply: &mut PageSupply, hw: &mut H) {
    let mut index: usize = 1;
    while index < 256 {
        let entry = hw.read_root(index);
        hw.write_root(index, Entry64(0));
        high_release_l3(supply, entry, hw);
        index += 1;
    }
    hw.invalidate_tlb();
}

/// Return a private writable child table for `entry`:
/// - Non-present (`RESERVED` uniform marker): expand into a fresh 512-entry table filled with `*entry`.
/// - Present & shared (`ref_count > 1`): allocate a fresh table, share-and-copy all 512 children,
///   release the old table reference, and repoint `*entry` to the new table.
/// - Present & sole-owned: promote `*entry` to hardware writable.
pub(crate) fn high_table_core<H: HighTableOps>(
    supply: &mut PageSupply,
    input: &mut PageInput,
    entry: &mut Entry64,
    hw: &mut H,
) -> Option<u64> {
    let cur = *entry;
    if !cur.is_present() {
        let page = supply.take_page(input)?;
        high_fill_table(hw, page, cur);
        *entry = Entry64((page << 12) | flags::PRESENT | flags::READ_WRITE | flags::USER);
        return Some(page);
    }
    let old_page = cur.page_num();
    if supply.ownership.references(old_page) > 1 {
        let page = supply.take_page(input)?;
        high_fill_table(hw, page, Entry64(0));
        let mut index: usize = 0;
        while index < 512 {
            let mut child = high_read_table(hw, old_page, index);
            if child.owns_frame() {
                child = child.clear_hw_writable();
                supply.ownership.retain(child.page_num());
                high_write_table(hw, old_page, index, child);
            }
            high_write_table(hw, page, index, child);
            index += 1;
        }
        release_page_high(supply, hw, old_page);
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
pub(crate) enum CoreCpuMode {
    Legacy,
    Pae,
    Compat,
}

/// 32-byte aligned hardware PAE PDPT shadow table loaded into CR3 in PAE mode.
#[derive(Copy, Clone)]
#[repr(C, align(32))]
pub(crate) struct HwPdpt(pub(crate) [u64; 4]);

/// Per-CPU paging state (mode, hardware features, PAE PDPT shadow, kernel-root generation).
#[derive(Copy, Clone)]
#[repr(C)]
pub struct CpuPaging {
    pub(crate) hw_pdpt: HwPdpt,
    pub(crate) mode: CoreCpuMode,
    pub(crate) wc_pat_enabled: bool,
    pub(crate) nx_enabled: bool,
    pub(crate) kernel_generation: u32,
}

impl CpuPaging {
    pub(crate) const fn new() -> Self {
        Self {
            hw_pdpt: HwPdpt([0; 4]),
            mode: CoreCpuMode::Legacy,
            wc_pat_enabled: false,
            nx_enabled: false,
            kernel_generation: 0,
        }
    }

    #[inline]
    pub fn is_pae(&self) -> bool {
        self.mode != CoreCpuMode::Legacy
    }

    #[inline]
    pub fn wc_pat_enabled(&self) -> bool {
        self.wc_pat_enabled
    }

    #[inline]
    pub fn nx_enabled(&self) -> bool {
        self.nx_enabled
    }

    #[inline]
    pub(crate) fn set_long_mode_active(&mut self, active: bool) {
        self.mode = if active { CoreCpuMode::Compat } else { CoreCpuMode::Pae };
    }

    #[inline]
    pub(crate) fn geometry(&self) -> ModeGeometry {
        mode_geometry_core(self.mode)
    }

    #[inline]
    pub(crate) fn recursive_idx(&self) -> usize {
        let g = self.geometry();
        recursive_idx_for_mode(g.levels, g.epp)
    }

    #[inline]
    pub(crate) fn root_base(&self) -> usize {
        let g = self.geometry();
        root_base_for_mode(g.levels, g.epp)
    }
}

/// Geometry derived from `CoreCpuMode`: recursive levels, entries per page,
/// whether PAE 64-bit entries are active, and whether Long Mode (`EFER.LMA`)
/// is active.
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) struct ModeGeometry {
    pub levels: usize,
    pub epp: usize,
    pub is_pae: bool,
    pub is_long: bool,
}

/// Derive paging geometry and CPU mode flags from `CoreCpuMode`.
pub(crate) fn mode_geometry_core(mode: CoreCpuMode) -> ModeGeometry {
    match mode {
        CoreCpuMode::Legacy => ModeGeometry { levels: 2, epp: 1024, is_pae: false, is_long: false },
        CoreCpuMode::Pae => ModeGeometry { levels: 3, epp: 512, is_pae: true, is_long: false },
        CoreCpuMode::Compat => ModeGeometry { levels: 4, epp: 512, is_pae: true, is_long: true },
    }
}

/// Result of deciding whether an exit requires toggling between PAE and Compat.
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) struct ModeToggleDecision {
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
pub(crate) fn decide_mode_toggle_core(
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

/// Compute the exact hardware CR3 root physical address for `mode`.
fn target_cr3_for_mode(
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

/// Enforce mode-appropriate `USER` bits on virtual `ROOT[0..3]`, sanitize `cpu.hw_pdpt`
/// in PAE/Compat mode via `encode_pae_pdpte`, and load the exact target `CR3` (flushing the TLB).
pub(crate) fn sync_and_load_cr3<E: Entry, H: PagingOps<E>>(
    cpu: &mut CpuPaging,
    entries: &mut [E],
    phys_bits: u32,
    root_pd_phys: u64,
    hw_pdpt_phys: u64,
    pml4_phys: u64,
    hw: &mut H,
) -> bool {
    let ok = sync_pae_hw_pdpt_core(cpu, entries, phys_bits);
    if ok {
        let cr3 = target_cr3_for_mode(cpu.mode, root_pd_phys, hw_pdpt_phys, pml4_phys);
        hw.write_cr3(cr3);
    }
    ok
}

/// Sync PAE/Compat `USER` bits on virtual `ROOT[0..3]` and sanitize `cpu.hw_pdpt`
/// directly on `entries` (no-op in Legacy mode).
pub(crate) fn sync_pae_hw_pdpt_core<E: Entry>(
    cpu: &mut CpuPaging,
    entries: &mut [E],
    phys_bits: u32,
) -> bool {
    if !E::is_pae() { return true; }
    let root = cpu.root_base();
    let mut ok = true;
    match cpu.mode {
        CoreCpuMode::Legacy => {}
        CoreCpuMode::Pae => {
            let mut i: usize = 0;
            while i < 3 && root + i < entries.len() {
                if entries[root + i].present() {
                    entries[root + i] = E::from_raw(entries[root + i].raw() & !flags::USER);
                }
                i += 1;
            }
            let mut j: usize = 0;
            while ok && j < 4 && root + j < entries.len() {
                match encode_pae_pdpte(entries[root + j].raw(), phys_bits) {
                    Some(v) => cpu.hw_pdpt.0[j] = v,
                    None => ok = false,
                }
                j += 1;
            }
        }
        CoreCpuMode::Compat => {
            let mut i: usize = 0;
            while i < 3 && root + i < entries.len() {
                if entries[root + i].present() {
                    entries[root + i] = E::from_raw(entries[root + i].raw() | flags::USER);
                }
                i += 1;
            }
            let mut j: usize = 0;
            while ok && j < 4 && root + j < entries.len() {
                match encode_pae_pdpte(entries[root + j].raw(), phys_bits) {
                    Some(v) => cpu.hw_pdpt.0[j] = v,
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

/// Generic COW for a single entry (leaf data page or page-table entry).
pub(crate) fn cow_entry_core<E: Entry, H: PagingOps<E>>(
    cpu: &mut CpuPaging,
    entries: &mut [E],
    supply: &mut PageSupply,
    input: &mut PageInput,
    hw: &mut H,
    idx: usize,
) {
    if idx < PAGE_TABLE_BASE_IDX {
        cow_leaf(entries, supply, input, hw, idx);
        hw.invlpg(idx);
        return;
    }
    let cur = entries[idx];
    let old_phys = cur.page();
    if supply.ownership.references(old_phys) == 1 && !cur.is_foreign_entry() {
        let _ = write_entry(entries, hw, idx, cur.with_hw_writable_entry());
        hw.invalidate_tlb();
        return;
    }
    let child_base = (idx - PAGE_TABLE_BASE_IDX) * E::epp();
    let user_bit = cur.raw() & flags::USER;
    let new_p = supply.take_page(input).expect("COW has no supplied backing page");
    let new_entry = E::from_raw((new_p << 12) | flags::PRESENT | flags::READ_WRITE | user_bit);
    let _ = write_entry(entries, hw, idx, new_entry);
    hw.invalidate_tlb();
    share_and_copy_from_phys_low(entries, supply.ownership, hw, old_phys, child_base);
    if cur.owns_frame_entry() {
        release_page_low(entries, supply, hw, old_phys);
    }
    hw.flush_tlb(cpu, entries);
}

/// Generic fork of the low user root (`PD[0..768]` in legacy, `PDPT[0..3]` in PAE/compat).
pub(crate) fn fork_core<E: Entry, H: PagingOps<E>>(
    cpu: &mut CpuPaging,
    entries: &mut [E],
    supply: &mut PageSupply,
    input: &mut PageInput,
    dst: &mut [E],
    hw: &mut H,
) {
    let levels = if E::is_pae() { 3 } else { 2 };
    let root = root_base_for_mode(levels, E::epp());
    let user_count = recursive_idx_for_mode(levels, E::epp()) - root;
    let mut i: usize = 0;
    while i < user_count && i < dst.len() {
        let mut e = entries[root + i];
        if e.owns_frame_entry() {
            e = e.clear_hw_writable_entry();
            let _ = write_entry(entries, hw, root + i, e);
            supply.ownership.retain(e.page());
        }
        dst[i] = e;
        i += 1;
    }
    if E::is_pae() {
        hw.invalidate_tlb();
        if cpu.mode == CoreCpuMode::Pae {
            let mut j: usize = 0;
            while j < user_count {
                let e = entries[root + j];
                if e.present() && !e.hw_writable() {
                    cow_entry_core(cpu, entries, supply, input, hw, root + j);
                }
                j += 1;
            }
        }
    }
    hw.flush_tlb(cpu, entries);
}

/// If `idx` addresses a kernel-half root slot (`PD[769..1024]` or `PDPT[5..512]`),
/// returns its root-table slot index for cross-core `KERNEL_ROOT` publication.
#[inline]
pub(crate) fn kernel_root_slot<E: Entry>(idx: usize) -> Option<usize> {
    let (levels, first) = if E::is_pae() { (3, 5) } else { (2, 769) };
    let epp = E::epp();
    let root_base = root_base_for_mode(levels, epp);
    if idx >= root_base + first && idx < root_base + epp {
        Some(idx - root_base)
    } else {
        None
    }
}

/// Atomically replace `entries[idx]` with `incoming`, returning `(outgoing, kernel_root_slot)`.
/// Store first so a COW fault on a recursively mapped table keeps the outgoing frame alive.
#[inline]
#[must_use]
pub(crate) fn write_live_entry<E: Entry>(entries: &mut [E], idx: usize, incoming: E) -> (E, Option<usize>) {
    let outgoing = E::from_raw(entries[idx].swap(incoming.raw()));
    (outgoing, kernel_root_slot::<E>(idx))
}

fn replace_mapping_low<E: Entry, H: PagingOps<E>>(entries: &mut [E], supply: &mut PageSupply, hw: &mut H, idx: usize, incoming: E) {
    let outgoing = write_entry(entries, hw, idx, incoming);
    if outgoing.owns_frame_entry() {
        release_page_low(entries, supply, hw, outgoing.page());
    }
}

fn free_pt_core<E: Entry, H: PagingOps<E>>(entries: &mut [E], supply: &mut PageSupply, hw: &mut H, pt_idx: usize) {
    let cur = entries[pt_idx];
    if !cur.present() { return; }
    let phys = cur.page();
    if supply.ownership.references(phys) == 1 {
        if !cur.hw_writable() {
            let _ = write_entry(entries, hw, pt_idx, cur.with_hw_writable_entry());
            hw.invalidate_tlb();
        }
        let epp = E::epp();
        let child_base = (pt_idx - PAGE_TABLE_BASE_IDX) * epp;
        free_leaf_table(entries, supply, hw, child_base, epp);
    }
    replace_mapping_low(entries, supply, hw, pt_idx, E::default());
}

fn free_pd_core<E: Entry, H: PagingOps<E>>(entries: &mut [E], supply: &mut PageSupply, hw: &mut H, pd_idx: usize) {
    let cur = entries[pd_idx];
    if !cur.present() { return; }
    let phys = cur.page();
    if supply.ownership.references(phys) == 1 {
        if !cur.hw_writable() {
            let _ = write_entry(entries, hw, pd_idx, cur.with_hw_writable_entry());
            hw.invalidate_tlb();
        }
        let epp = E::epp();
        let child_base = (pd_idx - PAGE_TABLE_BASE_IDX) * epp;
        let mut j: usize = 0;
        while j < epp {
            free_pt_core(entries, supply, hw, child_base + j);
            j += 1;
        }
    }
    replace_mapping_low(entries, supply, hw, pd_idx, E::default());
}

/// Swap saved user root entries (`PD[0..768]` or `PDPT[0..3]`) with the live
/// constant root page at `live[root..root + user_count]`.
pub(crate) fn swap_user_root_core<E: Entry>(saved: &mut [E], live: &mut [E]) {
    let levels = if E::is_pae() { 3 } else { 2 };
    let root = root_base_for_mode(levels, E::epp());
    let user_count = recursive_idx_for_mode(levels, E::epp()) - root;
    let mut i: usize = 0;
    while i < user_count && i < saved.len() && root + i < live.len() {
        let tmp = saved[i];
        saved[i] = live[root + i];
        live[root + i] = tmp;
        i += 1;
    }
}

/// Generic teardown of all low 3 GiB user mappings.
pub(crate) fn free_user_core<E: Entry, H: PagingOps<E>>(entries: &mut [E], supply: &mut PageSupply, hw: &mut H) {
    let levels = if E::is_pae() { 3 } else { 2 };
    let root = root_base_for_mode(levels, E::epp());
    let user_count = recursive_idx_for_mode(levels, E::epp()) - root;
    let mut i: usize = 0;
    while i < user_count {
        if E::is_pae() {
            free_pd_core(entries, supply, hw, root + i);
        } else {
            free_pt_core(entries, supply, hw, root + i);
        }
        i += 1;
    }
    hw.invalidate_tlb();
}

// ============================================================================
// Kernel W^X Hardening & Privileged Entry Construction
// ============================================================================

/// Generic W^X kernel section hardening over `&mut [E]`.
pub(crate) fn harden_kernel<E: Entry, H: PagingOps<E>>(
    cpu: &CpuPaging,
    entries: &mut [E],
    text_start_page: usize,
    text_end_page: usize,
    rodata_end_page: usize,
    data_start_page: usize,
    data_end_page: usize,
    hw: &mut H,
) {
    let mut i = text_start_page;
    while i < text_end_page && i < entries.len() {
        entries[i] = E::from_raw((entries[i].raw() & !flags::READ_WRITE) | flags::SOFT_RO);
        i += 1;
    }
    let nx = E::is_pae() && cpu.nx_enabled;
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
fn build_kernel_entry<E: Entry>(ppage: u64, mode: arch_abi::KernelMapMode) -> E {
    let base = (ppage << 12) | flags::PRESENT | flags::READ_WRITE | flags::FOREIGN;
    match mode {
        arch_abi::KernelMapMode::Unmap => E::from_raw(flags::CACHE_DISABLE),
        arch_abi::KernelMapMode::Cacheable => E::from_raw(base),
        arch_abi::KernelMapMode::Uncached => E::from_raw(base | flags::CACHE_DISABLE),
        arch_abi::KernelMapMode::WriteCombine => E::from_raw(base | flags::WRITE_COMBINE),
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
pub(crate) const NUM_ENTRIES: usize = 0x10_0000;

/// First leaf index a kernel mapping may write: `LOW_MEM_BASE / PAGE_SIZE`.
/// Below it lie user space, the recursive page-table window and the
/// compat-mode PML4 region.
const KERNEL_LEAF_FIRST: usize = arch_abi::LOW_MEM_BASE / arch_abi::PAGE_SIZE;

/// Physical windows the ring-1 kernel may remap (`MAP_KERNEL_PHYSICAL`), as
/// page ranges `[FIRST, END)`, derived directly from `arch_abi`.
const LOW_WINDOW_FIRST: usize = arch_abi::LOW_MEM_BASE / arch_abi::PAGE_SIZE;
pub(crate) const LOW_WINDOW_END: usize = LOW_WINDOW_FIRST + 0x100;
const DEVICE_WINDOW_FIRST: usize = arch_abi::DEVICE_WINDOW_BASE / arch_abi::PAGE_SIZE;
const DEVICE_WINDOW_END: usize = arch_abi::DEVICE_WINDOW_END / arch_abi::PAGE_SIZE;
const FB_WINDOW_FIRST: usize = arch_abi::FB_WINDOW_BASE / arch_abi::PAGE_SIZE;
pub(crate) const FB_WINDOW_END: usize = arch_abi::FB_WINDOW_END / arch_abi::PAGE_SIZE;
const USB_WINDOW_FIRST: usize = arch_abi::USB_WINDOW_BASE / arch_abi::PAGE_SIZE;
const USB_WINDOW_END: usize = arch_abi::USB_WINDOW_END / arch_abi::PAGE_SIZE;

/// Largest frame number a 32-bit entry can address.
const FRAME_LIMIT_32: u64 = 0x10_0000;
/// Largest frame number a 64-bit entry can address (52-bit physical).
const FRAME_LIMIT_64: u64 = 0x100_0000_0000;

// Explicit comparisons: Aeneas does not model `Range::contains`.
#[allow(clippy::manual_range_contains)]
#[inline]
fn is_kernel_leaf(vpage: usize) -> bool {
    vpage >= KERNEL_LEAF_FIRST && vpage < NUM_ENTRIES
}

/// Whether pages `[vpage, vpage + count)` lie inside one ring-1 physical
/// window. Those windows are disjoint from the kernel image, the heap, the
/// physical aperture, the LAPIC/HPET/IOAPIC pages and the page tables.
pub(crate) fn ring1_window(vpage: usize, count: usize) -> bool {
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
pub(crate) struct KernelWrite<E: Entry> {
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
pub(crate) fn kernel_leaf<E: Entry>(vpage: usize, raw: u64) -> Option<KernelWrite<E>> {
    if !is_kernel_leaf(vpage) { return None; }
    Some(KernelWrite { index: vpage, entry: E::from_raw(raw & !flags::USER) })
}

/// Install `table` as the supervisor page table covering kernel page `vpage`.
pub(crate) fn kernel_table<E: Entry>(vpage: usize, table: u64) -> Option<KernelWrite<E>> {
    if !is_kernel_leaf(vpage) || table >= E::frame_limit() { return None; }
    let raw = (table << 12) | flags::PRESENT | flags::READ_WRITE | flags::FOREIGN;
    let index = parent_index_for_epp(vpage, E::epp());
    Some(KernelWrite { index, entry: E::from_raw(raw) })
}

// ============================================================================
// Pure generic kernel/heap mapping operations over the recursive page-table view
// ============================================================================

fn replace_kernel<E: Entry, H: PagingOps<E>>(entries: &mut [E], supply: &mut PageSupply, hw: &mut H, write: KernelWrite<E>) {
    let old = write_entry(entries, hw, write.index(), write.entry());
    if old.owns_frame_entry() {
        release_page_low(entries, supply, hw, old.page());
    }
}

/// True iff `idx` and all its ancestor page-table entries are present.
fn is_present<E: Entry>(entries: &[E], idx: usize) -> bool {
    let pd = parent_index_for_epp(idx, E::epp());
    if E::is_pae() {
        let pdpt = parent_index_for_epp(pd, E::epp());
        entries[pdpt].present() && entries[pd].present() && entries[idx].present()
    } else {
        entries[pd].present() && entries[idx].present()
    }
}

/// Check whether a kernel leaf page is resident and hardware-writable.
pub(crate) fn kernel_page_resident<E: Entry>(entries: &[E], page: usize) -> bool {
    is_present(entries, page) && entries[page].hw_writable()
}

/// Unmap `[start, start + count)` from the kernel image.
pub(crate) fn unmap_kernel_image<E: Entry, H: PagingOps<E>>(entries: &mut [E], hw: &mut H, start: usize, count: usize) -> bool {
    let mut ok = true;
    let mut i: usize = 0;
    while i < count && ok {
        let vpage = start + i;
        if let Some(w) = kernel_leaf::<E>(vpage, 0) {
            let _ = write_entry(entries, hw, w.index(), w.entry());
            hw.invlpg(vpage);
        } else {
            ok = false;
        }
        i += 1;
    }
    ok
}

/// Release present heap pages in `[start, start + count)`.
pub(crate) fn release_heap_pages<E: Entry, H: PagingOps<E>>(entries: &mut [E], supply: &mut PageSupply, hw: &mut H, start: usize, count: usize) -> bool {
    let mut changed = false;
    let mut i: usize = 0;
    while i < count {
        let idx = start + i;
        if is_present(entries, idx) {
            if let Some(w) = kernel_leaf::<E>(idx, 0) {
                replace_kernel(entries, supply, hw, w);
                hw.invlpg(idx);
                changed = true;
            }
        }
        i += 1;
    }
    changed
}

/// Ensure the parent page table for `[vpage_start, vpage_start + count)` is present.
pub(crate) fn prepare_kernel_mapping<E: Entry, H: PagingOps<E>>(
    cpu: &mut CpuPaging,
    entries: &mut [E],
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
        } else if !entries[parent].present() {
            if changed {
                ok = false;
            } else if let Some(w) = kernel_table::<E>(vpage, table) {
                zero_phys_page_low(entries, hw, table);
                let _ = write_entry(entries, hw, w.index(), w.entry());
                changed = true;
            } else {
                ok = false;
            }
        }
        i += 1;
    }
    if !ok { return None; }
    if changed { hw.flush_tlb(cpu, entries); }
    Some(changed)
}

/// Map externally owned physical pages `[ppage_start, ppage_start + count)` writable
/// and non-executable into a prepared kernel range.
pub(crate) fn map_kernel_foreign_range<E: Entry, H: PagingOps<E>>(
    cpu: &mut CpuPaging,
    entries: &mut [E],
    supply: &mut PageSupply,
    hw: &mut H,
    vpage_start: usize,
    ppage_start: u64,
    count: usize,
) -> bool {
    if vpage_start > NUM_ENTRIES || count > NUM_ENTRIES - vpage_start {
        return false;
    }
    let count64 = count as u64;
    let limit = E::frame_limit();
    if ppage_start > limit || count64 > limit - ppage_start {
        return false;
    }
    let nx_bit = if E::is_pae() && cpu.nx_enabled { flags::NO_EXECUTE } else { 0 };
    let mut ok = true;
    let mut i: usize = 0;
    while i < count && ok {
        let vpage = vpage_start + i;
        let parent = parent_index_for_epp(vpage, E::epp());
        if !entries[parent].present() {
            ok = false;
        } else {
            let raw = ((ppage_start + i as u64) << 12)
                | flags::PRESENT
                | flags::READ_WRITE
                | flags::FOREIGN
                | nx_bit;
            if let Some(w) = kernel_leaf::<E>(vpage, raw) {
                replace_kernel(entries, supply, hw, w);
            } else {
                ok = false;
            }
        }
        i += 1;
    }
    if ok { hw.flush_tlb(cpu, entries); }
    ok
}

/// Map one zeroed heap page at `vpage` using caller-supplied `frame` and optional `table`.
pub(crate) fn map_heap_page<E: Entry, H: PagingOps<E>>(
    cpu: &mut CpuPaging,
    entries: &mut [E],
    hw: &mut H,
    vpage: usize,
    frame: u64,
    table: u64,
) -> Option<bool> {
    let parent = parent_index_for_epp(vpage, E::epp());
    let consumed = !entries[parent].present();
    if consumed {
        let Some(tw) = kernel_table::<E>(vpage, table) else { return None; };
        zero_phys_page_low(entries, hw, table);
        let _ = write_entry(entries, hw, tw.index(), tw.entry());
        hw.flush_tlb(cpu, entries);
    }
    if entries[vpage].present() { return None; }
    let nx_bit = if E::is_pae() && cpu.nx_enabled { flags::NO_EXECUTE } else { 0 };
    let raw = (frame << 12) | flags::PRESENT | flags::READ_WRITE | flags::FOREIGN | nx_bit;
    let Some(lw) = kernel_leaf::<E>(vpage, raw) else { return None; };
    zero_phys_page_low(entries, hw, frame);
    let _ = write_entry(entries, hw, lw.index(), lw.entry());
    hw.invlpg(vpage);
    Some(consumed)
}

/// Install borrowed physical storage `[ppage, ppage + count)` in a privileged kernel window.
pub(crate) fn map_kernel_physical<E: Entry, H: PagingOps<E>>(
    cpu: &mut CpuPaging,
    entries: &mut [E],
    supply: &mut PageSupply,
    hw: &mut H,
    vpage: usize,
    count: usize,
    ppage: u64,
    mode: arch_abi::KernelMapMode,
) -> bool {
    let mut ok = true;
    let mut i: usize = 0;
    while i < count && ok {
        let incoming = build_kernel_entry::<E>(ppage + i as u64, mode);
        if let Some(w) = kernel_leaf::<E>(vpage + i, incoming.raw()) {
            replace_kernel(entries, supply, hw, w);
        } else {
            ok = false;
        }
        i += 1;
    }
    if ok && count != 0 { hw.flush_tlb(cpu, entries); }
    ok
}
