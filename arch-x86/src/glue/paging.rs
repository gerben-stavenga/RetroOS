//! Thin Ring-0 paging hardware shell around `crate::paging`, `crate::pf`, and `boot/paging.rs`.

#[path = "bootstrap.rs"]
mod bootstrap;
use bootstrap::*;

#[path = "../boot/paging.rs"]
mod boot;
pub use boot::*;

use core::cell::{Cell, UnsafeCell};
use core::ops::{Index, IndexMut};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};

pub use arch_abi::{FB_WINDOW_BASE, FB_WINDOW_END, LOW_MEM_BASE, PAGE_SIZE, RawPage};

pub use crate::paging::CpuPaging;
pub(crate) use crate::paging::{CoreCpuMode as CpuMode, Entry, Entry32, Entry64, flags};

// =============================================================================
// 1. Constants, types & global / per-CPU state
// =============================================================================

pub(crate) const PAGE_TABLE_BASE: usize = 0xC000_0000;
pub const KERNEL_BASE: usize = 0xC0B0_0000;
pub const HEAP_END: usize = arch_abi::DEVICE_WINDOW_BASE;
pub(crate) const BOOT_IDENTITY_END: usize = 4 * 1024 * 1024;
pub(crate) const NUM_PAGES: usize = 1 << 20;

#[derive(Clone)]
#[repr(transparent)]
pub(crate) struct PageTable<E, const N: usize>(pub RawPage, core::marker::PhantomData<[E; N]>);

impl<E, const N: usize> PageTable<E, N> {
    pub(crate) const fn new(raw: RawPage) -> Self { Self(raw, core::marker::PhantomData) }
}
impl<E, const N: usize> Index<usize> for PageTable<E, N> {
    type Output = E;
    fn index(&self, idx: usize) -> &E {
        assert!(idx < N);
        unsafe { &*self.0.0.as_ptr().cast::<E>().add(idx) }
    }
}
impl<E, const N: usize> IndexMut<usize> for PageTable<E, N> {
    fn index_mut(&mut self, idx: usize) -> &mut E {
        assert!(idx < N);
        unsafe { &mut *self.0.0.as_mut_ptr().cast::<E>().add(idx) }
    }
}

pub(crate) type PageTable32 = PageTable<Entry32, 1024>;
pub(crate) type PageTable64 = PageTable<Entry64, 512>;

#[repr(C)]
struct PaePages {
    pt_pml4: PageTable64,
    pt_kernel: PageTable64,
    pt_kernel2: PageTable64,
    pt_kernel3: PageTable64,
    pt_top: PageTable64,
    trampoline_pd: PageTable64,
    trampoline_pt: PageTable64,
}

#[repr(C)]
pub union AddressSpace {
    pub(crate) e32: [Entry32; 768],
    pub(crate) e64: [Entry64; 259], // Low PDPT[0..3], CR3, high PML4[1..256]
}

impl Default for AddressSpace {
    fn default() -> Self { AddressSpace::empty() }
}

impl AddressSpace {
    pub const fn empty() -> Self { AddressSpace { e32: [Entry32(0); 768] } }
}

// Shared cross-core state
static KERNEL_PHYS_VALUE: AtomicUsize = AtomicUsize::new(0);
static HEAP_LIMIT: AtomicUsize = AtomicUsize::new(HEAP_END);
static HEAP_LIMIT_FROZEN: AtomicBool = AtomicBool::new(false);
static KERNEL_PAGES: AtomicPtr<RawPage> = AtomicPtr::new(core::ptr::null_mut());
static KERNEL_ROOT: AtomicPtr<RawPage> = AtomicPtr::new(core::ptr::null_mut());
pub(crate) static KERNEL_GENERATION: AtomicU32 = AtomicU32::new(0);


// Hardware-mapped per-CPU page windows (logical per-CPU state lives in `CoreState`)
#[thread_local]
static ROOT: UnsafeCell<RawPage> = UnsafeCell::new(RawPage([0; PAGE_SIZE]));
#[thread_local]
pub(crate) static PML4: UnsafeCell<PageTable64> = UnsafeCell::new(PageTable64::new(RawPage([0; PAGE_SIZE])));
#[thread_local]
pub(crate) static TEMP_PAGE: UnsafeCell<RawPage> = UnsafeCell::new(RawPage([0; PAGE_SIZE]));
#[thread_local]
static PAGING_DEPTH: Cell<u32> = const { Cell::new(0) };

#[inline] pub fn cpu() -> CpuPaging {
    unsafe { (*crate::glue::core_ptr()).paging }
}

// Preserve the public paging surface for the metal kernel and KVM proxy.
pub use crate::live_paging::{
    flush_tlb, kernel_page_resident, map_heap_page_boot, map_kernel_foreign_range,
    map_kernel_page, physical_page, prepare_kernel_mapping, refresh_kernel_mappings,
    unmap_kernel_image_pages, verify_local_root,
};
use crate::live_paging::{
    PagingGuard, current_root_phys, flush_tlb_for, kernel_leaf, physical_page_in,
    publish_kernel_root, write_entry, write_kernel,
};
pub(crate) use crate::live_paging::temp_swap_in;

unsafe fn copy_kernel_root<E: Entry>(destination: *mut RawPage, source: *mut RawPage) {
    let first = if E::is_pae() { 5 } else { 769 };
    for i in first..E::epp() {
        unsafe { destination.cast::<E>().add(i).write_volatile(source.cast::<E>().add(i).read_volatile()); }
    }
}

pub(crate) fn store_kernel_root<E: Entry>(index: usize, entry: E) {
    debug_assert!(index < E::epp());
    unsafe { KERNEL_ROOT.load(Ordering::Relaxed).cast::<E>().add(index).write_volatile(entry); }
}

pub(crate) fn reload_kernel_root<E: Entry>() {
    unsafe { copy_kernel_root::<E>(ROOT.get(), KERNEL_ROOT.load(Ordering::Relaxed)); }
}

pub(crate) fn trampoline_page() -> u64 {
    let table = unsafe { &*KERNEL_PAGES.load(Ordering::Acquire).cast::<PaePages>() };
    boot_phys_page(&table.trampoline_pd.0)
}

pub(crate) fn linked_root() -> u64 {
    let linked = PAGE_TABLE_BASE + 3 * (512 * PAGE_SIZE) + 4 * PAGE_SIZE;
    unsafe { (linked as *const u64).read_volatile() }
}

// Boot and standalone callers. During trap dispatch the caller already
// owns these borrows and must use the explicit-state functions instead.
pub(crate) fn with_current<R>(f: impl FnOnce(&CpuPaging, Entries<'_>) -> R) -> R {
    let cpu = unsafe { &(*crate::glue::core_ptr()).paging };
    f(cpu, unsafe { entries(cpu.is_pae()) })
}

pub(crate) fn with_current_mut<R>(
    f: impl FnOnce(&mut crate::core_state::CoreState, EntriesMut<'_>) -> R,
) -> R {
    let core = unsafe { &mut *crate::glue::core_ptr() };
    let entries = unsafe { entries_mut(core.paging.is_pae()) };
    f(core, entries)
}

pub(crate) fn set_kernel_phys(phys: usize) { KERNEL_PHYS_VALUE.store(phys, Ordering::Release); }
#[inline] pub(crate) fn kernel_phys() -> usize { KERNEL_PHYS_VALUE.load(Ordering::Acquire) }
pub fn heap_base() -> usize { crate::boot_mem::end() }
pub fn heap_end() -> usize { HEAP_LIMIT.load(Ordering::Acquire) }

pub(crate) enum Entries<'a> {
    E32(&'a [Entry32; NUM_PAGES]),
    E64(&'a [Entry64; NUM_PAGES]),
}

pub(crate) enum EntriesMut<'a> {
    E32(&'a mut [Entry32; NUM_PAGES]),
    E64(&'a mut [Entry64; NUM_PAGES]),
}

#[inline]
pub(crate) unsafe fn entries<'a>(pae: bool) -> Entries<'a> {
    unsafe {
        if pae { Entries::E64(&*(PAGE_TABLE_BASE as *const [Entry64; NUM_PAGES])) }
        else { Entries::E32(&*(PAGE_TABLE_BASE as *const [Entry32; NUM_PAGES])) }
    }
}

#[inline]
pub(crate) unsafe fn entries_mut<'a>(pae: bool) -> EntriesMut<'a> {
    unsafe {
        if pae { EntriesMut::E64(&mut *(PAGE_TABLE_BASE as *mut [Entry64; NUM_PAGES])) }
        else { EntriesMut::E32(&mut *(PAGE_TABLE_BASE as *mut [Entry32; NUM_PAGES])) }
    }
}

pub fn root_page() -> u64 { physical_page(ROOT.get() as usize) }
pub fn pml4_page() -> u64 { physical_page(PML4.get() as usize) }

#[inline]
pub(crate) fn temp_swap_in_buf<'a, E: Entry>(entries: &mut [E], page: u64) -> (u64, &'a mut [u8; PAGE_SIZE]) {
    let old = temp_swap_in(entries, page);
    let buf = unsafe { &mut *TEMP_PAGE.get().cast::<[u8; PAGE_SIZE]>() };
    (old, buf)
}

// =============================================================================
// 4. Core trait adapters (`crate::paging`, `crate::pf`)
// =============================================================================

pub(crate) struct X86Hw;

impl<E: Entry> crate::paging::PagingOps<E> for X86Hw {
    #[inline] fn publish_kernel_root(&mut self, slot: usize, entry: E) { publish_kernel_root(slot, entry); }
    #[inline] fn temp_swap_in<'a>(&'a mut self, entries: &mut [E], page: u64) -> (u64, &'a mut [u8; PAGE_SIZE]) {
        temp_swap_in_buf(entries, page)
    }
    #[inline] fn invlpg(&mut self, page_idx: usize) { crate::x86::invlpg(page_idx * PAGE_SIZE); }
    #[inline] fn invalidate_tlb(&mut self) { crate::x86::flush_tlb(); }
    #[inline] fn flush_tlb(&mut self, cpu: &mut CpuPaging, entries: &mut [E]) { flush_tlb_for(cpu, entries); }
    #[inline] fn write_cr3(&mut self, cr3: u64) { unsafe { crate::x86::write_cr3(cr3 as u32); } }
}

impl AddressSpace {
    #[inline]
    pub(crate) fn user_slots_mut<E: Entry>(&mut self) -> &mut [E] {
        if E::is_pae() {
            unsafe { core::slice::from_raw_parts_mut(self.e64.as_mut_ptr().cast::<E>(), 3) }
        } else {
            unsafe { core::slice::from_raw_parts_mut(self.e32.as_mut_ptr().cast::<E>(), 768) }
        }
    }

    pub(crate) fn set_pml4(&mut self, address: u64) {
        unsafe { self.e64[3] = Entry64(address); }
    }

    pub(crate) fn pml4(&self) -> u64 {
        unsafe { self.e64[3].0 }
    }
}

// PAE slots must remain atomic on the 32-bit supervisor, including when
// the processor updates the accessed and dirty bits concurrently.
const _: () = assert!(core::mem::align_of::<Entry64>() >= core::mem::align_of::<core::sync::atomic::AtomicU64>());

#[inline]
pub(crate) fn load_live(slot: &Entry64) -> u64 {
    unsafe { core::sync::atomic::AtomicU64::from_ptr((&raw const slot.0).cast_mut()).load(Ordering::Relaxed) }
}

#[inline]
pub(crate) fn swap_live(slot: &mut Entry64, value: u64) -> u64 {
    unsafe { core::sync::atomic::AtomicU64::from_ptr(&raw mut slot.0).swap(value, Ordering::AcqRel) }
}

pub(crate) fn pml4_address() -> usize { PML4.get() as usize }
pub(crate) fn temp_address() -> usize { TEMP_PAGE.get() as usize }
pub(crate) fn lock_depth() -> u32 { PAGING_DEPTH.get() }
pub(crate) fn set_lock_depth(depth: u32) { PAGING_DEPTH.set(depth); }
