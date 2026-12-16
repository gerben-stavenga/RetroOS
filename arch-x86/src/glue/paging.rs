//! Thin Ring-0 paging hardware shell around `crate::paging`, `crate::pf`, and `boot/paging.rs`.

#[path = "bootstrap.rs"]
mod bootstrap;
pub(crate) use bootstrap::enable_paging;
use bootstrap::*;
pub use bootstrap::{
    finish_setup_paging, init_secondary, map_boot_mmio, read_boot_physical, setup_long_mode_tables,
};

#[path = "../boot/paging.rs"]
mod boot;
pub use boot::*;

use core::cell::UnsafeCell;
use core::ops::{Index, IndexMut};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};

pub(crate) use crate::x86_defs::{BOOT_IDENTITY_END, CpuMode, Entry, Entry32, NUM_PAGES, PAGE_TABLE_BASE, flags};
pub use crate::x86_defs::{
    CpuPaging, FB_WINDOW_BASE, FB_WINDOW_END, HEAP_END, KERNEL_BASE, LOW_MEM_BASE, PAGE_SIZE, RawPage,
};

#[derive(Clone)]
#[repr(transparent)]
pub(crate) struct PageTable<E, const N: usize>(pub RawPage, core::marker::PhantomData<[E; N]>);

impl<E, const N: usize> PageTable<E, N> {
    pub(crate) const fn new(raw: RawPage) -> Self {
        Self(raw, core::marker::PhantomData)
    }

    /// The whole table as an array of plain entries of the same width, for
    /// the extracted builders in `arch_x86_core::boot_paging`.
    pub(crate) fn slots_mut<T: Entry>(&mut self) -> &mut [T; N] {
        assert!(core::mem::size_of::<T>() * N == core::mem::size_of::<RawPage>());
        unsafe { &mut *self.0.0.as_mut_ptr().cast::<[T; N]>() }
    }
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
    e64: PaeRoot,
}

impl Default for AddressSpace {
    fn default() -> Self {
        AddressSpace::empty()
    }
}

impl AddressSpace {
    pub const fn empty() -> Self {
        AddressSpace { e32: [Entry32(0); 768] }
    }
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

#[inline]
pub fn cpu() -> CpuPaging {
    unsafe { (*crate::glue::core_ptr()).paging }
}

pub(crate) enum Entries<'a> {
    E32(&'a [Entry32; NUM_PAGES]),
    E64(&'a [Entry64; NUM_PAGES]),
}

pub(crate) enum EntriesMut<'a> {
    E32(&'a mut [Entry32; NUM_PAGES]),
    E64(&'a mut [Entry64; NUM_PAGES]),
}

#[derive(Clone, Copy, Default)]
#[repr(C, align(8))]
pub(crate) struct Entry64(pub u64);
impl Entry for Entry64 {
    fn is_pae() -> bool {
        true
    }
    fn raw(&self) -> u64 {
        self.0
    }
    fn from_raw(value: u64) -> Self {
        Self(value)
    }
    fn load(&self) -> u64 {
        load_live(self)
    }
    fn swap(&mut self, incoming: u64) -> u64 {
        swap_live(self, incoming)
    }
}
use super::Native;

use crate::live_paging::{
    current_root_phys, flush_tlb_for, kernel_leaf, physical_page_in, write_entry, write_kernel,
};

unsafe fn copy_kernel_root<E: Entry>(destination: *mut RawPage, source: *mut RawPage) {
    let first = if E::is_pae() { 5 } else { 769 };
    for i in first..E::epp() {
        unsafe {
            destination.cast::<E>().add(i).write_volatile(source.cast::<E>().add(i).read_volatile());
        }
    }
}

pub(crate) fn store_kernel_root<E: Entry>(index: usize, entry: E) {
    debug_assert!(index < E::epp());
    unsafe {
        KERNEL_ROOT.load(Ordering::Relaxed).cast::<E>().add(index).write_volatile(entry);
    }
}

pub(crate) fn reload_kernel_root<E: Entry>() {
    unsafe {
        copy_kernel_root::<E>(ROOT.get(), KERNEL_ROOT.load(Ordering::Relaxed));
    }
}

pub(crate) fn trampoline_page() -> u64 {
    let table = unsafe { &*KERNEL_PAGES.load(Ordering::Acquire).cast::<PaePages>() };
    boot_phys_page(&table.trampoline_pd.0)
}

pub(crate) fn linked_root() -> u64 {
    let linked = PAGE_TABLE_BASE + 3 * (512 * PAGE_SIZE) + 4 * PAGE_SIZE;
    unsafe { (linked as *const u64).read_volatile() }
}

// Boot and standalone entrypoints: borrow CPU-local state once in glue and
// dispatch into explicit-state safe functions in `crate::live_paging`.
fn with_current<R>(f: impl FnOnce(&crate::core_state::CoreState, Entries<'_>) -> R) -> R {
    let core = unsafe { &*crate::glue::core_ptr() };
    f(core, unsafe { entries(core.paging.is_pae()) })
}

pub(crate) fn with_current_mut<R>(f: impl FnOnce(&mut crate::core_state::CoreState, EntriesMut<'_>) -> R) -> R {
    let core = unsafe { &mut *crate::glue::core_ptr() };
    let entries = unsafe { entries_mut(core.paging.is_pae()) };
    f(core, entries)
}

pub fn refresh_kernel_mappings() {
    let mut hw = Native::native();
    with_current_mut(|c, t| match t {
        EntriesMut::E32(e) => crate::live_paging::refresh_kernel_mappings_for(&mut hw, &mut c.paging, e),
        EntriesMut::E64(e) => crate::live_paging::refresh_kernel_mappings_for(&mut hw, &mut c.paging, e),
    })
}
pub fn physical_page(vaddr: usize) -> u64 {
    with_current(|_, t| match t {
        Entries::E32(e) => physical_page_in(e, vaddr),
        Entries::E64(e) => physical_page_in(e, vaddr),
    })
}
pub fn flush_tlb() {
    let mut hw = Native::native();
    with_current_mut(|c, t| match t {
        EntriesMut::E32(e) => flush_tlb_for(&mut hw, &mut c.paging, e),
        EntriesMut::E64(e) => flush_tlb_for(&mut hw, &mut c.paging, e),
    })
}
pub fn map_heap_page_boot(address: usize, frame: u64, table: u64) -> bool {
    let mut hw = Native::native();
    with_current_mut(|c, t| match t {
        EntriesMut::E32(e) => crate::live_paging::map_heap_page(&mut hw, c, e, address, frame, table),
        EntriesMut::E64(e) => crate::live_paging::map_heap_page(&mut hw, c, e, address, frame, table),
    })
}
pub fn map_kernel_page(vpage: usize, ppage: u64, mode: arch_abi::KernelMapMode) {
    let mut hw = Native::native();
    with_current_mut(|c, t| match t {
        EntriesMut::E32(e) => crate::live_paging::map_kernel_physical(&mut hw, c, e, vpage, 1, ppage, mode),
        EntriesMut::E64(e) => crate::live_paging::map_kernel_physical(&mut hw, c, e, vpage, 1, ppage, mode),
    })
}
pub fn prepare_kernel_mapping(vpage_start: usize, count: usize, table: u64) -> bool {
    let mut hw = Native::native();
    with_current_mut(|c, t| match t {
        EntriesMut::E32(e) => {
            crate::live_paging::prepare_kernel_mapping_in(&mut hw, c, e, vpage_start, count, table)
        }
        EntriesMut::E64(e) => {
            crate::live_paging::prepare_kernel_mapping_in(&mut hw, c, e, vpage_start, count, table)
        }
    })
}
pub fn map_kernel_foreign_range(vpage_start: usize, ppage_start: u64, count: usize) -> bool {
    let mut hw = Native::native();
    with_current_mut(|c, t| match t {
        EntriesMut::E32(e) => {
            crate::live_paging::map_kernel_foreign_range_in(&mut hw, c, e, vpage_start, ppage_start, count)
        }
        EntriesMut::E64(e) => {
            crate::live_paging::map_kernel_foreign_range_in(&mut hw, c, e, vpage_start, ppage_start, count)
        }
    })
}
pub fn unmap_kernel_image_pages(vaddr: usize, count: usize) {
    let mut hw = Native::native();
    with_current_mut(|c, t| match t {
        EntriesMut::E32(e) => crate::live_paging::unmap_kernel_image_pages_for(&mut hw, c, e, vaddr, count),
        EntriesMut::E64(e) => crate::live_paging::unmap_kernel_image_pages_for(&mut hw, c, e, vaddr, count),
    })
}
pub fn kernel_page_resident(address: usize) -> bool {
    with_current(|_, t| match t {
        Entries::E32(e) => crate::live_paging::kernel_page_resident_in(e, address),
        Entries::E64(e) => crate::live_paging::kernel_page_resident_in(e, address),
    })
}
pub fn verify_local_root() -> (u64, Option<u64>) {
    with_current(verify_local_root_in)
}

pub(crate) fn set_kernel_phys(phys: usize) {
    KERNEL_PHYS_VALUE.store(phys, Ordering::Release);
}
#[inline]
pub(crate) fn kernel_phys() -> usize {
    KERNEL_PHYS_VALUE.load(Ordering::Acquire)
}
pub fn heap_base() -> usize {
    crate::boot_mem::end()
}
pub fn heap_end() -> usize {
    HEAP_LIMIT.load(Ordering::Acquire)
}

#[inline]
pub(crate) unsafe fn entries<'a>(pae: bool) -> Entries<'a> {
    unsafe {
        if pae {
            Entries::E64(&*(PAGE_TABLE_BASE as *const [Entry64; NUM_PAGES]))
        } else {
            Entries::E32(&*(PAGE_TABLE_BASE as *const [Entry32; NUM_PAGES]))
        }
    }
}

#[inline]
pub(crate) unsafe fn entries_mut<'a>(pae: bool) -> EntriesMut<'a> {
    unsafe {
        if pae {
            EntriesMut::E64(&mut *(PAGE_TABLE_BASE as *mut [Entry64; NUM_PAGES]))
        } else {
            EntriesMut::E32(&mut *(PAGE_TABLE_BASE as *mut [Entry32; NUM_PAGES]))
        }
    }
}

pub fn root_page() -> u64 {
    physical_page(ROOT.get() as usize)
}
pub fn pml4_page() -> u64 {
    physical_page(PML4.get() as usize)
}

// Native layout shared by both supervisors. Only integer words inhabit the union.
#[repr(C)]
#[derive(Clone, Copy)]
struct PaeRoot {
    low: [Entry64; 3],
    pml4: u64,
    high: [crate::paging::Entry64; 255],
}
const _: () = assert!(core::mem::size_of::<AddressSpace>() == 768 * 4);
const _: () = assert!(core::mem::size_of::<PaeRoot>() == 259 * 8);

use crate::call::SavedRoot;
pub(crate) trait NativeEntry: Entry {
    fn saved(root: &mut AddressSpace) -> SavedRoot<'_, Self>;
}
impl NativeEntry for Entry32 {
    fn saved(root: &mut AddressSpace) -> SavedRoot<'_, Self> {
        SavedRoot { low: unsafe { &mut root.e32 }, pml4: None, high: &mut [] }
    }
}
impl NativeEntry for Entry64 {
    fn saved(root: &mut AddressSpace) -> SavedRoot<'_, Self> {
        let root = unsafe { &mut root.e64 };
        SavedRoot { low: &mut root.low, pml4: Some(&mut root.pml4), high: &mut root.high }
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

pub(crate) fn pml4_address() -> usize {
    PML4.get() as usize
}
pub(crate) fn temp_address() -> usize {
    TEMP_PAGE.get() as usize
}

use core::cell::Cell;
static PAGING_OWNER: AtomicU32 = AtomicU32::new(0);
#[thread_local]
static PAGING_DEPTH: Cell<u32> = const { Cell::new(0) };

// Serializes multi-step shared-table transitions (observe, retain/copy, publish, release).
// Re-entrant on the owning CPU; released before returning to guest execution.
pub(crate) struct PagingGuard;
impl PagingGuard {
    pub(crate) fn lock() -> Self {
        let owner = crate::current_core_id() + 1;
        let depth = PAGING_DEPTH.get();
        if depth == 0 {
            while PAGING_OWNER.compare_exchange(0, owner, Ordering::Acquire, Ordering::Relaxed).is_err() {
                core::hint::spin_loop();
            }
        }
        PAGING_DEPTH.set(depth + 1);
        Self
    }
}
impl Drop for PagingGuard {
    fn drop(&mut self) {
        let depth = PAGING_DEPTH.get() - 1;
        PAGING_DEPTH.set(depth);
        if depth == 0 {
            PAGING_OWNER.store(0, Ordering::Release);
        }
    }
}

pub(crate) fn verify_local_root_in(core: &crate::core_state::CoreState, tables: Entries<'_>) -> (u64, Option<u64>) {
    let cpu = &core.paging;
    let root = cpu.root_base();
    match tables {
        Entries::E64(e) => {
            let own = current_root_phys(&Native::native(), cpu, e);
            assert_eq!(e[root + 3].page() << 12, own);
            let pml4 = if core.caps().long_mode() {
                let pml4 = e[root + 4].page() << 12;
                let back = linked_root();
                assert_eq!(back & 0x000f_ffff_ffff_f000, own);
                Some(pml4)
            } else {
                None
            };
            (e[root + 5].page(), pml4)
        }
        Entries::E32(e) => {
            let own = current_root_phys(&Native::native(), cpu, e);
            assert_eq!(e[root + 768].page() << 12, own);
            (e[root + 770].page(), None)
        }
    }
}
