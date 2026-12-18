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

use core::ops::{Index, IndexMut};
use core::sync::atomic::{AtomicU32, Ordering};

pub(crate) use crate::x86_defs::{BOOT_IDENTITY_END, CpuMode, Entry, Entry32, flags};
pub use crate::x86_defs::{
    CpuPaging, FB_WINDOW_BASE, FB_WINDOW_END, HEAP_END, KERNEL_BASE, LOW_MEM_BASE, PAGE_SIZE, RawPage,
};

#[derive(Clone)]
#[repr(transparent)]
pub(crate) struct PageTable<E, const N: usize>(pub RawPage, core::marker::PhantomData<[E; N]>);

impl<E, const N: usize> PageTable<E, N> {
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

use core::cell::UnsafeCell;

// Shared cross-core state. Everything else shared is boot-fixed `Machine` data.
pub(crate) static KERNEL_GENERATION: AtomicU32 = AtomicU32::new(0);

// This CPU's page-table pages and windows: the hardware walks them, the core
// edits them by address only.
#[thread_local]
pub(crate) static ROOT: UnsafeCell<RawPage> = UnsafeCell::new(RawPage([0; PAGE_SIZE]));
#[thread_local]
static PML4: UnsafeCell<RawPage> = UnsafeCell::new(RawPage([0; PAGE_SIZE]));
#[thread_local]
static TEMP_PAGES: UnsafeCell<[RawPage; 2]> = UnsafeCell::new([const { RawPage([0; PAGE_SIZE]) }; 2]);

#[inline]
pub fn cpu() -> CpuPaging {
    unsafe { (*crate::glue::core_ptr()).paging }
}

use super::{Cpu, Native};
use crate::paging::Entry64;

pub(crate) enum PageAccess {
    E32(Cpu<Entry32>),
    E64(Cpu<Entry64>),
}

fn page_access(pae: bool) -> PageAccess {
    if pae { PageAccess::E64(Cpu::native()) } else { PageAccess::E32(Cpu::native()) }
}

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


// Boot and standalone entrypoints: borrow CPU-local state once in glue and
// dispatch into explicit-state safe functions in `crate::live_paging`.
pub(crate) fn live_is_pae() -> bool {
    unsafe { (*crate::glue::core_ptr()).paging.is_pae() }
}

pub(crate) fn with_current_mut<R>(f: impl FnOnce(&mut crate::core_state::CoreState, PageAccess) -> R) -> R {
    let core = unsafe { &mut *crate::glue::core_ptr() };
    let access = page_access(core.paging.is_pae());
    f(core, access)
}

pub fn refresh_kernel_mappings() {
    core!(ctx => crate::live_paging::refresh_kernel_mappings_for(ctx))
}
pub fn physical_page(vaddr: usize) -> u64 {
    core!(ctx => physical_page_in(&ctx.hw, vaddr))
}
pub fn flush_tlb() {
    core!(ctx => flush_tlb_for(ctx))
}
pub fn map_heap_page_boot(address: usize, frame: u64, table: u64) -> bool {
    core!(ctx => crate::live_paging::map_heap_page(ctx, address, frame, table))
}
pub fn map_kernel_page(vpage: usize, ppage: u64, mode: arch_abi::KernelMapMode) {
    core!(ctx => crate::live_paging::map_kernel_physical(ctx, vpage, 1, ppage, mode))
}
pub fn prepare_kernel_mapping(vpage_start: usize, count: usize, table: u64) -> bool {
    core!(ctx => crate::live_paging::prepare_kernel_mapping_in(ctx, vpage_start, count, table))
}
pub fn map_kernel_foreign_range(vpage_start: usize, ppage_start: u64, count: usize) -> bool {
    core!(ctx => crate::live_paging::map_kernel_foreign_range_in(ctx, vpage_start, ppage_start, count))
}
pub fn unmap_kernel_image_pages(vaddr: usize, count: usize) {
    core!(ctx => crate::live_paging::unmap_kernel_image_pages_for(ctx, vaddr, count))
}
pub fn kernel_page_resident(address: usize) -> bool {
    core!(ctx => crate::live_paging::kernel_page_resident_in(&ctx.hw, address))
}
pub fn verify_local_root() -> (u64, Option<u64>) {
    core!(ctx => verify_local_root_in(ctx))
}

#[inline]
pub(crate) fn kernel_phys() -> usize {
    crate::x86_defs::KERNEL_PHYS
}
pub fn heap_base() -> usize {
    crate::boot_mem::end()
}
pub fn heap_end() -> usize {
    crate::glue::machine().heap_end
}

pub fn root_page() -> u64 {
    physical_page(ROOT.get() as usize)
}
pub fn pml4_page() -> u64 {
    physical_page(pml4_address())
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

pub(crate) fn root_address() -> usize {
    ROOT.get() as usize
}
pub(crate) fn pml4_address() -> usize {
    PML4.get() as usize
}
pub(crate) fn temp_address() -> usize {
    TEMP_PAGES.get() as usize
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

pub(crate) fn verify_local_root_in<E: Entry>(ctx: &crate::core_state::Core<Cpu<E>>) -> (u64, Option<u64>) {
    let hw = &ctx.hw;
    let root = ctx.state.paging.root_base();
    let own = current_root_phys(ctx);
    if E::is_pae() {
        assert_eq!(crate::live_paging::load_entry(hw, root + 3).page() << 12, own);
        let pml4 = if crate::x86::cpu_capabilities().long_mode() {
            let pml4 = crate::live_paging::load_entry(hw, root + 4).page() << 12;
            let back = crate::live_paging::load_entry(hw, 3 * 512 * 512 + 4 * 512).raw();
            assert_eq!(back & 0x000f_ffff_ffff_f000, own);
            Some(pml4)
        } else {
            None
        };
        (crate::live_paging::load_entry(hw, root + 5).page(), pml4)
    } else {
        assert_eq!(crate::live_paging::load_entry(hw, root + 768).page() << 12, own);
        (crate::live_paging::load_entry(hw, root + 770).page(), None)
    }
}
