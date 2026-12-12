//! Thin Ring-0 paging hardware shell around `crate::paging`, `crate::pf`, and `boot/paging.rs`.

#[path = "../boot/paging.rs"]
pub mod boot;
pub use boot::*;

use core::ops::{Index, IndexMut};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicUsize, Ordering};

pub use arch_abi::{FB_WINDOW_BASE, FB_WINDOW_END, LOW_MEM_BASE, PAGE_SIZE, RawPage};

pub(crate) const PAGE_TABLE_BASE: usize = 0xC000_0000;
pub const KERNEL_BASE: usize = 0xC0B0_0000;
pub const HEAP_END: usize = arch_abi::DEVICE_WINDOW_BASE;
pub(crate) const BOOT_KERNEL_BYTES: usize = 5 * 1024 * 1024;
pub(crate) const BOOT_IDENTITY_END: usize = 4 * 1024 * 1024;
pub(crate) const NUM_PAGES: usize = 1 << 20;

pub(crate) use crate::paging::{CoreCpuMode as CpuMode, Entry, Entry32, Entry64, flags};

static KERNEL_PHYS_VALUE: AtomicUsize = AtomicUsize::new(0);
static HEAP_LIMIT: AtomicUsize = AtomicUsize::new(HEAP_END);
static HEAP_LIMIT_FROZEN: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_kernel_phys(phys: usize) { KERNEL_PHYS_VALUE.store(phys, Ordering::Release); }
#[inline]
pub(crate) fn kernel_phys() -> usize { KERNEL_PHYS_VALUE.load(Ordering::Acquire) }
pub fn heap_base() -> usize { crate::boot_mem::end() }
pub fn heap_end() -> usize { HEAP_LIMIT.load(Ordering::Acquire) }

#[repr(C)]
pub union AddressSpace {
    pub(crate) e32: [Entry32; 768],
    pub(crate) e64: [Entry64; 259], // Low PDPT[0..3], CR3, high PML4[1..256]
}

#[repr(C, align(32))]
struct HwPdpt([u64; 4]);
#[thread_local]
static HW_PDPT: core::cell::UnsafeCell<HwPdpt> = core::cell::UnsafeCell::new(HwPdpt([0; 4]));

impl Default for AddressSpace {
    fn default() -> Self { AddressSpace::empty() }
}

impl AddressSpace {
    pub const fn empty() -> Self { AddressSpace { e32: [Entry32(0); 768] } }

    pub(crate) fn swap_and_activate(&mut self) {
        let _paging = PagingGuard::lock();
        crate::high_paging::swap(self);
        match cpu_mode() {
            CpuMode::Legacy => {
                if let Entries::E32(e) = entries() {
                    crate::fixed_pages::clear_all_aliases_in(e);
                    let root = root_base();
                    let user_count = recursive_idx() - root;
                    for i in 0..user_count {
                        unsafe { core::mem::swap(&mut self.e32[i], &mut e[root + i]); }
                    }
                }
            }
            CpuMode::Pae | CpuMode::Compat => {
                if let Entries::E64(e) = entries() {
                    crate::fixed_pages::clear_all_aliases_in(e);
                    let root = root_base();
                    let user_count = recursive_idx() - root;
                    let pml4_page = e[root + 4].page();
                    for i in 0..user_count {
                        unsafe { core::mem::swap(&mut self.e64[i], &mut e[root + i]); }
                    }
                    unsafe { let _ = replace_entry(&mut self.e64[3], Entry64(pml4_page * PAGE_SIZE as u64)); }
                }
            }
        }
        let root_pd_phys = current_root_phys();
        let hw_pdpt_vaddr = (&raw const HW_PDPT) as usize;
        let hw_pdpt_phys = physical_page(hw_pdpt_vaddr) * PAGE_SIZE as u64 + (hw_pdpt_vaddr % PAGE_SIZE) as u64;
        let pml4_phys = unsafe { self.e64[3].0 & !(PAGE_SIZE as u64 - 1) };
        let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
        let ok = if let Entries::E64(e) = entries() {
            let root = root_base();
            let hw_pdpt_slice = unsafe { core::slice::from_raw_parts_mut(HW_PDPT.get().cast::<u64>(), 4) };
            crate::paging::sync_and_load_cr3(
                cpu_mode(), &mut e[root..root + 4], hw_pdpt_slice,
                phys_bits, root_pd_phys, hw_pdpt_phys, pml4_phys, &mut KernelOps,
            )
        } else {
            crate::paging::sync_and_load_cr3(
                cpu_mode(), &mut [], &mut [],
                phys_bits, root_pd_phys, hw_pdpt_phys, pml4_phys, &mut KernelOps,
            )
        };
        assert!(ok, "virtual root has a directory outside the CPU's physical address width");
    }
}

/// Store first so a COW fault on a recursively mapped table keeps the outgoing frame alive.
#[inline]
#[must_use]
pub(crate) fn replace_entry<E: Entry>(slot: &mut E, incoming: E) -> E {
    let address = slot as *mut E as usize;
    // Live 64-bit PAE PTEs must publish atomically so another core's walker never sees a torn half.
    let outgoing = if E::is_pae() && (PAGE_TABLE_BASE..KERNEL_BASE).contains(&address) {
        E::from_raw(slot.swap(incoming.raw()))
    } else {
        core::mem::replace(slot, incoming)
    };
    let (root_va, first) = if E::is_pae() { (0xc060_3000usize, 5) } else { (0xc030_0000usize, 769) };
    if (root_va + first * core::mem::size_of::<E>()..root_va + PAGE_SIZE).contains(&address) {
        let index = (address - root_va) / core::mem::size_of::<E>();
        unsafe { publish_kernel_root(index, incoming); }
    }
    outgoing
}

#[inline]
pub(crate) fn replace_mapping<E: Entry>(slot: &mut E, incoming: E) {
    let outgoing = replace_entry(slot, incoming);
    if crate::mapping_core::owns_frame_raw(outgoing.raw()) {
        crate::memory::release_page(outgoing.page());
    }
}

pub(crate) fn kernel_leaf<E: Entry>(vpage: usize, raw: u64) -> crate::paging::KernelWrite<E> {
    crate::paging::kernel_leaf::<E>(vpage, raw).expect("kernel_leaf outside kernel half")
}

fn kernel_table<E: Entry>(vpage: usize, table: u64) -> crate::paging::KernelWrite<E> {
    crate::paging::kernel_table::<E>(vpage, table).expect("kernel_table outside kernel half")
}

#[inline]
pub(crate) fn write_kernel<E: Entry>(entries: &mut [E], write: crate::paging::KernelWrite<E>) -> E {
    replace_entry(&mut entries[write.index()], write.entry())
}

#[derive(Clone)]
#[repr(transparent)]
pub(crate) struct PageTable<E, const N: usize>(pub RawPage, core::marker::PhantomData<[E; N]>);

impl<E, const N: usize> PageTable<E, N> {
    pub(crate) const fn new(raw: RawPage) -> Self { Self(raw, core::marker::PhantomData) }
}
impl<E, const N: usize> Index<usize> for PageTable<E, N> {
    type Output = E;
    fn index(&self, idx: usize) -> &E {
        debug_assert!(idx < N);
        unsafe { &*self.0.0.as_ptr().cast::<E>().add(idx) }
    }
}
impl<E, const N: usize> IndexMut<usize> for PageTable<E, N> {
    fn index_mut(&mut self, idx: usize) -> &mut E {
        debug_assert!(idx < N);
        unsafe { &mut *self.0.0.as_mut_ptr().cast::<E>().add(idx) }
    }
}

pub(crate) type PageTable32 = PageTable<Entry32, 1024>;
pub(crate) type PageTable64 = PageTable<Entry64, 512>;

#[repr(C)]
struct LegacyPages {
    pt_kernel: PageTable32,
    pt_kernel2: PageTable32,
    pt_top: PageTable32,
}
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

static KERNEL_PAGES: AtomicPtr<RawPage> = AtomicPtr::new(core::ptr::null_mut());
static KERNEL_ROOT: AtomicPtr<RawPage> = AtomicPtr::new(core::ptr::null_mut());
#[thread_local]
static ROOT: core::cell::UnsafeCell<RawPage> = core::cell::UnsafeCell::new(RawPage([0; PAGE_SIZE]));
#[thread_local]
pub(crate) static PML4: core::cell::UnsafeCell<PageTable64> =
    core::cell::UnsafeCell::new(PageTable64::new(RawPage([0; PAGE_SIZE])));

// Serializes multi-step shared-table transitions (observe, retain/copy, publish, release).
// Re-entrant on the owning CPU; released before returning to guest execution.
static PAGING_OWNER: AtomicU32 = AtomicU32::new(0);
#[thread_local]
static PAGING_DEPTH: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };

pub(crate) struct PagingGuard;
impl PagingGuard {
    pub(crate) fn lock() -> Self {
        let owner = crate::current_core_id() + 1;
        if PAGING_DEPTH.get() == 0 {
            while PAGING_OWNER.compare_exchange(0, owner, Ordering::Acquire, Ordering::Relaxed).is_err() {
                core::hint::spin_loop();
            }
        }
        PAGING_DEPTH.set(PAGING_DEPTH.get() + 1);
        Self
    }
}
impl Drop for PagingGuard {
    fn drop(&mut self) {
        let depth = PAGING_DEPTH.get() - 1;
        PAGING_DEPTH.set(depth);
        if depth == 0 { PAGING_OWNER.store(0, Ordering::Release); }
    }
}

static KERNEL_ROOT_LOCK: AtomicBool = AtomicBool::new(false);
static KERNEL_GENERATION: AtomicU32 = AtomicU32::new(0);
#[thread_local]
static LOCAL_KERNEL_GENERATION: AtomicU32 = AtomicU32::new(0);

struct KernelRootGuard;
impl KernelRootGuard {
    fn lock() -> Self {
        while KERNEL_ROOT_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        Self
    }
}
impl Drop for KernelRootGuard {
    fn drop(&mut self) { KERNEL_ROOT_LOCK.store(false, Ordering::Release); }
}

unsafe fn copy_kernel_root<E: Entry>(destination: *mut RawPage, source: *mut RawPage) {
    let first = if core::mem::size_of::<E>() == 8 { 5 } else { 769 };
    for i in first..entries_per_page::<E>() {
        unsafe { destination.cast::<E>().add(i).write_volatile(source.cast::<E>().add(i).read_volatile()); }
    }
}

unsafe fn register_root<E: Entry>() {
    let _guard = KernelRootGuard::lock();
    let mut generation = KERNEL_GENERATION.load(Ordering::Relaxed);
    let kroot = KERNEL_ROOT.load(Ordering::Relaxed);
    if generation == 0 {
        unsafe { copy_kernel_root::<E>(kroot, ROOT.get()); }
        generation = 1;
        KERNEL_GENERATION.store(generation, Ordering::Release);
    } else {
        unsafe { copy_kernel_root::<E>(ROOT.get(), kroot); }
    }
    LOCAL_KERNEL_GENERATION.store(generation, Ordering::Relaxed);
}

unsafe fn publish_kernel_root<E: Entry>(index: usize, entry: E) {
    let _guard = KernelRootGuard::lock();
    unsafe { KERNEL_ROOT.load(Ordering::Relaxed).cast::<E>().add(index).write_volatile(entry); }
    KERNEL_GENERATION.fetch_add(1, Ordering::Release);
}

pub fn refresh_kernel_mappings() {
    if LOCAL_KERNEL_GENERATION.load(Ordering::Relaxed) == KERNEL_GENERATION.load(Ordering::Acquire) { return; }
    {
        let _guard = KernelRootGuard::lock();
        unsafe {
            let kroot = KERNEL_ROOT.load(Ordering::Relaxed);
            if is_pae() { copy_kernel_root::<Entry64>(ROOT.get(), kroot); }
            else { copy_kernel_root::<Entry32>(ROOT.get(), kroot); }
        }
        LOCAL_KERNEL_GENERATION.store(KERNEL_GENERATION.load(Ordering::Relaxed), Ordering::Relaxed);
    }
    flush_tlb();
}

unsafe fn allocate_kernel_pages(layout: core::alloc::Layout) {
    assert!(KERNEL_PAGES.load(Ordering::Relaxed).is_null());
    unsafe {
        let kroot: *mut RawPage = crate::boot_mem::allocate_bootstrap(core::alloc::Layout::new::<RawPage>())
            .expect("boot pool cannot hold canonical kernel root").cast();
        core::ptr::write_bytes(kroot, 0, 1);
        KERNEL_ROOT.store(kroot, Ordering::Release);
    }
    let memory = unsafe { crate::boot_mem::allocate_bootstrap(layout) }
        .expect("boot pool cannot hold shared kernel tables");
    unsafe { core::ptr::write_bytes(memory, 0, layout.size()); }
    KERNEL_PAGES.store(memory.cast(), Ordering::Release);
}

pub fn user_memory_roots() -> (u64, u64, u64) {
    assert!(is_pae(), "KVM supervisor requires PAE");
    (
        physical_page(ROOT.get() as usize),
        physical_page(PML4.get() as usize),
        physical_page((&raw const crate::ZERO_PAGE) as usize),
    )
}

pub fn root_cr3() -> u64 {
    match cpu_mode() {
        CpuMode::Legacy => current_root_phys(),
        CpuMode::Pae => {
            let vaddr = HW_PDPT.get() as usize;
            physical_page(vaddr) * PAGE_SIZE as u64 + (vaddr % PAGE_SIZE) as u64
        }
        CpuMode::Compat => physical_page(PML4.get() as usize) * PAGE_SIZE as u64,
    }
}

pub(crate) fn toggle_cr3(want_64: bool) -> u32 {
    if want_64 {
        (physical_page(PML4.get() as usize) * PAGE_SIZE as u64) as u32
    } else {
        let vaddr = HW_PDPT.get() as usize;
        (physical_page(vaddr) * PAGE_SIZE as u64 + (vaddr % PAGE_SIZE) as u64) as u32
    }
}

fn hardware_pdpte(entry: Entry64) -> u64 {
    crate::paging::encode_pae_pdpte(entry.0, crate::x86::cpu_capabilities().physical_address_bits())
        .expect("virtual root has a directory outside the CPU's physical address width")
}

pub(crate) fn sync_hw_pdpt() {
    let mode = cpu_mode();
    if mode == CpuMode::Legacy { return; }
    let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
    if let Entries::E64(e) = entries() {
        let root = root_base();
        let hw_pdpt_slice = unsafe { core::slice::from_raw_parts_mut(HW_PDPT.get().cast::<u64>(), 4) };
        let ok = crate::paging::sync_pae_hw_pdpt_core(mode, &mut e[root..root + 4], hw_pdpt_slice, phys_bits);
        assert!(ok, "virtual root has a directory outside the CPU's physical address width");
    }
}

#[thread_local]
static CPU_MODE: AtomicU8 = AtomicU8::new(0);
#[thread_local]
static IS_PAE: AtomicBool = AtomicBool::new(false);
#[thread_local]
static WC_PAT_ENABLED: core::cell::UnsafeCell<bool> = core::cell::UnsafeCell::new(false);
#[thread_local]
static NX_ENABLED: core::cell::UnsafeCell<bool> = core::cell::UnsafeCell::new(false);

#[inline]
pub(crate) fn cpu_mode() -> CpuMode {
    match CPU_MODE.load(Ordering::Relaxed) {
        0 => CpuMode::Legacy,
        1 => CpuMode::Pae,
        _ => CpuMode::Compat,
    }
}
pub(crate) fn set_long_mode_active(active: bool) {
    debug_assert!(is_pae());
    CPU_MODE.store(if active { 2 } else { 1 }, Ordering::Relaxed);
}
#[inline]
fn levels() -> usize { crate::paging::mode_geometry_core(cpu_mode()).levels }
#[inline]
fn epp() -> usize { crate::paging::mode_geometry_core(cpu_mode()).epp }
#[inline]
pub(crate) fn recursive_idx() -> usize { crate::paging::recursive_idx_for_mode(levels(), epp()) }
#[inline]
pub(crate) fn root_base() -> usize { crate::paging::root_base_for_mode(levels(), epp()) }
#[inline]
pub fn is_pae() -> bool { IS_PAE.load(Ordering::Relaxed) }
#[inline]
pub(crate) const fn page_idx(vaddr: usize) -> usize { vaddr / PAGE_SIZE }

pub(crate) enum Entries {
    E32(&'static mut [Entry32; NUM_PAGES]),
    E64(&'static mut [Entry64; NUM_PAGES]),
}

#[inline]
pub(crate) fn entries() -> Entries {
    unsafe {
        if is_pae() { Entries::E64(&mut *(PAGE_TABLE_BASE as *mut [Entry64; NUM_PAGES])) }
        else { Entries::E32(&mut *(PAGE_TABLE_BASE as *mut [Entry32; NUM_PAGES])) }
    }
}

pub(crate) fn cpu_supports_pae() -> bool { crate::x86::cpu_capabilities().pae() }
pub fn cpu_supports_long_mode() -> bool { crate::x86::cpu_capabilities().long_mode() }
pub(crate) fn cpu_supports_nx() -> bool { crate::x86::cpu_capabilities().nx() }
pub(crate) fn cpu_supports_pat() -> bool { crate::x86::cpu_capabilities().pat() }
pub fn wc_pat_enabled() -> bool { unsafe { *WC_PAT_ENABLED.get() } }
pub fn nx_enabled() -> bool { unsafe { *NX_ENABLED.get() } }

fn invalidate_tlb() { crate::x86::flush_tlb(); }
pub fn flush_tlb() { sync_hw_pdpt(); crate::x86::flush_tlb(); }

#[thread_local]
pub(crate) static TEMP_PAGE: core::cell::UnsafeCell<RawPage> =
    core::cell::UnsafeCell::new(RawPage([0; PAGE_SIZE]));

#[must_use]
pub(crate) fn temp_swap(page: u64) -> u64 {
    let vpage = (TEMP_PAGE.get() as usize) / PAGE_SIZE;
    let old_page = unsafe {
        if is_pae() {
            let entries = PAGE_TABLE_BASE as *mut Entry64;
            let w = kernel_leaf::<Entry64>(vpage, Entry64::new(page, true, false).raw());
            replace_entry(&mut *entries.add(w.index()), w.entry()).page()
        } else {
            let entries = PAGE_TABLE_BASE as *mut Entry32;
            let w = kernel_leaf::<Entry32>(vpage, Entry32::new(page, true, false).raw());
            replace_entry(&mut *entries.add(w.index()), w.entry()).page()
        }
    };
    crate::x86::invlpg(vpage * PAGE_SIZE);
    old_page
}

#[must_use]
fn fresh_temp_page() -> u64 {
    temp_swap(crate::memory::take_page().expect("mapping has no supplied backing page"))
}

const fn entries_per_page<E: Entry>() -> usize { PAGE_SIZE / core::mem::size_of::<E>() }

#[inline]
pub(crate) fn parent_index<E: Entry>(idx: usize) -> usize {
    crate::paging::parent_index_for_epp(idx, entries_per_page::<E>())
}

#[inline]
pub(crate) fn copy_phys_page(src: u64, dst: u64) {
    let scratch = crate::SCRATCH.get();
    let saved = temp_swap(src);
    unsafe { core::ptr::copy_nonoverlapping(TEMP_PAGE.get().cast::<u8>(), scratch.cast::<u8>(), PAGE_SIZE); }
    let _ = temp_swap(dst);
    unsafe { core::ptr::copy_nonoverlapping(scratch.cast::<u8>(), TEMP_PAGE.get().cast::<u8>(), PAGE_SIZE); }
    let _ = temp_swap(saved);
}

#[inline]
fn copy_phys_to_fresh_page(old_phys: u64) -> u64 {
    // Reach both frames through TEMP_PAGE; COW must never dereference a guest VA.
    let scratch = crate::SCRATCH.get();
    let saved = temp_swap(old_phys);
    unsafe { core::ptr::copy_nonoverlapping(TEMP_PAGE.get().cast::<u8>(), scratch.cast::<u8>(), PAGE_SIZE); }
    let _ = fresh_temp_page();
    unsafe { core::ptr::copy_nonoverlapping(scratch.cast::<u8>(), TEMP_PAGE.get().cast::<u8>(), PAGE_SIZE); }
    temp_swap(saved)
}

#[inline]
fn share_and_copy_from_phys<E: Entry>(dst: &mut [E], old_phys: u64, child_base: usize) {
    let n = E::epp();
    let saved = temp_swap(old_phys);
    let src = unsafe { core::slice::from_raw_parts_mut((*TEMP_PAGE.get()).0.as_mut_ptr().cast::<E>(), n) };
    crate::paging::share_and_copy(src, &mut dst[child_base..child_base + n], &mut KernelOps);
    let _ = temp_swap(saved);
}

// Unified stateless + slice hardware adapters for `crate::paging`.
struct KernelOps;
impl crate::paging::ActivateOps for KernelOps {
    #[inline] fn write_cr3(&mut self, cr3: u64) { unsafe { crate::x86::write_cr3(cr3 as u32); } }
}
impl crate::paging::ShareOps for KernelOps {
    #[inline] fn inc_shared_count(&mut self, page: u64) { crate::memory::inc_shared_count(page); }
}
impl crate::paging::TlbOps for KernelOps {
    #[inline] fn invalidate_tlb(&mut self) { invalidate_tlb(); }
}
impl crate::paging::ReleaseOps for KernelOps {
    #[inline] fn release_page(&mut self, page: u64) { crate::memory::release_page(page); }
}

struct KernelHw<'a, E: Entry>(&'a mut [E]);
impl<E: Entry> crate::paging::KernelMapOps<E> for KernelHw<'_, E> {
    fn read_entry(&self, idx: usize) -> E { self.0[idx] }
    fn write_entry(&mut self, idx: usize, entry: E) -> E { replace_entry(&mut self.0[idx], entry) }
    fn release_frame(&mut self, frame: u64) { crate::memory::release_page(frame); }
    fn zero_phys_page(&mut self, frame: u64) {
        let saved = temp_swap(frame);
        unsafe { core::ptr::write_bytes(TEMP_PAGE.get().cast::<u8>(), 0, PAGE_SIZE); }
        let _ = temp_swap(saved);
    }
    fn invlpg(&mut self, va: usize) { crate::x86::invlpg(va); }
    fn flush_tlb(&mut self) { flush_tlb(); }
}
impl<E: Entry> crate::paging::CowLeafOps for KernelHw<'_, E> {
    #[inline] fn get_ref_count(&self, page: u64) -> crate::paging::RefCount { crate::memory::get_ref_count(page) }
    #[inline] fn copy_to_fresh_page(&mut self, old_phys: u64) -> u64 { copy_phys_to_fresh_page(old_phys) }
    #[inline] fn release_page(&mut self, page: u64) { crate::memory::release_page(page); }
}
impl<E: Entry> crate::paging::LowOps<E> for KernelHw<'_, E> {
    #[inline] fn read_entry(&self, idx: usize) -> E { self.0[idx] }
    #[inline] fn write_entry(&mut self, idx: usize, entry: E) { let _ = replace_entry(&mut self.0[idx], entry); }
    #[inline] fn replace_mapping(&mut self, idx: usize, entry: E) { replace_mapping(&mut self.0[idx], entry); }
    #[inline] fn inc_shared_count(&mut self, page: u64) { crate::memory::inc_shared_count(page); }
    #[inline] fn alloc_page(&mut self) -> u64 { crate::memory::take_page().expect("COW has no supplied backing page") }
    #[inline] fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize) {
        share_and_copy_from_phys(self.0, old_phys, child_base);
    }
    #[inline] fn free_leaf_slice(&mut self, child_base: usize, epp: usize) {
        crate::paging::free_leaf_table(&mut self.0[child_base..child_base + epp], &mut KernelOps);
    }
    #[inline] fn invlpg(&mut self, page_idx: usize) { crate::x86::invlpg(page_idx * PAGE_SIZE); }
    #[inline] fn invalidate_tlb(&mut self) { invalidate_tlb(); }
    #[inline] fn flush_tlb(&mut self) { flush_tlb(); }
}

macro_rules! impl_low_pf_hw {
    ($name:ident, $entry:ident, $raw:ty, $trait:path) => {
        struct $name<'a> {
            entries: &'a mut [$entry],
            supply_ops: crate::memory::MetalSupplyOps,
        }
        impl arch_abi::backend::SupplyMemOps for $name<'_> {
            fn read_link(&self, page: u64) -> u64 { self.supply_ops.read_link(page) }
            fn write_link(&mut self, page: u64, next: u64) { self.supply_ops.write_link(page, next); }
            fn release_shared(&mut self, page: u64) -> bool { self.supply_ops.release_shared(page) }
        }
        impl $trait for $name<'_> {
            fn read_entry(&self, idx: usize) -> $raw { self.entries[idx].0 }
            fn write_entry(&mut self, idx: usize, raw: $raw) { self.entries[idx] = $entry(raw); }
            fn replace_mapping(&mut self, idx: usize, raw: $raw) { replace_mapping(&mut self.entries[idx], $entry(raw)); }
            fn get_ref_count(&self, page: u64) -> crate::memory::RefCount { unsafe { self.supply_ops.0.references(page) } }
            fn copy_phys_page(&mut self, src_page: u64, dst_page: u64) { copy_phys_page(src_page, dst_page); }
            fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize) {
                share_and_copy_from_phys(self.entries, old_phys, child_base);
            }
            fn invlpg(&mut self, page_idx: usize) { crate::x86::invlpg(page_idx * PAGE_SIZE); }
            fn invalidate_tlb(&mut self) { invalidate_tlb(); }
            fn flush_tlb(&mut self) { flush_tlb(); }
        }
    };
}
impl_low_pf_hw!(LowPfHw32, Entry32, u32, crate::pf::LowPfOps32);
impl_low_pf_hw!(LowPfHw64, Entry64, u64, crate::pf::LowPfOps64);

pub fn unmap_kernel_image_pages(vaddr: usize, count: usize) {
    assert!(vaddr.is_multiple_of(PAGE_SIZE) && vaddr >= KERNEL_BASE);
    let start = page_idx(vaddr);
    let end = start.checked_add(count).expect("kernel image page range overflow");
    assert!(end <= page_idx(heap_base()));
    let _paging = PagingGuard::lock();
    let ok = match entries() {
        Entries::E32(e) => crate::paging::unmap_kernel_image(&mut KernelHw(e), start, count),
        Entries::E64(e) => crate::paging::unmap_kernel_image(&mut KernelHw(e), start, count),
    };
    assert!(ok, "kernel image unmap outside kernel half");
}

pub(crate) fn release_heap_pages(addr: usize, bytes: usize) {
    let _mapping = PagingGuard::lock();
    assert!(addr >= heap_base() && addr.checked_add(bytes).is_some_and(|end| end <= heap_end()));
    assert!(addr.is_multiple_of(PAGE_SIZE) && bytes.is_multiple_of(PAGE_SIZE));
    let (start, count) = (addr / PAGE_SIZE, bytes / PAGE_SIZE);
    let changed = match entries() {
        Entries::E32(e) => crate::paging::release_heap_pages(&mut KernelHw(e), start, count),
        Entries::E64(e) => crate::paging::release_heap_pages(&mut KernelHw(e), start, count),
    };
    if changed { KERNEL_GENERATION.fetch_add(1, Ordering::Release); }
}

pub fn kernel_page_resident(address: usize) -> bool {
    if !(KERNEL_BASE..HEAP_END).contains(&address) { return false; }
    let page = address / PAGE_SIZE;
    match entries() {
        Entries::E32(e) => crate::paging::kernel_page_resident(&KernelHw(e), page),
        Entries::E64(e) => crate::paging::kernel_page_resident(&KernelHw(e), page),
    }
}

pub fn physical_page(vaddr: usize) -> u64 {
    let _paging = PagingGuard::lock();
    let idx = page_idx(vaddr);
    match entries() { Entries::E32(e) => e[idx].page(), Entries::E64(e) => e[idx].page() }
}

pub(crate) fn current_root_phys() -> u64 {
    if cpu_mode() != CpuMode::Pae { return crate::x86::read_cr3() as u64; }
    let recursive_slot = recursive_idx() - root_base();
    match entries() {
        Entries::E64(e) => e[root_base() + recursive_slot].page() * PAGE_SIZE as u64,
        Entries::E32(_) => unreachable!(),
    }
}

pub fn verify_local_root() -> (u64, Option<u64>) {
    let root = root_base();
    match entries() {
        Entries::E32(e) => {
            assert_eq!(e[root + 768].page_num() << 12, current_root_phys());
            (e[root + 770].page_num(), None)
        }
        Entries::E64(e) => {
            let own = current_root_phys();
            assert_eq!(e[root + 3].page_num() << 12, own);
            let pml4 = if cpu_supports_long_mode() {
                let pml4 = e[root + 4].page_num() << 12;
                let linked = PAGE_TABLE_BASE + 3 * (512 * PAGE_SIZE) + 4 * PAGE_SIZE;
                let back = unsafe { (linked as *const u64).read_volatile() };
                assert_eq!(back & 0x000f_ffff_ffff_f000, own);
                Some(pml4)
            } else { None };
            (e[root + 5].page_num(), pml4)
        }
    }
}

pub fn prepare_kernel_mapping(vpage_start: usize, count: usize, table: u64) -> bool {
    let _paging = PagingGuard::lock();
    let res = match entries() {
        Entries::E32(e) => crate::paging::prepare_kernel_mapping(&mut KernelHw(e), vpage_start, count, table),
        Entries::E64(e) => crate::paging::prepare_kernel_mapping(&mut KernelHw(e), vpage_start, count, table),
    };
    res.expect("prepare_kernel_mapping out of range or needs >1 table")
}

pub fn map_kernel_foreign_range(vpage_start: usize, ppage_start: u64, count: usize) -> bool {
    let _paging = PagingGuard::lock();
    let nx = nx_enabled();
    match entries() {
        Entries::E32(e) => crate::paging::map_kernel_foreign_range(&mut KernelHw(e), vpage_start, ppage_start, count, nx),
        Entries::E64(e) => crate::paging::map_kernel_foreign_range(&mut KernelHw(e), vpage_start, ppage_start, count, nx),
    }
}

pub(crate) fn fork_current(child_root: &mut AddressSpace) {
    let _paging = PagingGuard::lock();
    crate::high_paging::fork(child_root);
    let is_pae_mode = cpu_mode() == CpuMode::Pae;
    match entries() {
        Entries::E32(e) => {
            unsafe { crate::paging::fork_core(is_pae_mode, &mut child_root.e32[..768], &mut KernelHw(e)); }
            crate::fixed_pages::clear_ipc_alias_in(e);
        }
        Entries::E64(e) => {
            unsafe { crate::paging::fork_core(is_pae_mode, &mut child_root.e64[..3], &mut KernelHw(e)); }
            crate::fixed_pages::clear_ipc_alias_in(e);
        }
    }
}

pub(crate) fn handle_low_pf(address: usize, error: u64, legacy: bool) -> bool {
    let index = address / PAGE_SIZE;
    let zero_page = physical_page((&raw const crate::ZERO_PAGE) as usize);
    let nx = nx_enabled();
    let pae = cpu_mode() == CpuMode::Pae;
    crate::memory::with_supply_mut(|supply, input, ownership| match entries() {
        Entries::E32(e) => {
            let mut hw = LowPfHw32 { entries: e, supply_ops: crate::memory::MetalSupplyOps(ownership) };
            crate::pf::handle_low_pf_e32_guarded(index, error, zero_page, supply, input, &mut hw)
        }
        Entries::E64(e) => {
            let mut hw = LowPfHw64 { entries: e, supply_ops: crate::memory::MetalSupplyOps(ownership) };
            crate::pf::handle_low_pf_e64_guarded(index, error, legacy, nx, pae, zero_page, supply, input, &mut hw)
        }
    })
}

pub(crate) fn cow_entry<E: Entry>(entries: &mut [E], idx: usize) {
    let _paging = PagingGuard::lock();
    debug_assert!(idx < recursive_idx());
    crate::paging::cow_entry_core(idx, &mut KernelHw(entries));
}

pub fn free_user_pages() {
    let _paging = PagingGuard::lock();
    crate::high_paging::clean();
    match entries() {
        Entries::E32(e) => { crate::fixed_pages::clear_all_aliases_in(e); crate::paging::free_user_core(&mut KernelHw(e)); }
        Entries::E64(e) => { crate::fixed_pages::clear_all_aliases_in(e); crate::paging::free_user_core(&mut KernelHw(e)); }
    }
}

// Identity-map the low trampoline PD in PDPT[0] while toggling PAE/compat mode.
pub(crate) fn ensure_trampoline_mapped() -> u64 {
    if let Entries::E64(e) = entries() {
        let root = root_base();
        let saved = e[root].0;
        let table = unsafe { &*KERNEL_PAGES.load(Ordering::Acquire).cast::<PaePages>() };
        let _ = replace_entry(&mut e[root], Entry64::new(boot_phys_page(&table.trampoline_pd.0), true, false));
        sync_hw_pdpt();
        // PAE caches all 4 PDPTEs on MOV CR3; invlpg cannot publish a new PDPT[0].
        crate::x86::flush_tlb();
        saved
    } else { 0 }
}

pub(crate) fn clear_trampoline(saved: u64) {
    if let Entries::E64(e) = entries() {
        let _ = replace_entry(&mut e[root_base()], Entry64(saved));
    }
    sync_hw_pdpt();
    crate::x86::flush_tlb();
}

pub(crate) fn map_heap_page(address: usize, frame: u64, table: u64) -> bool {
    assert!(address.is_multiple_of(PAGE_SIZE) && (heap_base()..heap_end()).contains(&address));
    let _guard = PagingGuard::lock();
    refresh_kernel_mappings();
    let (vpage, nx) = (page_idx(address), nx_enabled());
    let res = match entries() {
        Entries::E32(e) => crate::paging::map_heap_page(&mut KernelHw(e), vpage, frame, table, nx),
        Entries::E64(e) => crate::paging::map_heap_page(&mut KernelHw(e), vpage, frame, table, nx),
    };
    res.expect("heap page already mapped or outside kernel half")
}

pub fn map_kernel_page(vpage: usize, ppage: u64, mode: arch_abi::KernelMapMode) {
    map_kernel_physical(vpage, 1, ppage, mode);
}

pub fn map_kernel_physical(vpage: usize, count: usize, ppage: u64, mode: arch_abi::KernelMapMode) {
    let _paging = PagingGuard::lock();
    assert!(vpage >= 0xc000_0000 / PAGE_SIZE);
    let ok = match entries() {
        Entries::E32(e) => crate::paging::map_kernel_physical(&mut KernelHw(e), vpage, count, ppage, mode),
        Entries::E64(e) => crate::paging::map_kernel_physical(&mut KernelHw(e), vpage, count, ppage, mode),
    };
    assert!(ok, "map_kernel_physical outside kernel half");
}

fn harden_kernel<E: Entry>(entries: &mut [E]) {
    unsafe extern "C" {
        static _kernel_start: u8;
        static _etext: u8;
        static _erodata: u8;
        static _data: u8;
    }
    let text_start = (&raw const _kernel_start) as usize;
    let text_end = (&raw const _etext) as usize;
    let rodata_end = (&raw const _erodata) as usize;
    let data_start = (&raw const _data) as usize;
    let data_end = crate::boot_mem::end();
    crate::paging::harden_kernel(
        entries,
        page_idx(text_start),
        page_idx(text_end + PAGE_SIZE - 1),
        page_idx(rodata_end + PAGE_SIZE - 1),
        page_idx(data_start),
        page_idx(data_end + PAGE_SIZE - 1),
        nx_enabled(),
        &mut KernelOps,
    );
}
