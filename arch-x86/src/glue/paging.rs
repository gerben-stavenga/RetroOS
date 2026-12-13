//! Thin Ring-0 paging hardware shell around `crate::paging`, `crate::pf`, and `boot/paging.rs`.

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
static KERNEL_GENERATION: AtomicU32 = AtomicU32::new(0);
static PAGING_OWNER: AtomicU32 = AtomicU32::new(0);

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

// =============================================================================
// 2. Locks & cross-core kernel-root synchronization
// =============================================================================

// Serializes multi-step shared-table transitions (observe, retain/copy, publish, release).
// Re-entrant on the owning CPU; released before returning to guest execution.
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

unsafe fn copy_kernel_root<E: Entry>(destination: *mut RawPage, source: *mut RawPage) {
    let first = if E::is_pae() { 5 } else { 769 };
    for i in first..E::epp() {
        unsafe { destination.cast::<E>().add(i).write_volatile(source.cast::<E>().add(i).read_volatile()); }
    }
}

unsafe fn publish_kernel_root<E: Entry>(index: usize, entry: E) {
    let _guard = PagingGuard::lock();
    unsafe { KERNEL_ROOT.load(Ordering::Relaxed).cast::<E>().add(index).write_volatile(entry); }
    KERNEL_GENERATION.fetch_add(1, Ordering::Release);
}

pub(crate) fn refresh_kernel_mappings_for<E: Entry>(cpu: &mut TypedPaging<E>) {
    if cpu.kernel_generation == KERNEL_GENERATION.load(Ordering::Acquire) { return; }
    {
        let _guard = PagingGuard::lock();
        unsafe {
            let kroot = KERNEL_ROOT.load(Ordering::Relaxed);
            if cpu.is_pae() { copy_kernel_root::<Entry64>(ROOT.get(), kroot); }
            else { copy_kernel_root::<Entry32>(ROOT.get(), kroot); }
        }
        cpu.kernel_generation = KERNEL_GENERATION.load(Ordering::Relaxed);
    }
    flush_tlb_for(cpu);
}

pub fn refresh_kernel_mappings() {
    let cpu = unsafe { &mut (*crate::glue::core_ptr()).paging };
    match typed_mut(cpu) {
        PagingMut::E32(cpu) => refresh_kernel_mappings_for(cpu),
        PagingMut::E64(cpu) => refresh_kernel_mappings_for(cpu),
    }
}

// =============================================================================
// 3. Hardware accessors: mode, recursive entries, CR3, TLB & TEMP_PAGE
// =============================================================================

pub(crate) fn set_kernel_phys(phys: usize) { KERNEL_PHYS_VALUE.store(phys, Ordering::Release); }
#[inline] pub(crate) fn kernel_phys() -> usize { KERNEL_PHYS_VALUE.load(Ordering::Acquire) }
pub fn heap_base() -> usize { crate::boot_mem::end() }
pub fn heap_end() -> usize { HEAP_LIMIT.load(Ordering::Acquire) }

/// Mode-typed view of [`CpuPaging`] whose lifetime and `&`/`&mut` govern
/// access to the active recursive page-table slice (`entries` / `entries_mut`).
#[repr(transparent)]
pub(crate) struct TypedPaging<E>(pub(crate) CpuPaging, core::marker::PhantomData<E>);

impl<E> core::ops::Deref for TypedPaging<E> {
    type Target = CpuPaging;
    #[inline] fn deref(&self) -> &CpuPaging { &self.0 }
}
impl<E> core::ops::DerefMut for TypedPaging<E> {
    #[inline] fn deref_mut(&mut self) -> &mut CpuPaging { &mut self.0 }
}

impl<E: Entry> TypedPaging<E> {
    #[inline]
    pub(crate) unsafe fn from_mut(cpu: &mut CpuPaging) -> &mut Self {
        debug_assert_eq!(E::is_pae(), cpu.is_pae());
        unsafe { &mut *(cpu as *mut CpuPaging as *mut Self) }
    }

    #[inline]
    pub(crate) fn entries(&self) -> &[E] {
        unsafe { core::slice::from_raw_parts(PAGE_TABLE_BASE as *const E, NUM_PAGES) }
    }

    #[inline]
    pub(crate) fn entries_mut(&mut self) -> &mut [E] {
        unsafe { core::slice::from_raw_parts_mut(PAGE_TABLE_BASE as *mut E, NUM_PAGES) }
    }

    /// Split into disjoint `(&mut CpuPaging, &mut [E])` both tied to `&mut self`.
    #[inline]
    pub(crate) fn split_mut(&mut self) -> (&mut CpuPaging, &mut [E]) {
        let entries = unsafe { core::slice::from_raw_parts_mut(PAGE_TABLE_BASE as *mut E, NUM_PAGES) };
        (&mut self.0, entries)
    }
}

pub(crate) enum PagingRef<'a> {
    E32(&'a TypedPaging<Entry32>),
    E64(&'a TypedPaging<Entry64>),
}

pub(crate) enum PagingMut<'a> {
    E32(&'a mut TypedPaging<Entry32>),
    E64(&'a mut TypedPaging<Entry64>),
}

#[inline]
pub(crate) fn typed(cpu: &CpuPaging) -> PagingRef<'_> {
    if cpu.is_pae() {
        PagingRef::E64(unsafe { &*(cpu as *const CpuPaging as *const TypedPaging<Entry64>) })
    } else {
        PagingRef::E32(unsafe { &*(cpu as *const CpuPaging as *const TypedPaging<Entry32>) })
    }
}

#[inline]
pub(crate) fn typed_mut(cpu: &mut CpuPaging) -> PagingMut<'_> {
    if cpu.is_pae() {
        PagingMut::E64(unsafe { &mut *(cpu as *mut CpuPaging as *mut TypedPaging<Entry64>) })
    } else {
        PagingMut::E32(unsafe { &mut *(cpu as *mut CpuPaging as *mut TypedPaging<Entry32>) })
    }
}

#[inline]
fn as_e64_mut<E: Entry>(entries: &mut [E]) -> Option<&mut [Entry64]> {
    if E::is_pae() {
        Some(unsafe { core::slice::from_raw_parts_mut(entries.as_mut_ptr().cast::<Entry64>(), entries.len()) })
    } else { None }
}

#[inline]
#[must_use]
pub(crate) fn write_entry<E: Entry>(entries: &mut [E], idx: usize, incoming: E) -> E {
    let (outgoing, root_slot) = crate::paging::write_live_entry(entries, idx, incoming);
    if let Some(slot) = root_slot {
        unsafe { publish_kernel_root(slot, incoming); }
    }
    outgoing
}

pub(crate) fn kernel_leaf<E: Entry>(vpage: usize, raw: u64) -> crate::paging::KernelWrite<E> {
    crate::paging::kernel_leaf::<E>(vpage, raw).expect("kernel_leaf outside kernel half")
}
#[inline]
pub(crate) fn write_kernel<E: Entry>(entries: &mut [E], write: crate::paging::KernelWrite<E>) -> E {
    write_entry(entries, write.index(), write.entry())
}

#[inline]
pub(crate) fn physical_page_in<E: Entry>(cpu: &TypedPaging<E>, vaddr: usize) -> u64 {
    cpu.entries()[vaddr / PAGE_SIZE].page()
}

pub fn physical_page(vaddr: usize) -> u64 {
    let cpu = unsafe { &(*crate::glue::core_ptr()).paging };
    match typed(cpu) {
        PagingRef::E32(cpu) => physical_page_in(cpu, vaddr),
        PagingRef::E64(cpu) => physical_page_in(cpu, vaddr),
    }
}

fn hw_pdpt_phys<E: Entry>(cpu: &TypedPaging<E>) -> u64 {
    let vaddr = (&raw const cpu.hw_pdpt) as usize;
    physical_page_in(cpu, vaddr) * PAGE_SIZE as u64 + (vaddr % PAGE_SIZE) as u64
}

fn pml4_phys<E: Entry>(cpu: &TypedPaging<E>) -> u64 {
    physical_page_in(cpu, PML4.get() as usize) * PAGE_SIZE as u64
}

fn current_root_phys<E: Entry>(cpu: &TypedPaging<E>) -> u64 {
    if cpu.mode != CpuMode::Pae { return crate::x86::read_cr3() as u64; }
    cpu.entries()[cpu.recursive_idx()].page() * PAGE_SIZE as u64
}

pub fn root_cr3() -> u64 {
    let cpu = unsafe { &(*crate::glue::core_ptr()).paging };
    match typed(cpu) {
        PagingRef::E32(cpu) => current_root_phys(cpu),
        PagingRef::E64(cpu) => match cpu.mode {
            CpuMode::Legacy => current_root_phys(cpu),
            CpuMode::Pae => hw_pdpt_phys(cpu),
            CpuMode::Compat => pml4_phys(cpu),
        },
    }
}

pub(crate) fn toggle_cr3<E: Entry>(cpu: &TypedPaging<E>, want_64: bool) -> u32 {
    if want_64 { pml4_phys(cpu) as u32 } else { hw_pdpt_phys(cpu) as u32 }
}

pub fn user_memory_roots() -> (u64, u64, u64) {
    let cpu = unsafe { &(*crate::glue::core_ptr()).paging };
    let PagingRef::E64(cpu) = typed(cpu) else { panic!("KVM supervisor requires PAE"); };
    (
        physical_page_in(cpu, ROOT.get() as usize),
        physical_page_in(cpu, PML4.get() as usize),
        physical_page_in(cpu, (&raw const crate::ZERO_PAGE) as usize),
    )
}

pub(crate) fn sync_hw_pdpt<E: Entry>(cpu: &mut TypedPaging<E>) {
    let (raw_cpu, entries) = cpu.split_mut();
    if let Some(e) = as_e64_mut(entries) {
        let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
        let root = raw_cpu.root_base();
        let ok = crate::paging::sync_pae_hw_pdpt_core(raw_cpu, &mut e[root..root + 4], phys_bits);
        assert!(ok, "virtual root has a directory outside the CPU's physical address width");
    }
}

#[inline]
pub(crate) fn flush_tlb_for<E: Entry>(cpu: &mut TypedPaging<E>) {
    sync_hw_pdpt(cpu);
    crate::x86::flush_tlb();
}

/// Sync the 4 PAE root slots directly (for trait hooks that don't receive `TypedPaging`) and flush TLB.
pub(crate) fn flush_tlb_pae_root(cpu: &mut CpuPaging) {
    if cpu.is_pae() {
        let root = cpu.root_base();
        let slots = unsafe { core::slice::from_raw_parts_mut((PAGE_TABLE_BASE as *mut Entry64).add(root), 4) };
        let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
        let ok = crate::paging::sync_pae_hw_pdpt_core(cpu, slots, phys_bits);
        assert!(ok, "virtual root has a directory outside the CPU's physical address width");
    }
    crate::x86::flush_tlb();
}

pub fn flush_tlb() {
    let cpu = unsafe { &mut (*crate::glue::core_ptr()).paging };
    match typed_mut(cpu) {
        PagingMut::E32(cpu) => flush_tlb_for(cpu),
        PagingMut::E64(cpu) => flush_tlb_for(cpu),
    }
}

// Identity-map the low trampoline PD in PDPT[0] while toggling PAE/compat mode.
pub(crate) fn ensure_trampoline_mapped<E: Entry>(cpu: &mut TypedPaging<E>) -> u64 {
    let root = cpu.root_base();
    if let Some(e) = as_e64_mut(cpu.entries_mut()) {
        let saved = e[root].0;
        let table = unsafe { &*KERNEL_PAGES.load(Ordering::Acquire).cast::<PaePages>() };
        let _ = write_entry(e, root, Entry64::new(boot_phys_page(&table.trampoline_pd.0), true, false));
        flush_tlb_for(cpu);
        saved
    } else { 0 }
}

pub(crate) fn clear_trampoline<E: Entry>(cpu: &mut TypedPaging<E>, saved: u64) {
    let root = cpu.root_base();
    if let Some(e) = as_e64_mut(cpu.entries_mut()) {
        let _ = write_entry(e, root, Entry64(saved));
        sync_hw_pdpt(cpu);
    }
    crate::x86::flush_tlb();
}

#[must_use]
pub(crate) fn temp_swap_in<E: Entry>(entries: &mut [E], page: u64) -> u64 {
    let vpage = (TEMP_PAGE.get() as usize) / PAGE_SIZE;
    let raw = if E::is_pae() { Entry64::new(page, true, false).raw() } else { Entry32::new(page, true, false).raw() };
    let w = kernel_leaf::<E>(vpage, raw);
    let old_page = write_kernel(entries, w).page();
    crate::x86::invlpg(vpage * PAGE_SIZE);
    old_page
}

/// Swap the single `TEMP_PAGE` PTE slot directly (for `&self` freelist reads / `free_leaf_table`).
#[must_use]
pub(crate) fn temp_swap_slot<E: Entry>(page: u64) -> u64 {
    let vpage = (TEMP_PAGE.get() as usize) / PAGE_SIZE;
    let raw = if E::is_pae() { Entry64::new(page, true, false).raw() } else { Entry32::new(page, true, false).raw() };
    let slot = unsafe { &mut *(PAGE_TABLE_BASE as *mut E).add(vpage) };
    let old_page = E::from_raw(slot.swap(raw)).page();
    crate::x86::invlpg(vpage * PAGE_SIZE);
    old_page
}

#[inline]
pub(crate) fn copy_phys_page_in<E: Entry>(entries: &mut [E], src: u64, dst: u64) {
    // Reach both frames through TEMP_PAGE; COW must never dereference a guest VA.
    let scratch = crate::SCRATCH.get();
    let saved = temp_swap_in(entries, src);
    unsafe { core::ptr::copy_nonoverlapping(TEMP_PAGE.get().cast::<u8>(), scratch.cast::<u8>(), PAGE_SIZE); }
    let _ = temp_swap_in(entries, dst);
    unsafe { core::ptr::copy_nonoverlapping(scratch.cast::<u8>(), TEMP_PAGE.get().cast::<u8>(), PAGE_SIZE); }
    let _ = temp_swap_in(entries, saved);
}

#[inline]
fn share_and_copy_from_phys<E: Entry>(dst: &mut [E], old_phys: u64, child_base: usize) {
    let n = E::epp();
    let saved = temp_swap_in(dst, old_phys);
    let src = unsafe { core::slice::from_raw_parts_mut(TEMP_PAGE.get().cast::<E>(), n) };
    let mut empty: &mut [E] = &mut [];
    crate::paging::share_and_copy(src, &mut dst[child_base..child_base + n], &mut empty);
    let _ = temp_swap_in(dst, saved);
}

// =============================================================================
// 4. Core trait adapters (`crate::paging`, `crate::pf`)
// =============================================================================

impl<E: Entry> crate::paging::PagingOps<E> for &mut [E] {
    #[inline] fn read_entry(&self, idx: usize) -> E { self[idx] }
    #[inline] fn write_entry(&mut self, idx: usize, entry: E) -> E { write_entry(self, idx, entry) }
    #[inline] fn get_ref_count(&self, page: u64) -> crate::paging::RefCount { crate::memory::get_ref_count(page) }
    #[inline] fn inc_shared_count(&mut self, page: u64) { crate::memory::inc_shared_count(page); }
    #[inline] fn release_page(&mut self, page: u64) { crate::memory::release_page_e::<E>(page); }
    #[inline] fn alloc_page(&mut self) -> u64 { crate::memory::take_page_e::<E>().expect("COW has no supplied backing page") }
    #[inline] fn copy_to_fresh_page(&mut self, old_phys: u64) -> u64 {
        let dst = crate::memory::take_page_e::<E>().expect("mapping has no supplied backing page");
        copy_phys_page_in(self, old_phys, dst);
        dst
    }
    #[inline] fn zero_phys_page(&mut self, frame: u64) {
        let saved = temp_swap_in(self, frame);
        unsafe { core::ptr::write_bytes(TEMP_PAGE.get().cast::<u8>(), 0, PAGE_SIZE); }
        let _ = temp_swap_in(self, saved);
    }
    #[inline] fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize) {
        share_and_copy_from_phys(self, old_phys, child_base);
    }
    #[inline] fn free_leaf_slice(&mut self, child_base: usize, epp: usize) {
        let mut empty: &mut [E] = &mut [];
        crate::paging::free_leaf_table(&mut self[child_base..child_base + epp], &mut empty);
    }
    #[inline] fn invlpg(&mut self, page_idx: usize) { crate::x86::invlpg(page_idx * PAGE_SIZE); }
    #[inline] fn invalidate_tlb(&mut self) { crate::x86::flush_tlb(); }
    #[inline] fn flush_tlb(&mut self, cpu: &mut CpuPaging) { flush_tlb_pae_root(cpu); }
    #[inline] fn write_cr3(&mut self, cr3: u64) { unsafe { crate::x86::write_cr3(cr3 as u32); } }
}

struct LowPfHw<'a, E: Entry> {
    cpu: &'a mut TypedPaging<E>,
    ownership: arch_abi::page_supply::FrameOwnership,
}
impl<E: Entry> arch_abi::backend::SupplyMemOps for LowPfHw<'_, E> {
    fn read_link(&self, page: u64) -> u64 {
        let saved = temp_swap_slot::<E>(page);
        let next = unsafe { TEMP_PAGE.get().cast::<u64>().read() };
        let _ = temp_swap_slot::<E>(saved);
        next
    }
    fn write_link(&mut self, page: u64, next: u64) {
        let saved = temp_swap_in(self.cpu.entries_mut(), page);
        unsafe { TEMP_PAGE.get().cast::<u64>().write(next); }
        let _ = temp_swap_in(self.cpu.entries_mut(), saved);
    }
    fn release_shared(&mut self, page: u64) -> bool { unsafe { self.ownership.release_unless_unique(page) } }
}
impl<E: Entry> crate::pf::LowPfOps for LowPfHw<'_, E> {
    fn read_entry(&self, idx: usize) -> u64 { self.cpu.entries()[idx].raw() }
    fn write_entry(&mut self, idx: usize, raw: u64) -> u64 { write_entry(self.cpu.entries_mut(), idx, E::from_raw(raw)).raw() }
    fn get_ref_count(&self, page: u64) -> crate::memory::RefCount { unsafe { self.ownership.references(page) } }
    fn copy_phys_page(&mut self, src_page: u64, dst_page: u64) { copy_phys_page_in(self.cpu.entries_mut(), src_page, dst_page); }
    fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize) {
        share_and_copy_from_phys(self.cpu.entries_mut(), old_phys, child_base);
    }
    fn invlpg(&mut self, page_idx: usize) { crate::x86::invlpg(page_idx * PAGE_SIZE); }
    fn invalidate_tlb(&mut self) { crate::x86::flush_tlb(); }
    fn flush_tlb(&mut self) { flush_tlb_for(self.cpu); }
}

// =============================================================================
// 5. Thin entry points (`lock + inject -> call core`)
// =============================================================================

impl AddressSpace {
    #[inline]
    fn user_slots_mut<E: Entry>(&mut self) -> &mut [E] {
        if E::is_pae() {
            unsafe { core::slice::from_raw_parts_mut(self.e64.as_mut_ptr().cast::<E>(), 3) }
        } else {
            unsafe { core::slice::from_raw_parts_mut(self.e32.as_mut_ptr().cast::<E>(), 768) }
        }
    }

    pub(crate) fn swap_and_activate<E: Entry>(&mut self, cpu: &mut TypedPaging<E>) {
        let _paging = PagingGuard::lock();
        crate::high_paging::swap(cpu, self);
        crate::fixed_pages::clear_all_aliases_in(cpu.entries_mut());
        let pml4_page = if E::is_pae() { cpu.entries()[cpu.root_base() + 4].page() } else { 0 };
        crate::paging::swap_user_root_core(self.user_slots_mut::<E>(), cpu.entries_mut());
        if E::is_pae() {
            unsafe { self.e64[3] = Entry64(pml4_page * PAGE_SIZE as u64); }
        }
        let (root_pd_phys, hw_pdpt, pml4) = (current_root_phys(cpu), hw_pdpt_phys(cpu), unsafe { self.e64[3].0 & !(PAGE_SIZE as u64 - 1) });
        let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
        let mut empty: &mut [Entry64] = &mut [];
        let (raw_cpu, entries) = cpu.split_mut();
        let ok = if let Some(e64) = as_e64_mut(entries) {
            let root = raw_cpu.root_base();
            crate::paging::sync_and_load_cr3(raw_cpu, &mut e64[root..root + 4], phys_bits, root_pd_phys, hw_pdpt, pml4, &mut empty)
        } else {
            crate::paging::sync_and_load_cr3(raw_cpu, &mut [], phys_bits, root_pd_phys, hw_pdpt, pml4, &mut empty)
        };
        assert!(ok, "virtual root has a directory outside the CPU's physical address width");
    }
}

pub(crate) fn fork_current<E: Entry>(cpu: &mut TypedPaging<E>, child_root: &mut AddressSpace) {
    let _paging = PagingGuard::lock();
    crate::high_paging::fork(cpu, child_root);
    let (raw_cpu, mut entries) = cpu.split_mut();
    crate::paging::fork_core(raw_cpu, child_root.user_slots_mut::<E>(), &mut entries);
    crate::fixed_pages::clear_ipc_alias_in(entries);
}

pub(crate) fn handle_low_pf<E: Entry>(cpu: &mut TypedPaging<E>, address: usize, error: u64, legacy: bool) -> bool {
    let index = address / PAGE_SIZE;
    let zero_page = physical_page_in(cpu, (&raw const crate::ZERO_PAGE) as usize);
    let (nx, pae) = (cpu.nx_enabled, cpu.mode == CpuMode::Pae);
    crate::memory::with_supply_mut(|supply, input, ownership| {
        let mut hw = LowPfHw { cpu, ownership };
        if E::is_pae() {
            crate::pf::handle_low_pf_e64_guarded(index, error, legacy, nx, pae, zero_page, supply, input, &mut hw)
        } else {
            crate::pf::handle_low_pf_e32_guarded(index, error, zero_page, supply, input, &mut hw)
        }
    })
}

pub(crate) fn cow_entry<E: Entry>(cpu: &CpuPaging, mut entries: &mut [E], idx: usize) {
    let _paging = PagingGuard::lock();
    debug_assert!(idx < cpu.recursive_idx());
    crate::paging::cow_entry_core(idx, &mut entries);
}

pub(crate) fn free_user_pages<E: Entry>(cpu: &mut TypedPaging<E>) {
    let _paging = PagingGuard::lock();
    crate::high_paging::clean(cpu);
    let mut entries = cpu.entries_mut();
    crate::fixed_pages::clear_all_aliases_in(entries);
    crate::paging::free_user_core(&mut entries);
}

pub(crate) fn map_heap_page<E: Entry>(cpu: &mut TypedPaging<E>, address: usize, frame: u64, table: u64) -> bool {
    assert!(address.is_multiple_of(PAGE_SIZE) && (heap_base()..heap_end()).contains(&address));
    let _guard = PagingGuard::lock();
    refresh_kernel_mappings_for(cpu);
    let (raw_cpu, mut entries) = cpu.split_mut();
    crate::paging::map_heap_page(raw_cpu, &mut entries, address / PAGE_SIZE, frame, table)
        .expect("heap page already mapped or outside kernel half")
}

pub(crate) fn release_heap_pages<E: Entry>(cpu: &mut TypedPaging<E>, addr: usize, bytes: usize) {
    let _mapping = PagingGuard::lock();
    assert!(addr >= heap_base() && addr.checked_add(bytes).is_some_and(|end| end <= heap_end()));
    assert!(addr.is_multiple_of(PAGE_SIZE) && bytes.is_multiple_of(PAGE_SIZE));
    if crate::paging::release_heap_pages(&mut cpu.entries_mut(), addr / PAGE_SIZE, bytes / PAGE_SIZE) {
        KERNEL_GENERATION.fetch_add(1, Ordering::Release);
    }
}

pub fn map_kernel_page(vpage: usize, ppage: u64, mode: arch_abi::KernelMapMode) {
    let cpu = unsafe { &mut (*crate::glue::core_ptr()).paging };
    match typed_mut(cpu) {
        PagingMut::E32(cpu) => map_kernel_physical(cpu, vpage, 1, ppage, mode),
        PagingMut::E64(cpu) => map_kernel_physical(cpu, vpage, 1, ppage, mode),
    }
}

pub(crate) fn map_kernel_physical<E: Entry>(cpu: &mut TypedPaging<E>, vpage: usize, count: usize, ppage: u64, mode: arch_abi::KernelMapMode) {
    let _paging = PagingGuard::lock();
    assert!(vpage >= 0xc000_0000 / PAGE_SIZE);
    let (raw_cpu, mut entries) = cpu.split_mut();
    assert!(crate::paging::map_kernel_physical(raw_cpu, &mut entries, vpage, count, ppage, mode),
        "map_kernel_physical outside kernel half");
}

pub fn prepare_kernel_mapping(vpage_start: usize, count: usize, table: u64) -> bool {
    let _paging = PagingGuard::lock();
    let cpu = unsafe { &mut (*crate::glue::core_ptr()).paging };
    match typed_mut(cpu) {
        PagingMut::E32(cpu) => {
            refresh_kernel_mappings_for(cpu);
            let (raw_cpu, mut e) = cpu.split_mut();
            crate::paging::prepare_kernel_mapping(raw_cpu, &mut e, vpage_start, count, table)
        }
        PagingMut::E64(cpu) => {
            refresh_kernel_mappings_for(cpu);
            let (raw_cpu, mut e) = cpu.split_mut();
            crate::paging::prepare_kernel_mapping(raw_cpu, &mut e, vpage_start, count, table)
        }
    }.expect("prepare_kernel_mapping out of range or needs >1 table")
}

pub fn map_kernel_foreign_range(vpage_start: usize, ppage_start: u64, count: usize) -> bool {
    let _paging = PagingGuard::lock();
    let cpu = unsafe { &mut (*crate::glue::core_ptr()).paging };
    match typed_mut(cpu) {
        PagingMut::E32(cpu) => {
            let (raw_cpu, mut e) = cpu.split_mut();
            crate::paging::map_kernel_foreign_range(raw_cpu, &mut e, vpage_start, ppage_start, count)
        }
        PagingMut::E64(cpu) => {
            let (raw_cpu, mut e) = cpu.split_mut();
            crate::paging::map_kernel_foreign_range(raw_cpu, &mut e, vpage_start, ppage_start, count)
        }
    }
}

pub(crate) fn unmap_kernel_image_pages_for<E: Entry>(cpu: &mut TypedPaging<E>, vaddr: usize, count: usize) {
    assert!(vaddr.is_multiple_of(PAGE_SIZE) && vaddr >= KERNEL_BASE);
    let start = vaddr / PAGE_SIZE;
    let end = start.checked_add(count).expect("kernel image page range overflow");
    assert!(end <= heap_base() / PAGE_SIZE);
    let _paging = PagingGuard::lock();
    assert!(crate::paging::unmap_kernel_image(&mut cpu.entries_mut(), start, count),
        "kernel image unmap outside kernel half");
}

pub fn unmap_kernel_image_pages(vaddr: usize, count: usize) {
    let cpu = unsafe { &mut (*crate::glue::core_ptr()).paging };
    match typed_mut(cpu) {
        PagingMut::E32(cpu) => unmap_kernel_image_pages_for(cpu, vaddr, count),
        PagingMut::E64(cpu) => unmap_kernel_image_pages_for(cpu, vaddr, count),
    }
}

pub fn kernel_page_resident(address: usize) -> bool {
    if !(KERNEL_BASE..HEAP_END).contains(&address) { return false; }
    let cpu = unsafe { &mut (*crate::glue::core_ptr()).paging };
    match typed_mut(cpu) {
        PagingMut::E32(cpu) => crate::paging::kernel_page_resident(&cpu.entries_mut(), address / PAGE_SIZE),
        PagingMut::E64(cpu) => crate::paging::kernel_page_resident(&cpu.entries_mut(), address / PAGE_SIZE),
    }
}

pub fn verify_local_root() -> (u64, Option<u64>) {
    let cpu = unsafe { &(*crate::glue::core_ptr()).paging };
    let root = cpu.root_base();
    match typed(cpu) {
        PagingRef::E32(cpu) => {
            let own = current_root_phys(cpu);
            let e = cpu.entries();
            assert_eq!(e[root + 768].page_num() << 12, own);
            (e[root + 770].page_num(), None)
        }
        PagingRef::E64(cpu) => {
            let own = current_root_phys(cpu);
            let e = cpu.entries();
            assert_eq!(e[root + 3].page_num() << 12, own);
            let pml4 = if crate::x86::cpu_capabilities().long_mode() {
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
