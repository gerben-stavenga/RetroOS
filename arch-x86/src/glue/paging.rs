//! Thin Ring-0 paging hardware shell around `crate::paging`, `crate::pf`, and `boot/paging.rs`.

#[path = "../boot/paging.rs"]
pub mod boot;
pub use boot::*;

use core::cell::{Cell, UnsafeCell};
use core::ops::{Index, IndexMut};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};

pub use arch_abi::{FB_WINDOW_BASE, FB_WINDOW_END, LOW_MEM_BASE, PAGE_SIZE, RawPage};

pub(crate) use crate::paging::{CoreCpuMode as CpuMode, CpuPaging, Entry, Entry32, Entry64, flags};

// =============================================================================
// 1. Constants, types & global / per-CPU state
// =============================================================================

pub(crate) const PAGE_TABLE_BASE: usize = 0xC000_0000;
pub const KERNEL_BASE: usize = 0xC0B0_0000;
pub const HEAP_END: usize = arch_abi::DEVICE_WINDOW_BASE;
pub(crate) const BOOT_KERNEL_BYTES: usize = 5 * 1024 * 1024;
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
static KERNEL_ROOT_LOCK: AtomicBool = AtomicBool::new(false);
static KERNEL_GENERATION: AtomicU32 = AtomicU32::new(0);
static PAGING_OWNER: AtomicU32 = AtomicU32::new(0);

// Per-CPU state: pure `CpuPaging` (handed to core by ref) + hardware-mapped page windows
#[thread_local]
static CPU: UnsafeCell<CpuPaging> = UnsafeCell::new(CpuPaging::new());
#[thread_local]
static ROOT: UnsafeCell<RawPage> = UnsafeCell::new(RawPage([0; PAGE_SIZE]));
#[thread_local]
static PML4: UnsafeCell<PageTable64> = UnsafeCell::new(PageTable64::new(RawPage([0; PAGE_SIZE])));
#[thread_local]
static TEMP_PAGE: UnsafeCell<RawPage> = UnsafeCell::new(RawPage([0; PAGE_SIZE]));
#[thread_local]
static PAGING_DEPTH: Cell<u32> = const { Cell::new(0) };

#[inline] fn cpu() -> *mut CpuPaging { CPU.get() }
#[inline] fn root_ptr() -> *mut RawPage { ROOT.get() }
#[inline] pub(crate) fn pml4_ptr() -> *mut PageTable64 { PML4.get() }
#[inline] fn hw_pdpt_ptr() -> *mut crate::paging::HwPdpt { unsafe { core::ptr::addr_of_mut!((*cpu()).hw_pdpt) } }
#[inline] pub(crate) fn temp_page_ptr() -> *mut RawPage { TEMP_PAGE.get() }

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
    let first = if E::is_pae() { 5 } else { 769 };
    for i in first..E::epp() {
        unsafe { destination.cast::<E>().add(i).write_volatile(source.cast::<E>().add(i).read_volatile()); }
    }
}

unsafe fn register_root<E: Entry>() {
    let _guard = KernelRootGuard::lock();
    let mut generation = KERNEL_GENERATION.load(Ordering::Relaxed);
    let kroot = KERNEL_ROOT.load(Ordering::Relaxed);
    if generation == 0 {
        unsafe { copy_kernel_root::<E>(kroot, root_ptr()); }
        generation = 1;
        KERNEL_GENERATION.store(generation, Ordering::Release);
    } else {
        unsafe { copy_kernel_root::<E>(root_ptr(), kroot); }
    }
    unsafe { (*cpu()).kernel_generation = generation; }
}

unsafe fn publish_kernel_root<E: Entry>(index: usize, entry: E) {
    let _guard = KernelRootGuard::lock();
    unsafe { KERNEL_ROOT.load(Ordering::Relaxed).cast::<E>().add(index).write_volatile(entry); }
    KERNEL_GENERATION.fetch_add(1, Ordering::Release);
}

pub fn refresh_kernel_mappings() {
    if unsafe { (*cpu()).kernel_generation } == KERNEL_GENERATION.load(Ordering::Acquire) { return; }
    {
        let _guard = KernelRootGuard::lock();
        unsafe {
            let kroot = KERNEL_ROOT.load(Ordering::Relaxed);
            if is_pae() { copy_kernel_root::<Entry64>(root_ptr(), kroot); }
            else { copy_kernel_root::<Entry32>(root_ptr(), kroot); }
            (*cpu()).kernel_generation = KERNEL_GENERATION.load(Ordering::Relaxed);
        }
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

// =============================================================================
// 3. Hardware accessors: mode, recursive entries, CR3, TLB & TEMP_PAGE
// =============================================================================

pub(crate) fn set_kernel_phys(phys: usize) { KERNEL_PHYS_VALUE.store(phys, Ordering::Release); }
#[inline] pub(crate) fn kernel_phys() -> usize { KERNEL_PHYS_VALUE.load(Ordering::Acquire) }
pub fn heap_base() -> usize { crate::boot_mem::end() }
pub fn heap_end() -> usize { HEAP_LIMIT.load(Ordering::Acquire) }

#[inline] pub(crate) fn cpu_mode() -> CpuMode { unsafe { (*cpu()).mode } }
pub(crate) fn set_long_mode_active(active: bool) {
    debug_assert!(is_pae());
    unsafe { (*cpu()).set_long_mode_active(active); }
}
#[inline] pub fn is_pae() -> bool { unsafe { (*cpu()).is_pae() } }
#[inline] pub(crate) fn recursive_idx() -> usize { unsafe { (*cpu()).recursive_idx() } }
#[inline] pub(crate) fn root_base() -> usize { unsafe { (*cpu()).root_base() } }
#[inline] pub(crate) const fn page_idx(vaddr: usize) -> usize { vaddr / PAGE_SIZE }
#[inline] pub(crate) fn parent_index<E: Entry>(idx: usize) -> usize { crate::paging::parent_index_for_epp(idx, E::epp()) }

pub(crate) fn cpu_supports_pae() -> bool { crate::x86::cpu_capabilities().pae() }
pub fn cpu_supports_long_mode() -> bool { crate::x86::cpu_capabilities().long_mode() }
pub(crate) fn cpu_supports_nx() -> bool { crate::x86::cpu_capabilities().nx() }
pub(crate) fn cpu_supports_pat() -> bool { crate::x86::cpu_capabilities().pat() }
pub fn wc_pat_enabled() -> bool { unsafe { (*cpu()).wc_pat_enabled } }
pub fn nx_enabled() -> bool { unsafe { (*cpu()).nx_enabled } }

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

macro_rules! with_ops {
    (|mut $ops:ident| $body:expr) => {{
        let cpu_state = unsafe { &mut *cpu() };
        if cpu_state.is_pae() {
            let entries = unsafe { &mut *(PAGE_TABLE_BASE as *mut [Entry64; NUM_PAGES]) };
            let mut $ops = EntriesOps { entries, cpu: cpu_state };
            $body
        } else {
            let entries = unsafe { &mut *(PAGE_TABLE_BASE as *mut [Entry32; NUM_PAGES]) };
            let mut $ops = EntriesOps { entries, cpu: cpu_state };
            $body
        }
    }};
    (|$ops:ident| $body:expr) => {{
        let cpu_state = unsafe { &mut *cpu() };
        if cpu_state.is_pae() {
            let entries = unsafe { &mut *(PAGE_TABLE_BASE as *mut [Entry64; NUM_PAGES]) };
            let $ops = EntriesOps { entries, cpu: cpu_state };
            $body
        } else {
            let entries = unsafe { &mut *(PAGE_TABLE_BASE as *mut [Entry32; NUM_PAGES]) };
            let $ops = EntriesOps { entries, cpu: cpu_state };
            $body
        }
    }};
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

pub fn physical_page(vaddr: usize) -> u64 {
    let _paging = PagingGuard::lock();
    let idx = page_idx(vaddr);
    match entries() {
        Entries::E32(e) => e[idx].page(),
        Entries::E64(e) => e[idx].page(),
    }
}

fn hw_pdpt_phys() -> u64 {
    let vaddr = hw_pdpt_ptr() as usize;
    physical_page(vaddr) * PAGE_SIZE as u64 + (vaddr % PAGE_SIZE) as u64
}

fn pml4_phys() -> u64 {
    physical_page(pml4_ptr() as usize) * PAGE_SIZE as u64
}

pub(crate) fn current_root_phys() -> u64 {
    if cpu_mode() != CpuMode::Pae { return crate::x86::read_cr3() as u64; }
    let recursive_slot = recursive_idx() - root_base();
    match entries() {
        Entries::E64(e) => e[root_base() + recursive_slot].page() * PAGE_SIZE as u64,
        Entries::E32(_) => unreachable!(),
    }
}

pub fn root_cr3() -> u64 {
    match cpu_mode() {
        CpuMode::Legacy => current_root_phys(),
        CpuMode::Pae => hw_pdpt_phys(),
        CpuMode::Compat => pml4_phys(),
    }
}

pub(crate) fn toggle_cr3(want_64: bool) -> u32 {
    if want_64 { pml4_phys() as u32 } else { hw_pdpt_phys() as u32 }
}

pub fn user_memory_roots() -> (u64, u64, u64) {
    assert!(is_pae(), "KVM supervisor requires PAE");
    (
        physical_page(root_ptr() as usize),
        physical_page(pml4_ptr() as usize),
        physical_page((&raw const crate::ZERO_PAGE) as usize),
    )
}

fn hardware_pdpte(entry: Entry64) -> u64 {
    crate::paging::encode_pae_pdpte(entry.0, crate::x86::cpu_capabilities().physical_address_bits())
        .expect("virtual root has a directory outside the CPU's physical address width")
}

fn sync_hw_pdpt_for(cpu_state: &mut CpuPaging) {
    if !cpu_state.is_pae() { return; }
    let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
    let root = cpu_state.root_base();
    let e = unsafe { &mut *(PAGE_TABLE_BASE as *mut [Entry64; NUM_PAGES]) };
    let ok = crate::paging::sync_pae_hw_pdpt_core(cpu_state, &mut e[root..root + 4], phys_bits);
    assert!(ok, "virtual root has a directory outside the CPU's physical address width");
}

pub(crate) fn sync_hw_pdpt() {
    sync_hw_pdpt_for(unsafe { &mut *cpu() });
}

fn invalidate_tlb() { crate::x86::flush_tlb(); }
pub fn flush_tlb() { sync_hw_pdpt(); crate::x86::flush_tlb(); }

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

#[must_use]
fn temp_swap_typed<E: Entry>(page: u64) -> u64 {
    let vpage = (temp_page_ptr() as usize) / PAGE_SIZE;
    let entries = unsafe { &mut *(PAGE_TABLE_BASE as *mut [E; NUM_PAGES]) };
    let raw = if E::is_pae() { Entry64::new(page, true, false).raw() } else { Entry32::new(page, true, false).raw() };
    let w = kernel_leaf::<E>(vpage, raw);
    let old_page = write_kernel(entries, w).page();
    crate::x86::invlpg(vpage * PAGE_SIZE);
    old_page
}

#[must_use]
pub(crate) fn temp_swap(page: u64) -> u64 {
    if is_pae() { temp_swap_typed::<Entry64>(page) } else { temp_swap_typed::<Entry32>(page) }
}

#[inline]
fn copy_phys_page_typed<E: Entry>(src: u64, dst: u64) {
    // Reach both frames through temp_page; COW must never dereference a guest VA.
    let scratch = crate::SCRATCH.get();
    let saved = temp_swap_typed::<E>(src);
    unsafe { core::ptr::copy_nonoverlapping(temp_page_ptr().cast::<u8>(), scratch.cast::<u8>(), PAGE_SIZE); }
    let _ = temp_swap_typed::<E>(dst);
    unsafe { core::ptr::copy_nonoverlapping(scratch.cast::<u8>(), temp_page_ptr().cast::<u8>(), PAGE_SIZE); }
    let _ = temp_swap_typed::<E>(saved);
}

#[inline]
pub(crate) fn copy_phys_page(src: u64, dst: u64) {
    if is_pae() { copy_phys_page_typed::<Entry64>(src, dst) } else { copy_phys_page_typed::<Entry32>(src, dst) }
}

#[inline]
fn share_and_copy_from_phys<E: Entry>(dst: &mut [E], cpu_state: &mut CpuPaging, old_phys: u64, child_base: usize) {
    let n = E::epp();
    let saved = temp_swap_typed::<E>(old_phys);
    let src = unsafe { core::slice::from_raw_parts_mut(temp_page_ptr().cast::<E>(), n) };
    crate::paging::share_and_copy(src, &mut dst[child_base..child_base + n], &mut EntriesOps { entries: &mut [], cpu: cpu_state });
    let _ = temp_swap_typed::<E>(saved);
}

// =============================================================================
// 4. Core trait adapters (`crate::paging`, `crate::pf`)
// =============================================================================

struct EntriesOps<'a, E: Entry> {
    entries: &'a mut [E],
    cpu: &'a mut CpuPaging,
}
impl<E: Entry> crate::paging::PagingOps<E> for EntriesOps<'_, E> {
    #[inline] fn cpu(&self) -> &CpuPaging { self.cpu }
    #[inline] fn cpu_mut(&mut self) -> &mut CpuPaging { self.cpu }
    #[inline] fn read_entry(&self, idx: usize) -> E { self.entries[idx] }
    #[inline] fn write_entry(&mut self, idx: usize, entry: E) -> E { replace_entry(&mut self.entries[idx], entry) }
    #[inline] fn get_ref_count(&self, page: u64) -> crate::paging::RefCount { crate::memory::get_ref_count(page) }
    #[inline] fn inc_shared_count(&mut self, page: u64) { crate::memory::inc_shared_count(page); }
    #[inline] fn release_page(&mut self, page: u64) { crate::memory::release_page(page); }
    #[inline] fn alloc_page(&mut self) -> u64 { crate::memory::take_page().expect("COW has no supplied backing page") }
    #[inline] fn copy_to_fresh_page(&mut self, old_phys: u64) -> u64 {
        let dst = crate::memory::take_page().expect("mapping has no supplied backing page");
        copy_phys_page_typed::<E>(old_phys, dst);
        dst
    }
    #[inline] fn zero_phys_page(&mut self, frame: u64) {
        let saved = temp_swap_typed::<E>(frame);
        unsafe { core::ptr::write_bytes(temp_page_ptr().cast::<u8>(), 0, PAGE_SIZE); }
        let _ = temp_swap_typed::<E>(saved);
    }
    #[inline] fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize) {
        share_and_copy_from_phys(self.entries, self.cpu, old_phys, child_base);
    }
    #[inline] fn free_leaf_slice(&mut self, child_base: usize, epp: usize) {
        crate::paging::free_leaf_table(&mut self.entries[child_base..child_base + epp], &mut EntriesOps { entries: &mut [], cpu: self.cpu });
    }
    #[inline] fn invlpg(&mut self, page_idx: usize) { crate::x86::invlpg(page_idx * PAGE_SIZE); }
    #[inline] fn invalidate_tlb(&mut self) { invalidate_tlb(); }
    #[inline] fn flush_tlb(&mut self) { sync_hw_pdpt_for(self.cpu); crate::x86::flush_tlb(); }
    #[inline] fn write_cr3(&mut self, cr3: u64) { unsafe { crate::x86::write_cr3(cr3 as u32); } }
}

struct LowPfHw<'a, E: Entry> {
    entries: &'a mut [E],
    supply_ops: crate::memory::SupplyOps,
}
impl<E: Entry> arch_abi::backend::SupplyMemOps for LowPfHw<'_, E> {
    fn read_link(&self, page: u64) -> u64 { self.supply_ops.read_link(page) }
    fn write_link(&mut self, page: u64, next: u64) { self.supply_ops.write_link(page, next); }
    fn release_shared(&mut self, page: u64) -> bool { self.supply_ops.release_shared(page) }
}
impl<E: Entry> crate::pf::LowPfOps for LowPfHw<'_, E> {
    fn read_entry(&self, idx: usize) -> u64 { self.entries[idx].raw() }
    fn write_entry(&mut self, idx: usize, raw: u64) -> u64 { replace_entry(&mut self.entries[idx], E::from_raw(raw)).raw() }
    fn get_ref_count(&self, page: u64) -> crate::memory::RefCount { unsafe { self.supply_ops.0.references(page) } }
    fn copy_phys_page(&mut self, src_page: u64, dst_page: u64) { copy_phys_page(src_page, dst_page); }
    fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize) {
        share_and_copy_from_phys(self.entries, unsafe { &mut *cpu() }, old_phys, child_base);
    }
    fn invlpg(&mut self, page_idx: usize) { crate::x86::invlpg(page_idx * PAGE_SIZE); }
    fn invalidate_tlb(&mut self) { invalidate_tlb(); }
    fn flush_tlb(&mut self) { flush_tlb(); }
}

// =============================================================================
// 5. Thin entry points (`lock + inject -> call core`)
// =============================================================================

impl AddressSpace {
    pub(crate) fn swap_and_activate(&mut self) {
        let _paging = PagingGuard::lock();
        crate::high_paging::swap(self);
        match entries() {
            Entries::E32(e) => {
                crate::fixed_pages::clear_all_aliases_in(e);
                unsafe { crate::paging::swap_user_root_core(&mut self.e32[..768], e); }
            }
            Entries::E64(e) => {
                crate::fixed_pages::clear_all_aliases_in(e);
                let pml4_page = e[root_base() + 4].page();
                unsafe {
                    crate::paging::swap_user_root_core(&mut self.e64[..3], e);
                    let _ = replace_entry(&mut self.e64[3], Entry64(pml4_page * PAGE_SIZE as u64));
                }
            }
        }
        let (root_pd_phys, hw_pdpt, pml4) = (current_root_phys(), hw_pdpt_phys(), unsafe { self.e64[3].0 & !(PAGE_SIZE as u64 - 1) });
        let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
        let cpu_state = unsafe { &mut *cpu() };
        let ok = if cpu_state.is_pae() {
            let root = cpu_state.root_base();
            let e = unsafe { &mut *(PAGE_TABLE_BASE as *mut [Entry64; NUM_PAGES]) };
            crate::paging::sync_and_load_cr3(&mut e[root..root + 4], phys_bits, root_pd_phys, hw_pdpt, pml4, &mut EntriesOps { entries: &mut [], cpu: cpu_state })
        } else {
            crate::paging::sync_and_load_cr3(&mut [], phys_bits, root_pd_phys, hw_pdpt, pml4, &mut EntriesOps { entries: &mut [], cpu: cpu_state })
        };
        assert!(ok, "virtual root has a directory outside the CPU's physical address width");
    }
}

pub(crate) fn fork_current(child_root: &mut AddressSpace) {
    let _paging = PagingGuard::lock();
    crate::high_paging::fork(child_root);
    let cpu_state = unsafe { &mut *cpu() };
    if cpu_state.is_pae() {
        let e = unsafe { &mut *(PAGE_TABLE_BASE as *mut [Entry64; NUM_PAGES]) };
        unsafe { crate::paging::fork_core(&mut child_root.e64[..3], &mut EntriesOps { entries: e, cpu: cpu_state }); }
        crate::fixed_pages::clear_ipc_alias_in(e);
    } else {
        let e = unsafe { &mut *(PAGE_TABLE_BASE as *mut [Entry32; NUM_PAGES]) };
        unsafe { crate::paging::fork_core(&mut child_root.e32[..768], &mut EntriesOps { entries: e, cpu: cpu_state }); }
        crate::fixed_pages::clear_ipc_alias_in(e);
    }
}

pub(crate) fn handle_low_pf(address: usize, error: u64, legacy: bool) -> bool {
    let index = address / PAGE_SIZE;
    let zero_page = physical_page((&raw const crate::ZERO_PAGE) as usize);
    let (nx, pae) = (nx_enabled(), cpu_mode() == CpuMode::Pae);
    crate::memory::with_supply_mut(|supply, input, ownership| match entries() {
        Entries::E32(e) => crate::pf::handle_low_pf_e32_guarded(
            index, error, zero_page, supply, input,
            &mut LowPfHw { entries: e, supply_ops: crate::memory::SupplyOps(ownership) },
        ),
        Entries::E64(e) => crate::pf::handle_low_pf_e64_guarded(
            index, error, legacy, nx, pae, zero_page, supply, input,
            &mut LowPfHw { entries: e, supply_ops: crate::memory::SupplyOps(ownership) },
        ),
    })
}

pub(crate) fn cow_entry<E: Entry>(entries: &mut [E], idx: usize) {
    let _paging = PagingGuard::lock();
    debug_assert!(idx < recursive_idx());
    crate::paging::cow_entry_core(idx, &mut EntriesOps { entries, cpu: unsafe { &mut *cpu() } });
}

pub fn free_user_pages() {
    let _paging = PagingGuard::lock();
    crate::high_paging::clean();
    with_ops!(|mut ops| {
        crate::fixed_pages::clear_all_aliases_in(ops.entries);
        crate::paging::free_user_core(&mut ops);
    });
}

pub(crate) fn map_heap_page(address: usize, frame: u64, table: u64) -> bool {
    assert!(address.is_multiple_of(PAGE_SIZE) && (heap_base()..heap_end()).contains(&address));
    let _guard = PagingGuard::lock();
    refresh_kernel_mappings();
    with_ops!(|mut ops| crate::paging::map_heap_page(&mut ops, page_idx(address), frame, table))
        .expect("heap page already mapped or outside kernel half")
}

pub(crate) fn release_heap_pages(addr: usize, bytes: usize) {
    let _mapping = PagingGuard::lock();
    assert!(addr >= heap_base() && addr.checked_add(bytes).is_some_and(|end| end <= heap_end()));
    assert!(addr.is_multiple_of(PAGE_SIZE) && bytes.is_multiple_of(PAGE_SIZE));
    if with_ops!(|mut ops| crate::paging::release_heap_pages(&mut ops, addr / PAGE_SIZE, bytes / PAGE_SIZE)) {
        KERNEL_GENERATION.fetch_add(1, Ordering::Release);
    }
}

pub fn map_kernel_page(vpage: usize, ppage: u64, mode: arch_abi::KernelMapMode) {
    map_kernel_physical(vpage, 1, ppage, mode);
}

pub fn map_kernel_physical(vpage: usize, count: usize, ppage: u64, mode: arch_abi::KernelMapMode) {
    let _paging = PagingGuard::lock();
    assert!(vpage >= 0xc000_0000 / PAGE_SIZE);
    assert!(with_ops!(|mut ops| crate::paging::map_kernel_physical(&mut ops, vpage, count, ppage, mode)),
        "map_kernel_physical outside kernel half");
}

pub fn prepare_kernel_mapping(vpage_start: usize, count: usize, table: u64) -> bool {
    let _paging = PagingGuard::lock();
    with_ops!(|mut ops| crate::paging::prepare_kernel_mapping(&mut ops, vpage_start, count, table))
        .expect("prepare_kernel_mapping out of range or needs >1 table")
}

pub fn map_kernel_foreign_range(vpage_start: usize, ppage_start: u64, count: usize) -> bool {
    let _paging = PagingGuard::lock();
    with_ops!(|mut ops| crate::paging::map_kernel_foreign_range(&mut ops, vpage_start, ppage_start, count))
}

pub fn unmap_kernel_image_pages(vaddr: usize, count: usize) {
    assert!(vaddr.is_multiple_of(PAGE_SIZE) && vaddr >= KERNEL_BASE);
    let start = page_idx(vaddr);
    let end = start.checked_add(count).expect("kernel image page range overflow");
    assert!(end <= page_idx(heap_base()));
    let _paging = PagingGuard::lock();
    assert!(with_ops!(|mut ops| crate::paging::unmap_kernel_image(&mut ops, start, count)),
        "kernel image unmap outside kernel half");
}

pub fn kernel_page_resident(address: usize) -> bool {
    if !(KERNEL_BASE..HEAP_END).contains(&address) { return false; }
    with_ops!(|ops| crate::paging::kernel_page_resident(&ops, address / PAGE_SIZE))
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
        &mut EntriesOps { entries: &mut [], cpu: unsafe { &mut *cpu() } },
    );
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
