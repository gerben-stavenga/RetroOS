//! Operations on the active recursive page tables. All trap paths take
//! explicit state. Standalone boot and diagnostic calls borrow it briefly.
#![forbid(unsafe_code)]

pub(crate) use crate::glue::paging::{
    AddressSpace, CpuMode, CpuPaging, Entry, Entry64, KERNEL_BASE, NUM_PAGES, PAGE_SIZE, cpu, flags, heap_base,
    heap_end, temp_swap_in_buf,
};
use crate::glue::paging::{
    Entries, EntriesMut, Entry32, HEAP_END, KERNEL_GENERATION, X86Hw, linked_root, lock_depth, pml4_address,
    reload_kernel_root, set_lock_depth, store_kernel_root, temp_address, trampoline_page, with_current,
    with_current_mut,
};
use core::sync::atomic::{AtomicU32, Ordering};

static PAGING_OWNER: AtomicU32 = AtomicU32::new(0);

// Serializes multi-step shared-table transitions (observe, retain/copy, publish, release).
// Re-entrant on the owning CPU; released before returning to guest execution.
pub(crate) struct PagingGuard;
impl PagingGuard {
    pub(crate) fn lock() -> Self {
        let owner = crate::current_core_id() + 1;
        if lock_depth() == 0 {
            while PAGING_OWNER.compare_exchange(0, owner, Ordering::Acquire, Ordering::Relaxed).is_err() {
                core::hint::spin_loop();
            }
        }
        set_lock_depth(lock_depth() + 1);
        Self
    }
}
impl Drop for PagingGuard {
    fn drop(&mut self) {
        let depth = lock_depth() - 1;
        set_lock_depth(depth);
        if depth == 0 {
            PAGING_OWNER.store(0, Ordering::Release);
        }
    }
}

pub(crate) fn publish_kernel_root<E: Entry>(index: usize, entry: E) {
    let _guard = PagingGuard::lock();
    store_kernel_root(index, entry);
    KERNEL_GENERATION.fetch_add(1, Ordering::Release);
}

pub(crate) fn refresh_kernel_mappings_for<E: Entry>(cpu: &mut CpuPaging, entries: &mut [E; NUM_PAGES]) {
    if cpu.kernel_generation == KERNEL_GENERATION.load(Ordering::Acquire) {
        return;
    }
    {
        let _guard = PagingGuard::lock();
        reload_kernel_root::<E>();
        cpu.kernel_generation = KERNEL_GENERATION.load(Ordering::Relaxed);
    }
    flush_tlb_for(cpu, entries);
}

pub fn refresh_kernel_mappings() {
    with_current_mut(|core, tables| match tables {
        EntriesMut::E32(e) => refresh_kernel_mappings_for(&mut core.paging, e),
        EntriesMut::E64(e) => refresh_kernel_mappings_for(&mut core.paging, e),
    })
}

#[inline]
#[must_use]
pub(crate) fn write_entry<E: Entry>(entries: &mut [E], idx: usize, incoming: E) -> E {
    crate::paging::write_entry(entries, &mut X86Hw, idx, incoming)
}

pub(crate) fn kernel_leaf<E: Entry>(vpage: usize, raw: u64) -> crate::paging::KernelWrite<E> {
    crate::paging::kernel_leaf::<E>(vpage, raw).expect("kernel_leaf outside kernel half")
}
#[inline]
pub(crate) fn write_kernel<E: Entry>(entries: &mut [E], write: crate::paging::KernelWrite<E>) -> E {
    write_entry(entries, write.index(), write.entry())
}

#[inline]
pub(crate) fn physical_page_in<E: Entry>(entries: &[E; NUM_PAGES], vaddr: usize) -> u64 {
    entries[vaddr / PAGE_SIZE].page()
}

pub fn physical_page(vaddr: usize) -> u64 {
    with_current(|_, tables| match tables {
        Entries::E32(e) => physical_page_in(e, vaddr),
        Entries::E64(e) => physical_page_in(e, vaddr),
    })
}

fn hw_pdpt_phys<E: Entry>(cpu: &CpuPaging, entries: &[E; NUM_PAGES]) -> u64 {
    let vaddr = (&raw const cpu.hw_pdpt) as usize;
    physical_page_in(entries, vaddr) * PAGE_SIZE as u64 + (vaddr % PAGE_SIZE) as u64
}

fn pml4_phys<E: Entry>(entries: &[E; NUM_PAGES]) -> u64 {
    physical_page_in(entries, pml4_address()) * PAGE_SIZE as u64
}

pub(crate) fn current_root_phys<E: Entry>(cpu: &CpuPaging, entries: &[E; NUM_PAGES]) -> u64 {
    if cpu.mode != CpuMode::Pae {
        return crate::x86::read_cr3() as u64;
    }
    entries[cpu.recursive_idx()].page() * PAGE_SIZE as u64
}

pub(crate) fn toggle_cr3<E: Entry>(cpu: &CpuPaging, entries: &[E; NUM_PAGES], want_64: bool) -> u32 {
    if want_64 { pml4_phys(entries) as u32 } else { hw_pdpt_phys(cpu, entries) as u32 }
}

#[inline]
pub(crate) fn flush_tlb_for<E: Entry>(cpu: &mut CpuPaging, entries: &mut [E]) {
    let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
    assert!(
        crate::paging::sync_pae_hw_pdpt_core(cpu, entries, phys_bits),
        "virtual root has a directory outside the CPU's physical address width"
    );
    crate::x86::flush_tlb();
}

pub fn flush_tlb() {
    with_current_mut(|core, tables| match tables {
        EntriesMut::E32(e) => flush_tlb_for(&mut core.paging, e),
        EntriesMut::E64(e) => flush_tlb_for(&mut core.paging, e),
    })
}

// Identity-map the low trampoline PD in PDPT[0] while toggling PAE/compat mode.
pub(crate) fn ensure_trampoline_mapped<E: Entry>(cpu: &mut CpuPaging, entries: &mut [E; NUM_PAGES]) -> u64 {
    if !E::is_pae() {
        return 0;
    }
    let root = cpu.root_base();
    let saved = entries[root].raw();
    let _ = write_entry(entries, root, E::new(trampoline_page(), true, false));
    flush_tlb_for(cpu, entries);
    saved
}

pub(crate) fn clear_trampoline<E: Entry>(cpu: &mut CpuPaging, entries: &mut [E; NUM_PAGES], saved: u64) {
    if E::is_pae() {
        let root = cpu.root_base();
        let _ = write_entry(entries, root, E::from_raw(saved));
    }
    flush_tlb_for(cpu, entries);
}

#[must_use]
pub(crate) fn temp_swap_in<E: Entry>(entries: &mut [E], page: u64) -> u64 {
    let vpage = (temp_address()) / PAGE_SIZE;
    let raw =
        if E::is_pae() { Entry64::new(page, true, false).raw() } else { Entry32::new(page, true, false).raw() };
    let w = kernel_leaf::<E>(vpage, raw);
    let old_page = write_kernel(entries, w).page();
    crate::x86::invlpg(vpage * PAGE_SIZE);
    old_page
}

impl AddressSpace {
    pub(crate) fn swap_and_activate<E: Entry>(
        &mut self,
        core: &mut crate::core_state::CoreState,
        entries: &mut [E; NUM_PAGES],
    ) {
        let _paging = PagingGuard::lock();
        let cpu = &mut core.paging;
        crate::high_paging::swap(cpu, self);
        clear_high_user_alias_in(entries);
        let pml4_page = if E::is_pae() { entries[cpu.root_base() + 4].page() } else { 0 };
        crate::paging::swap_user_root_core(self.user_slots_mut::<E>(), entries);
        if E::is_pae() {
            self.set_pml4(pml4_page * PAGE_SIZE as u64);
        }
        let (root_pd_phys, hw_pdpt, pml4) =
            (current_root_phys(cpu, entries), hw_pdpt_phys(cpu, entries), self.pml4() & !(PAGE_SIZE as u64 - 1));
        let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
        let ok = crate::paging::sync_and_load_cr3(cpu, entries, phys_bits, root_pd_phys, hw_pdpt, pml4, &mut X86Hw);
        assert!(ok, "virtual root has a directory outside the CPU's physical address width");
    }
}

pub(crate) fn fork_current<E: Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    child_root: &mut AddressSpace,
) {
    let _paging = PagingGuard::lock();
    crate::high_paging::fork(core, entries, child_root);
    crate::paging::fork_core(
        &mut core.paging,
        entries,
        &mut core.supply,
        &mut core.input,
        child_root.user_slots_mut::<E>(),
        &mut X86Hw,
    );
    clear_high_user_alias_in(entries);
}

pub(crate) fn handle_low_pf<E: Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    address: usize,
    error: u64,
    legacy: bool,
) -> bool {
    let index = address / PAGE_SIZE;
    let zero_page = physical_page_in(entries, (&raw const crate::ZERO_PAGE) as usize);
    crate::pf::handle_low_pf_guarded(
        &mut core.paging,
        entries,
        &mut core.supply,
        &mut core.input,
        &mut X86Hw,
        index,
        error,
        legacy,
        zero_page,
    )
}

pub(crate) fn cow_entry<E: Entry>(
    cpu: &mut CpuPaging,
    supply: &mut arch_abi::backend::PageSupply,
    input: &mut arch_abi::page_supply::PageInput,
    entries: &mut [E],
    idx: usize,
) {
    let _paging = PagingGuard::lock();
    debug_assert!(idx < cpu.recursive_idx());
    crate::paging::cow_entry_core(cpu, entries, supply, input, &mut X86Hw, idx);
}

pub(crate) fn free_user_pages<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; NUM_PAGES]) {
    let _paging = PagingGuard::lock();
    crate::high_paging::clean(core, entries);
    clear_high_user_alias_in(entries);
    crate::paging::free_user_core(entries, &mut core.supply, &mut X86Hw);
}

/// Fast read of a low `< 3 GiB` leaf PTE without touching unmapped parent
/// page tables. When `write == true`, also requires every ancestor directory
/// entry to be hardware-writable (not COW-shared).
#[inline]
pub(crate) fn leaf_entry_fast<E: Entry>(entries: &[E; NUM_PAGES], page_idx: usize, write: bool) -> Option<E> {
    let epp = E::epp();
    let p1 = crate::paging::parent_index_for_epp(page_idx, epp);
    if E::is_pae() {
        let p2 = crate::paging::parent_index_for_epp(p1, epp);
        let e2 = entries[p2];
        if !e2.present() || (write && !e2.hw_writable()) {
            return None;
        }
    }
    let e1 = entries[p1];
    if !e1.present() || (write && !e1.hw_writable()) {
        return None;
    }
    Some(entries[page_idx])
}

/// Alias a high-64-bit user frame (`>= 512 GiB`) into this core's transient
/// Ring-0 alias slot and return its 32-bit kernel virtual address.
pub(crate) fn sync_high_user_alias_in<E: Entry>(entries: &mut [E], phys_frame: u64) -> usize {
    let alias_va = crate::ring1::ipc_alias_va();
    let vpage = alias_va / PAGE_SIZE;
    let leaf = kernel_leaf::<E>(vpage, phys_frame * PAGE_SIZE as u64 | flags::PRESENT | flags::READ_WRITE);
    let _ = write_kernel(entries, leaf);
    crate::x86::invlpg(alias_va);
    alias_va
}

/// Clear this core's transient high-64-bit user alias slot.
pub(crate) fn clear_high_user_alias_in<E: Entry>(entries: &mut [E]) {
    let alias_va = crate::ring1::ipc_alias_va();
    let vpage = alias_va / PAGE_SIZE;
    if !entries[vpage].present() {
        return;
    }
    let _ = write_kernel(entries, kernel_leaf::<E>(vpage, 0));
    crate::x86::invlpg(alias_va);
}

pub fn map_heap_page_boot(address: usize, frame: u64, table: u64) -> bool {
    with_current_mut(|core, tables| match tables {
        EntriesMut::E32(e) => map_heap_page(core, e, address, frame, table),
        EntriesMut::E64(e) => map_heap_page(core, e, address, frame, table),
    })
}

pub(crate) fn map_heap_page<E: Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    address: usize,
    frame: u64,
    table: u64,
) -> bool {
    assert!(address.is_multiple_of(PAGE_SIZE) && (heap_base()..heap_end()).contains(&address));
    let _guard = PagingGuard::lock();
    refresh_kernel_mappings_for(&mut core.paging, entries);
    crate::paging::map_heap_page(&mut core.paging, entries, &mut X86Hw, address / PAGE_SIZE, frame, table)
        .expect("heap page already mapped or outside kernel half")
}

pub(crate) fn release_heap_pages<E: Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    addr: usize,
    bytes: usize,
) {
    let _mapping = PagingGuard::lock();
    assert!(addr >= heap_base() && addr.checked_add(bytes).is_some_and(|end| end <= heap_end()));
    assert!(addr.is_multiple_of(PAGE_SIZE) && bytes.is_multiple_of(PAGE_SIZE));
    if crate::paging::release_heap_pages(entries, &mut core.supply, &mut X86Hw, addr / PAGE_SIZE, bytes / PAGE_SIZE)
    {
        KERNEL_GENERATION.fetch_add(1, Ordering::Release);
    }
}

pub fn map_kernel_page(vpage: usize, ppage: u64, mode: arch_abi::KernelMapMode) {
    with_current_mut(|core, tables| match tables {
        EntriesMut::E32(e) => map_kernel_physical(core, e, vpage, 1, ppage, mode),
        EntriesMut::E64(e) => map_kernel_physical(core, e, vpage, 1, ppage, mode),
    })
}

pub(crate) fn map_kernel_physical<E: Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    vpage: usize,
    count: usize,
    ppage: u64,
    mode: arch_abi::KernelMapMode,
) {
    let _paging = PagingGuard::lock();
    assert!(vpage >= 0xc000_0000 / PAGE_SIZE);
    assert!(
        crate::paging::map_kernel_physical(
            &mut core.paging,
            entries,
            &mut core.supply,
            &mut X86Hw,
            vpage,
            count,
            ppage,
            mode
        ),
        "map_kernel_physical outside kernel half"
    );
}

pub fn prepare_kernel_mapping(vpage_start: usize, count: usize, table: u64) -> bool {
    let _paging = PagingGuard::lock();
    with_current_mut(|core, tables| match tables {
        EntriesMut::E32(e) => {
            refresh_kernel_mappings_for(&mut core.paging, e);
            crate::paging::prepare_kernel_mapping(&mut core.paging, e, &mut X86Hw, vpage_start, count, table)
        }
        EntriesMut::E64(e) => {
            refresh_kernel_mappings_for(&mut core.paging, e);
            crate::paging::prepare_kernel_mapping(&mut core.paging, e, &mut X86Hw, vpage_start, count, table)
        }
    })
    .expect("prepare_kernel_mapping out of range or needs >1 table")
}

pub fn map_kernel_foreign_range(vpage_start: usize, ppage_start: u64, count: usize) -> bool {
    let _paging = PagingGuard::lock();
    with_current_mut(|core, tables| match tables {
        EntriesMut::E32(e) => crate::paging::map_kernel_foreign_range(
            &mut core.paging,
            e,
            &mut core.supply,
            &mut X86Hw,
            vpage_start,
            ppage_start,
            count,
        ),
        EntriesMut::E64(e) => crate::paging::map_kernel_foreign_range(
            &mut core.paging,
            e,
            &mut core.supply,
            &mut X86Hw,
            vpage_start,
            ppage_start,
            count,
        ),
    })
}

pub(crate) fn unmap_kernel_image_pages_for<E: Entry>(
    _core: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    vaddr: usize,
    count: usize,
) {
    assert!(vaddr.is_multiple_of(PAGE_SIZE) && vaddr >= KERNEL_BASE);
    let start = vaddr / PAGE_SIZE;
    let end = start.checked_add(count).expect("kernel image page range overflow");
    assert!(end <= heap_base() / PAGE_SIZE);
    let _paging = PagingGuard::lock();
    assert!(
        crate::paging::unmap_kernel_image(entries, &mut X86Hw, start, count),
        "kernel image unmap outside kernel half"
    );
}

pub fn unmap_kernel_image_pages(vaddr: usize, count: usize) {
    with_current_mut(|core, tables| match tables {
        EntriesMut::E32(e) => unmap_kernel_image_pages_for(core, e, vaddr, count),
        EntriesMut::E64(e) => unmap_kernel_image_pages_for(core, e, vaddr, count),
    })
}

pub fn kernel_page_resident(address: usize) -> bool {
    if !(KERNEL_BASE..HEAP_END).contains(&address) {
        return false;
    }
    with_current(|_, tables| match tables {
        Entries::E32(e) => crate::paging::kernel_page_resident(e, address / PAGE_SIZE),
        Entries::E64(e) => crate::paging::kernel_page_resident(e, address / PAGE_SIZE),
    })
}

pub fn verify_local_root() -> (u64, Option<u64>) {
    with_current(|cpu, tables| {
        let root = cpu.root_base();
        match tables {
            Entries::E64(e) => {
                let own = current_root_phys(cpu, e);
                assert_eq!(e[root + 3].page_num() << 12, own);
                let pml4 = if crate::x86::cpu_capabilities().long_mode() {
                    let pml4 = e[root + 4].page_num() << 12;
                    let back = linked_root();
                    assert_eq!(back & 0x000f_ffff_ffff_f000, own);
                    Some(pml4)
                } else {
                    None
                };
                (e[root + 5].page_num(), pml4)
            }
            Entries::E32(e) => {
                let own = current_root_phys(cpu, e);
                assert_eq!(e[root + 768].page_num() << 12, own);
                (e[root + 770].page_num(), None)
            }
        }
    })
}
