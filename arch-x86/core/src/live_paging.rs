//! Operations on the active recursive page tables. All trap paths take
//! explicit state. Standalone boot and diagnostic calls borrow it briefly.
#![forbid(unsafe_code)]

use crate::call::SavedRoot;
use crate::hardware::PageHardware;
pub use crate::x86_defs::{CpuMode, CpuPaging, Entry, Entry64, KERNEL_BASE, NUM_PAGES, PAGE_SIZE, flags};
use crate::x86_defs::{Entry32, HEAP_END};
pub fn publish_kernel_root<H: PageHardware, E: Entry>(index: usize, entry: E) {
    let _guard = H::lock();
    H::store_kernel_root(index, entry);
    H::publish_generation();
}

pub fn refresh_kernel_mappings_for<H: PageHardware, E: Entry>(cpu: &mut CpuPaging, entries: &mut [E; NUM_PAGES]) {
    if cpu.kernel_generation == H::generation() {
        return;
    }
    {
        let _guard = H::lock();
        H::reload_kernel_root::<E>();
        cpu.kernel_generation = H::generation();
    }
    flush_tlb_for::<H, _>(cpu, entries);
}

#[inline]
#[must_use]
pub fn write_entry<H: PageHardware, E: Entry>(entries: &mut [E], idx: usize, incoming: E) -> E {
    let (outgoing, root_slot) = crate::paging::write_live_entry(entries, idx, incoming);
    if let Some(slot) = root_slot {
        publish_kernel_root::<H, _>(slot, incoming);
    }
    outgoing
}

pub fn kernel_leaf<E: Entry>(vpage: usize, raw: u64) -> crate::paging::KernelWrite<E> {
    crate::paging::kernel_leaf::<E>(vpage, raw).expect("kernel_leaf outside kernel half")
}
#[inline]
pub fn write_kernel<H: PageHardware, E: Entry>(entries: &mut [E], write: crate::paging::KernelWrite<E>) -> E {
    write_entry::<H, _>(entries, write.index(), write.entry())
}

#[inline]
pub fn physical_page_in<E: Entry>(entries: &[E; NUM_PAGES], vaddr: usize) -> u64 {
    entries[vaddr / PAGE_SIZE].page()
}

fn hw_pdpt_phys<H: PageHardware, E: Entry>(cpu: &CpuPaging, entries: &[E; NUM_PAGES]) -> u64 {
    let vaddr = H::pdpt_address(cpu);
    physical_page_in(entries, vaddr) * PAGE_SIZE as u64 + (vaddr % PAGE_SIZE) as u64
}

fn pml4_phys<H: PageHardware, E: Entry>(entries: &[E; NUM_PAGES]) -> u64 {
    physical_page_in(entries, H::pml4_address()) * PAGE_SIZE as u64
}

pub fn current_root_phys<H: PageHardware, E: Entry>(cpu: &CpuPaging, entries: &[E; NUM_PAGES]) -> u64 {
    if cpu.mode != CpuMode::Pae {
        return H::read_cr3() as u64;
    }
    entries[cpu.recursive_idx()].page() * PAGE_SIZE as u64
}

pub fn toggle_cr3<H: PageHardware, E: Entry>(cpu: &CpuPaging, entries: &[E; NUM_PAGES], want_64: bool) -> u32 {
    if want_64 { pml4_phys::<H, _>(entries) as u32 } else { hw_pdpt_phys::<H, _>(cpu, entries) as u32 }
}

#[inline]
pub fn flush_tlb_for<H: PageHardware, E: Entry>(cpu: &mut CpuPaging, entries: &mut [E]) {
    let phys_bits = H::physical_bits();
    assert!(
        crate::paging::sync_pae_hw_pdpt_core(cpu, entries, phys_bits),
        "virtual root has a directory outside the CPU's physical address width"
    );
    H::flush_tlb();
}

// Identity-map the low trampoline PD in PDPT[0] while toggling PAE/compat mode.
pub fn ensure_trampoline_mapped<H: PageHardware, E: Entry>(
    cpu: &mut CpuPaging,
    entries: &mut [E; NUM_PAGES],
) -> u64 {
    if !E::is_pae() {
        return 0;
    }
    let root = cpu.root_base();
    let saved = entries[root].raw();
    let _ = write_entry::<H, _>(entries, root, E::new(H::trampoline_page(), true, false));
    flush_tlb_for::<H, _>(cpu, entries);
    saved
}

pub fn clear_trampoline<H: PageHardware, E: Entry>(cpu: &mut CpuPaging, entries: &mut [E; NUM_PAGES], saved: u64) {
    if E::is_pae() {
        let root = cpu.root_base();
        let _ = write_entry::<H, _>(entries, root, E::from_raw(saved));
    }
    flush_tlb_for::<H, _>(cpu, entries);
}

#[must_use]
pub fn temp_swap_in<H: PageHardware, E: Entry>(entries: &mut [E], page: u64) -> u64 {
    let vpage = (H::temp_address()) / PAGE_SIZE;
    let raw =
        if E::is_pae() { Entry64::new(page, true, false).raw() } else { Entry32::new(page, true, false).raw() };
    let w = kernel_leaf::<E>(vpage, raw);
    let old_page = write_kernel::<H, _>(entries, w).page();
    H::invlpg(vpage * PAGE_SIZE);
    old_page
}

pub fn swap_and_activate<H: PageHardware, E: Entry>(
    space: SavedRoot<'_, E>,
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
) {
    let _paging = H::lock();
    let cpu = &mut state.paging;
    crate::high_paging::swap::<H>(cpu, space.high);
    clear_high_user_alias_in::<H, _>(entries);
    let pml4_page = if E::is_pae() { entries[cpu.root_base() + 4].page() } else { 0 };
    crate::paging::swap_user_root_core(space.low, entries);
    let pml4 = pml4_page * PAGE_SIZE as u64;
    if let Some(slot) = space.pml4 {
        *slot = pml4;
    }
    let root_pd_phys = current_root_phys::<H, _>(cpu, entries);
    let hw_pdpt = hw_pdpt_phys::<H, _>(cpu, entries);
    let phys_bits = state.caps().physical_address_bits();
    let ok = crate::paging::sync_and_load_cr3(
        &mut state.paging,
        entries,
        phys_bits,
        root_pd_phys,
        hw_pdpt,
        pml4,
        &mut PageIo::<H>::new(),
    );
    assert!(ok, "virtual root has a directory outside the CPU's physical address width");
}

pub fn fork_current<H: PageHardware, E: Entry>(
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    child_root: SavedRoot<'_, E>,
) {
    let _paging = H::lock();
    crate::high_paging::fork::<H, _>(state, entries, child_root.high);
    crate::paging::fork_core(
        &mut state.paging,
        entries,
        &mut state.supply,
        &mut state.input,
        child_root.low,
        &mut PageIo::<H>::new(),
    );
    clear_high_user_alias_in::<H, _>(entries);
}

pub fn handle_low_pf<H: PageHardware, E: Entry>(
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    address: usize,
    error: u64,
    legacy: bool,
) -> bool {
    let index = address / PAGE_SIZE;
    let zero_page = physical_page_in(entries, H::zero_address());
    crate::pf::handle_low_pf_guarded(
        &mut state.paging,
        entries,
        &mut state.supply,
        &mut state.input,
        &mut PageIo::<H>::new(),
        index,
        error,
        legacy,
        zero_page,
    )
}

pub fn cow_entry<H: PageHardware, E: Entry>(
    cpu: &mut CpuPaging,
    supply: &mut arch_abi::backend::PageSupply,
    input: &mut arch_abi::page_supply::PageInput,
    entries: &mut [E],
    idx: usize,
) {
    let _paging = H::lock();
    debug_assert!(idx < cpu.recursive_idx());
    crate::paging::cow_entry_core(cpu, entries, supply, input, &mut PageIo::<H>::new(), idx);
}

pub fn free_user_pages<H: PageHardware, E: Entry>(
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
) {
    let _paging = H::lock();
    crate::high_paging::clean::<H, _>(state, entries);
    clear_high_user_alias_in::<H, _>(entries);
    crate::paging::free_user_core(entries, &mut state.supply, &mut PageIo::<H>::new());
}

/// Fast read of a low `< 3 GiB` leaf PTE without touching unmapped parent
/// page tables. When `write == true`, also requires every ancestor directory
/// entry to be hardware-writable (not COW-shared).
#[inline]
pub fn leaf_entry_fast<E: Entry>(entries: &[E; NUM_PAGES], page_idx: usize, write: bool) -> Option<E> {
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
pub fn sync_high_user_alias_in<H: PageHardware, E: Entry>(entries: &mut [E], phys_frame: u64) -> usize {
    let alias_va = H::ipc_alias_va();
    let vpage = alias_va / PAGE_SIZE;
    let leaf = kernel_leaf::<E>(vpage, phys_frame * PAGE_SIZE as u64 | flags::PRESENT | flags::READ_WRITE);
    let _ = write_kernel::<H, _>(entries, leaf);
    H::invlpg(alias_va);
    alias_va
}

/// Clear this core's transient high-64-bit user alias slot.
pub fn clear_high_user_alias_in<H: PageHardware, E: Entry>(entries: &mut [E]) {
    let alias_va = H::ipc_alias_va();
    let vpage = alias_va / PAGE_SIZE;
    if !entries[vpage].present() {
        return;
    }
    let _ = write_kernel::<H, _>(entries, kernel_leaf::<E>(vpage, 0));
    H::invlpg(alias_va);
}

pub fn map_heap_page<H: PageHardware, E: Entry>(
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    address: usize,
    frame: u64,
    table: u64,
) -> bool {
    assert!(address.is_multiple_of(PAGE_SIZE) && (H::heap_base()..H::heap_end()).contains(&address));
    let _guard = H::lock();
    refresh_kernel_mappings_for::<H, _>(&mut state.paging, entries);
    crate::paging::map_heap_page(
        &mut state.paging,
        entries,
        &mut PageIo::<H>::new(),
        address / PAGE_SIZE,
        frame,
        table,
    )
    .expect("heap page already mapped or outside kernel half")
}

pub fn release_heap_pages<H: PageHardware, E: Entry>(
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    addr: usize,
    bytes: usize,
) {
    let _mapping = H::lock();
    assert!(addr >= H::heap_base() && addr.checked_add(bytes).is_some_and(|end| end <= H::heap_end()));
    assert!(addr.is_multiple_of(PAGE_SIZE) && bytes.is_multiple_of(PAGE_SIZE));
    if crate::paging::release_heap_pages(
        entries,
        &mut state.supply,
        &mut PageIo::<H>::new(),
        addr / PAGE_SIZE,
        bytes / PAGE_SIZE,
    ) {
        H::publish_generation();
    }
}

pub fn map_kernel_physical<H: PageHardware, E: Entry>(
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    vpage: usize,
    count: usize,
    ppage: u64,
    mode: arch_abi::KernelMapMode,
) {
    let _paging = H::lock();
    assert!(vpage >= 0xc000_0000 / PAGE_SIZE);
    assert!(
        crate::paging::map_kernel_physical(
            &mut state.paging,
            entries,
            &mut state.supply,
            &mut PageIo::<H>::new(),
            vpage,
            count,
            ppage,
            mode
        ),
        "map_kernel_physical outside kernel half"
    );
}

pub fn prepare_kernel_mapping_in<H: PageHardware, E: Entry>(
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    vpage_start: usize,
    count: usize,
    table: u64,
) -> bool {
    let _paging = H::lock();
    refresh_kernel_mappings_for::<H, _>(&mut state.paging, entries);
    crate::paging::prepare_kernel_mapping(
        &mut state.paging,
        entries,
        &mut PageIo::<H>::new(),
        vpage_start,
        count,
        table,
    )
    .expect("prepare_kernel_mapping out of range or needs >1 table")
}

pub fn map_kernel_foreign_range_in<H: PageHardware, E: Entry>(
    state: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    vpage_start: usize,
    ppage_start: u64,
    count: usize,
) -> bool {
    let _paging = H::lock();
    crate::paging::map_kernel_foreign_range(
        &mut state.paging,
        entries,
        &mut state.supply,
        &mut PageIo::<H>::new(),
        vpage_start,
        ppage_start,
        count,
    )
}

pub fn unmap_kernel_image_pages_for<H: PageHardware, E: Entry>(
    _core: &mut crate::core_state::CoreState,
    entries: &mut [E; NUM_PAGES],
    vaddr: usize,
    count: usize,
) {
    assert!(vaddr.is_multiple_of(PAGE_SIZE) && vaddr >= KERNEL_BASE);
    let start = vaddr / PAGE_SIZE;
    let end = start.checked_add(count).expect("kernel image page range overflow");
    assert!(end <= H::heap_base() / PAGE_SIZE);
    let _paging = H::lock();
    assert!(
        crate::paging::unmap_kernel_image(entries, &mut PageIo::<H>::new(), start, count),
        "kernel image unmap outside kernel half"
    );
}

pub fn kernel_page_resident_in<E: Entry>(entries: &[E; NUM_PAGES], address: usize) -> bool {
    (KERNEL_BASE..HEAP_END).contains(&address) && crate::paging::kernel_page_resident(entries, address / PAGE_SIZE)
}

/// The mapping window is borrowed for exactly one temporary page access.
pub struct PageIo<H: PageHardware>(H::Window);

impl<H: PageHardware> PageIo<H> {
    pub fn new() -> Self {
        Self(Default::default())
    }
    pub(crate) fn buffer(&mut self) -> &mut [u8; PAGE_SIZE] {
        H::temp_buffer(&mut self.0)
    }
    pub(crate) fn map<E: Entry>(&mut self, entries: &mut [E], page: u64) -> (u64, &mut [u8; PAGE_SIZE]) {
        let saved = temp_swap_in::<H, _>(entries, page);
        (saved, H::temp_buffer(&mut self.0))
    }
}

impl<H: PageHardware, E: Entry> crate::paging::PagingOps<E> for PageIo<H> {
    fn publish_kernel_root(&mut self, slot: usize, entry: E) {
        publish_kernel_root::<H, _>(slot, entry);
    }
    fn temp_swap_in(&mut self, entries: &mut [E], page: u64) -> (u64, &mut [u8; PAGE_SIZE]) {
        self.map(entries, page)
    }
    fn invlpg(&mut self, page_idx: usize) {
        H::invlpg(page_idx * PAGE_SIZE);
    }
    fn invalidate_tlb(&mut self) {
        H::flush_tlb();
    }
    fn flush_tlb(&mut self, cpu: &mut CpuPaging, entries: &mut [E]) {
        flush_tlb_for::<H, _>(cpu, entries);
    }
    fn write_cr3(&mut self, cr3: u64) {
        H::write_cr3(cr3 as u32);
    }
}

/// Restore the previous temporary mapping even when the operation returns an error.
pub(crate) fn with_frame<H: PageHardware, E: Entry, T>(
    entries: &mut [E],
    page: u64,
    access: impl FnOnce() -> T,
) -> T {
    let saved = temp_swap_in::<H, _>(entries, page);
    let result = access();
    let _ = temp_swap_in::<H, _>(entries, saved);
    result
}

/// A transfer cannot use a buffer that would disappear while mapping the frame.
pub(crate) fn valid_buffer<H: PageHardware>(start: usize, end: usize) -> bool {
    let temp = H::temp_address();
    start >= KERNEL_BASE && (start >= temp + PAGE_SIZE || end <= temp)
}

pub(crate) fn transfer<H: PageHardware, E: Entry>(
    entries: &mut [E],
    page: u64,
    offset: usize,
    buffer: usize,
    len: usize,
    write: bool,
) -> bool {
    let Some(end) = buffer.checked_add(len) else {
        return false;
    };
    if !valid_buffer::<H>(buffer, end) || offset >= PAGE_SIZE || len > PAGE_SIZE - offset {
        return false;
    }
    with_frame::<H, _, _>(entries, page, || H::copy_window(offset, buffer, len, write));
    true
}
