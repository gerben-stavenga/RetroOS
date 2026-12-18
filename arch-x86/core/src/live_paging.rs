//! Operations on the active recursive page tables. All trap paths take
//! explicit state. Standalone boot and diagnostic calls borrow it briefly.
#![forbid(unsafe_code)]

use crate::core_state::Core;
use crate::call::SavedRoot;
use crate::hardware::{Hardware, X86};
pub use crate::x86_defs::{CpuMode, CpuPaging, Entry, Entry64, KERNEL_BASE, NUM_PAGES, PAGE_SIZE, flags};
use crate::x86_defs::{Entry32, HEAP_END, PAGE_TABLE_BASE};

/// Address of slot `index` in the recursive page-table window. The window is
/// sparse: each access resolves through the current parents, so callers
/// establish reachability first and invalidate stale translations after.
fn slot_address<E: Entry>(index: usize) -> usize {
    assert!(index < NUM_PAGES);
    PAGE_TABLE_BASE + index * (PAGE_SIZE / E::epp())
}

pub(crate) fn read_entry_at<H: X86, E: Entry>(hw: &H, address: usize) -> E {
    E::from_raw(if E::is_pae() { hw.load::<u64>(address) } else { u64::from(hw.load::<u32>(address)) })
}

pub(crate) fn write_entry_at<H: X86, E: Entry>(hw: &mut H, address: usize, entry: E) {
    if E::is_pae() { hw.store::<u64>(address, entry.raw()) } else { hw.store::<u32>(address, entry.raw() as u32) }
}

pub fn load_entry<H: Hardware>(hw: &H, index: usize) -> H::Slot {
    read_entry_at(hw, slot_address::<H::Slot>(index))
}

/// Exchange the whole word, including any A/D bits the CPU set.
pub fn swap_entry<H: Hardware>(hw: &mut H, index: usize, value: H::Slot) -> H::Slot {
    let address = slot_address::<H::Slot>(index);
    H::Slot::from_raw(if H::Slot::is_pae() {
        hw.swap_u64(address, value.raw())
    } else {
        u64::from(hw.swap_u32(address, value.raw() as u32))
    })
}

pub fn publish_kernel_root<H: Hardware<Slot = E>, E: Entry>(hw: &mut H, index: usize, entry: E) {
    let _guard = hw.lock();
    assert!(index < E::epp());
    let address = hw.machine().kernel_root + index * (PAGE_SIZE / E::epp());
    write_entry_at(hw, address, entry);
    hw.publish_generation();
}

/// Copy the canonical kernel half into this CPU's root page.
pub(crate) fn reload_kernel_root<H: Hardware<Slot = E>, E: Entry>(hw: &mut H) {
    let first = if E::is_pae() { 5 } else { 769 };
    let size = PAGE_SIZE / E::epp();
    let (root, kernel) = (H::root_window(), hw.machine().kernel_root);
    hw.copy(root + first * size, kernel + first * size, (E::epp() - first) * size);
}

pub fn refresh_kernel_mappings_for<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
) {
    if ctx.state.paging.kernel_generation == ctx.hw.generation() {
        return;
    }
    {
        let _guard = ctx.hw.lock();
        reload_kernel_root::<H, E>(&mut ctx.hw);
        ctx.state.paging.kernel_generation = ctx.hw.generation();
    }
    flush_tlb_for(ctx);
}

#[inline]
#[must_use]
pub fn write_entry<H: Hardware<Slot = E>, E: Entry>(hw: &mut H, idx: usize, incoming: E) -> E {
    let (outgoing, root_slot) = crate::paging::write_live_entry(hw, idx, incoming);
    if let Some(slot) = root_slot {
        publish_kernel_root(hw, slot, incoming);
    }
    outgoing
}

pub fn kernel_leaf<E: Entry>(vpage: usize, raw: u64) -> crate::paging::KernelWrite<E> {
    crate::paging::kernel_leaf::<E>(vpage, raw).expect("kernel_leaf outside kernel half")
}

#[inline]
pub fn write_kernel<H: Hardware<Slot = E>, E: Entry>(
    hw: &mut H,
    write: crate::paging::KernelWrite<E>,
) -> E {
    write_entry(hw, write.index(), write.entry())
}

#[inline]
pub fn physical_page_in<E: Entry>(hw: &impl crate::hardware::Hardware<Slot = E>, vaddr: usize) -> u64 {
    crate::live_paging::load_entry(hw, vaddr / PAGE_SIZE).page()
}

fn hw_pdpt_phys<H: Hardware<Slot = E>, E: Entry>(
    ctx: &Core<H>,
) -> u64 {
    let vaddr = crate::hardware::address_of(&ctx.state.paging.hw_pdpt) as usize;
    physical_page_in(&ctx.hw, vaddr) * PAGE_SIZE as u64 + (vaddr % PAGE_SIZE) as u64
}

fn pml4_phys<H: Hardware<Slot = E>, E: Entry>(hw: &H) -> u64 {
    physical_page_in(hw, H::pml4_window()) * PAGE_SIZE as u64
}

pub fn current_root_phys<H: Hardware<Slot = E>, E: Entry>(
    ctx: &Core<H>,
) -> u64 {
    if ctx.state.paging.mode != CpuMode::Pae {
        return ctx.hw.read_cr3() as u64;
    }
    crate::live_paging::load_entry(&ctx.hw, ctx.state.paging.recursive_idx()).page() * PAGE_SIZE as u64
}

pub fn toggle_cr3<H: Hardware<Slot = E>, E: Entry>(
    ctx: &Core<H>,
    want_64: bool,
) -> u32 {
    if want_64 { pml4_phys(&ctx.hw) as u32 } else { hw_pdpt_phys(ctx) as u32 }
}

#[inline]
pub fn flush_tlb_for<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
) {
    let phys_bits = ctx.hw.machine().caps.physical_address_bits();
    assert!(
        crate::paging::sync_pae_hw_pdpt_core(ctx, phys_bits),
        "virtual root has a directory outside the CPU's physical address width"
    );
    reload_cr3(&mut ctx.hw);
}

// Identity-map the low trampoline PD in PDPT[0] while toggling PAE/compat mode.
pub fn ensure_trampoline_mapped<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
) -> u64 {
    if !E::is_pae() {
        return 0;
    }
    let root = ctx.state.paging.root_base();
    let saved = crate::live_paging::load_entry(&ctx.hw, root).raw();
    let tramp = ctx.hw.machine().trampoline_page;
    let _ = write_entry(&mut ctx.hw, root, E::new(tramp, true, false));
    flush_tlb_for(ctx);
    saved
}

pub fn clear_trampoline<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    saved: u64,
) {
    if E::is_pae() {
        let root = ctx.state.paging.root_base();
        let _ = write_entry(&mut ctx.hw, root, E::from_raw(saved));
    }
    flush_tlb_for(ctx);
}

#[must_use]
pub fn temp_swap_in<H: Hardware>(hw: &mut H, page: u64) -> u64 {
    let vpage = H::temp_window() / PAGE_SIZE;
    let raw =
        if H::Slot::is_pae() { Entry64::new(page, true, false).raw() } else { Entry32::new(page, true, false).raw() };
    let w = kernel_leaf::<H::Slot>(vpage, raw);
    let old_page = write_kernel(hw, w).page();
    hw.invlpg(vpage * PAGE_SIZE);
    old_page
}

fn swap_window<H: Hardware>(hw: &mut H, address: usize, entry: H::Slot) -> H::Slot {
    let old = crate::live_paging::swap_entry(hw, address / PAGE_SIZE, entry);
    hw.invlpg(address);
    old
}

pub(crate) fn copy_frame<H: Hardware>(hw: &mut H, src: u64, dst: u64) {
    if src == dst {
        return;
    }
    let base = H::temp_window();
    let saved_src = swap_window(hw, base, H::Slot::new(src, true, false));
    let saved_dst = swap_window(hw, base + PAGE_SIZE, H::Slot::new(dst, true, false));
    hw.copy(base + PAGE_SIZE, base, PAGE_SIZE);
    swap_window(hw, base + PAGE_SIZE, saved_dst);
    swap_window(hw, base, saved_src);
}

pub fn swap_and_activate<H: crate::hardware::Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    space: SavedRoot<'_, E>,
) {
    let _paging = ctx.hw.lock();
    crate::high_paging::swap(ctx, space.high);
    clear_high_user_alias_in(&mut ctx.hw);
    let pml4_page = if E::is_pae() { load_entry(&ctx.hw, ctx.state.paging.root_base() + 4).page() } else { 0 };
    crate::paging::swap_user_root_core(space.low, &mut ctx.hw);
    let pml4 = pml4_page * PAGE_SIZE as u64;
    if let Some(slot) = space.pml4 {
        *slot = pml4;
    }
    let root_pd_phys = current_root_phys(ctx);
    let hw_pdpt = hw_pdpt_phys(ctx);
    let phys_bits = ctx.hw.machine().caps.physical_address_bits();
    let ok = crate::paging::sync_and_load_cr3(ctx, phys_bits, root_pd_phys, hw_pdpt, pml4);
    assert!(ok, "virtual root has a directory outside the CPU's physical address width");
}

pub fn fork_current<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    child_root: SavedRoot<'_, E>,
) {
    let _paging = ctx.hw.lock();
    crate::high_paging::fork(ctx, child_root.high);
    crate::paging::fork_core(ctx, child_root.low);
    clear_high_user_alias_in(&mut ctx.hw);
}

pub fn handle_low_pf<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    address: usize,
    error: u64,
    legacy: bool,
) -> bool {
    let index = address / PAGE_SIZE;
    let zero_page = physical_page_in(&mut ctx.hw, H::zero_page());
    crate::pf::handle_low_pf_guarded(ctx, index, error, legacy, zero_page)
}

pub fn cow_entry<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    idx: usize,
) {
    let _paging = ctx.hw.lock();
    debug_assert!(idx < ctx.state.paging.recursive_idx());
    crate::paging::cow_entry_core(ctx, idx);
}

pub fn free_user_pages<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
) {
    let _paging = ctx.hw.lock();
    crate::high_paging::clean(ctx);
    clear_high_user_alias_in(&mut ctx.hw);
    crate::paging::free_user_core(ctx);
}

/// Fast read of a low `< 3 GiB` leaf PTE without touching unmapped parent
/// page tables. When `write == true`, also requires every ancestor directory
/// entry to be hardware-writable (not COW-shared).
#[inline]
pub fn leaf_entry_fast<E: Entry>(hw: &impl crate::hardware::Hardware<Slot = E>, page_idx: usize, write: bool) -> Option<E> {
    let epp = E::epp();
    let p1 = crate::paging::parent_index_for_epp(page_idx, epp);
    if E::is_pae() {
        let p2 = crate::paging::parent_index_for_epp(p1, epp);
        let e2 = crate::live_paging::load_entry(hw, p2);
        if !e2.present() || (write && !e2.hw_writable()) {
            return None;
        }
    }
    let e1 = crate::live_paging::load_entry(hw, p1);
    if !e1.present() || (write && !e1.hw_writable()) {
        return None;
    }
    Some(crate::live_paging::load_entry(hw, page_idx))
}

/// Alias a high-64-bit user frame (`>= 512 GiB`) into this core's transient
/// Ring-0 alias slot and return its 32-bit kernel virtual address.
pub fn sync_high_user_alias_in<H: Hardware<Slot = E>, E: Entry>(hw: &mut H, phys_frame: u64) -> usize {
    let alias_va = H::ipc_alias();
    let vpage = alias_va / PAGE_SIZE;
    let leaf = kernel_leaf::<E>(vpage, phys_frame * PAGE_SIZE as u64 | flags::PRESENT | flags::READ_WRITE);
    let _ = write_kernel(hw, leaf);
    hw.invlpg(alias_va);
    alias_va
}

/// Clear this core's transient high-64-bit user alias slot.
pub fn clear_high_user_alias_in<H: Hardware<Slot = E>, E: Entry>(hw: &mut H) {
    let alias_va = H::ipc_alias();
    let vpage = alias_va / PAGE_SIZE;
    if !crate::live_paging::load_entry(hw, vpage).present() {
        return;
    }
    let _ = write_kernel(hw, kernel_leaf::<E>(vpage, 0));
    hw.invlpg(alias_va);
}

pub fn map_heap_page<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    address: usize,
    frame: u64,
    table: u64,
) -> bool {
    assert!(address.is_multiple_of(PAGE_SIZE) && address >= H::heap_base() && address < ctx.hw.machine().heap_end);
    let _guard = ctx.hw.lock();
    refresh_kernel_mappings_for(ctx);
    crate::paging::map_heap_page(ctx, address / PAGE_SIZE, frame, table)
    .expect("heap page already mapped or outside kernel half")
}

pub fn release_heap_pages<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    addr: usize,
    bytes: usize,
) {
    let _mapping = ctx.hw.lock();
    assert!(addr >= H::heap_base() && addr.checked_add(bytes).is_some_and(|end| end <= ctx.hw.machine().heap_end));
    assert!(addr.is_multiple_of(PAGE_SIZE) && bytes.is_multiple_of(PAGE_SIZE));
    if crate::paging::release_heap_pages(ctx, addr / PAGE_SIZE, bytes / PAGE_SIZE) {
        ctx.hw.publish_generation();
    }
}

pub fn map_kernel_physical<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    vpage: usize,
    count: usize,
    ppage: u64,
    mode: arch_abi::KernelMapMode,
) {
    let _paging = ctx.hw.lock();
    assert!(vpage >= 0xc000_0000 / PAGE_SIZE);
    assert!(
        crate::paging::map_kernel_physical(ctx, vpage, count, ppage, mode),
        "map_kernel_physical outside kernel half"
    );
}

pub fn prepare_kernel_mapping_in<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    vpage_start: usize,
    count: usize,
    table: u64,
) -> bool {
    let _paging = ctx.hw.lock();
    refresh_kernel_mappings_for(ctx);
    crate::paging::prepare_kernel_mapping(ctx, vpage_start, count, table)
    .expect("prepare_kernel_mapping out of range or needs >1 table")
}

pub fn map_kernel_foreign_range_in<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    vpage_start: usize,
    ppage_start: u64,
    count: usize,
) -> bool {
    let _paging = ctx.hw.lock();
    crate::paging::map_kernel_foreign_range(ctx, vpage_start, ppage_start, count)
}

pub fn unmap_kernel_image_pages_for<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    vaddr: usize,
    count: usize,
) {
    assert!(vaddr.is_multiple_of(PAGE_SIZE) && vaddr >= KERNEL_BASE);
    let start = vaddr / PAGE_SIZE;
    let end = start.checked_add(count).expect("kernel image page range overflow");
    assert!(end <= H::heap_base() / PAGE_SIZE);
    let _paging = ctx.hw.lock();
    assert!(
        crate::paging::unmap_kernel_image(&mut ctx.hw, start, count),
        "kernel image unmap outside kernel half"
    );
}

pub fn kernel_page_resident_in<E: Entry>(hw: &impl crate::hardware::Hardware<Slot = E>, address: usize) -> bool {
    address >= KERNEL_BASE && address < HEAP_END && crate::paging::kernel_page_resident(hw, address / PAGE_SIZE)
}

/// The free-list link stored in the first word of a retired page.
pub fn read_link<H: Hardware>(hw: &mut H, page: u64) -> u64 {
    let saved = temp_swap_in(hw, page);
    let next = hw.load::<u64>(H::temp_window());
    let _ = temp_swap_in(hw, saved);
    next
}

pub fn write_link<H: Hardware>(hw: &mut H, page: u64, next: u64) {
    let saved = temp_swap_in(hw, page);
    let temp = H::temp_window();
    hw.store::<u64>(temp, next);
    let _ = temp_swap_in(hw, saved);
}

/// Map `entry` at the destination window (the page after the temp window).
pub(crate) fn swap_destination<H: Hardware>(hw: &mut H, entry: H::Slot) -> H::Slot {
    let address = H::temp_window() + PAGE_SIZE;
    swap_window(hw, address, entry)
}

/// Entry `i` of the page mapped at the temp window.
pub(crate) fn temp_entry_address<E: Entry>(temp: usize, i: usize) -> usize {
    assert!(i < E::epp());
    temp + i * (PAGE_SIZE / E::epp())
}

pub(crate) fn write_child<H: Hardware>(hw: &mut H, i: usize, entry: H::Slot) {
    let address = temp_entry_address::<H::Slot>(H::temp_window() + PAGE_SIZE, i);
    write_entry_at(hw, address, entry);
}

pub(crate) fn read_child<H: Hardware>(hw: &H, i: usize) -> H::Slot {
    read_entry_at(hw, temp_entry_address::<H::Slot>(H::temp_window() + PAGE_SIZE, i))
}

/// Entry `index` of this CPU's PML4.
pub fn pml4_entry<H: Hardware>(hw: &H, index: usize) -> Entry64 {
    assert!(index < 512);
    hw.load::<Entry64>(H::pml4_window() + index * 8)
}

pub fn set_pml4_entry<H: Hardware>(hw: &mut H, index: usize, entry: Entry64) {
    assert!(index < 512);
    let address = H::pml4_window() + index * 8;
    hw.store::<Entry64>(address, entry);
}

/// Drop every non-global translation.
pub fn reload_cr3<H: crate::hardware::X86>(hw: &mut H) {
    let cr3 = hw.read_cr3();
    hw.write_cr3(cr3);
}

pub(crate) fn read_slot_in<H: Hardware<Slot = E>, E: Entry>(
    hw: &mut H,
    page: u64,
    index: usize,
) -> Entry64 {
    let saved = temp_swap_in(hw, page);
    let entry = hw.load::<Entry64>(temp_entry_address::<Entry64>(H::temp_window(), index));
    let _ = temp_swap_in(hw, saved);
    entry
}

pub(crate) fn write_slot_in<H: Hardware<Slot = E>, E: Entry>(
    hw: &mut H,
    page: u64,
    index: usize,
    entry: Entry64,
) {
    let saved = temp_swap_in(hw, page);
    let address = temp_entry_address::<Entry64>(H::temp_window(), index);
    hw.store::<Entry64>(address, entry);
    let _ = temp_swap_in(hw, saved);
}

/// A transfer cannot use a buffer that would disappear while mapping the frame.
pub(crate) fn valid_buffer<H: Hardware>(start: usize, end: usize) -> bool {
    let temp = H::temp_window();
    start >= KERNEL_BASE && (start >= temp + 2 * PAGE_SIZE || end <= temp)
}

pub(crate) fn transfer<H: Hardware<Slot = E>, E: Entry>(
    hw: &mut H,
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
    let saved = temp_swap_in(hw, page);
    let window = H::temp_window() + offset;
    if write { hw.copy(window, buffer, len) } else { hw.copy(buffer, window, len) }
    let _ = temp_swap_in(hw, saved);
    true
}
