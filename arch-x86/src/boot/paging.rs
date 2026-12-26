//! Thin glue wiring `arch_x86_core::boot_paging` to linker symbols, `boot_mem`, and `KERNEL_GENERATION`.
#![forbid(unsafe_code)]

use super::*;
use crate::core_state::Core;
use arch_x86_core::boot_paging::{
    self, BOOT_KERNEL_PAGES, LegacyBootPages, PaeBootPages, build_legacy_tables, build_pae_tables,
};

fn register_root<E: Entry>(cpu: &mut CpuPaging, local: &mut RawPage) {
    let _guard = PagingGuard::lock();
    let mut generation = KERNEL_GENERATION.load(Ordering::Relaxed);
    if generation == 0 {
        publish_initial_root::<E>(local);
        generation = 1;
        KERNEL_GENERATION.store(generation, Ordering::Release);
    } else {
        load_initial_root::<E>(local);
    }
    cpu.kernel_generation = generation;
}

/// Carve `pages` resident, zeroed, writable kernel pages off the top of `heap_end()`.
pub fn reserve_boot_pages(
    pages: usize,
    guard: bool,
    mut alloc_frame: impl FnMut() -> Option<u64>,
) -> Option<*mut u8> {
    assert!(pages > 0);
    let top = heap_end() & !(PAGE_SIZE - 1);
    let bytes = pages.checked_mul(PAGE_SIZE)?;
    let va = top.checked_sub(bytes)?;
    let new_limit = if guard { va.checked_sub(PAGE_SIZE)? } else { va };
    if new_limit < heap_base() { return None; }
    for i in 0..pages {
        let frame = alloc_frame()?;
        map_supervisor(va / PAGE_SIZE + i, 1, frame, arch_abi::KernelMapMode::Cacheable, false, None);
    }
    zero_resident(va, bytes);
    lower_heap_end(new_limit);
    Some(va as *mut u8)
}

pub(super) fn setup_long_mode_tables_for(ctx: &mut Core<Cpu<Entry64>>) {
    boot_paging::setup_long_mode_tables(ctx);
}

pub(super) fn init_secondary_pae(ctx: &mut Core<Cpu<Entry64>>, root: &mut PageTable64) {
    register_root::<Entry64>(&mut ctx.state.paging, &mut root.0);
    boot_paging::init_secondary_pae(ctx, root.slots_mut());
}

pub(super) fn init_secondary_legacy(ctx: &mut Core<Cpu<Entry32>>, root: &mut PageTable32) {
    register_root::<Entry32>(&mut ctx.state.paging, &mut root.0);
    boot_paging::init_secondary_legacy(ctx, root.slots_mut());
}

pub(super) fn finish_setup_paging() {
    let (text_start, text_end, rodata_end, data_start) = image_bounds();
    let data_end = crate::boot_mem::end();
    let (ts, te, re, ds, de) = (
        text_start / PAGE_SIZE,
        text_end.div_ceil(PAGE_SIZE),
        rodata_end.div_ceil(PAGE_SIZE),
        data_start / PAGE_SIZE,
        data_end.div_ceil(PAGE_SIZE),
    );
    if crate::glue::paging::live_is_pae() {
        let ctx = crate::glue::live_core::<Entry64>();
        boot_paging::finish_setup_pae(ctx, ts, te, re, ds, de);
    } else {
        let ctx = crate::glue::live_core::<Entry32>();
        boot_paging::finish_setup_legacy(ctx, ts, te, re, ds, de);
    }
}

pub(super) fn boot_phys_page(page: &RawPage) -> u64 {
    ((page as *const _ as usize - KERNEL_BASE + kernel_phys()) >> 12) as u64
}

pub(super) fn enable_legacy(
    cpu: &mut CpuPaging,
    root: &mut PageTable32,
    scratch: &mut PageTable32,
    kpages: &mut LegacyPages,
    kernel_phys: usize,
    kernel_pages: usize,
) {
    let pages = LegacyBootPages {
        root: boot_phys_page(&root.0),
        scratch: boot_phys_page(&scratch.0),
        pt_kernel: boot_phys_page(&kpages.pt_kernel.0),
        pt_kernel2: boot_phys_page(&kpages.pt_kernel2.0),
        pt_top: boot_phys_page(&kpages.pt_top.0),
    };
    build_legacy_tables(
        &pages, (kernel_phys / PAGE_SIZE) as u64, kernel_pages,
        root.slots_mut(), scratch.slots_mut(), kpages.pt_kernel.slots_mut(), kpages.pt_kernel2.slots_mut(),
    );
    register_root::<Entry32>(cpu, &mut root.0);
    boot_paging::enable_legacy_hw(&mut Native::native(), (pages.root << 12) as u32);
}

pub(super) fn enable_pae(
    cpu: &mut CpuPaging,
    root: &mut PageTable64,
    scratch: &mut PageTable64,
    kpages: &mut PaePages,
    kernel_phys: usize,
    kernel_pages: usize,
) {
    let pages = PaeBootPages {
        root: boot_phys_page(&root.0),
        scratch: boot_phys_page(&scratch.0),
        pt_pml4: boot_phys_page(&kpages.pt_pml4.0),
        pt_kernel: boot_phys_page(&kpages.pt_kernel.0),
        pt_kernel2: boot_phys_page(&kpages.pt_kernel2.0),
        pt_kernel3: boot_phys_page(&kpages.pt_kernel3.0),
        pt_top: boot_phys_page(&kpages.pt_top.0),
        trampoline_pt: boot_phys_page(&kpages.trampoline_pt.0),
    };
    build_pae_tables(
        &pages, (kernel_phys / PAGE_SIZE) as u64, kernel_pages,
        (trampoline_address() - KERNEL_BASE + kernel_phys) / PAGE_SIZE,
        root.slots_mut(), scratch.slots_mut(), kpages.pt_pml4.slots_mut(),
        kpages.pt_kernel.slots_mut(), kpages.pt_kernel2.slots_mut(), kpages.pt_kernel3.slots_mut(),
        kpages.trampoline_pd.slots_mut(), kpages.trampoline_pt.slots_mut(),
    );
    cpu.mode = CpuMode::Pae;
    register_root::<Entry64>(cpu, &mut root.0);
    let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
    for i in 0..4 {
        cpu.hw_pdpt.0[i] = crate::paging::encode_pae_pdpte(root[i].0, phys_bits)
            .expect("virtual root has a directory outside the CPU's physical address width");
    }
    let hw_pdpt_phys = (&raw const cpu.hw_pdpt) as usize - KERNEL_BASE + kernel_phys;
    boot_paging::enable_pae_hw(&mut Native::native(), hw_pdpt_phys as u32);
}

pub(super) fn read_boot_physical_in<E: Entry>(hw: &mut Cpu<E>, physical: u64, out: &mut [u8]) -> bool {
    boot_paging::read_boot_physical(hw, physical, out)
}

pub(super) fn map_boot_mmio_in<E: Entry>(ctx: &mut Core<Cpu<E>>, va: usize, phys: u64) -> bool {
    let page = va / PAGE_SIZE;
    let parent = crate::paging::parent_index_for_epp(page, E::epp());
    let table_phys = if !crate::live_paging::load_entry(&ctx.hw, parent).present() {
        let Ok(table) = crate::boot_mem::allocate_permanent(core::alloc::Layout::new::<RawPage>()) else {
            return false;
        };
        zero_resident(table as usize, PAGE_SIZE);
        Some(((table as usize - KERNEL_BASE + kernel_phys()) / PAGE_SIZE) as u64)
    } else {
        None
    };
    boot_paging::map_boot_mmio_leaf(ctx, page, phys, table_phys);
    true
}

pub(super) fn check_boot_kernel_pages(kernel_pages: usize) {
    assert!(kernel_pages <= BOOT_KERNEL_PAGES, "kernel too large: {} pages (>{})", kernel_pages, BOOT_KERNEL_PAGES);
}
