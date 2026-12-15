//! One-shot boot & bring-up paging (BSP/AP enable, identity mapping teardown,
//! NX/PAT activation, long-mode table setup, boot MMIO & physical reads).

#![forbid(unsafe_code)]
use super::*;
use crate::segments::SegmentHardware;

const BOOT_KERNEL_BYTES: usize = 5 * 1024 * 1024;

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

fn hardware_pdpte(entry: Entry64) -> u64 {
    crate::paging::encode_pae_pdpte(entry.0, crate::x86::cpu_capabilities().physical_address_bits())
        .expect("virtual root has a directory outside the CPU's physical address width")
}

fn harden_kernel<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; NUM_PAGES]) {
    let (text_start, text_end, rodata_end, data_start) = image_bounds();
    let data_end = crate::boot_mem::end();
    let mut hw = Native::native();
    crate::paging::harden_kernel(
        &core.paging,
        entries,
        text_start / PAGE_SIZE,
        (text_end + PAGE_SIZE - 1) / PAGE_SIZE,
        (rodata_end + PAGE_SIZE - 1) / PAGE_SIZE,
        data_start / PAGE_SIZE,
        (data_end + PAGE_SIZE - 1) / PAGE_SIZE,
        &mut hw,
    );
}

/// Carve `pages` resident, zeroed, writeable kernel pages off the top of
/// `heap_end()`, optionally placing one unmapped guard page immediately below
/// the mapping.
///
/// Must run during single-threaded BSP boot before `finish_setup_paging()`
/// freezes `heap_end()`.
pub fn reserve_boot_pages(
    pages: usize,
    guard: bool,
    mut alloc_frame: impl FnMut() -> Option<u64>,
) -> Option<*mut u8> {
    assert!(!HEAP_LIMIT_FROZEN.load(core::sync::atomic::Ordering::Acquire), "heap_end already frozen");
    assert!(pages > 0);
    let top = heap_end() & !(PAGE_SIZE - 1);
    let bytes = pages.checked_mul(PAGE_SIZE)?;
    let va = top.checked_sub(bytes)?;
    let new_limit = if guard { va.checked_sub(PAGE_SIZE)? } else { va };
    if new_limit < heap_base() {
        return None;
    }
    for i in 0..pages {
        let frame = alloc_frame()?;
        map_kernel_page(va / PAGE_SIZE + i, frame, arch_abi::KernelMapMode::Cacheable);
    }
    zero_resident(va, bytes);
    HEAP_LIMIT.store(new_limit, core::sync::atomic::Ordering::Release);
    Some(va as *mut u8)
}

/// Set up long mode page tables (call after enable_pae).
/// Sets PML4[0] = PDPT so long mode uses same address space.
/// Replace this CPU's bootstrap PDPT[4] entry with its private PML4
/// back-pointer. The shared bootstrap identity table itself remains unchanged.
pub(super) fn setup_long_mode_tables_for(cpu: &mut CpuPaging, e: &mut [Entry64; NUM_PAGES]) {
    let mut hw = Native::native();
    let pdpt_phys = current_root_phys(&hw, cpu, e);
    let pml4_phys = physical_page_in(e, pml4_address());

    crate::hardware::PageHardware::set_root(
        &mut hw,
        0,
        crate::paging::Entry64::new(pdpt_phys >> 12, true, true),
    );

    let root = cpu.root_base();
    let _ = write_entry(&mut hw, e, root + 4, Entry64::new(pml4_phys, true, false));
}

pub(super) fn init_secondary_pae(cpu: &mut CpuPaging, e: &[Entry64; NUM_PAGES], root: &mut PageTable64) {
    cpu.mode = CpuMode::Pae;
    let root_page = physical_page_in(e, root_address());
    enable_nx(cpu);
    enable_wc_pat(cpu);
    let hw_va = (&raw const cpu.hw_pdpt) as usize;
    let hw_phys = physical_page_in(e, hw_va) * PAGE_SIZE as u64 + (hw_va % PAGE_SIZE) as u64;
    let pml4_page = physical_page_in(e, pml4_address());
    register_root::<Entry64>(cpu, &mut root.0);
    root[3] = Entry64::new(root_page, true, false);
    root[4] = Entry64::new(pml4_page, true, false);
    for i in 0..4 {
        cpu.hw_pdpt.0[i] = hardware_pdpte(root[i]);
    }
    load_cr3(hw_phys as u32);
}

pub(super) fn init_secondary_legacy(cpu: &mut CpuPaging, e: &[Entry32; NUM_PAGES], root: &mut PageTable32) {
    cpu.mode = CpuMode::Legacy;
    let root_page = physical_page_in(e, root_address());
    register_root::<Entry32>(cpu, &mut root.0);
    root[768] = Entry32::new(root_page, true, false);
    load_cr3((root_page * PAGE_SIZE as u64) as u32);
}

/// Remove identity mapping (call after switching to virtual addresses).
/// Clears the first root entry (PD[0] for legacy, PDPT[0] for PAE).
fn remove_identity_mapping<E: Entry>(cpu: &mut CpuPaging, entries: &mut [E; NUM_PAGES]) {
    let mut hw = Native::native();
    let root = cpu.root_base();
    let _ = write_entry(&mut hw, entries, root, E::default());
    flush_tlb_for(&mut hw, cpu, entries);
}

/// Finish paging setup after stack switch:
/// - Removes identity mapping
/// - Enables NX and WC PAT if available
/// - Sets up long mode tables if supported
/// - Hardens kernel memory
pub(super) fn finish_setup_paging_for(core: &mut crate::core_state::CoreState, tables: EntriesMut<'_>) {
    match tables {
        EntriesMut::E64(e) => {
            lib::compact_println!("Paging: PAE (64-bit entries)");
            if core.caps().long_mode() {
                lib::compact_println!("CPU supports Long Mode (64-bit)");
                setup_long_mode_tables_for(&mut core.paging, e);
                lib::compact_println!("Long mode tables set up");
            }

            remove_identity_mapping(&mut core.paging, e);
            lib::compact_println!("Identity mapping removed");

            enable_nx(&mut core.paging);
            if core.paging.nx_enabled() {
                lib::compact_println!("NX (No-Execute) protection enabled");
            }

            enable_wc_pat(&mut core.paging);
            if core.paging.wc_pat_enabled() {
                lib::compact_println!("PAT: Write-Combining slot enabled (framebuffer)");
            }

            harden_kernel(core, e);
            crate::x86::flush_tlb();
        }
        EntriesMut::E32(e) => {
            lib::compact_println!("Paging: Legacy (32-bit)");
            remove_identity_mapping(&mut core.paging, e);
            harden_kernel(core, e);
        }
    }
}

/// Reprogram PAT entry 4 (PAT=1, PCD=0, PWT=0) from its default WB to
/// Write-Combining, so a 4 KB leaf PTE carrying `flags::WRITE_COMBINE` maps WC.
fn enable_wc_pat(cpu: &mut CpuPaging) {
    if !crate::x86::cpu_capabilities().pat() {
        return;
    }
    const PAT_RESET: u64 = 0x0007_0406_0007_0406;
    const PAT_WC: u64 = (PAT_RESET & !(0xFFu64 << 32)) | (0x01u64 << 32);
    crate::x86::wbinvd();
    Native::native().set_msr(crate::x86::IA32_PAT_MSR, PAT_WC);
    crate::x86::wbinvd();
    crate::x86::flush_tlb();
    cpu.wc_pat_enabled = true;
}

/// Enable NX bit support (sets EFER.NXE).
fn enable_nx(cpu: &mut CpuPaging) {
    if !crate::x86::cpu_capabilities().nx() || !cpu.is_pae() {
        return;
    }
    let efer = crate::x86::rdmsr(crate::x86::EFER_MSR);
    Native::native().set_msr(crate::x86::EFER_MSR, efer | crate::x86::efer::NXE);
    cpu.nx_enabled = true;
}

pub(super) fn boot_phys_page(page: &RawPage) -> u64 {
    let va = page as *const _ as usize;
    ((va - KERNEL_BASE + kernel_phys()) >> 12) as u64
}

fn boot_phys_addr(page: &RawPage) -> u64 {
    boot_phys_page(page) << 12
}

/// Enable legacy paging (32-bit, 2-level).
pub(super) fn enable_legacy(
    cpu: &mut CpuPaging,
    root: &mut PageTable32,
    scratch: &mut PageTable32,
    kpages: &mut LegacyPages,
    kernel_phys: usize,
    kernel_pages: usize,
) {
    for i in 0..1024 {
        scratch[i] = Entry32::new(i as u64, true, false);
    }

    for i in 0..256 {
        let mut e = Entry32::new(i as u64, true, false);
        if (0xA0..0xC0).contains(&i) {
            e.set_raw(e.raw() | flags::CACHE_DISABLE);
        }
        kpages.pt_kernel[512 + i] = e;
    }

    for i in 0..kernel_pages.min(256 + 1024) {
        let e = Entry32::new((kernel_phys / PAGE_SIZE + i) as u64, true, false);
        if i < 256 {
            kpages.pt_kernel[768 + i] = e;
        } else {
            kpages.pt_kernel2[i - 256] = e;
        }
    }

    root[0] = Entry32::new(boot_phys_page(&scratch.0), true, false);
    let pd_page = boot_phys_page(&root.0);
    root[768] = Entry32::new(pd_page, true, false);
    root[770] = Entry32::new(boot_phys_page(&kpages.pt_kernel.0), true, false);
    root[771] = Entry32::new(boot_phys_page(&kpages.pt_kernel2.0), true, false);
    root[1023] = Entry32::new(boot_phys_page(&kpages.pt_top.0), true, false);

    register_root::<Entry32>(cpu, &mut root.0);
    load_cr3(boot_phys_addr(&root.0) as u32);
    Native::native().set_cr0(crate::x86::read_cr0() | crate::x86::cr0::PG | crate::x86::cr0::WP);
}

pub(super) fn enable_pae(
    cpu: &mut CpuPaging,
    root: &mut PageTable64,
    scratch: &mut PageTable64,
    kpages: &mut PaePages,
    kernel_phys: usize,
    kernel_pages: usize,
) {
    let page = (trampoline_address() - KERNEL_BASE + kernel_phys) / PAGE_SIZE;
    assert!(page + 1 < 512);
    kpages.trampoline_pt[page] = Entry64::new(page as u64, true, false);
    kpages.trampoline_pt[page + 1] = Entry64::new(page as u64 + 1, true, false);
    kpages.trampoline_pd[0] = Entry64::new(boot_phys_page(&kpages.trampoline_pt.0), true, false);
    for i in 0..512 {
        kpages.pt_pml4[i] = Entry64::new((512 + i) as u64, true, false);
    }

    for i in 0..256 {
        let mut e = Entry64::new(i as u64, true, false);
        if (0xA0..0xC0).contains(&i) {
            e.set_raw(e.raw() | flags::CACHE_DISABLE);
        }
        kpages.pt_kernel[i] = e;
    }

    for i in 0..kernel_pages.min(256 + 1024) {
        let e = Entry64::new((kernel_phys / PAGE_SIZE + i) as u64, true, false);
        if i < 256 {
            kpages.pt_kernel[256 + i] = e;
        } else if i < 256 + 512 {
            kpages.pt_kernel2[i - 256] = e;
        } else {
            kpages.pt_kernel3[i - 256 - 512] = e;
        }
    }
    let scratch_page = boot_phys_page(&scratch.0);
    scratch[0] = Entry64::new(scratch_page, true, false);
    scratch[1] = Entry64::new(boot_phys_page(&kpages.pt_pml4.0), true, false);
    for i in 2..512 {
        scratch[i] = Entry64::new(i as u64, true, false);
    }
    root[0] = Entry64::new(boot_phys_page(&scratch.0), true, false);
    let pdpt_page = boot_phys_page(&root.0);
    root[3] = Entry64::new(pdpt_page, true, false);
    root[4] = Entry64::new(boot_phys_page(&kpages.pt_pml4.0), true, false);
    root[5] = Entry64::new(boot_phys_page(&kpages.pt_kernel.0), true, false);
    root[6] = Entry64::new(boot_phys_page(&kpages.pt_kernel2.0), true, false);
    root[7] = Entry64::new(boot_phys_page(&kpages.pt_kernel3.0), true, false);
    root[511] = Entry64::new(boot_phys_page(&kpages.pt_top.0), true, false);

    cpu.mode = CpuMode::Pae;
    register_root::<Entry64>(cpu, &mut root.0);
    for i in 0..4 {
        cpu.hw_pdpt.0[i] = hardware_pdpte(root[i]);
    }
    let hw_pdpt_va = (&raw const cpu.hw_pdpt) as usize;
    let hw_pdpt_phys = hw_pdpt_va - KERNEL_BASE + kernel_phys;
    let cr4 = crate::x86::read_cr4();
    let mut hw = Native::native();
    hw.set_cr4(cr4 | crate::x86::cr4::PAE);
    load_cr3(hw_pdpt_phys as u32);
    hw.set_cr0(crate::x86::read_cr0() | crate::x86::cr0::PG | crate::x86::cr0::WP);
}

/// Read firmware before the heap exists. Borrow one ROM alias PTE, restoring it
/// after each copy; no physical storage or extra identity mapping is required.
/// BSP boot only, ring 0, IRQs off, before entering the runtime.
pub(super) fn read_boot_physical_in<E: Entry>(entries: &mut [E], mut physical: u64, mut out: &mut [u8]) -> bool {
    assert!(!crate::x86::interrupts_enabled());
    if physical.checked_add(out.len() as u64).is_none() {
        return false;
    }
    while !out.is_empty() {
        let count = out.len().min(PAGE_SIZE - (physical as usize & 4095));
        let base = physical & !4095;
        if base & !E::addr_mask() != 0 {
            return false;
        }
        let window = LOW_MEM_BASE + 0xff000;
        let slot = &mut entries[window / PAGE_SIZE];
        let old = replace_window(slot, E::new(base >> 12, false, false));
        crate::x86::invlpg(window);
        read_window(window + (physical as usize & 4095), &mut out[..count]);
        replace_window(slot, old);
        crate::x86::invlpg(window);
        physical += count as u64;
        out = &mut out[count..];
    }
    true
}

/// Map the startup sender's APIC without using the heap or frame allocator.
/// AP stacks/TLS have priority: this consumes only the finished pool's tail.
pub(super) fn map_boot_mmio_in<E: Entry>(
    cpu: &mut CpuPaging,
    entries: &mut [E; NUM_PAGES],
    va: usize,
    phys: u64,
) -> bool {
    let mut hw = Native::native();
    let page = va / PAGE_SIZE;
    let parent = crate::paging::parent_index_for_epp(page, E::epp());
    if !entries[parent].present() {
        let Ok(table) = crate::boot_mem::allocate_permanent(core::alloc::Layout::new::<RawPage>()) else {
            return false;
        };
        zero_resident(table as usize, PAGE_SIZE);
        let physical = (table as usize - KERNEL_BASE + kernel_phys()) / PAGE_SIZE;
        let w = crate::paging::kernel_table::<E>(page, physical as u64).expect("kernel_table outside kernel half");
        let _ = write_kernel(&mut hw, entries, w);
        flush_tlb_for(&mut hw, cpu, entries);
    }
    let mut entry = E::new(phys / PAGE_SIZE as u64, true, false);
    entry.set_raw(entry.raw() | flags::CACHE_DISABLE);
    let _ = write_kernel(&mut hw, entries, kernel_leaf::<E>(page, entry.raw()));
    true
}

pub(super) fn check_boot_kernel_pages(kernel_pages: usize) {
    assert!(
        kernel_pages <= BOOT_KERNEL_BYTES / PAGE_SIZE,
        "kernel too large: {} pages (>{} pages = 5 MB). Either shrink the \
         kernel or extend the mapping in enable_legacy/enable_pae with more \
         overflow page tables (PDE[772]+).",
        kernel_pages,
        256 + 1024
    );
}
