//! One-shot boot & bring-up paging (BSP/AP enable, identity mapping teardown,
//! NX/PAT activation, long-mode table setup, boot MMIO & physical reads).

use super::*;

const BOOT_KERNEL_BYTES: usize = 5 * 1024 * 1024;

#[repr(C)]
struct LegacyPages {
    pt_kernel: PageTable32,
    pt_kernel2: PageTable32,
    pt_top: PageTable32,
}

unsafe fn register_root<E: Entry>(cpu: &mut CpuPaging) {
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
    cpu.kernel_generation = generation;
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

fn hardware_pdpte(entry: Entry64) -> u64 {
    crate::paging::encode_pae_pdpte(entry.0, crate::x86::cpu_capabilities().physical_address_bits())
        .expect("virtual root has a directory outside the CPU's physical address width")
}

fn harden_kernel<E: Entry>(cpu: &CpuPaging, entries: &mut [E]) {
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
    let mut empty: &mut [E] = &mut [];
    crate::paging::harden_kernel(
        cpu,
        entries,
        text_start / PAGE_SIZE,
        (text_end + PAGE_SIZE - 1) / PAGE_SIZE,
        (rodata_end + PAGE_SIZE - 1) / PAGE_SIZE,
        data_start / PAGE_SIZE,
        (data_end + PAGE_SIZE - 1) / PAGE_SIZE,
        &mut empty,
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
    unsafe { core::ptr::write_bytes(va as *mut u8, 0, bytes); }
    HEAP_LIMIT.store(new_limit, core::sync::atomic::Ordering::Release);
    Some(va as *mut u8)
}

/// Set up long mode page tables (call after enable_pae).
/// Sets PML4[0] = PDPT so long mode uses same address space.
/// Replace this CPU's bootstrap PDPT[4] entry with its private PML4
/// back-pointer. The shared bootstrap identity table itself remains unchanged.
fn setup_long_mode_tables_for(cpu: &mut CpuPaging) {
    let pdpt_phys = current_root_phys(cpu);
    let pml4_phys = physical_page_for(cpu, PML4.get() as usize);

    unsafe { let _ = replace_entry(&mut (&mut *PML4.get())[0], Entry64::new(pdpt_phys >> 12, true, true)); }

    if let Entries::E64(e) = entries(cpu) {
        let root = cpu.root_base();
        let _ = replace_entry(&mut e[root + 4], Entry64::new(pml4_phys, true, false));
    }
}

pub fn setup_long_mode_tables() {
    with_cpu(setup_long_mode_tables_for);
}

/// Adopt private paging state after the AP trampoline enabled the BSP's root.
/// TLS and stacks are already mapped and resident; physical backing may be scattered.
/// Runs with flat segments, initialized GS, and interrupts masked.
pub fn init_secondary() {
    let pae = crate::x86::read_cr4() & crate::x86::cr4::PAE != 0;
    with_cpu(|cpu| {
        cpu.mode = if pae { CpuMode::Pae } else { CpuMode::Legacy };
        let root_page = physical_page_for(cpu, ROOT.get() as usize);
        if pae {
            enable_nx(cpu);
            enable_wc_pat(cpu);
            let hw_va = (&raw const cpu.hw_pdpt) as usize;
            let hw_phys = physical_page_for(cpu, hw_va) * PAGE_SIZE as u64 + (hw_va % PAGE_SIZE) as u64;
            let pml4_page = physical_page_for(cpu, PML4.get() as usize);
            unsafe {
                register_root::<Entry64>(cpu);
                let root = ROOT.get().cast::<Entry64>();
                root.add(3).write(Entry64::new(root_page, true, false));
                root.add(4).write(Entry64::new(pml4_page, true, false));
                for i in 0..4 { cpu.hw_pdpt.0[i] = hardware_pdpte(root.add(i).read()); }
                crate::x86::write_cr3(hw_phys as u32);
            }
        } else {
            unsafe {
                register_root::<Entry32>(cpu);
                ROOT.get().cast::<Entry32>().add(768).write(Entry32::new(root_page, true, false));
                crate::x86::write_cr3((root_page * PAGE_SIZE as u64) as u32);
            }
        }
    });
}

/// Remove identity mapping (call after switching to virtual addresses).
/// Clears the first root entry (PD[0] for legacy, PDPT[0] for PAE).
fn remove_identity_mapping<E: Entry>(cpu: &mut CpuPaging, entries: &mut [E]) {
    let _ = replace_entry(&mut entries[cpu.root_base()], E::default());
    sync_hw_pdpt(cpu);
    crate::x86::flush_tlb();
}

/// Finish paging setup after stack switch:
/// - Removes identity mapping
/// - Enables NX and WC PAT if available
/// - Sets up long mode tables if supported
/// - Hardens kernel memory and freezes `heap_end()`
pub fn finish_setup_paging() {
    with_cpu(|cpu| match entries(cpu) {
        Entries::E32(e) => {
            lib::compact_println!("Paging: Legacy (32-bit)");
            remove_identity_mapping(cpu, e);
            harden_kernel(cpu, e);
        }
        Entries::E64(e) => {
            lib::compact_println!("Paging: PAE (64-bit entries)");
            let lm = crate::x86::cpu_capabilities().long_mode();
            if lm {
                lib::compact_println!("CPU supports Long Mode (64-bit)");
                setup_long_mode_tables_for(cpu);
                lib::compact_println!("Long mode tables set up");
            }

            remove_identity_mapping(cpu, e);
            lib::compact_println!("Identity mapping removed");

            enable_nx(cpu);
            if cpu.nx_enabled() {
                lib::compact_println!("NX (No-Execute) protection enabled");
            }

            enable_wc_pat(cpu);
            if cpu.wc_pat_enabled() {
                lib::compact_println!("PAT: Write-Combining slot enabled (framebuffer)");
            }

            harden_kernel(cpu, e);
            crate::x86::flush_tlb();
        }
    });
    HEAP_LIMIT_FROZEN.store(true, core::sync::atomic::Ordering::Release);
}

/// Reprogram PAT entry 4 (PAT=1, PCD=0, PWT=0) from its default WB to
/// Write-Combining, so a 4 KB leaf PTE carrying `flags::WRITE_COMBINE` maps WC.
fn enable_wc_pat(cpu: &mut CpuPaging) {
    if !crate::x86::cpu_capabilities().pat() {
        return;
    }
    const PAT_RESET: u64 = 0x0007_0406_0007_0406;
    const PAT_WC: u64 = (PAT_RESET & !(0xFFu64 << 32)) | (0x01u64 << 32);
    unsafe {
        crate::x86::wbinvd();
        crate::x86::wrmsr(crate::x86::IA32_PAT_MSR, PAT_WC);
        crate::x86::wbinvd();
        crate::x86::flush_tlb();
    }
    cpu.wc_pat_enabled = true;
}

/// Enable NX bit support (sets EFER.NXE).
fn enable_nx(cpu: &mut CpuPaging) {
    if !crate::x86::cpu_capabilities().nx() || !cpu.is_pae() {
        return;
    }
    unsafe {
        let efer = crate::x86::rdmsr(crate::x86::EFER_MSR);
        crate::x86::wrmsr(crate::x86::EFER_MSR, efer | crate::x86::efer::NXE);
    }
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
pub(crate) fn enable_legacy(scratch: &mut PageTable32, kernel_phys: usize, kernel_pages: usize) {
    let root = unsafe { &mut *ROOT.get().cast::<PageTable32>() };
    let bsp = crate::current_core_id() == 0;
    if bsp { unsafe { allocate_kernel_pages(core::alloc::Layout::new::<LegacyPages>()); } }
    for i in 0..1024 {
        let _ = replace_entry(&mut scratch[i], Entry32::new(i as u64, true, false));
    }

    if bsp {
        let kpages = unsafe { &mut *KERNEL_PAGES.load(core::sync::atomic::Ordering::Relaxed).cast::<LegacyPages>() };
        for i in 0..256 {
            let mut e = Entry32::new(i as u64, true, false);
            if (0xA0..0xC0).contains(&i) {
                e.set_raw(e.raw() | flags::CACHE_DISABLE);
            }
            let _ = replace_entry(&mut kpages.pt_kernel[512 + i], e);
        }

        for i in 0..kernel_pages.min(256 + 1024) {
            let e = Entry32::new((kernel_phys / PAGE_SIZE + i) as u64, true, false);
            if i < 256 {
                let _ = replace_entry(&mut kpages.pt_kernel[768 + i], e);
            } else {
                let _ = replace_entry(&mut kpages.pt_kernel2[i - 256], e);
            }
        }
    }
    let kpages = unsafe { &*KERNEL_PAGES.load(core::sync::atomic::Ordering::Acquire).cast::<LegacyPages>() };

    let _ = replace_entry(&mut root[0], Entry32::new(boot_phys_page(&scratch.0), true, false));
    let pd_page = boot_phys_page(&root.0);
    let _ = replace_entry(&mut root[768], Entry32::new(pd_page, true, false));
    let _ = replace_entry(&mut root[770], Entry32::new(boot_phys_page(&kpages.pt_kernel.0), true, false));
    let _ = replace_entry(&mut root[771], Entry32::new(boot_phys_page(&kpages.pt_kernel2.0), true, false));
    let _ = replace_entry(&mut root[1023], Entry32::new(boot_phys_page(&kpages.pt_top.0), true, false));

    with_cpu(|cpu| unsafe {
        register_root::<Entry32>(cpu);
        crate::x86::write_cr3(boot_phys_addr(&root.0) as u32);
        let cr0 = crate::x86::read_cr0();
        crate::x86::write_cr0(cr0 | crate::x86::cr0::PG | crate::x86::cr0::WP);
    });
}

/// Enable PAE paging (3-level with 64-bit entries).
pub(crate) fn enable_pae(scratch: &mut PageTable64, kernel_phys: usize, kernel_pages: usize) {
    let root = unsafe { &mut *ROOT.get().cast::<PageTable64>() };
    let bsp = crate::current_core_id() == 0;
    if bsp { unsafe { allocate_kernel_pages(core::alloc::Layout::new::<PaePages>()); } }
    if bsp {
        let kpages = unsafe { &mut *KERNEL_PAGES.load(core::sync::atomic::Ordering::Relaxed).cast::<PaePages>() };
        unsafe extern "fastcall" { fn toggle_prot_compat(new_cr3: u32); }
        let page = (toggle_prot_compat as *const () as usize - KERNEL_BASE + kernel_phys) / PAGE_SIZE;
        assert!(page + 1 < 512);
        let _ = replace_entry(&mut kpages.trampoline_pt[page], Entry64::new(page as u64, true, false));
        let _ = replace_entry(&mut kpages.trampoline_pt[page + 1], Entry64::new(page as u64 + 1, true, false));
        let _ = replace_entry(&mut kpages.trampoline_pd[0], Entry64::new(boot_phys_page(&kpages.trampoline_pt.0), true, false));
        for i in 0..512 {
            let _ = replace_entry(&mut kpages.pt_pml4[i], Entry64::new((512 + i) as u64, true, false));
        }

        for i in 0..256 {
            let mut e = Entry64::new(i as u64, true, false);
            if (0xA0..0xC0).contains(&i) {
                e.set_raw(e.raw() | flags::CACHE_DISABLE);
            }
            let _ = replace_entry(&mut kpages.pt_kernel[i], e);
        }

        for i in 0..kernel_pages.min(256 + 1024) {
            let e = Entry64::new((kernel_phys / PAGE_SIZE + i) as u64, true, false);
            if i < 256 {
                let _ = replace_entry(&mut kpages.pt_kernel[256 + i], e);
            } else if i < 256 + 512 {
                let _ = replace_entry(&mut kpages.pt_kernel2[i - 256], e);
            } else {
                let _ = replace_entry(&mut kpages.pt_kernel3[i - 256 - 512], e);
            }
        }
    }
    let kpages = unsafe { &*KERNEL_PAGES.load(core::sync::atomic::Ordering::Acquire).cast::<PaePages>() };
    let scratch_page = boot_phys_page(&scratch.0);
    let _ = replace_entry(&mut scratch[0], Entry64::new(scratch_page, true, false));
    let _ = replace_entry(&mut scratch[1], Entry64::new(boot_phys_page(&kpages.pt_pml4.0), true, false));
    for i in 2..512 {
        let _ = replace_entry(&mut scratch[i], Entry64::new(i as u64, true, false));
    }
    let _ = replace_entry(&mut root[0], Entry64::new(boot_phys_page(&scratch.0), true, false));
    let pdpt_page = boot_phys_page(&root.0);
    let _ = replace_entry(&mut root[3], Entry64::new(pdpt_page, true, false));
    let _ = replace_entry(&mut root[4], Entry64::new(boot_phys_page(&kpages.pt_pml4.0), true, false));
    let _ = replace_entry(&mut root[5], Entry64::new(boot_phys_page(&kpages.pt_kernel.0), true, false));
    let _ = replace_entry(&mut root[6], Entry64::new(boot_phys_page(&kpages.pt_kernel2.0), true, false));
    let _ = replace_entry(&mut root[7], Entry64::new(boot_phys_page(&kpages.pt_kernel3.0), true, false));
    let _ = replace_entry(&mut root[511], Entry64::new(boot_phys_page(&kpages.pt_top.0), true, false));

    with_cpu(|cpu| {
        unsafe { register_root::<Entry64>(cpu); }
        for i in 0..4 {
            cpu.hw_pdpt.0[i] = hardware_pdpte(root[i]);
        }
        let hw_pdpt_va = (&raw const cpu.hw_pdpt) as usize;
        let hw_pdpt_phys = hw_pdpt_va - KERNEL_BASE + kernel_phys;
        let cr4 = crate::x86::read_cr4();
        unsafe {
            crate::x86::write_cr4(cr4 | crate::x86::cr4::PAE);
            crate::x86::write_cr3(hw_pdpt_phys as u32);
            let cr0 = crate::x86::read_cr0();
            crate::x86::write_cr0(cr0 | crate::x86::cr0::PG | crate::x86::cr0::WP);
        }
        cpu.mode = CpuMode::Pae;
    });
}

/// Read firmware before the heap exists. Borrow one ROM alias PTE, restoring it
/// after each copy; no physical storage or extra identity mapping is required.
/// BSP boot only, ring 0, IRQs off, before entering the runtime.
pub fn read_boot_physical(mut physical: u64, mut out: &mut [u8]) -> bool {
    assert!(!crate::x86::interrupts_enabled());
    fn copy<E: Entry>(entries: &mut [E], physical: u64, out: &mut [u8]) -> bool {
        let base = physical & !4095;
        if base & !E::addr_mask() != 0 { return false; }
        let window = LOW_MEM_BASE + 0xff000;
        let slot = &raw mut entries[window / PAGE_SIZE];
        let old = unsafe { slot.read_volatile() };
        unsafe { slot.write_volatile(E::new(base >> 12, false, false)); }
        crate::x86::invlpg(window);
        unsafe { core::ptr::copy_nonoverlapping((window + (physical as usize & 4095)) as *const u8, out.as_mut_ptr(), out.len()); }
        unsafe { slot.write_volatile(old); }
        crate::x86::invlpg(window);
        true
    }
    if physical.checked_add(out.len() as u64).is_none() { return false; }
    while !out.is_empty() {
        let count = out.len().min(PAGE_SIZE - (physical as usize & 4095));
        let ok = with_cpu(|cpu| match entries(cpu) {
            Entries::E32(e) => copy(e, physical, &mut out[..count]),
            Entries::E64(e) => copy(e, physical, &mut out[..count]),
        });
        if !ok { return false; }
        physical += count as u64;
        out = &mut out[count..];
    }
    true
}

/// Map the startup sender's APIC without using the heap or frame allocator.
/// AP stacks/TLS have priority: this consumes only the finished pool's tail.
pub fn map_boot_mmio(va: usize, phys: u64) -> bool {
    fn map<E: Entry>(cpu: &mut CpuPaging, entries: &mut [E], va: usize, phys: u64) -> bool {
        let page = va / PAGE_SIZE;
        let parent = crate::paging::parent_index_for_epp(page, E::epp());
        if !entries[parent].present() {
            let Ok(table) = crate::boot_mem::allocate_permanent(core::alloc::Layout::new::<RawPage>()) else { return false; };
            unsafe { core::ptr::write_bytes(table, 0, PAGE_SIZE); }
            let physical = (table as usize - KERNEL_BASE + kernel_phys()) / PAGE_SIZE;
            let w = crate::paging::kernel_table::<E>(page, physical as u64).expect("kernel_table outside kernel half");
            let _ = write_kernel(entries, w);
            sync_hw_pdpt(cpu);
            crate::x86::flush_tlb();
        }
        let mut entry = E::new(phys / PAGE_SIZE as u64, true, false);
        entry.set_raw(entry.raw() | flags::CACHE_DISABLE);
        let _ = write_kernel(entries, kernel_leaf::<E>(page, entry.raw()));
        true
    }
    let mapped = with_cpu(|cpu| match entries(cpu) {
        Entries::E32(e) => map(cpu, e, va, phys),
        Entries::E64(e) => map(cpu, e, va, phys),
    });
    if mapped { flush_tlb(); }
    mapped
}

/// Enable paging with auto-detected mode.
/// `scratch` is used for identity mapping (reusable after `finish_setup_paging`).
pub(crate) fn enable_paging(scratch: *mut RawPage, kernel_phys: usize, kernel_pages: usize) {
    assert!(kernel_pages <= BOOT_KERNEL_BYTES / PAGE_SIZE,
        "kernel too large: {} pages (>{} pages = 5 MB). Either shrink the \
         kernel or extend the mapping in enable_legacy/enable_pae with more \
         overflow page tables (PDE[772]+).",
        kernel_pages, 256 + 1024);
    if !crate::x86::cpu_capabilities().pae() {
        let scratch32 = unsafe { &mut *(scratch as *mut PageTable32) };
        enable_legacy(scratch32, kernel_phys, kernel_pages);
    } else {
        let scratch64 = unsafe { &mut *(scratch as *mut PageTable64) };
        enable_pae(scratch64, kernel_phys, kernel_pages);
    }
}
