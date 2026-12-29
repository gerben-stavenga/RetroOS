//! Boot page-table construction and bring-up (BSP/AP enable, long-mode tables,
//! identity-map teardown, NX/WC-PAT activation, W^X hardening, boot physical reads).
#![forbid(unsafe_code)]

use crate::core_state::Core;
use crate::hardware::Hardware;
use crate::live_paging::{
    self, current_root_phys, flush_tlb_for, physical_page_in, reload_cr3, set_pml4_entry, swap_entry,
    write_entry,
};
use crate::paging::{CpuPaging, Entry, Entry32, Entry64, encode_pae_pdpte, flags};
use crate::x86_defs::{CpuMode, EFER_MSR, IA32_PAT_MSR, PAGE_SIZE, cr0, cr4, efer};

/// Kernel image pages mapped at boot (5 MiB = 1 280 pages).
pub const BOOT_KERNEL_PAGES: usize = 256 + 1024;

#[derive(Copy, Clone)]
pub struct LegacyBootPages {
    pub root: u64,
    pub scratch: u64,
    pub pt_kernel: u64,
    pub pt_kernel2: u64,
    pub pt_top: u64,
}

#[derive(Copy, Clone)]
pub struct PaeBootPages {
    pub root: u64,
    pub scratch: u64,
    pub pt_pml4: u64,
    pub pt_kernel: u64,
    pub pt_kernel2: u64,
    pub pt_kernel3: u64,
    pub pt_top: u64,
    pub trampoline_pt: u64,
}

#[inline]
fn low_entry<E: Entry>(i: usize) -> E {
    let e = E::new(i as u64, true, false);
    if i >= 0xA0 && i < 0xC0 { E::from_raw(e.raw() | flags::CACHE_DISABLE) } else { e }
}

pub fn build_legacy_tables(
    pages: &LegacyBootPages,
    kernel_page: u64,
    kernel_pages: usize,
    root: &mut [Entry32; 1024],
    scratch: &mut [Entry32; 1024],
    pt_kernel: &mut [Entry32; 1024],
    pt_kernel2: &mut [Entry32; 1024],
) {
    for i in 0..1024 { scratch[i] = Entry32::new(i as u64, true, false); }
    for j in 0..256 { pt_kernel[512 + j] = low_entry::<Entry32>(j); }
    let n = kernel_pages.min(BOOT_KERNEL_PAGES);
    for k in 0..n {
        let e = Entry32::new(kernel_page + k as u64, true, false);
        if k < 256 { pt_kernel[768 + k] = e; } else { pt_kernel2[k - 256] = e; }
    }
    root[0] = Entry32::new(pages.scratch, true, false);
    root[768] = Entry32::new(pages.root, true, false);
    root[770] = Entry32::new(pages.pt_kernel, true, false);
    root[771] = Entry32::new(pages.pt_kernel2, true, false);
    root[1023] = Entry32::new(pages.pt_top, true, false);
}

pub fn build_pae_tables(
    pages: &PaeBootPages,
    kernel_page: u64,
    kernel_pages: usize,
    trampoline_page: usize,
    root: &mut [Entry64; 512],
    scratch: &mut [Entry64; 512],
    pt_pml4: &mut [Entry64; 512],
    pt_kernel: &mut [Entry64; 512],
    pt_kernel2: &mut [Entry64; 512],
    pt_kernel3: &mut [Entry64; 512],
    trampoline_pd: &mut [Entry64; 512],
    trampoline_pt: &mut [Entry64; 512],
) {
    assert!(trampoline_page + 1 < 512);
    trampoline_pt[trampoline_page] = Entry64::new(trampoline_page as u64, true, false);
    trampoline_pt[trampoline_page + 1] = Entry64::new(trampoline_page as u64 + 1, true, false);
    trampoline_pd[0] = Entry64::new(pages.trampoline_pt, true, false);
    for i in 0..512 { pt_pml4[i] = Entry64::new((512 + i) as u64, true, false); }
    for j in 0..256 { pt_kernel[j] = low_entry::<Entry64>(j); }
    let n = kernel_pages.min(BOOT_KERNEL_PAGES);
    for k in 0..n {
        let e = Entry64::new(kernel_page + k as u64, true, false);
        if k < 256 { pt_kernel[256 + k] = e; }
        else if k < 256 + 512 { pt_kernel2[k - 256] = e; }
        else { pt_kernel3[k - 256 - 512] = e; }
    }
    scratch[0] = Entry64::new(pages.scratch, true, false);
    scratch[1] = Entry64::new(pages.pt_pml4, true, false);
    for m in 2..512 { scratch[m] = Entry64::new(m as u64, true, false); }
    root[0] = Entry64::new(pages.scratch, true, false);
    root[3] = Entry64::new(pages.root, true, false);
    root[4] = Entry64::new(pages.pt_pml4, true, false);
    root[5] = Entry64::new(pages.pt_kernel, true, false);
    root[6] = Entry64::new(pages.pt_kernel2, true, false);
    root[7] = Entry64::new(pages.pt_kernel3, true, false);
    root[511] = Entry64::new(pages.pt_top, true, false);
}

/// Build Legacy 32-bit boot page tables and enable paging in CR3/CR0.
pub fn enable_legacy<H: Hardware>(
    hw: &mut H,
    pages: &LegacyBootPages,
    kernel_page: u64,
    kernel_pages: usize,
    root: &mut [Entry32; 1024],
    scratch: &mut [Entry32; 1024],
    pt_kernel: &mut [Entry32; 1024],
    pt_kernel2: &mut [Entry32; 1024],
) {
    build_legacy_tables(pages, kernel_page, kernel_pages, root, scratch, pt_kernel, pt_kernel2);
    hw.write_cr3((pages.root << 12) as u32);
    let c = hw.read_cr0();
    hw.write_cr0(c | cr0::PG | cr0::WP);
}

/// Build PAE boot page tables, encode `cpu_paging.hw_pdpt`, and enable paging in CR4/CR3/CR0.
pub fn enable_pae<H: Hardware>(
    hw: &mut H,
    cpu_paging: &mut CpuPaging,
    pages: &PaeBootPages,
    kernel_page: u64,
    kernel_pages: usize,
    trampoline_page: usize,
    phys_bits: u32,
    hw_pdpt_phys: u32,
    root: &mut [Entry64; 512],
    scratch: &mut [Entry64; 512],
    pt_pml4: &mut [Entry64; 512],
    pt_kernel: &mut [Entry64; 512],
    pt_kernel2: &mut [Entry64; 512],
    pt_kernel3: &mut [Entry64; 512],
    trampoline_pd: &mut [Entry64; 512],
    trampoline_pt: &mut [Entry64; 512],
) {
    build_pae_tables(
        pages, kernel_page, kernel_pages, trampoline_page,
        root, scratch, pt_pml4, pt_kernel, pt_kernel2, pt_kernel3, trampoline_pd, trampoline_pt,
    );
    cpu_paging.mode = CpuMode::Pae;
    let msg = "virtual root has a directory outside the CPU's physical address width";
    cpu_paging.hw_pdpt.0 = [
        encode_pae_pdpte(root[0].0, phys_bits).expect(msg),
        encode_pae_pdpte(root[1].0, phys_bits).expect(msg),
        encode_pae_pdpte(root[2].0, phys_bits).expect(msg),
        encode_pae_pdpte(root[3].0, phys_bits).expect(msg),
    ];
    let c4 = crate::cpu::cr4(hw);
    hw.write_cr4(c4 | cr4::PAE);
    hw.write_cr3(hw_pdpt_phys);
    let c0 = hw.read_cr0();
    hw.write_cr0(c0 | cr0::PG | cr0::WP);
}

/// Enable NX bit support (sets `EFER.NXE`) when in PAE/Compat mode and CPUID supports NX.
pub fn enable_nx<H: Hardware>(ctx: &mut Core<H>) {
    if !ctx.hw.machine().caps.nx() || !ctx.state.paging.is_pae() { return; }
    let e = ctx.hw.rdmsr(EFER_MSR);
    ctx.hw.wrmsr(EFER_MSR, e | efer::NXE);
    ctx.state.paging.nx_enabled = true;
}

/// Reprogram PAT entry 4 from WB to Write-Combining.
pub fn enable_wc_pat<H: Hardware>(ctx: &mut Core<H>) {
    if !ctx.hw.machine().caps.pat() { return; }
    const PAT_RESET: u64 = 0x0007_0406_0007_0406;
    const PAT_WC: u64 = (PAT_RESET & !(0xFFu64 << 32)) | (0x01u64 << 32);
    ctx.hw.wbinvd();
    ctx.hw.wrmsr(IA32_PAT_MSR, PAT_WC);
    ctx.hw.wbinvd();
    reload_cr3(&mut ctx.hw);
    ctx.state.paging.wc_pat_enabled = true;
}

/// Set PML4[0] = PDPT and install this CPU's private PML4 back-pointer in PDPT[4].
pub fn setup_long_mode_tables<H: Hardware<Slot = Entry64>>(ctx: &mut Core<H>) {
    let pdpt_phys = current_root_phys(ctx);
    let pml4_phys = physical_page_in(&ctx.hw, H::pml4_window());
    set_pml4_entry(&mut ctx.hw, 0, Entry64::new(pdpt_phys >> 12, true, true));
    let root = ctx.state.paging.root_base();
    let _ = write_entry(&mut ctx.hw, root + 4, Entry64::new(pml4_phys, true, false));
}

/// Clear the boot identity mapping (`PD[0]` / `PDPT[0]`) and flush TLB.
pub fn remove_identity_mapping<H: Hardware<Slot = E>, E: Entry>(ctx: &mut Core<H>) {
    let root = ctx.state.paging.root_base();
    let _ = write_entry(&mut ctx.hw, root, E::default());
    flush_tlb_for(ctx);
}

/// Complete BSP PAE paging setup: long-mode tables, drop identity map, NX, WC-PAT, W^X hardening.
pub fn finish_setup_pae<H: Hardware<Slot = Entry64>>(
    ctx: &mut Core<H>,
    text_start: usize,
    text_end: usize,
    rodata_end: usize,
    data_start: usize,
    data_end: usize,
) {
    if ctx.hw.machine().caps.long_mode() {
        setup_long_mode_tables(ctx);
    }
    remove_identity_mapping(ctx);
    enable_nx(ctx);
    enable_wc_pat(ctx);
    crate::paging::harden_kernel(ctx, text_start, text_end, rodata_end, data_start, data_end);
    reload_cr3(&mut ctx.hw);
}

/// Complete BSP Legacy 32-bit paging setup: drop identity map and W^X harden kernel.
pub fn finish_setup_legacy<H: Hardware<Slot = Entry32>>(
    ctx: &mut Core<H>,
    text_start: usize,
    text_end: usize,
    rodata_end: usize,
    data_start: usize,
    data_end: usize,
) {
    remove_identity_mapping(ctx);
    crate::paging::harden_kernel(ctx, text_start, text_end, rodata_end, data_start, data_end);
}

/// Initialize a secondary (AP) CPU's PAE root, NX/WC-PAT, hardware PDPT, and load CR3.
pub fn init_secondary_pae<H: Hardware<Slot = Entry64>>(ctx: &mut Core<H>, root: &mut [Entry64; 512]) {
    ctx.state.paging.mode = CpuMode::Pae;
    let root_page = physical_page_in(&ctx.hw, H::root_window());
    enable_nx(ctx);
    enable_wc_pat(ctx);
    let hw_va = crate::hardware::address_of(&ctx.state.paging.hw_pdpt) as usize;
    let hw_phys = physical_page_in(&ctx.hw, hw_va) * PAGE_SIZE as u64 + (hw_va % PAGE_SIZE) as u64;
    let pml4_page = physical_page_in(&ctx.hw, H::pml4_window());
    root[3] = Entry64::new(root_page, true, false);
    root[4] = Entry64::new(pml4_page, true, false);
    let phys_bits = ctx.hw.machine().caps.physical_address_bits();
    let msg = "virtual root has a directory outside the CPU's physical address width";
    ctx.state.paging.hw_pdpt.0 = [
        encode_pae_pdpte(root[0].0, phys_bits).expect(msg),
        encode_pae_pdpte(root[1].0, phys_bits).expect(msg),
        encode_pae_pdpte(root[2].0, phys_bits).expect(msg),
        encode_pae_pdpte(root[3].0, phys_bits).expect(msg),
    ];
    ctx.hw.write_cr3(hw_phys as u32);
}

/// Initialize a secondary (AP) CPU's Legacy 32-bit root and load CR3.
pub fn init_secondary_legacy<H: Hardware<Slot = Entry32>>(ctx: &mut Core<H>, root: &mut [Entry32; 1024]) {
    ctx.state.paging.mode = CpuMode::Legacy;
    let root_page = physical_page_in(&ctx.hw, H::root_window());
    root[768] = Entry32::new(root_page, true, false);
    ctx.hw.write_cr3((root_page * PAGE_SIZE as u64) as u32);
}

/// Read physical firmware bytes during BSP boot (IRQs off) by temporarily aliasing one low ROM slot.
pub fn read_boot_physical<H: Hardware<Slot = E>, E: Entry>(
    hw: &mut H,
    mut physical: u64,
    out: &mut [u8],
) -> bool {
    assert!(!hw.interrupts_enabled());
    if physical.checked_add(out.len() as u64).is_none() { return false; }
    let window = arch_abi::LOW_MEM_BASE + 0xff000;
    let slot = window / PAGE_SIZE;
    let mut done = 0usize;
    let mut ok = true;
    while done < out.len() {
        let count = (out.len() - done).min(PAGE_SIZE - (physical as usize & 4095));
        let base = physical & !4095;
        if base & !E::addr_mask() != 0 { ok = false; break; }
        let old = swap_entry(hw, slot, E::new(base >> 12, false, false));
        hw.invlpg(window);
        let src = window + (physical as usize & 4095);
        for i in 0..count {
            out[done + i] = hw.load::<u8>(src + i);
        }
        let _ = swap_entry(hw, slot, old);
        hw.invlpg(window);
        physical += count as u64;
        done += count;
    }
    ok
}

/// Install one uncached boot MMIO page (for APIC bring-up before the heap exists).
pub fn map_boot_mmio_leaf<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    page: usize,
    phys: u64,
    table_phys: Option<u64>,
) {
    let parent = crate::paging::parent_index_for_epp(page, E::epp());
    if !live_paging::load_entry(&ctx.hw, parent).present() {
        let t = table_phys.expect("missing boot MMIO page table");
        let w = crate::paging::kernel_table::<E>(page, t).expect("kernel_table outside kernel half");
        let _ = live_paging::write_kernel(&mut ctx.hw, w);
        flush_tlb_for(ctx);
    }
    let mut entry = E::new(phys / PAGE_SIZE as u64, true, false);
    entry.set_raw(entry.raw() | flags::CACHE_DISABLE);
    let _ = live_paging::write_kernel(&mut ctx.hw, live_paging::kernel_leaf::<E>(page, entry.raw()));
}
