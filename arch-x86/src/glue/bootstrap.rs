//! One-time bindings for resident bootstrap pages, linker symbols and the
//! AP trampoline. The table-building algorithms live in boot/paging.rs.
use crate::hardware::X86 as _;
use super::*;

#[repr(C)]
pub(super) struct LegacyPages {
    pub(super) pt_kernel: PageTable32,
    pub(super) pt_kernel2: PageTable32,
    pub(super) pt_top: PageTable32,
}

/// # Safety
/// BSP boot only, once.
unsafe fn allocate_kernel_pages(layout: core::alloc::Layout) -> *mut u8 {
    let machine = unsafe { crate::glue::machine_mut() };
    assert_eq!(machine.kernel_tables, 0);
    unsafe {
        let kroot: *mut RawPage = crate::boot_mem::allocate_bootstrap(core::alloc::Layout::new::<RawPage>())
            .expect("boot pool cannot hold canonical kernel root")
            .cast();
        core::ptr::write_bytes(kroot, 0, 1);
        machine.kernel_root = kroot as usize;
    }
    let memory =
        unsafe { crate::boot_mem::allocate_bootstrap(layout) }.expect("boot pool cannot hold shared kernel tables");
    unsafe {
        core::ptr::write_bytes(memory, 0, layout.size());
    }
    machine.kernel_tables = memory as usize;
    memory
}

// Only the BSP allocates these pages. The root, scratch and zeroed shared tables
// are distinct, and no references escape `enable_legacy` / `enable_pae`.
pub(crate) fn enable_paging(kernel_pages: usize) {
    let kernel_phys = crate::x86_defs::KERNEL_PHYS;
    assert_eq!(crate::current_core_id(), 0);
    boot::check_boot_kernel_pages(kernel_pages);
    unsafe {
        let cpu = &mut (*crate::glue::core_ptr()).paging;
        if !crate::x86::cpu_capabilities().pae() {
            let tables = allocate_kernel_pages(core::alloc::Layout::new::<LegacyPages>());
            boot::enable_legacy(
                cpu,
                &mut *ROOT.get().cast(),
                &mut *crate::SCRATCH.get().cast(),
                &mut *tables.cast(),
                kernel_phys,
                kernel_pages,
            );
        } else {
            let tables = allocate_kernel_pages(core::alloc::Layout::new::<PaePages>());
            let trampoline = boot_phys_page(&(*tables.cast::<PaePages>()).trampoline_pd.0);
            crate::glue::machine_mut().trampoline_page = trampoline;
            boot::enable_pae(
                cpu,
                &mut *ROOT.get().cast(),
                &mut *crate::SCRATCH.get().cast(),
                &mut *tables.cast(),
                kernel_phys,
                kernel_pages,
            );
        }
    }
}

/// Adopt private paging state after the AP trampoline enabled the BSP's root.
/// At AP entry the recursive map still names the BSP root; ROOT becomes active at CR3 load.
pub fn init_secondary() {
    let pae = crate::x86::read_cr4() & crate::x86_defs::cr4::PAE != 0;
    unsafe {
        let cpu = &mut (*crate::glue::core_ptr()).paging;
        match page_access(pae) {
            PageAccess::E32(e) => boot::init_secondary_legacy(cpu, &e, &mut *ROOT.get().cast()),
            PageAccess::E64(e) => boot::init_secondary_pae(cpu, &e, &mut *ROOT.get().cast()),
        }
    }
}

pub fn setup_long_mode_tables() {
    if live_is_pae() {
        boot::setup_long_mode_tables_for(crate::glue::live_core::<Entry64>());
    }
}

pub fn finish_setup_paging() {
    boot::finish_setup_paging();
}

pub fn read_boot_physical(physical: u64, out: &mut [u8]) -> bool {
    with_current_mut(|_, tables| match tables {
        PageAccess::E32(mut e) => boot::read_boot_physical_in(&mut e, physical, out),
        PageAccess::E64(mut e) => boot::read_boot_physical_in(&mut e, physical, out),
    })
}

pub fn map_boot_mmio(va: usize, phys: u64) -> bool {
    let mapped = core!(ctx => boot::map_boot_mmio_in(ctx, va, phys));
    if mapped {
        flush_tlb();
    }
    mapped
}

pub(super) fn publish_initial_root<E: Entry>(local: &mut RawPage) {
    unsafe {
        copy_kernel_root::<E>(crate::glue::machine().kernel_root as *mut RawPage, local);
    }
}

pub(super) fn load_initial_root<E: Entry>(local: &mut RawPage) {
    unsafe {
        copy_kernel_root::<E>(local, crate::glue::machine().kernel_root as *mut RawPage);
    }
}

pub(super) fn image_bounds() -> (usize, usize, usize, usize) {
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
    (text_start, text_end, rodata_end, data_start)
}

pub(super) fn trampoline_address() -> usize {
    unsafe extern "fastcall" {
        fn toggle_prot_compat(new_cr3: u32);
    }
    toggle_prot_compat as *const () as usize
}

pub(super) fn load_cr3(value: u32) {
    crate::x86::cpu().write_cr3(value);
}
/// Single-threaded BSP boot: nothing holds a `Machine` borrow across this.
pub(super) fn lower_heap_end(limit: usize) {
    unsafe { crate::glue::machine_mut().heap_end = limit };
}

pub(super) fn zero_resident(address: usize, bytes: usize) {
    unsafe {
        core::ptr::write_bytes(address as *mut u8, 0, bytes);
    }
}


pub(super) fn read_window(address: usize, out: &mut [u8]) {
    unsafe {
        core::ptr::copy_nonoverlapping(address as *const u8, out.as_mut_ptr(), out.len());
    }
}
