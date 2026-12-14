//! One-time bindings for resident bootstrap pages, linker symbols and the
//! AP trampoline. The table-building algorithms live in boot/paging.rs.
use super::*;

#[repr(C)]
pub(super) struct LegacyPages {
    pub(super) pt_kernel: PageTable32,
    pub(super) pt_kernel2: PageTable32,
    pub(super) pt_top: PageTable32,
}

unsafe fn allocate_kernel_pages(layout: core::alloc::Layout) {
    assert!(KERNEL_PAGES.load(Ordering::Relaxed).is_null());
    unsafe {
        let kroot: *mut RawPage = crate::boot_mem::allocate_bootstrap(core::alloc::Layout::new::<RawPage>())
            .expect("boot pool cannot hold canonical kernel root")
            .cast();
        core::ptr::write_bytes(kroot, 0, 1);
        KERNEL_ROOT.store(kroot, Ordering::Release);
    }
    let memory =
        unsafe { crate::boot_mem::allocate_bootstrap(layout) }.expect("boot pool cannot hold shared kernel tables");
    unsafe {
        core::ptr::write_bytes(memory, 0, layout.size());
    }
    KERNEL_PAGES.store(memory.cast(), Ordering::Release);
}

// Only the BSP allocates these pages. The root, scratch and zeroed
// shared tables are distinct, and no references escape the callback.
macro_rules! bootstrap {
    ($name:ident, $table:ty, $pages:ty) => {
        pub(super) fn $name(f: impl FnOnce(&mut CpuPaging, &mut $table, &mut $table, &mut $pages)) {
            unsafe {
                allocate_kernel_pages(core::alloc::Layout::new::<$pages>());
                f(
                    &mut (*crate::glue::core_ptr()).paging,
                    &mut *ROOT.get().cast(),
                    &mut *crate::SCRATCH.get().cast(),
                    &mut *KERNEL_PAGES.load(Ordering::Acquire).cast(),
                );
            }
        }
    };
}

bootstrap!(bootstrap_legacy, PageTable32, LegacyPages);
bootstrap!(bootstrap_pae, PageTable64, PaePages);

pub(super) enum Secondary<'a> {
    Legacy(&'a [Entry32; NUM_PAGES], &'a mut PageTable32),
    Pae(&'a [Entry64; NUM_PAGES], &'a mut PageTable64),
}

pub(super) fn with_secondary(pae: bool, f: impl FnOnce(&mut CpuPaging, Secondary<'_>)) {
    // At AP entry the recursive map still names the BSP root. ROOT is the
    // private AP destination and becomes active only at the final CR3 load.
    unsafe {
        let cpu = &mut (*crate::glue::core_ptr()).paging;
        match entries(pae) {
            Entries::E32(e) => f(cpu, Secondary::Legacy(e, &mut *ROOT.get().cast())),
            Entries::E64(e) => f(cpu, Secondary::Pae(e, &mut *ROOT.get().cast())),
        }
    }
}

pub(super) fn publish_initial_root<E: Entry>(local: &mut RawPage) {
    unsafe {
        copy_kernel_root::<E>(KERNEL_ROOT.load(Ordering::Relaxed), local);
    }
}

pub(super) fn load_initial_root<E: Entry>(local: &mut RawPage) {
    unsafe {
        copy_kernel_root::<E>(local, KERNEL_ROOT.load(Ordering::Relaxed));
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
    unsafe {
        crate::x86::write_cr3(value);
    }
}
pub(super) fn root_address() -> usize {
    ROOT.get() as usize
}

pub(super) fn zero_resident(address: usize, bytes: usize) {
    unsafe {
        core::ptr::write_bytes(address as *mut u8, 0, bytes);
    }
}

pub(super) fn replace_window<E: Entry>(slot: &mut E, value: E) -> E {
    let ptr = &raw mut *slot;
    unsafe {
        let old = ptr.read_volatile();
        ptr.write_volatile(value);
        old
    }
}

pub(super) fn read_window(address: usize, out: &mut [u8]) {
    unsafe {
        core::ptr::copy_nonoverlapping(address as *const u8, out.as_mut_ptr(), out.len());
    }
}
