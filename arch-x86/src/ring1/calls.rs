//! Ring-1 → ring-0 `int3` call stubs (untrusted client side).
//!
//! Every Ring-1 → Ring-0 `int3` trap in `arch-metal` lives right here so the Ring-0
//! supervisor (`x86.rs`, `traps.rs`, `paging.rs`, …) has zero client trap stubs.

use core::arch::asm;

/// Ring-1 → ring-0 `int3` trap that never returns (e.g. `HALT`).
#[inline(always)]
pub(crate) unsafe fn trap_noreturn(call: u32) -> ! {
    unsafe { asm!("int3", in("eax") call, options(noreturn)); }
}

/// Ring-1 → ring-0 `int3` trap passing `(eax, edx, ecx, ebx, edi)` and
/// returning `(eax, edx, ecx)`.
#[inline(always)]
pub unsafe fn trap(call: u32, edx: u32, ecx: u32, ebx: u32, edi: u32) -> (u32, u32, u32) {
    let eax: u32;
    let out_edx: u32;
    let out_ecx: u32;
    unsafe {
        asm!(
            "int3",
            inout("eax") call => eax,
            inout("edx") edx => out_edx,
            inout("ecx") ecx => out_ecx,
            inout("ebx") ebx => _,
            inout("edi") edi => _,
        );
    }
    (eax, out_edx, out_ecx)
}

/// Ring-1 → ring-0 `int3` trap with 5 arguments (`edx`, `ecx`, `ebx`, `esi`, `edi`).
#[inline(always)]
pub(crate) unsafe fn trap5(call: u32, edx: u32, ecx: u32, ebx: u32, esi: u32, edi: u32) {
    unsafe {
        asm!(
            "push esi",
            "mov esi, {hi:e}",
            "int3",
            "pop esi",
            hi = in(reg) esi,
            in("eax") call,
            in("edx") edx,
            in("ecx") ecx,
            in("ebx") ebx,
            in("edi") edi,
        );
    }
}

/// Resume user code via arch `EXECUTE` and return `(event_tag, irq_vector)`.
#[inline(never)]
pub fn do_arch_execute_raw(regs: &mut arch_abi::Regs) -> (u32, u64) {
    let (event, extra, extra_high) = unsafe {
        trap(crate::arch_call::EXECUTE as u32, regs as *mut arch_abi::Regs as u32, 0, 0, 0)
    };
    (event, u64::from(extra) | (u64::from(extra_high) << 32))
}

/// Resolve `page` for direct read or write access (`user_page` / `user_page_mut`).
/// Checks permissions, privatizes COW tables/frames if `write`, and returns the
/// accessible 32-bit virtual address.
pub fn arch_resolve_user_page(page: arch_abi::UserPage, write: bool) -> Result<usize, arch_abi::MappingError> {
    let mut req = crate::mapping::ResolveUserPage {
        page,
        write,
        result: Err(arch_abi::MappingError::InvalidAddress),
    };
    unsafe {
        trap(
            crate::arch_call::RESOLVE_USER_PAGE as u32,
            &raw mut req as u32,
            0,
            0,
            0,
        );
    }
    req.result
}

/// Exchange the active address space with `space`.
pub fn arch_activate(space: &mut crate::glue::paging::AddressSpace) {
    unsafe {
        trap(
            crate::arch_call::ACTIVATE as u32,
            space as *mut crate::glue::paging::AddressSpace as u32,
            0,
            0,
            0,
        );
    }
}

pub fn arch_switch_fx(fx: &mut crate::x86::FxState) {
    unsafe {
        trap(
            crate::arch_call::SWITCH_FX as u32,
            fx as *mut _ as u32,
            0,
            0,
            0,
        );
    }
}

/// COW fork the current address space. Fills child root.
pub fn arch_user_fork(child_root: &mut crate::glue::paging::AddressSpace) {
    unsafe {
        trap(
            crate::arch_call::FORK as u32,
            child_root as *mut _ as u32,
            0,
            0,
            0,
        );
    }
}

/// Remove cached aliases of permanent kernel storage from ring 1.
pub fn arch_unmap_kernel_image_pages(addr: usize, pages: usize) {
    unsafe {
        trap(
            crate::arch_call::UNMAP_KERNEL_IMAGE as u32,
            addr as u32,
            pages as u32,
            0,
            0,
        );
    }
}

/// Load the LDT: write base+limit into GDT[12] and execute LLDT.
pub fn arch_load_ldt(ldt: &[u64]) {
    let base = ldt.as_ptr();
    let limit = (core::mem::size_of_val(ldt) - 1) as u32;
    unsafe {
        trap(
            crate::arch_call::LOAD_LDT as u32,
            base as usize as u32,
            limit,
            0,
            0,
        );
    }
}

/// Map a range of physical pages into kernel virtual space.
pub fn arch_map_kernel_physical(
    vpage_start: usize,
    num_pages: usize,
    ppage_start: u64,
    mode: arch_abi::KernelMapMode,
) {
    unsafe {
        trap5(
            crate::arch_call::MAP_KERNEL_PHYSICAL as u32,
            vpage_start as u32,
            num_pages as u32,
            ppage_start as u32,
            (ppage_start >> 32) as u32,
            mode as u32,
        );
    }
}

/// Read an x2APIC / TSC-deadline MSR from Ring 1.
pub fn arch_rdmsr(msr: u32) -> u64 {
    let (lo, hi, _) = unsafe { trap(crate::arch_call::RDMSR as u32, msr, 0, 0, 0) };
    u64::from(lo) | (u64::from(hi) << 32)
}

/// Write an x2APIC / TSC-deadline MSR from Ring 1.
pub fn arch_wrmsr(msr: u32, val: u64) {
    unsafe {
        trap(
            crate::arch_call::WRMSR as u32,
            msr,
            val as u32,
            (val >> 32) as u32,
            0,
        );
    }
}

/// Set a per-thread TLS GDT entry. Returns the GDT index or -1 on error.
pub fn arch_set_tls_entry(index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
    let (result, _, _) = unsafe {
        trap(
            crate::arch_call::SET_TLS_ENTRY as u32,
            index as u32,
            base,
            limit,
            limit_in_pages as u32,
        )
    };
    result as i32
}

/// Free user pages in current address space (arch CLEAN call).
pub fn arch_free_user_pages() {
    unsafe {
        trap(crate::arch_call::CLEAN as u32, 0, 0, 0, 0);
    }
}

/// Halt at Ring 0 until the next hardware IRQ and return its vector (0 if none).
pub fn arch_halt_until_irq() -> u32 {
    let (vec, _, _) = unsafe { trap(crate::arch_call::HALT_UNTIL_IRQ as u32, 0, 0, 0, 0) };
    vec
}

/// Synchronize this core's privileged mappings with platform updates.
pub fn arch_refresh_kernel_mappings() {
    unsafe {
        trap(crate::arch_call::REFRESH_KERNEL as u32, 0, 0, 0, 0);
    }
}

/// Typed Ring-1 → Ring-0 `int3` call passing `&mut T` in `edx`.
///
/// # Safety
/// `call` must name the arch-call handler expecting `T`.
pub unsafe fn invoke<T>(call: u64, arguments: &mut T) {
    unsafe { trap(call as u32, arguments as *mut T as u32, 0, 0, 0); }
}

fn frame_op(mut req: crate::frames::Request) -> u64 {
    unsafe { invoke(crate::arch_call::FRAME_OPERATION, &mut req); }
    req.result
}

/// Translate a Ring-1 kernel heap or rodata page virtual address to its physical frame number.
pub fn physical(address: usize) -> u64 {
    frame_op(crate::frames::Request { operation: 4, frame: 0, address, flags: 0, table: 0, result: 0 })
}

/// Install caller-owned resident heap storage from Ring 1.
/// Returns whether the supplied table frame was consumed.
pub fn map_heap_page(address: usize, frame: u64, table: u64) -> bool {
    frame_op(crate::frames::Request { operation: 5, frame, address, flags: 0, table, result: 0 }) != 0
}

pub fn copy_from_physical(physical: u64, destination: &mut [u8]) -> bool {
    frame_op(crate::frames::Request {
        operation: 6,
        frame: physical,
        address: destination.as_mut_ptr() as usize,
        flags: destination.len() as u32,
        table: 0,
        result: 0,
    }) != 0
}

pub fn copy_to_physical(physical: u64, source: &[u8]) -> bool {
    frame_op(crate::frames::Request {
        operation: 7,
        frame: physical,
        address: source.as_ptr() as usize,
        flags: source.len() as u32,
        table: 0,
        result: 0,
    }) != 0
}

/// Halt forever from Ring 1 via `arch_call::HALT`.
pub fn halt_forever() -> ! {
    unsafe { trap_noreturn(crate::arch_call::HALT as u32) }
}

pub(crate) fn supply_pages(pages: arch_abi::page_supply::PageInput) -> (usize, arch_abi::page_supply::PageInput) {
    let mut request = (pages, 0usize);
    unsafe {
        trap(crate::arch_call::SUPPLY_PAGES as u32,
            (&raw mut request) as u32, 0, 0, 0);
    }
    (request.1, request.0)
}
