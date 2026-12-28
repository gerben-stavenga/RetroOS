//! Ring-1 → ring-0 `int3` call stubs (untrusted client side).

use crate::arch_call;
use core::arch::asm;

#[inline(always)]
pub(crate) unsafe fn trap_noreturn(call: u32) -> ! {
    unsafe { asm!("int3", in("eax") call, options(noreturn)); }
}

/// Ring-1 → ring-0 `int3` trap passing `(eax, edx, ecx, ebx, edi)` and returning `(eax, edx, ecx)`.
#[inline(always)]
pub unsafe fn trap(call: u32, edx: u32, ecx: u32, ebx: u32, edi: u32) -> (u32, u32, u32) {
    let (eax, out_edx, out_ecx): (u32, u32, u32);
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

#[inline(always)]
pub(crate) unsafe fn trap5(call: u32, edx: u32, ecx: u32, ebx: u32, esi: u32, edi: u32) {
    unsafe {
        asm!(
            "push esi", "mov esi, {hi:e}", "int3", "pop esi",
            hi = in(reg) esi, in("eax") call, in("edx") edx, in("ecx") ecx, in("ebx") ebx, in("edi") edi,
        );
    }
}

/// Typed Ring-1 → Ring-0 `int3` call passing `&mut T` in `edx`.
/// # Safety
/// `call` must name the arch-call handler expecting `T`.
pub unsafe fn invoke<T>(call: u64, arguments: &mut T) {
    unsafe { trap(call as u32, arguments as *mut T as u32, 0, 0, 0); }
}

#[inline(never)]
pub fn do_arch_execute_raw(
    regs: &mut arch_abi::Regs,
    fx: &mut crate::x86::FxState,
    mut user_trap: Option<arch_abi::UserTrap<'_>>,
) -> (u32, u64) {
    let trap_ptr = user_trap.as_mut().map_or(0u32, |t| core::ptr::from_mut(t) as usize as u32);
    let (event, lo, hi) = unsafe { trap(arch_call::EXECUTE as u32, regs as *mut _ as u32, fx as *mut _ as u32, trap_ptr, 0) };
    (event, u64::from(lo) | (u64::from(hi) << 32))
}

pub fn arch_resolve_user_page(page: arch_abi::UserPage, write: bool) -> Result<usize, arch_abi::MappingError> {
    let mut req = crate::mapping::ResolveUserPage { page, write, result: Err(arch_abi::MappingError::InvalidAddress) };
    unsafe { invoke(arch_call::RESOLVE_USER_PAGE, &mut req); }
    req.result
}

pub fn arch_activate(space: &mut crate::glue::paging::AddressSpace) {
    unsafe { invoke(arch_call::ACTIVATE, space); }
}

pub fn arch_user_fork(child_root: &mut crate::glue::paging::AddressSpace) {
    unsafe { invoke(arch_call::FORK, child_root); }
}

pub fn arch_unmap_kernel_image_pages(addr: usize, pages: usize) {
    assert!(addr.is_multiple_of(4096));
    arch_map_kernel_physical(addr / 4096, pages, 0, arch_abi::KernelMapMode::Unmap);
}

pub fn arch_load_ldt(ldt: &[u64]) {
    let limit = (core::mem::size_of_val(ldt) - 1) as u32;
    unsafe { trap(arch_call::LOAD_LDT as u32, ldt.as_ptr() as usize as u32, limit, 0, 0); }
}

pub fn arch_map_kernel_physical(vpage: usize, count: usize, ppage: u64, mode: arch_abi::KernelMapMode) {
    unsafe { trap5(arch_call::MAP_KERNEL_PHYSICAL as u32, vpage as u32, count as u32, ppage as u32, (ppage >> 32) as u32, mode as u32); }
}

pub fn arch_rdmsr(msr: u32) -> u64 {
    let (lo, hi, _) = unsafe { trap(arch_call::RDMSR as u32, msr, 0, 0, 0) };
    u64::from(lo) | (u64::from(hi) << 32)
}

pub fn arch_wrmsr(msr: u32, val: u64) {
    unsafe { trap(arch_call::WRMSR as u32, msr, val as u32, (val >> 32) as u32, 0); }
}

pub fn arch_set_tls_entry(index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
    unsafe { trap(arch_call::SET_TLS_ENTRY as u32, index as u32, base, limit, limit_in_pages as u32).0 as i32 }
}

pub fn arch_free_user_pages() {
    unsafe { trap(arch_call::CLEAN as u32, 0, 0, 0, 0); }
}

pub fn arch_halt_until_irq() -> u32 {
    unsafe { trap(arch_call::HALT_UNTIL_IRQ as u32, 0, 0, 0, 0).0 }
}

pub fn arch_refresh_kernel_mappings() {
    unsafe { trap(arch_call::REFRESH_KERNEL as u32, 0, 0, 0, 0); }
}

fn frame_op(mut req: crate::frames::Request) -> u64 {
    unsafe { invoke(arch_call::FRAME_OPERATION, &mut req); }
    req.result
}

pub fn physical(address: usize) -> u64 {
    frame_op(crate::frames::Request { operation: 4, frame: 0, address, flags: 0, table: 0, result: 0 })
}

pub fn map_heap_page(address: usize, frame: u64, table: u64) -> bool {
    frame_op(crate::frames::Request { operation: 5, frame, address, flags: 0, table, result: 0 }) != 0
}

pub fn copy_from_physical(physical: u64, dst: &mut [u8]) -> bool {
    frame_op(crate::frames::Request { operation: 6, frame: physical, address: dst.as_mut_ptr() as usize, flags: dst.len() as u32, table: 0, result: 0 }) != 0
}

pub fn copy_to_physical(physical: u64, src: &[u8]) -> bool {
    frame_op(crate::frames::Request { operation: 7, frame: physical, address: src.as_ptr() as usize, flags: src.len() as u32, table: 0, result: 0 }) != 0
}

pub fn halt_forever() -> ! {
    unsafe { trap_noreturn(arch_call::HALT as u32) }
}

pub(crate) fn supply_pages(pages: arch_abi::page_supply::PageInput) -> (usize, arch_abi::page_supply::PageInput) {
    let mut req = (pages, 0usize);
    unsafe { invoke(arch_call::SUPPLY_PAGES, &mut req); }
    (req.1, req.0)
}
