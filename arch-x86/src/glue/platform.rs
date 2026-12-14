//! Native resources available during a supervisor transition.
use super::{X86, paging};
use crate::mapping::UserAccess;
use crate::paging::{Entry, Entry64};
use crate::x86;

use core::sync::atomic::Ordering;

impl crate::hardware::PageHardware for X86<'_> {
    type Guard = paging::PagingGuard;
    type Window = ();
    fn lock() -> Self::Guard {
        paging::PagingGuard::lock()
    }
    fn generation() -> u32 {
        paging::KERNEL_GENERATION.load(Ordering::Acquire)
    }
    fn publish_generation() {
        paging::KERNEL_GENERATION.fetch_add(1, Ordering::Release);
    }
    fn physical_bits() -> u32 {
        x86::cpu_capabilities().physical_address_bits()
    }
    fn zero_address() -> usize {
        &raw const crate::ZERO_PAGE as usize
    }
    fn store_kernel_root<E: Entry>(index: usize, entry: E) {
        paging::store_kernel_root(index, entry)
    }
    fn reload_kernel_root<E: Entry>() {
        paging::reload_kernel_root::<E>()
    }
    fn pml4_address() -> usize {
        paging::pml4_address()
    }
    fn temp_address() -> usize {
        paging::temp_address()
    }
    fn trampoline_page() -> u64 {
        paging::trampoline_page()
    }
    fn heap_base() -> usize {
        paging::heap_base()
    }
    fn heap_end() -> usize {
        paging::heap_end()
    }
    fn ipc_alias_va() -> usize {
        crate::ring1::ipc_alias_va()
    }
    fn read_cr3() -> u32 {
        x86::read_cr3()
    }
    fn flush_tlb() {
        x86::flush_tlb()
    }
    fn invlpg(address: usize) {
        x86::invlpg(address)
    }
    fn read_link() -> u64 {
        unsafe { paging::TEMP_PAGE.get().cast::<u64>().read() }
    }
    fn write_link(next: u64) {
        unsafe {
            paging::TEMP_PAGE.get().cast::<u64>().write(next);
        }
    }

    fn temp_buffer(_window: &mut ()) -> &mut [u8; 4096] {
        unsafe { &mut *paging::TEMP_PAGE.get().cast() }
    }
    fn write_cr3(cr3: u32) {
        unsafe {
            x86::write_cr3(cr3);
        }
    }
    fn pdpt_address(cpu: &paging::CpuPaging) -> usize {
        (&raw const cpu.hw_pdpt) as usize
    }
    fn buffer_address(bytes: &[u8]) -> usize {
        bytes.as_ptr() as usize
    }
    fn copy_from(access: UserAccess, bytes: &[u8]) {
        let addr = access.address();
        assert!(bytes.len() <= paging::PAGE_SIZE - (addr & (paging::PAGE_SIZE - 1)));
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len());
        }
    }

    fn load(access: UserAccess) -> u32 {
        assert!(access.address() & 3 == 0);
        unsafe { core::ptr::read_volatile(access.address() as *const u32) }
    }

    fn store(access: UserAccess, value: u32) {
        assert!(access.address() & 3 == 0);
        unsafe {
            core::ptr::write_volatile(access.address() as *mut u32, value);
        }
    }

    fn rodata() -> core::ops::Range<usize> {
        unsafe extern "C" {
            static _etext: u8;
            static _erodata: u8;
        }
        (&raw const _etext as usize)..(&raw const _erodata as usize)
    }

    fn root(index: usize) -> Entry64 {
        assert!(index < 512);
        unsafe { paging::PML4.get().cast::<Entry64>().add(index).read_volatile() }
    }
    fn set_root(index: usize, entry: Entry64) {
        assert!(index < 512);
        unsafe {
            paging::PML4.get().cast::<Entry64>().add(index).write_volatile(entry);
        }
    }

    fn read_slot(index: usize) -> Entry64 {
        assert!(index < 512);
        unsafe { paging::TEMP_PAGE.get().cast::<Entry64>().add(index).read_volatile() }
    }
    fn write_slot(index: usize, entry: Entry64) {
        assert!(index < 512);
        unsafe {
            paging::TEMP_PAGE.get().cast::<Entry64>().add(index).write_volatile(entry);
        }
    }
    fn swap_temp_entry<E: Entry>(entry: E) -> E {
        let vpage = paging::temp_address() / paging::PAGE_SIZE;
        unsafe {
            let slot = (paging::PAGE_TABLE_BASE as *mut E).add(vpage);
            let old = slot.read_volatile();
            slot.write_volatile(entry);
            old
        }
    }
    fn copy_window(offset: usize, buffer: usize, len: usize, write: bool) {
        unsafe {
            let temp = paging::TEMP_PAGE.get().cast::<u8>().add(offset);
            let buffer = buffer as *mut u8;
            if write {
                core::ptr::copy_nonoverlapping(buffer, temp, len);
            } else {
                core::ptr::copy_nonoverlapping(temp, buffer, len);
            }
        }
    }
}
