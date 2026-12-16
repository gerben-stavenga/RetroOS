//! Native resources available during a supervisor transition.
use super::{X86, paging};
use crate::live_paging::KernelBuffer;
use crate::mapping::UserAccess;
use crate::paging::{Entry, Entry64};
use crate::x86;

use core::sync::atomic::Ordering;

impl crate::hardware::PageHardware for X86<'_> {
    type Guard = paging::PagingGuard;
    fn lock(&self) -> Self::Guard {
        paging::PagingGuard::lock()
    }
    fn generation(&self) -> u32 {
        paging::KERNEL_GENERATION.load(Ordering::Acquire)
    }
    fn publish_generation(&mut self) {
        paging::KERNEL_GENERATION.fetch_add(1, Ordering::Release);
    }
    fn physical_bits(&self) -> u32 {
        x86::cpu_capabilities().physical_address_bits()
    }
    fn zero_address(&self) -> usize {
        &raw const crate::ZERO_PAGE as usize
    }
    fn store_kernel_root<E: Entry>(&mut self, index: usize, entry: E) {
        paging::store_kernel_root(index, entry)
    }
    fn reload_kernel_root<E: Entry>(&mut self) {
        paging::reload_kernel_root::<E>()
    }
    fn pml4_address(&self) -> usize {
        paging::pml4_address()
    }
    fn temp_address(&self) -> usize {
        paging::temp_address()
    }
    fn trampoline_page(&self) -> u64 {
        paging::trampoline_page()
    }
    fn heap_base(&self) -> usize {
        paging::heap_base()
    }
    fn heap_end(&self) -> usize {
        paging::heap_end()
    }
    fn ipc_alias_va(&self) -> usize {
        crate::ring1::ipc_alias_va()
    }
    fn read_cr3(&self) -> u32 {
        x86::read_cr3()
    }
    fn flush_tlb(&mut self) {
        x86::flush_tlb()
    }
    fn invlpg(&mut self, address: usize) {
        x86::invlpg(address)
    }

    fn temp_buffer(&mut self) -> &mut [u8; 4096] {
        unsafe { &mut *paging::TEMP_PAGE.get().cast() }
    }
    fn write_cr3(&mut self, cr3: u32) {
        unsafe {
            x86::write_cr3(cr3);
        }
    }
    fn pdpt_address(&self, cpu: &paging::CpuPaging) -> usize {
        (&raw const cpu.hw_pdpt) as usize
    }
    fn buffer_address(&self, bytes: &[u8]) -> usize {
        bytes.as_ptr() as usize
    }
    fn copy_from(&mut self, access: UserAccess, bytes: &[u8]) {
        let addr = access.address();
        assert!(bytes.len() <= paging::PAGE_SIZE - (addr & (paging::PAGE_SIZE - 1)));
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len());
        }
    }

    fn load(&self, access: UserAccess) -> u32 {
        assert!(access.address() & 3 == 0);
        unsafe { core::ptr::read_volatile(access.address() as *const u32) }
    }

    fn store(&mut self, access: UserAccess, value: u32) {
        assert!(access.address() & 3 == 0);
        unsafe {
            core::ptr::write_volatile(access.address() as *mut u32, value);
        }
    }

    fn rodata(&self) -> core::ops::Range<usize> {
        unsafe extern "C" {
            static _etext: u8;
            static _erodata: u8;
        }
        (&raw const _etext as usize)..(&raw const _erodata as usize)
    }

    fn root(&self, index: usize) -> Entry64 {
        assert!(index < 512);
        unsafe { paging::PML4.get().cast::<Entry64>().add(index).read_volatile() }
    }
    fn set_root(&mut self, index: usize, entry: Entry64) {
        assert!(index < 512);
        unsafe {
            paging::PML4.get().cast::<Entry64>().add(index).write_volatile(entry);
        }
    }

    fn read_slot(&self, index: usize) -> Entry64 {
        assert!(index < 512);
        unsafe { paging::TEMP_PAGE.get().cast::<Entry64>().add(index).read_volatile() }
    }
    fn write_slot(&mut self, index: usize, entry: Entry64) {
        assert!(index < 512);
        unsafe {
            paging::TEMP_PAGE.get().cast::<Entry64>().add(index).write_volatile(entry);
        }
    }
    fn swap_temp_entry<E: Entry>(&mut self, entry: E) -> E {
        let vpage = paging::temp_address() / paging::PAGE_SIZE;
        unsafe {
            let slot = (paging::PAGE_TABLE_BASE as *mut E).add(vpage);
            let old = slot.read_volatile();
            slot.write_volatile(entry);
            old
        }
    }
    fn copy_window(&mut self, offset: usize, buffer: KernelBuffer, len: usize, write: bool) {
        unsafe {
            let temp = paging::TEMP_PAGE.get().cast::<u8>().add(offset);
            let buffer = buffer.address() as *mut u8;
            if write {
                core::ptr::copy_nonoverlapping(buffer, temp, len);
            } else {
                core::ptr::copy_nonoverlapping(temp, buffer, len);
            }
        }
    }
}

impl arch_abi::backend::FrameRefs for X86<'_> {
    fn references(&self, frame: u64) -> u32 {
        super::memory::frame_refs().references(frame)
    }
    fn retain(&mut self, frame: u64) -> bool {
        super::memory::frame_refs().retain(frame)
    }
    fn release_unless_unique(&mut self, frame: u64) -> bool {
        super::memory::frame_refs().release_unless_unique(frame)
    }
}

impl arch_abi::backend::SupplyMemOps for X86<'_> {
    fn read_link(&mut self, page: u64) -> u64 {
        let is_pae = unsafe { (*crate::glue::core_ptr()).paging.is_pae() };
        let saved = if is_pae {
            crate::hardware::PageHardware::swap_temp_entry(self, Entry64::new(page, true, false)).page()
        } else {
            crate::hardware::PageHardware::swap_temp_entry(
                self,
                crate::x86_defs::Entry32::new(page, true, false),
            )
            .page()
        };
        x86::invlpg(paging::temp_address());
        let next = unsafe { paging::TEMP_PAGE.get().cast::<u64>().read() };
        if is_pae {
            let _ = crate::hardware::PageHardware::swap_temp_entry(self, Entry64::new(saved, true, false));
        } else {
            let _ = crate::hardware::PageHardware::swap_temp_entry(
                self,
                crate::x86_defs::Entry32::new(saved, true, false),
            );
        }
        x86::invlpg(paging::temp_address());
        next
    }

    fn write_link(&mut self, page: u64, next: u64) {
        let is_pae = unsafe { (*crate::glue::core_ptr()).paging.is_pae() };
        let saved = if is_pae {
            crate::hardware::PageHardware::swap_temp_entry(self, Entry64::new(page, true, false)).page()
        } else {
            crate::hardware::PageHardware::swap_temp_entry(
                self,
                crate::x86_defs::Entry32::new(page, true, false),
            )
            .page()
        };
        x86::invlpg(paging::temp_address());
        unsafe {
            paging::TEMP_PAGE.get().cast::<u64>().write(next);
        }
        if is_pae {
            let _ = crate::hardware::PageHardware::swap_temp_entry(self, Entry64::new(saved, true, false));
        } else {
            let _ = crate::hardware::PageHardware::swap_temp_entry(
                self,
                crate::x86_defs::Entry32::new(saved, true, false),
            );
        }
        x86::invlpg(paging::temp_address());
    }
}
