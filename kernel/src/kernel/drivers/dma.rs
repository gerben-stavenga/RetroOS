//! Boot-lifetime device mappings. Allocation is shared by storage transports;
//! controller protocols never select overlapping fixed low-memory windows.
//!
//! Mappings deliberately remain resident until reboot, including after failed
//! initialization or timeout. Reclaiming a region requires proving that its
//! controller can no longer bus-master into it.

use super::storage::Buffer;
use core::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(arch_abi::DEVICE_WINDOW_BASE);

pub(crate) fn reserve(pages: usize) -> Option<usize> {
    reserve_from(&NEXT, pages)
}

fn reserve_from(next: &AtomicUsize, pages: usize) -> Option<usize> {
    let bytes = pages.checked_mul(crate::PAGE_SIZE)?;
    next.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |base| {
        base.checked_add(bytes)
            .filter(|end| *end <= arch_abi::DEVICE_WINDOW_END)
    })
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_memory_has_order_alignment_and_padding_is_disjoint() {
        // Sizes actually requested by WCN7850 in KLOG0026.
        for bytes in [7_012_352usize, 8_454_144] {
            let pages = bytes.div_ceil(crate::PAGE_SIZE);
            let align = pages.next_power_of_two();
            for first in [1, 0x2e331, 0x30000, 0x301ff] {
                let (page, prefix, suffix) = aligned_span(first, pages, align).unwrap();
                assert!(page.is_multiple_of(align as u64));
                assert_eq!(first + prefix as u64, page);
                assert_eq!(prefix + pages + suffix, pages + align - 1);
                assert_eq!(
                    page + pages as u64 + suffix as u64,
                    first + (pages + align - 1) as u64
                );
                // A requested region never crosses its aligned power-of-two block.
                assert!((page * 4096 + bytes as u64) <= (page + align as u64) * 4096);
            }
        }
        assert_eq!(aligned_span(0x123, 5, 1), Some((0x123, 0, 0)));
        for (first, pages, align) in [(1, 0, 8), (1, 8, 0), (1, 8, 3), (u64::MAX, 8, 8)] {
            assert!(aligned_span(first, pages, align).is_none());
        }
    }

    #[test]
    fn firmware_staging_fits_alongside_registers_and_transport() {
        let next = AtomicUsize::new(arch_abi::DEVICE_WINDOW_BASE);
        // Allow other devices, the WCN785x BAR, the largest supported AMSS
        // image, its vector table, contexts, and IPCR packet storage.
        for bytes in [
            4usize * 1024 * 1024,
            2 * 1024 * 1024,
            32 * 1024 * 1024,
            4096,
            super::super::mhi::CONTEXT_BYTES,
            1024 * 1024,
        ] {
            assert!(reserve_from(&next, bytes.div_ceil(crate::PAGE_SIZE)).is_some());
        }
        let used = next.load(Ordering::Relaxed);
        assert!(reserve_from(&next, usize::MAX).is_none());
        assert_eq!(next.load(Ordering::Relaxed), used);
        let remaining = (arch_abi::DEVICE_WINDOW_END - used) / crate::PAGE_SIZE;
        assert!(reserve_from(&next, remaining).is_some());
        assert!(reserve_from(&next, 1).is_none());
        assert_eq!(next.load(Ordering::Relaxed), arch_abi::DEVICE_WINDOW_END);
    }
}

#[derive(Clone, Copy)]
pub struct Mmio {
    base: *mut u8,
    len: usize,
}

// SAFETY: `Mmio` addresses a permanent kernel MMIO mapping (or test buffer).
unsafe impl Send for Mmio {}
unsafe impl Sync for Mmio {}

impl Mmio {
    /// # Safety
    /// Test storage must remain alive and exclusively owned for every access.
    #[cfg(test)]
    pub(crate) unsafe fn test_mapping(base: *mut u32, len: usize) -> Self {
        Self {
            base: base.cast(),
            len,
        }
    }
    pub fn read8(&self, offset: usize) -> u8 {
        assert!(offset < self.len);
        unsafe { core::ptr::read_volatile(self.base.add(offset)) }
    }
    pub fn read16(&self, offset: usize) -> u16 {
        assert!(offset.is_multiple_of(2) && offset + 2 <= self.len);
        unsafe { core::ptr::read_volatile(self.base.add(offset).cast::<u16>()) }
    }
    pub fn write8(&self, offset: usize, value: u8) {
        assert!(offset < self.len);
        unsafe { core::ptr::write_volatile(self.base.add(offset), value) }
    }
    pub fn write16(&self, offset: usize, value: u16) {
        assert!(offset.is_multiple_of(2) && offset + 2 <= self.len);
        unsafe { core::ptr::write_volatile(self.base.add(offset).cast::<u16>(), value) }
    }
    pub fn map(phys: u64, bytes: usize) -> Option<Self> {
        let offset = (phys as usize) & (crate::PAGE_SIZE - 1);
        let pages = offset.checked_add(bytes)?.div_ceil(crate::PAGE_SIZE);
        let base = reserve(pages)?;
        crate::kernel::platform::map_kernel_physical(
            base >> 12,
            pages,
            phys >> 12,
            arch_abi::KernelMapMode::Uncached,
        );
        Some(Self {
            base: (base + offset) as *mut u8,
            len: bytes,
        })
    }
    pub fn map_fixed_uncached(va: usize, phys: u64, pages: usize) -> Self {
        crate::kernel::platform::map_kernel_physical(
            va >> 12,
            pages,
            phys >> 12,
            arch_abi::KernelMapMode::Uncached,
        );
        Self {
            base: va as *mut u8,
            len: pages * crate::PAGE_SIZE,
        }
    }
    pub fn map_pages_with(va: usize, phys: u64, pages: usize, map: impl Fn(usize, u64)) -> Self {
        for i in 0..pages {
            map(va / crate::PAGE_SIZE + i, phys / crate::PAGE_SIZE as u64 + i as u64);
        }
        Self {
            base: va as *mut u8,
            len: pages * crate::PAGE_SIZE,
        }
    }
    pub fn read(&self, offset: usize) -> u32 {
        assert!(offset.is_multiple_of(4) && offset + 4 <= self.len);
        unsafe { core::ptr::read_volatile(self.base.add(offset).cast::<u32>()) }
    }
    pub fn write(&self, offset: usize, value: u32) {
        assert!(offset.is_multiple_of(4) && offset + 4 <= self.len);
        unsafe { core::ptr::write_volatile(self.base.add(offset).cast::<u32>(), value) }
    }
    pub fn write64(&self, offset: usize, value: u64) {
        self.write(offset, value as u32);
        self.write(offset + 4, (value >> 32) as u32);
    }
    /// View a slice of the permanent low-memory device band (`0xA0000..0xC0000`, VGA VRAM).
    pub fn low_vga_window(offset: usize, len: usize) -> Self {
        assert!(
            offset >= 0xA_0000 && offset.checked_add(len).is_some_and(|end| end <= 0xC_0000),
            "low_vga_window out of VGA band: {offset:#x}+{len:#x}"
        );
        Self {
            base: (crate::LOW_MEM_BASE + offset) as *mut u8,
            len,
        }
    }
    pub fn read_bytes(&self, offset: usize, dst: &mut [u8]) {
        assert!(offset.checked_add(dst.len()).is_some_and(|end| end <= self.len));
        for (i, byte) in dst.iter_mut().enumerate() {
            *byte = unsafe { core::ptr::read_volatile(self.base.add(offset + i)) };
        }
    }
    pub fn write_bytes(&self, offset: usize, src: &[u8]) {
        assert!(offset.checked_add(src.len()).is_some_and(|end| end <= self.len));
        for (i, &byte) in src.iter().enumerate() {
            unsafe { core::ptr::write_volatile(self.base.add(offset + i), byte) };
        }
    }
}

pub struct Region {
    va: *mut u8,
    pub phys: u64,
    bytes: usize,
}

// SAFETY: `Region` owns a boot-lifetime kernel DMA mapping (or test buffer).
unsafe impl Send for Region {}
unsafe impl Sync for Region {}

// Return an aligned subrange and the unused prefix/suffix of an allocation.
// All quantities are pages. The caller owns the whole raw allocation.
pub(crate) fn aligned_span(first: u64, pages: usize, align: usize) -> Option<(u64, usize, usize)> {
    if pages == 0 || !align.is_power_of_two() {
        return None;
    }
    let aligned = first.checked_add(align as u64 - 1)? & !(align as u64 - 1);
    let prefix = usize::try_from(aligned.checked_sub(first)?).ok()?;
    let suffix = (align - 1).checked_sub(prefix)?;
    aligned
        .checked_add(pages as u64)?
        .checked_add(suffix as u64)?;
    Some((aligned, prefix, suffix))
}

impl Region {
    /// # Safety
    /// `[va, va + bytes)` must be a valid, exclusively owned, boot-lifetime
    /// resident kernel mapping backed by contiguous physical memory at `phys`.
    pub(crate) unsafe fn from_mapped(va: usize, phys: u64, bytes: usize) -> Self {
        Self { va: va as *mut u8, phys, bytes }
    }

    /// Map a fixed kernel virtual window (e.g. a reserved `LOW_MEM_BASE` slot)
    /// to contiguous physical pages starting at `phys_page` (uncached).
    pub(crate) fn map_fixed_uncached(va: usize, phys_page: u64, pages: usize) -> Self {
        crate::kernel::platform::map_kernel_physical(
            va >> 12,
            pages,
            phys_page,
            arch_abi::KernelMapMode::Uncached,
        );
        Self {
            va: va as *mut u8,
            phys: phys_page * crate::PAGE_SIZE as u64,
            bytes: pages * crate::PAGE_SIZE,
        }
    }

    pub(crate) fn map_pages_with(va: usize, phys_page: u64, pages: usize, map: impl Fn(usize, u64)) -> Self {
        for i in 0..pages {
            map(va / crate::PAGE_SIZE + i, phys_page + i as u64);
        }
        Self {
            va: va as *mut u8,
            phys: phys_page * crate::PAGE_SIZE as u64,
            bytes: pages * crate::PAGE_SIZE,
        }
    }

    /// Copy `len` bytes from a non-overlapping source span to a destination span within this region.
    pub fn copy_within(&self, src_off: usize, dst_off: usize, len: usize) {
        let src = self.checked_ptr(src_off, len);
        let dst = self.checked_ptr(dst_off, len);
        assert!(
            src_off + len <= dst_off || dst_off + len <= src_off,
            "DMA copy_within spans overlap"
        );
        unsafe { core::ptr::copy_nonoverlapping(src, dst, len) };
    }

    /// Expose a permanently mapped PCM ring slice inside this DMA region.
    pub(crate) fn frames_mut(&mut self, offset: usize, frames: usize) -> &'static mut [crate::kernel::sound::Frame] {
        let len = frames * core::mem::size_of::<crate::kernel::sound::Frame>();
        assert!(offset.is_multiple_of(core::mem::align_of::<crate::kernel::sound::Frame>()));
        let ptr = self.checked_ptr(offset, len);
        unsafe { core::slice::from_raw_parts_mut(ptr.cast::<crate::kernel::sound::Frame>(), frames) }
    }

    /// # Safety
    /// Test storage must remain alive for every access.
    #[cfg(test)]
    pub(crate) unsafe fn test_mapping(base: *mut u8, phys: u64, bytes: usize) -> Self {
        Self { va: base, phys, bytes }
    }

    #[allow(dead_code)]
    pub fn size_bytes(&self) -> usize {
        self.bytes
    }

    #[inline]
    fn checked_ptr(&self, offset: usize, len: usize) -> *mut u8 {
        assert!(
            offset.checked_add(len).is_some_and(|end| end <= self.bytes),
            "DMA region access out of bounds: {offset:#x}+{len:#x} > {:#x}",
            self.bytes
        );
        unsafe { self.va.add(offset) }
    }

    pub fn read8(&self, offset: usize) -> u8 {
        let ptr = self.checked_ptr(offset, 1);
        unsafe { core::ptr::read_volatile(ptr) }
    }

    pub fn read16(&self, offset: usize) -> u16 {
        assert!(offset.is_multiple_of(2));
        let ptr = self.checked_ptr(offset, 2);
        unsafe { core::ptr::read_volatile(ptr.cast::<u16>()) }
    }

    pub fn read32(&self, offset: usize) -> u32 {
        assert!(offset.is_multiple_of(4));
        let ptr = self.checked_ptr(offset, 4);
        unsafe { core::ptr::read_volatile(ptr.cast::<u32>()) }
    }

    pub fn read64(&self, offset: usize) -> u64 {
        assert!(offset.is_multiple_of(8));
        let ptr = self.checked_ptr(offset, 8);
        unsafe { core::ptr::read_volatile(ptr.cast::<u64>()) }
    }

    pub fn write8(&self, offset: usize, value: u8) {
        let ptr = self.checked_ptr(offset, 1);
        unsafe { core::ptr::write_volatile(ptr, value) }
    }

    pub fn write16(&self, offset: usize, value: u16) {
        assert!(offset.is_multiple_of(2));
        let ptr = self.checked_ptr(offset, 2);
        unsafe { core::ptr::write_volatile(ptr.cast::<u16>(), value) }
    }

    pub fn write32(&self, offset: usize, value: u32) {
        assert!(offset.is_multiple_of(4));
        let ptr = self.checked_ptr(offset, 4);
        unsafe { core::ptr::write_volatile(ptr.cast::<u32>(), value) }
    }

    pub fn write64(&self, offset: usize, value: u64) {
        assert!(offset.is_multiple_of(8));
        let ptr = self.checked_ptr(offset, 8);
        unsafe { core::ptr::write_volatile(ptr.cast::<u64>(), value) }
    }

    pub fn read_bytes(&self, offset: usize, dst: &mut [u8]) {
        let ptr = self.checked_ptr(offset, dst.len());
        for (i, byte) in dst.iter_mut().enumerate() {
            *byte = unsafe { core::ptr::read_volatile(ptr.add(i)) };
        }
    }

    pub fn read_vec(&self, offset: usize, len: usize) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec![0u8; len];
        self.read_bytes(offset, &mut out);
        out
    }

    pub fn write_bytes(&self, offset: usize, src: &[u8]) {
        let ptr = self.checked_ptr(offset, src.len());
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), ptr, src.len()) };
    }

    pub fn fill_bytes(&self, offset: usize, len: usize, value: u8) {
        let ptr = self.checked_ptr(offset, len);
        unsafe { core::ptr::write_bytes(ptr, value, len) };
    }

    pub fn zero(&self, offset: usize, len: usize) {
        self.fill_bytes(offset, len, 0);
    }

    /// Split off a disjoint tail span `[offset, offset + bytes)` as an owned
    /// storage transfer [`Buffer`], shrinking `self` to `[0, offset)`.
    #[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
    pub fn split_tail_buffer(self, offset: usize, bytes: usize) -> (Self, Buffer) {
        assert!(
            offset
                .checked_add(bytes)
                .is_some_and(|end| end <= self.bytes)
        );
        let head = Self { va: self.va, phys: self.phys, bytes: offset };
        let buffer = unsafe { Buffer::dma(self.va.add(offset) as usize, self.phys + offset as u64, bytes) };
        (head, buffer)
    }
}
