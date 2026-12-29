//! Boot-lifetime DMA backing for MHI controllers and segmented firmware.
#![forbid(unsafe_code)]

use super::{Firmware, Memory, SEGMENT};
use crate::kernel::drivers::dma::Region;
use alloc::vec::Vec;

pub struct Dma(Region);
impl Dma {
    pub fn allocate(
        bytes: usize,
        address_bits: u32,
    ) -> Option<Self> {
        if bytes == 0 {
            return None;
        }
        crate::kernel::platform::dma_buffer(bytes.div_ceil(crate::PAGE_SIZE), 1, address_bits).map(Self)
    }
    /// Match the physical alignment guaranteed by coherent DMA allocation:
    /// the smallest power-of-two page order large enough for the buffer.
    pub fn allocate_aligned(
        bytes: usize,
        address_bits: u32,
    ) -> Option<Self> {
        if bytes == 0 {
            return None;
        }
        let pages = bytes.div_ceil(crate::PAGE_SIZE);
        let alignment = pages.checked_next_power_of_two()?;
        crate::kernel::platform::dma_buffer(pages, alignment, address_bits).map(Self)
    }
}
impl Memory for Dma {
    fn physical(&self) -> u64 {
        self.0.phys
    }
    fn read32(&self, offset: usize) -> u32 {
        self.0.read32(offset)
    }
    fn write32(&mut self, offset: usize, value: u32) {
        self.0.write32(offset, value);
    }
    fn copy_in(&mut self, offset: usize, bytes: &[u8]) {
        self.0.write_bytes(offset, bytes);
    }
    fn copy_out(&self, offset: usize, count: usize) -> Vec<u8> {
        self.0.read_vec(offset, count)
    }
}

/// Staged BHI/BHIE image. Format validation belongs to the device driver;
/// the shared MHI transport only handles its segmented byte representation.
pub struct Image {
    segments: Vec<Dma>,
    table: Dma,
    bytes: usize,
}
impl Image {
    pub fn allocate(
        bytes: &[u8],
        address_bits: u32,
    ) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let entries = bytes.len().div_ceil(SEGMENT);
        let mut table = Dma::allocate(entries.checked_mul(16)?, address_bits)?;
        let mut segments = Vec::new();
        for (index, chunk) in bytes.chunks(SEGMENT).enumerate() {
            let mut segment = Dma::allocate(chunk.len(), address_bits)?;
            segment.copy_in(0, chunk);
            table.write64(index * 16, segment.physical());
            table.write64(index * 16 + 8, chunk.len() as u64);
            segments.push(segment);
        }
        Some(Self {
            segments,
            table,
            bytes: bytes.len(),
        })
    }
    pub fn firmware(&self) -> Firmware {
        Firmware {
            first_stage: self.segments[0].physical(),
            first_bytes: self.bytes.min(SEGMENT),
            vectors: self.table.physical(),
            vector_bytes: self.segments.len() * 16,
        }
    }
}
