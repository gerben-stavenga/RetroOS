//! Native resources available during a supervisor transition.
use super::Cpu;

impl<T: crate::paging::Entry> arch_abi::backend::FrameRefs for Cpu<T> {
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

impl<T: crate::paging::Entry> arch_abi::backend::SupplyMemOps for Cpu<T> {
    fn read_link(&mut self, page: u64) -> u64 {
        crate::live_paging::read_link(self, page)
    }
    fn write_link(&mut self, page: u64, next: u64) {
        crate::live_paging::write_link(self, page, next)
    }
}
