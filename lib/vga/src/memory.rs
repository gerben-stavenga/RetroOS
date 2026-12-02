//! VGA memory with owning-model operations.
#![forbid(unsafe_code)]

#[derive(Clone, Copy)]
pub struct Memory<'a>(planar::Memory<'a>);
impl<'a> Memory<'a> {
    pub fn from_bytes(b: &'a [core::sync::atomic::AtomicU8]) -> Self { Self(planar::Memory::from_bytes(b)) }
    pub fn planar(self) -> planar::Memory<'a> { self.0 }
    pub fn range(self, start: usize, len: usize) -> Self { Self(self.0.range(start, len)) }
}
impl<'a> core::ops::Deref for Memory<'a> {
    type Target = planar::Memory<'a>;
    fn deref(&self) -> &Self::Target { &self.0 }
}
impl Memory<'_> {
    pub fn append_to(self, image: &mut alloc::vec::Vec<u8>) {
        use core::sync::atomic::Ordering;
        image.extend(self.bytes().iter().map(|byte| byte.load(Ordering::Relaxed)));
    }

    pub fn transition(self, transition: crate::VramTransition) {
        transition.apply_memory(self.0);
    }
    pub fn load_font(self, layout: crate::VramLayout, map: usize,
        first: usize, font: &[u8], glyph_h: usize) {
        self.0.load_font(layout, map, first, font, glyph_h);
    }
}
