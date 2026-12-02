//! VGA memory with owning-model operations.
#![forbid(unsafe_code)]

use alloc::sync::Arc;
use core::sync::atomic::AtomicU8;

#[derive(Clone)]
enum SharedBacking {
    Owned(Arc<dyn AsRef<[AtomicU8]> + Send + Sync>),
    Static(&'static [AtomicU8]),
}

/// Reference-counted shared VGA backing memory owned by a process and borrowed
/// by the scanout service while foreground.
#[derive(Clone)]
pub struct SharedMemory(SharedBacking);

impl SharedMemory {
    pub fn new(backing: Arc<dyn AsRef<[AtomicU8]> + Send + Sync>) -> Self {
        Self(SharedBacking::Owned(backing))
    }

    pub fn as_memory(&self) -> Memory<'_> {
        match &self.0 {
            SharedBacking::Owned(arc) => Memory::from_bytes(arc.as_ref().as_ref()),
            SharedBacking::Static(slice) => Memory::from_bytes(slice),
        }
    }

    pub fn len(&self) -> usize {
        self.as_memory().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn same_backing(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (SharedBacking::Owned(a), SharedBacking::Owned(b)) => Arc::ptr_eq(a, b),
            (SharedBacking::Static(a), SharedBacking::Static(b)) => core::ptr::eq(*a, *b),
            _ => false,
        }
    }
}

impl From<Memory<'static>> for SharedMemory {
    fn from(mem: Memory<'static>) -> Self {
        Self(SharedBacking::Static(mem.bytes()))
    }
}

#[derive(Clone, Copy)]
pub struct Memory<'a>(planar::Memory<'a>);
impl<'a> Memory<'a> {
    pub fn from_bytes(b: &'a [AtomicU8]) -> Self { Self(planar::Memory::from_bytes(b)) }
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
