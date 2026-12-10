//! Unified policy for kernel↔user shared-memory channels (`SharedPages`).
//!
//! Every shared mapping between Ring 1 and Ring 3 is classified by its
//! [`Direction`], which uniquely determines both its user-space permissions and
//! its `fork` semantics:
//!
//! - [`Direction::KernelToUser`]: user read-only (e.g. calibrated clock page,
//!   boot GM MIDI ROM). Shared as-is across `fork` with zero copy.
//! - [`Direction::UserToKernel`]: user writes, kernel consumes (e.g. PCM audio
//!   SPSC ring, VGA registers+VRAM). On `fork`, the kernel allocates a fresh
//!   `SharedPages` mapped at the same `user_va` for the child's own endpoint.
//! - [`Direction::Bidirectional`]: both sides read and write (e.g. `DosDllData`,
//!   bidirectional event/async rings). On `fork`, the kernel allocates a fresh
//!   `SharedPages`, copies the current state, and maps it at the same `user_va`
//!   in the child.

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use super::memory::{self, SharedPages};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Direction {
    /// Kernel → User (user RO). Inherited shared across `fork`.
    KernelToUser,
    /// User → Kernel (user RW, kernel reads). Duplicated into fresh pages on `fork`.
    UserToKernel,
    /// Kernel ↔ User (user RW, kernel RW). Duplicated + copied on `fork`.
    Bidirectional,
}

pub struct SharedChannel {
    pages: SharedPages,
    user_va: u32,
    page_count: usize,
    direction: Direction,
}

impl SharedChannel {
    /// Validate `user_va` and map an existing `SharedPages` according to `direction`.
    pub fn map_existing<A: crate::Core>(
        machine: &mut A,
        pages: SharedPages,
        user_va: u32,
        page_count: usize,
        direction: Direction,
    ) -> Option<Self> {
        if page_count == 0 || user_va == 0 || (user_va & 0xFFF) != 0 {
            return None;
        }
        let vpage = (user_va as usize) >> 12;
        if !memory::user_pages(vpage, page_count) {
            return None;
        }
        match direction {
            Direction::KernelToUser => pages.map_ro(machine, vpage, page_count),
            Direction::UserToKernel | Direction::Bidirectional => {
                pages.map(machine, vpage, page_count, true);
            }
        }
        Some(Self { pages, user_va, page_count, direction })
    }

    /// Allocate a fresh `SharedPages` of `page_count` pages and map it at `user_va`.
    pub fn allocate<A: crate::Core>(
        machine: &mut A,
        user_va: u32,
        page_count: usize,
        direction: Direction,
    ) -> Option<Self> {
        if page_count == 0 || user_va == 0 || (user_va & 0xFFF) != 0 {
            return None;
        }
        let vpage = (user_va as usize) >> 12;
        if !memory::user_pages(vpage, page_count) {
            return None;
        }
        let pages = SharedPages::allocate(page_count);
        Self::map_existing(machine, pages, user_va, page_count, direction)
    }

    #[inline]
    pub fn pages(&self) -> &SharedPages {
        &self.pages
    }

    #[inline]
    pub fn bytes(&self) -> &[AtomicU8] {
        self.pages.bytes()
    }

    #[inline]
    pub fn words(&self) -> &[AtomicU32] {
        self.pages.words()
    }

    #[inline]
    pub fn user_va(&self) -> u32 {
        self.user_va
    }

    #[inline]
    pub fn direction(&self) -> Direction {
        self.direction
    }

    /// Unmap this channel from the currently active address space.
    pub fn unmap<A: crate::Core>(&self, machine: &mut A) {
        if let Ok(start) = arch_abi::UserPage::new(u64::from(self.user_va)) {
            let _ = memory::unmap(machine, start, self.page_count);
        }
    }

    /// Fork this channel into the currently active **child** address space
    /// according to its [`Direction`] policy:
    /// - `KernelToUser`: keep the inherited RO mapping (share `SharedPages`).
    /// - `UserToKernel`: allocate fresh `SharedPages` (optionally copying
    ///   contents when `copy_user_to_kernel` is true, e.g. VGA snapshot; false
    ///   for ring buffers that start empty) and map RW at `user_va`.
    /// - `Bidirectional`: allocate fresh `SharedPages`, copy current contents,
    ///   and map RW at `user_va`.
    pub fn fork_into_active_child<A: crate::Core>(
        &self,
        machine: &mut A,
        copy_user_to_kernel: bool,
    ) -> Self {
        match self.direction {
            Direction::KernelToUser => Self {
                pages: self.pages.clone(),
                user_va: self.user_va,
                page_count: self.page_count,
                direction: self.direction,
            },
            Direction::UserToKernel | Direction::Bidirectional => {
                let fresh = SharedPages::allocate(self.page_count);
                let copy = self.direction == Direction::Bidirectional || copy_user_to_kernel;
                if copy {
                    let src = self.pages.words();
                    let dst = fresh.words();
                    for (d, s) in dst.iter().zip(src.iter()) {
                        d.store(s.load(Ordering::Relaxed), Ordering::Relaxed);
                    }
                }
                fresh.map(machine, (self.user_va as usize) >> 12, self.page_count, true);
                Self {
                    pages: fresh,
                    user_va: self.user_va,
                    page_count: self.page_count,
                    direction: self.direction,
                }
            }
        }
    }
}
