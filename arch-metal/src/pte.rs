//! Formally verified x86 page-table entry primitives, PAE PDPTE hardware
//! sanitization, and recursive page-table layout arithmetic.
//!
//! This file is **shared directly** between:
//! - Bazel `arch-metal` & `arch-vm` (`#![no_std]`, zero Verus dependency, zero runtime overhead)
//! - Verus (`verus --crate-type=lib --triggers-mode silent arch-metal/src/pte.rs`)
//!
//! All `#[cfg(verus_keep_ghost)]` specs and `proof!` blocks are completely erased
//! during normal Rust compilation, guaranteeing zero drift between verified code
//! and the compiled Ring-0 supervisor binary.

#![cfg_attr(verus_keep_ghost, no_std)]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

pub mod flags {
    pub const PRESENT: u64 = 0x1;
    pub const READ_WRITE: u64 = 0x2;
    pub const USER: u64 = 0x4;
    pub const WRITE_THROUGH: u64 = 0x8;
    pub const CACHE_DISABLE: u64 = 0x10;
    #[allow(dead_code)]
    pub const ACCESSED: u64 = 0x20;
    #[allow(dead_code)]
    pub const DIRTY: u64 = 0x40;
    #[allow(dead_code)]
    pub const PAGE_SIZE_BIT: u64 = 0x80;
    /// Leaf-PTE PAT bit (bit 7 in a 4 KB PTE — same bit as PAGE_SIZE_BIT, which
    /// only means "large page" in a PDE/PDPTE). With PWT/PCD clear it selects
    /// PAT entry 4, which `enable_wc_pat` programs to Write-Combining. Set on the
    /// framebuffer so linear blits burst instead of going out as per-pixel UC
    /// transactions. Only valid on a 4 KB leaf entry.
    pub const WRITE_COMBINE: u64 = 0x80;
    /// Software read-only flag - page is semantically read-only.
    /// When set, page can never become writable (e.g., .text, .rodata).
    /// When clear (default), page is semantically writable.
    pub const SOFT_RO: u64 = 0x200;
    /// Nonpresent leaf retaining a physical frame.
    pub const NO_ACCESS: u64 = 0x400;
    /// Software flag: this frame is NOT owned by the address space mapping it —
    /// never free it on unmap/teardown, never copy-on-write it on fork.
    pub const FOREIGN: u64 = 0x800;
    /// NX bit (PAE/long mode only).
    pub const NO_EXECUTE: u64 = 0x8000_0000_0000_0000;
}

pub const ADDR_MASK_32: u64 = 0xFFFF_F000;
pub const ADDR_MASK_64: u64 = 0x000F_FFFF_FFFF_F000;

/// Recursive mapping base page index (`0xC000_0000 / 4096`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PAGE_TABLE_BASE_IDX: usize = 0xC0000;

#[derive(Copy, Clone, Default)]
#[repr(transparent)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Entry32(pub u32);

#[derive(Copy, Clone, Default)]
#[repr(transparent)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Entry64(pub u64);

#[cfg(verus_keep_ghost)]
verus! {

impl Entry32 {
    pub open spec fn page_spec(self) -> u64 { ((self.0 as u64) & 0xFFFF_F000u64) >> 12 }
    pub open spec fn present_spec(self) -> bool { ((self.0 as u64) & 0x1u64) != 0 }
    pub open spec fn hw_writable_spec(self) -> bool { ((self.0 as u64) & 0x2u64) != 0 }
    pub open spec fn user_spec(self) -> bool { ((self.0 as u64) & 0x4u64) != 0 }
    pub open spec fn sw_writable_spec(self) -> bool { ((self.0 as u64) & 0x200u64) == 0 }
    pub open spec fn no_access_spec(self) -> bool { ((self.0 as u64) & 0x400u64) != 0 }
    pub open spec fn foreign_spec(self) -> bool { ((self.0 as u64) & 0x800u64) != 0 }
    pub open spec fn owns_frame_spec(self) -> bool {
        (self.present_spec() || self.no_access_spec()) && !self.foreign_spec()
    }
}

impl Entry64 {
    pub open spec fn page_spec(self) -> u64 { (self.0 & 0x000F_FFFF_FFFF_F000u64) >> 12 }
    pub open spec fn present_spec(self) -> bool { (self.0 & 0x1u64) != 0 }
    pub open spec fn hw_writable_spec(self) -> bool { (self.0 & 0x2u64) != 0 }
    pub open spec fn user_spec(self) -> bool { (self.0 & 0x4u64) != 0 }
    pub open spec fn sw_writable_spec(self) -> bool { (self.0 & 0x200u64) == 0 }
    pub open spec fn no_access_spec(self) -> bool { (self.0 & 0x400u64) != 0 }
    pub open spec fn foreign_spec(self) -> bool { (self.0 & 0x800u64) != 0 }
    pub open spec fn no_execute_spec(self) -> bool { (self.0 & 0x8000_0000_0000_0000u64) != 0 }
    pub open spec fn owns_frame_spec(self) -> bool {
        (self.present_spec() || self.no_access_spec()) && !self.foreign_spec()
    }
}

/// Intel SDM Vol. 3A Table 4-8: reserved bits in a 32-bit PAE PDPTE.
/// Bits [1..2] (R/W, U/S), [5..8], and [52..63] (including NX bit 63) must be 0.
pub open spec fn pae_pdpte_reserved_bits_zero(out: u64) -> bool {
    (out & 0xFFF0_0000_0000_01E6u64) == 0
}

} // verus!

impl Entry32 {
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            !ret.hw_writable_spec(),
            ret.page_spec() == self.page_spec(),
            ret.present_spec() == self.present_spec(),
            ret.user_spec() == self.user_spec(),
            ret.sw_writable_spec() == self.sw_writable_spec(),
            ret.no_access_spec() == self.no_access_spec(),
            ret.foreign_spec() == self.foreign_spec(),
            ret.owns_frame_spec() == self.owns_frame_spec(),
    ))]
    pub fn clear_hw_writable(self) -> Entry32 {
        let r = self.0;
        let out_raw = r & !2u32;
        #[cfg(verus_keep_ghost)]
        proof! {
            assert((((out_raw as u64) & 0x2u64) == 0)
                && (((out_raw as u64) & 0xFFFF_F000u64) >> 12) == (((r as u64) & 0xFFFF_F000u64) >> 12)
                && (((out_raw as u64) & 0x1u64) != 0) == (((r as u64) & 0x1u64) != 0)
                && (((out_raw as u64) & 0x4u64) != 0) == (((r as u64) & 0x4u64) != 0)
                && (((out_raw as u64) & 0x200u64) == 0) == (((r as u64) & 0x200u64) == 0)
                && (((out_raw as u64) & 0x400u64) != 0) == (((r as u64) & 0x400u64) != 0)
                && (((out_raw as u64) & 0x800u64) != 0) == (((r as u64) & 0x800u64) != 0)) by(bit_vector)
                requires out_raw == (r & !2u32);
        }
        Entry32(out_raw)
    }

    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret == self.owns_frame_spec(),
    ))]
    pub fn owns_frame(self) -> bool {
        let raw = self.0 as u64;
        ((raw & 0x1u64) != 0 || (raw & 0x400u64) != 0) && (raw & 0x800u64) == 0
    }
}

impl Entry64 {
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            !ret.hw_writable_spec(),
            ret.page_spec() == self.page_spec(),
            ret.present_spec() == self.present_spec(),
            ret.user_spec() == self.user_spec(),
            ret.sw_writable_spec() == self.sw_writable_spec(),
            ret.no_access_spec() == self.no_access_spec(),
            ret.foreign_spec() == self.foreign_spec(),
            ret.no_execute_spec() == self.no_execute_spec(),
            ret.owns_frame_spec() == self.owns_frame_spec(),
    ))]
    pub fn clear_hw_writable(self) -> Entry64 {
        let r = self.0;
        let out_raw = r & !2u64;
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(((out_raw & 0x2u64) == 0)
                && ((out_raw & 0x000F_FFFF_FFFF_F000u64) >> 12) == ((r & 0x000F_FFFF_FFFF_F000u64) >> 12)
                && ((out_raw & 0x1u64) != 0) == ((r & 0x1u64) != 0)
                && ((out_raw & 0x4u64) != 0) == ((r & 0x4u64) != 0)
                && ((out_raw & 0x200u64) == 0) == ((r & 0x200u64) == 0)
                && ((out_raw & 0x400u64) != 0) == ((r & 0x400u64) != 0)
                && ((out_raw & 0x800u64) != 0) == ((r & 0x800u64) != 0)
                && ((out_raw & 0x8000_0000_0000_0000u64) != 0) == ((r & 0x8000_0000_0000_0000u64) != 0))
                by(bit_vector)
                requires out_raw == (r & !2u64);
        }
        Entry64(out_raw)
    }

    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret == self.owns_frame_spec(),
    ))]
    pub fn owns_frame(self) -> bool {
        let raw = self.0;
        ((raw & 0x1u64) != 0 || (raw & 0x400u64) != 0) && (raw & 0x800u64) == 0
    }
}

/// Legacy PAE reserves bit 63 even with NXE enabled. A present entry's full
/// directory address must fit MAXPHYADDR. An absent entry becomes zero.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        (physical_bits < 32 || physical_bits > 52) ==> ret is None,
        (32 <= physical_bits && physical_bits <= 52 && (raw & 0x1u64) == 0)
            ==> ret == Some(0u64),
        ret is Some ==> {
            let out = ret.unwrap();
            pae_pdpte_reserved_bits_zero(out)
            && ((out & 0x1u64) != 0) == ((raw & 0x1u64) != 0)
            && (((raw & 0x1u64) != 0) ==> {
                ((out & 0x000F_FFFF_FFFF_F000u64) == (raw & 0x000F_FFFF_FFFF_F000u64))
                && ((out & 0x18u64) == (raw & 0x18u64))
                && ((out & 0x000F_FFFF_FFFF_F000u64) < (1u64 << physical_bits))
            })
        },
))]
pub fn encode_pae_pdpte(raw: u64, physical_bits: u32) -> Option<u64> {
    if physical_bits < 32 || physical_bits > 52 {
        return None;
    }
    if (raw & 0x1u64) == 0 {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert((0u64 & 0xFFF0_0000_0000_01E6u64) == 0
                && (0u64 & 0x1u64) == 0) by(bit_vector);
        }
        return Some(0);
    }
    let directory = raw & 0x000F_FFFF_FFFF_F000u64;
    if directory >= (1u64 << physical_bits) {
        return None;
    }
    let out = directory | (raw & 0x19u64);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((out & 0xFFF0_0000_0000_01E6u64) == 0
            && ((out & 0x1u64) != 0)
            && ((out & 0x000F_FFFF_FFFF_F000u64) == directory)
            && ((out & 0x18u64) == (raw & 0x18u64))) by(bit_vector)
            requires
                (raw & 0x1u64) != 0,
                directory == (raw & 0x000F_FFFF_FFFF_F000u64),
                out == (directory | (raw & 0x19u64));
    }
    Some(out)
}

/// Parent index in `entries[]` for a given entry index in recursive paging:
/// `parent(idx) = PAGE_TABLE_BASE_IDX + idx / epp`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    requires
        epp == 512 || epp == 1024,
        idx < 0x10_0000usize,
    ensures
        ret == PAGE_TABLE_BASE_IDX + idx / epp,
        ret < 0x10_0000usize,
))]
pub fn parent_index_for_epp(idx: usize, epp: usize) -> usize {
    PAGE_TABLE_BASE_IDX + idx / epp
}

/// Index of the recursive entry — the unique fixed point of `parent_index`
/// dividing `entries[]` into user (below) and kernel (at/above).
///
/// Proves exact fixed-point values for all three x86 paging modes:
/// - Legacy 2-level (`levels = 2, epp = 1024`): `0xC0300` (`root_base = 0xC0000`, `768` user PDEs)
/// - PAE 3-level (`levels = 3, epp = 512`):     `0xC0603` (`root_base = 0xC0600`, `3` user PDPTEs)
/// - Compat 4-level (`levels = 4, epp = 512`):  `0xC0603` (`root_base = 0xC0600`, `3` user PDPTEs)
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    requires
        (levels == 2 && epp == 1024)
        || (levels == 3 && epp == 512)
        || (levels == 4 && epp == 512),
    ensures
        ret == PAGE_TABLE_BASE_IDX + ret / epp, // Fixed point of parent_index!
        (levels == 2 && epp == 1024) ==> ret == 0xC0300usize,
        ((levels == 3 || levels == 4) && epp == 512) ==> ret == 0xC0603usize,
))]
pub fn recursive_idx_for_mode(levels: usize, epp: usize) -> usize {
    let mut idx: usize = PAGE_TABLE_BASE_IDX;
    if levels >= 2 {
        idx = PAGE_TABLE_BASE_IDX + idx / epp;
    }
    if levels >= 3 {
        idx = PAGE_TABLE_BASE_IDX + idx / epp;
    }
    if levels >= 4 {
        idx = PAGE_TABLE_BASE_IDX + idx / epp;
    }
    idx
}

/// First child of the recursive entry — start of the root page table entries.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    requires
        (levels == 2 && epp == 1024)
        || (levels == 3 && epp == 512)
        || (levels == 4 && epp == 512),
    ensures
        (levels == 2 && epp == 1024) ==> ret == 0xC0000usize,
        ((levels == 3 || levels == 4) && epp == 512) ==> ret == 0xC0600usize,
))]
pub fn root_base_for_mode(levels: usize, epp: usize) -> usize {
    (recursive_idx_for_mode(levels, epp) - PAGE_TABLE_BASE_IDX) * epp
}
