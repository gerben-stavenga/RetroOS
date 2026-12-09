//! Unsafe Ring-0 hardware, assembly, MMIO, and pointer glue.
//!
//! Everything in this directory is the thin imperative shell around the pure,
//! Lean-verified `*_core` modules at the crate root (`descriptors`,
//! `paging`, `pf`, `trap`).

pub mod aperture;
pub mod calls;
pub mod descriptors;
pub(crate) mod entry;
pub(crate) mod entry_frame;
pub mod exec_profile;
pub mod fixed_pages;
pub mod frames;
pub mod high_paging;
pub mod mapping;
pub(crate) mod mem;
pub mod memory;
pub mod paging;
pub mod traps;
pub mod x86;
