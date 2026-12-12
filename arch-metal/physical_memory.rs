//! Standalone hosted/test crate wrapper for `arch-metal`'s Ring-1 `phys_mm`.
#![no_std]
extern crate alloc;
#[path = "src/ring1/phys_mm.rs"]
mod phys_mm;
pub use phys_mm::*;
