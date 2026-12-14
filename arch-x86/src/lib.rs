//! Shared Ring-0 x86 supervisor core (paging, traps, descriptors, CPU primitives).
//! The assembly boundary supplies a canonical register frame, CoreState and
//! the active tables to dispatch. The same Rust code runs on metal and KVM.

#![no_std]
#![deny(unsafe_code)]
#![feature(sync_unsafe_cell)]
#![feature(thread_local)]

// Only the hardware boundary, boot allocator and Ring-1 trap stubs
// opt into unsafe code. Boot paging also forbids it explicitly.
mod boot;
mod call;
mod core_state;
mod cpu;
mod descriptors;
mod dispatch;
pub mod exec_profile;
mod frames;
#[allow(unsafe_code)]
mod glue;
mod hardware;
mod high_paging;
mod kernel_call;
mod live_paging;
pub mod mapping;
mod mapping_core;
pub mod memory;
mod native_frame;
mod paging;
mod pf;
pub mod ring1;
mod segments;
mod trap;
mod x86_defs;

pub use boot::{boot_mem, init_bsp};
pub(crate) use glue::entry;
pub use glue::{descriptors as glue_descriptors, paging as glue_paging, traps, x86};
pub use high_paging::Request as HighPagingRequest;
pub use ring1::calls;
pub use traps::arch_call;

/// Capacity of the fixed per-core arch storage.
pub const MAX_CORES: usize = 64;

pub(crate) use glue::SCRATCH;
pub use glue::{current_core_id, set_core_id};

/// Zero page frame the paging bring-up uses.
pub static ZERO_PAGE: glue::paging::RawPage = glue::paging::RawPage([0; glue::paging::PAGE_SIZE]);
