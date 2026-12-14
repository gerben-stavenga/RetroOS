//! Native Ring-0 boundary for the shared `arch_x86_core` supervisor.
//! The assembly boundary supplies a canonical register frame, CoreState and
//! the active tables to dispatch. The same Rust code runs on metal and KVM.

#![no_std]
#![deny(unsafe_code)]
#![feature(sync_unsafe_cell)]
#![feature(thread_local)]

mod boot;
pub mod exec_profile;
#[allow(unsafe_code)]
mod glue;
pub mod memory;
pub mod ring1;
pub use arch_x86_core::mapping;
use arch_x86_core::{
    call, core_state, cpu, descriptors, dispatch, frames, hardware, high_paging, live_paging, native_frame, paging,
    segments, trap, x86_defs,
};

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
