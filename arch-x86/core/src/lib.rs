//! Shared x86 supervisor. All access to live hardware is supplied by the embedding crate.
#![no_std]
#![forbid(unsafe_code)]

pub mod boot_paging;
pub mod call;
pub mod core_state;
pub mod cpu;
pub mod descriptors;
pub mod dispatch;
pub mod exec_profile;
pub mod frames;
pub mod hardware;
pub mod high_paging;
mod kernel_call;
pub mod live_paging;
pub mod mapping;
mod mapping_core;
pub mod memory;
pub mod native_frame;
pub mod paging;
mod pf;
pub mod segments;
pub mod trap;
pub mod x86_defs;

#[cfg(test)]
mod tests;
