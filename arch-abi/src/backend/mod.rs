//! Shared verified helpers for `arch-abi` backends (`arch-metal`, `arch-interp`).
//! Consumers (`kernel`, `lib`) should not use this module.

pub mod mapping;
pub use page_supply::{install, owned_frame, owned_page, page_input, page_number, page_numbers};
pub mod page_supply;
pub mod page_supply_core;

pub use mapping::{EditMappings, Rearrange, assert_user_range, edit_range, rearrange};
pub use page_supply::{
    AtomicRefCount, BatchCore, FrameRefs, FrameRegion, PERMANENT_SHARED, PageBootstrap, PageReserve,
    PageSupply, RefCount, ReserveCore, SupplyCore, SupplyMemOps,
};

/// Size of an I/O policy's port bitmap.
pub const IO_POLICY_BYTES: usize = crate::IO_POLICY_BYTES;

/// The policy as an x86 I/O permission bitmap: a set bit denies the port.
pub fn io_policy_bitmap(policy: &crate::IoPolicy) -> &[u8; IO_POLICY_BYTES] {
    policy.denied_bytes()
}
