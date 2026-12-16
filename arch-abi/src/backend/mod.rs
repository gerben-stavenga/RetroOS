//! Shared verified helpers for `arch-abi` backends (`arch-metal`, `arch-interp`).
//! Consumers (`kernel`, `lib`) should not use this module.

pub mod mapping;
pub mod page_supply;
pub mod page_supply_core;

pub use mapping::{EditMappings, Rearrange, edit_range, rearrange};
pub use page_supply::{
    AtomicRefCount, BatchCore, FrameRefs, FrameRegion, PERMANENT_SHARED, PageBootstrap, PageReserve,
    PageSupply, PageSupplyOps, RefCount, ReserveCore, SupplyCore, SupplyMemOps,
};
