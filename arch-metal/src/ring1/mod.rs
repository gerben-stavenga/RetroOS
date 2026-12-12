//! Standalone Ring-1 client boundary (`arch_abi::Core` impl).
//!
//! Everything in this module runs in **Ring 1** (the untrusted kernel side) and
//! traps into the Ring-0 supervisor (`arch_x86::traps`) via `int3`.

pub mod alloc;
pub mod backend;
pub(crate) mod clock;
pub mod phys_mm;
