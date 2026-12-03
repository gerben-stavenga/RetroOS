//! Standalone Ring-1 client boundary (`int 0x80` stubs + `arch_abi::Core` impl).
//!
//! Everything in this module runs in **Ring 1** (the untrusted kernel side) and
//! traps into the Ring-0 supervisor (`crate::traps::arch_dispatch`) via `int 0x80`.
//! On KVM/hosted builds, this layer is replaced by `arch-interp` / `vm.rs`.
//!
//! Because Ring 0 must validate any arbitrary `KernelCall` registers regardless
//! of how Ring 1 marshals them, this module is **outside the Ring-0 TCB** and
//! does not need to be part of formal verification of the Ring-0 supervisor.

pub mod backend;
pub mod calls;
