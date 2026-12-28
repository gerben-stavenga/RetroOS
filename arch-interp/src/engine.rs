//! The engine seam — the one module that knows which execution engine this
//! crate was compiled with.
//!
//! `arch-interp` is the *hosted* backend; the CPU under the guest is a
//! compile-time choice between two engines (mutually exclusive crate features,
//! enforced by the `compile_error!` guards in lib.rs):
//!  * `tcg` (default): the Unicorn / QEMU-TCG software core in `cpu.rs`.
//!  * `kvm`: real hardware execution via `/dev/kvm` in `kvm/`.
//!
//! Everything above this seam (paging, phys frames, devices, front-ends) is
//! engine-agnostic; everything below it may be
//! engine-specific. In-crate call sites route through these functions, never
//! through `cpu::` / `kvm::` directly.

#[cfg(feature = "tcg")]
mod imp {
    pub use crate::cpu::invalidate_code_range;
    pub fn execute(fx: &mut crate::machine::FxState, trap_regs: Option<&mut arch_abi::Regs>, max_time: core::time::Duration) -> arch_abi::KernelEvent {
        crate::cpu::fx_switch(fx);
        let ev = crate::cpu::execute(trap_regs, max_time);
        crate::cpu::fx_switch(fx);
        ev
    }
    /// Flush all cached translations (context switch / space teardown).
    pub fn flush() {
        crate::cpu::flush_uc()
    }
    /// Drop cached translations for a page range after a page-table edit.
    pub fn invalidate_pages(vpage: usize, count: usize) {
        crate::cpu::invalidate_uc(vpage, count)
    }

}

#[cfg(feature = "kvm")]
mod imp {
    pub fn execute(fx: &mut crate::machine::FxState, trap_regs: Option<&mut arch_abi::Regs>, max_time: core::time::Duration) -> arch_abi::KernelEvent {
        crate::kvm::execute(fx, trap_regs, max_time)
    }
}

pub(crate) use imp::*;
