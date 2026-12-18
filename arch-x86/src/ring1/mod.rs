//! Ring-1 client side of `arch-x86` (`int3` call stubs and direct Ring-1 helpers
//! over shared per-core TLS / alias windows).

#[allow(unsafe_code)]
pub mod calls;
pub mod memory;

use crate::glue::paging::PAGE_SIZE;
use crate::glue::traps::{IRQ_CONTROLLER, PENDING_IRQS};
use crate::trap::IrqController;

/// Ring-0-only per-core alias window (4 pages per core × 64 cores = 1 MiB),
/// below the LAPIC/HPET/IOAPIC pages at `0xFFF0_0000`. Outside `ring1_window`,
/// so Ring 1 can never remap it.
const PER_CORE_ALIAS_BASE: usize = arch_abi::FB_WINDOW_END;
const PER_CORE_ALIAS_PAGES_PER_CORE: usize = 4;

/// Kernel virtual address of this core's 4 KiB Ring-0/Ring-1 scratch alias page.
#[inline]
pub fn scratch_alias_va() -> usize {
    PER_CORE_ALIAS_BASE + (crate::current_core_id() as usize) * PER_CORE_ALIAS_PAGES_PER_CORE * PAGE_SIZE
}

/// Kernel virtual address of this core's 4 KiB IPC page alias (slot 2 of
/// `PER_CORE_ALIAS_BASE`). Readable and writable by Ring 1 as ordinary kernel
/// memory; Ring 0 maintains its PTE via `ensure_ipc` / `ensure`.
#[inline]
pub fn ipc_alias_va() -> usize {
    scratch_alias_va() + 2 * PAGE_SIZE
}

pub fn irq_controller() -> IrqController {
    match IRQ_CONTROLLER.load(core::sync::atomic::Ordering::Relaxed) {
        1 => IrqController::Pic,
        2 => IrqController::Apic,
        3 => IrqController::ApicX2,
        _ => IrqController::None,
    }
}

#[inline]
pub fn has_pending_irqs() -> bool {
    PENDING_IRQS.load(core::sync::atomic::Ordering::Acquire) != 0
}

/// Atomically take and clear all pending hardware IRQ bits for this core.
#[inline]
pub fn take_pending_irqs() -> u32 {
    PENDING_IRQS.swap(0, core::sync::atomic::Ordering::AcqRel)
}

/// Atomically take and clear only bit 0 (timer IRQ 0) without disturbing
/// pending device IRQs.
#[inline]
pub fn take_pending_timer_irq() -> bool {
    PENDING_IRQS.fetch_and(!1u32, core::sync::atomic::Ordering::AcqRel) & 1 != 0
}
