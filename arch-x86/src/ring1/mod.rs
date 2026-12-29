//! Ring-1 client side of `arch-x86` (`int3` call stubs and direct Ring-1 helpers
//! over shared per-core TLS / alias windows).

#[allow(unsafe_code)]
pub mod calls;

use crate::glue::traps::{IRQ_CONTROLLER, PENDING_IRQS};
use crate::trap::IrqController;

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
