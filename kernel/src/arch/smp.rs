//! Ring-1 secondary CPU worker policy.
//!
//! Core 1 runs the resident-buffer media worker; remaining APs execute pinned
//! parallel Linux processes. All Ring-0 AP bring-up (trampoline, INIT/SIPI,
//! guarded stacks, worker timer init, `enter_ring1()`) already completed in
//! `arch::boot` before `ap_entry` is called.

use core::sync::atomic::{AtomicBool, Ordering};

const MAX_CPUS: usize = arch::smp::MAX_CORES;
static MEDIA_START: AtomicBool = AtomicBool::new(false);
static HAS_WORKER_TIMER: AtomicBool = AtomicBool::new(false);

/// Ring-1 entry point for every AP (called by `arch_metal::boot` after `enter_ring1()`).
#[unsafe(export_name = "retroos_ring1_ap_entry")]
pub(super) fn ap_entry(id: u32) -> ! {
    if id != 1 {
        while !crate::kernel::parallel::started() {
            core::hint::spin_loop();
        }
        let slot = crate::kernel::parallel::slot_for_core::<arch::Metal>(id as usize);
        if !HAS_WORKER_TIMER.load(Ordering::Acquire) {
            crate::kernel::parallel::disable(slot);
            arch::halt_forever();
        }
        crate::kernel::parallel::worker(unsafe { arch::Metal::bind_current() }, slot)
    }
    while !MEDIA_START.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    arch::arch_refresh_kernel_mappings();
    lib::compact_println!("Media worker: audio and graphics ready");
    crate::kernel::media::worker(arch::arch_refresh_kernel_mappings)
}

pub(super) fn enable_media(has_media_core: bool) {
    if !has_media_core {
        return;
    }
    MEDIA_START.store(true, Ordering::Release);
    while !crate::kernel::media::enabled() {
        core::hint::spin_loop();
    }
}

pub(super) fn enable_parallel(apic_ids: &[u32; MAX_CPUS], has_worker_timer: bool) {
    HAS_WORKER_TIMER.store(has_worker_timer, Ordering::Release);
    let slots = crate::kernel::parallel::provision::<arch::Metal>(MAX_CPUS);
    for (slot, &id) in slots.iter().zip(apic_ids.iter()).skip(1) {
        slot.processor.store(id, Ordering::Relaxed);
    }
    crate::kernel::parallel::enable();
}
