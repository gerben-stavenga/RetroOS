//! Monotonic clock (TSC / HPET / PIT2) and per-core execution alarm timers
//! (LAPIC TSC-deadline / LAPIC one-shot / PIT0).

use crate::x86::X86 as _;
use core::sync::atomic::Ordering;
use crate::irq::{
    LAPIC_INIT_COUNT, MASTER_DATA, lapic_timer_active, lapic_write, msr_write,
    unmask_irq,
};
use super::platform::{raw_inb as inb, raw_outb as outb};

pub(crate) const PIT_INPUT_HZ: u64 = 1_193_182;
pub(crate) const PIT_CHANNEL2: u16 = 0x42;
pub(crate) const PIT_COMMAND: u16 = 0x43;
pub(crate) const NS_SHIFT: u32 = 32;

pub(crate) const HPET_MMIO_VA: usize = 0xFFF0_1000;
static HPET_REGISTER_OFFSET: core::cell::SyncUnsafeCell<usize> = core::cell::SyncUnsafeCell::new(0);

pub(crate) fn set_hpet_register_offset(offset: usize) {
    unsafe { core::ptr::write_volatile(HPET_REGISTER_OFFSET.get(), offset); }
}

/// Program PIT channel 0 as a one-shot interrupt source.
pub(crate) fn pit_alarm_count(count: u16) {
    outb(PIT_COMMAND, 0x30);
    outb(0x40, count as u8);
    outb(0x40, (count >> 8) as u8);
}

/// Atomically latch PIT channel 2, then read its low/high count bytes.
pub(crate) fn pit2_count() -> u16 {
    outb(PIT_COMMAND, 0x80); // latch channel 2
    let lo = inb(PIT_CHANNEL2) as u16;
    lo | ((inb(PIT_CHANNEL2) as u16) << 8)
}

/// Read the HPET main counter without tearing on this 32-bit kernel.
pub(crate) fn hpet_counter(mask: u64) -> u64 {
    let offset = unsafe { core::ptr::read_volatile(HPET_REGISTER_OFFSET.get()) };
    let lo = (HPET_MMIO_VA + offset + 0xF0) as *const u32;
    if mask == u64::from(u32::MAX) {
        return u64::from(unsafe { core::ptr::read_volatile(lo) });
    }
    let hi = (HPET_MMIO_VA + offset + 0xF4) as *const u32;
    loop {
        let hi0 = unsafe { core::ptr::read_volatile(hi) };
        let low = unsafe { core::ptr::read_volatile(lo) };
        let hi1 = unsafe { core::ptr::read_volatile(hi) };
        if hi0 == hi1 {
            return (u64::from(hi0) << 32) | u64::from(low);
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ClockSource {
    Uninitialized,
    Tsc,
    Hpet,
    Pit2,
}

/// Frozen clocksource selection and conversion facts. Initialized once during
/// boot before interrupts are enabled, then read normally.
#[derive(Clone, Copy)]
pub(crate) struct Clock {
    pub(crate) source: ClockSource,
    /// 32.32 fixed-point nanoseconds per source cycle.
    pub(crate) ns_mult: u64,
    pub(crate) epoch: u64,
    /// HPET remains the LAPIC calibration reference even when TSC is selected.
    pub(crate) hpet_hz: u64,
    pub(crate) hpet_mask: u64,
}

static CLOCK: core::cell::SyncUnsafeCell<Clock> = core::cell::SyncUnsafeCell::new(Clock {
    source: ClockSource::Uninitialized,
    ns_mult: 0,
    epoch: 0,
    hpet_hz: 0,
    hpet_mask: 0,
});

pub(crate) fn clock() -> Clock { unsafe { *CLOCK.get() } }
pub(crate) fn set_clock(clock: Clock) { unsafe { *CLOCK.get() = clock; } }

/// Frozen calibration for a user-space clock reader.
pub fn user_tsc_clock() -> Option<(u64, u64)> {
    let clock = clock();
    matches!(clock.source, ClockSource::Tsc).then_some((clock.epoch, clock.ns_mult))
}

/// High-resolution monotonic time in nanoseconds.
pub fn now(init: bool) -> u64 {
    static CLOCK_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    static PIT2_LAST_COUNT: core::cell::SyncUnsafeCell<u16> = core::cell::SyncUnsafeCell::new(0);
    static PIT2_CYCLES: core::cell::SyncUnsafeCell<u64> = core::cell::SyncUnsafeCell::new(0);
    static HPET_LAST_COUNTER: core::cell::SyncUnsafeCell<u64> = core::cell::SyncUnsafeCell::new(0);
    static HPET_CYCLES: core::cell::SyncUnsafeCell<u64> = core::cell::SyncUnsafeCell::new(0);

    let clock = clock();
    if init {
        unsafe {
            match clock.source {
                ClockSource::Tsc => (*CLOCK.get()).epoch = crate::x86::cpu().rdtsc(),
                ClockSource::Hpet if clock.hpet_mask == u64::MAX =>
                    (*CLOCK.get()).epoch = hpet_counter(clock.hpet_mask),
                ClockSource::Hpet => {
                    *HPET_LAST_COUNTER.get() = hpet_counter(clock.hpet_mask);
                    *HPET_CYCLES.get() = 0;
                }
                ClockSource::Pit2 => {
                    *PIT2_LAST_COUNT.get() = pit2_count();
                    *PIT2_CYCLES.get() = 0;
                }
                ClockSource::Uninitialized => {}
            }
        }
        return 0;
    }

    let ticks = match clock.source {
        ClockSource::Tsc => crate::x86::cpu().rdtsc().wrapping_sub(clock.epoch),
        ClockSource::Hpet if clock.hpet_mask == u64::MAX =>
            hpet_counter(clock.hpet_mask).wrapping_sub(clock.epoch),
        ClockSource::Hpet => {
            let restore_if = crate::x86::cpu().interrupts_enabled();
            crate::x86::cpu().cli();
            while CLOCK_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
                core::hint::spin_loop();
            }
            let total = unsafe {
                let count = hpet_counter(clock.hpet_mask);
                let elapsed = count.wrapping_sub(*HPET_LAST_COUNTER.get()) & clock.hpet_mask;
                *HPET_LAST_COUNTER.get() = count;
                *HPET_CYCLES.get() = (*HPET_CYCLES.get()).wrapping_add(elapsed);
                *HPET_CYCLES.get()
            };
            CLOCK_LOCK.store(false, Ordering::Release);
            if restore_if { crate::x86::cpu().sti(); }
            total
        },
        ClockSource::Pit2 => {
            let restore_if = crate::x86::cpu().interrupts_enabled();
            crate::x86::cpu().cli();
            while CLOCK_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
                core::hint::spin_loop();
            }
            let count = pit2_count();
            let total = unsafe {
                let elapsed = (*PIT2_LAST_COUNT.get()).wrapping_sub(count) as u64;
                *PIT2_LAST_COUNT.get() = count;
                *PIT2_CYCLES.get() = (*PIT2_CYCLES.get()).wrapping_add(elapsed);
                *PIT2_CYCLES.get()
            };
            CLOCK_LOCK.store(false, Ordering::Release);
            if restore_if { crate::x86::cpu().sti(); }
            total
        }
        ClockSource::Uninitialized => 0,
    };
    mul_u64_u64_shr32(ticks, clock.ns_mult)
}

#[inline]
fn mul_u64_u64_shr32(a: u64, b: u64) -> u64 {
    let a0 = u64::from(a as u32);
    let a1 = a >> 32;
    let b0 = u64::from(b as u32);
    let b1 = b >> 32;
    ((a0 * b0) >> 32)
        .wrapping_add(a0 * b1)
        .wrapping_add(a1 * b0)
        .wrapping_add((a1 * b1) << 32)
}

// ============================================================================
// Per-core alarm & idle
// ============================================================================

#[thread_local]
static LAPIC_HZ: core::cell::UnsafeCell<u64> = core::cell::UnsafeCell::new(0);
#[thread_local]
static TSC_DEADLINE: core::cell::UnsafeCell<bool> = core::cell::UnsafeCell::new(false);
#[thread_local]
static ARMED_DEADLINE: core::cell::UnsafeCell<Option<u64>> = core::cell::UnsafeCell::new(None);
pub(crate) const IA32_TSC_DEADLINE: u32 = 0x6e0;

pub(crate) fn lapic_timer_config() -> (u64, bool) { unsafe { (*LAPIC_HZ.get(), *TSC_DEADLINE.get()) } }
pub(crate) fn set_lapic_timer_config(hz: u64, deadline: bool) {
    unsafe { *LAPIC_HZ.get() = hz; *TSC_DEADLINE.get() = deadline; }
}

pub(crate) fn alarm_deadline() -> Option<u64> { unsafe { *ARMED_DEADLINE.get() } }

pub(crate) fn on_timer_irq(timestamp_ns: u64) {
    unsafe { *ARMED_DEADLINE.get() = None; }
    if let Some(interval) = clock_maintenance_interval() {
        arm_alarm(timestamp_ns.saturating_add(interval));
    }
}

#[inline(never)]
pub(crate) fn arm_alarm(deadline: u64) {
    let current = now(false);
    let deadline = clock_maintenance_interval()
        .map_or(deadline, |interval| deadline.min(current.saturating_add(interval)));
    unsafe { *ARMED_DEADLINE.get() = Some(deadline); }
    if lapic_timer_active() {
        let (lapic_hz, tsc_deadline) = lapic_timer_config();
        if tsc_deadline {
            let clock = clock();
            let offset = ((u128::from(deadline) << 32).div_ceil(u128::from(clock.ns_mult)))
                .min(u128::from(u64::MAX)) as u64;
            let cycles = clock.epoch.saturating_add(offset).max(crate::x86::cpu().rdtsc().saturating_add(1));
            msr_write(IA32_TSC_DEADLINE, cycles);
        } else {
            let count = (u128::from(deadline.saturating_sub(current)) * u128::from(lapic_hz))
                .div_ceil(1_000_000_000).clamp(1, u128::from(u32::MAX)) as u32;
            lapic_write(LAPIC_INIT_COUNT, count);
        }
    } else {
        outb(MASTER_DATA, inb(MASTER_DATA) | 1);
        let count = (u128::from(deadline.saturating_sub(current)) * u128::from(PIT_INPUT_HZ))
            .div_ceil(1_000_000_000).clamp(1, 65535) as u16;
        pit_alarm_count(count);
        unmask_irq(0);
    }
}

/// Arm the execution deadline timer in Ring 1 before entering `EXECUTE`.
/// Returns `false` if `max_ns == 0` (caller should yield immediately).
pub(crate) fn prepare_execute(max_ns: u64) -> bool {
    if max_ns == 0 {
        return false;
    }
    let current = now(false);
    let deadline = current.saturating_add(max_ns);
    if !alarm_deadline().is_some_and(|armed| current < armed && armed <= deadline) {
        arm_alarm(deadline);
    }
    true
}

pub fn idle(max_ns: u64) {
    if max_ns == 0 || arch_x86::traps::has_pending_irqs() { return; }
    arm_alarm(now(false).saturating_add(max_ns));
    let _ = crate::calls::arch_halt_until_irq();
}

fn clock_maintenance_interval() -> Option<u64> {
    let clock = clock();
    match clock.source {
        ClockSource::Pit2 => Some(20_000_000),
        ClockSource::Hpet if clock.hpet_mask != u64::MAX =>
            Some((u128::from(clock.hpet_mask) * 1_000_000_000
                / u128::from(clock.hpet_hz.max(1)) / 2).clamp(1, u128::from(u64::MAX)) as u64),
        _ => None,
    }
}
