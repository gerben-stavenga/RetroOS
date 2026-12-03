//! Boot-time interrupt controller setup, clock/timer calibration, PS/2 probe,
//! and pre-ring-1 timer diagnostics.
//!
//! Runs once in ring 0 before `enter_ring1()` (and on AP bring-up), populating
//! the frozen runtime configuration in `crate::irq`. None of this calibration
//! or probing logic executes during normal kernel/guest operation.

use crate::irq::{
    self, APIC_BASE_ENABLE, APIC_BASE_X2, Clock, ClockSource, HPET_MMIO_VA, IA32_APIC_BASE,
    IA32_TSC_DEADLINE, IRQ_OFFSET, Irq, LAPIC_CUR_COUNT, LAPIC_DIV_1, LAPIC_DIV_CONF,
    LAPIC_INIT_COUNT, LAPIC_LVT_LINT0, LAPIC_LVT_TIMER, LAPIC_MMIO_VA, LAPIC_PHYS,
    LAPIC_SPURIOUS_VECTOR, LAPIC_SVR, LAPIC_SW_ENABLE, LAPIC_TIMER_VECTOR, LVT_DELIVERY_EXTINT,
    LVT_MASKED, MASTER_CMD, MASTER_DATA, NS_SHIFT, PIT_CHANNEL2, PIT_COMMAND, PIT_INPUT_HZ,
    SLAVE_CMD, SLAVE_DATA,
};
use crate::x86::{inb, outb};
use core::sync::atomic::Ordering;

// A failed/disabled timer must not hang boot while we wait for its counter.
// At one million volatile polls, even a slow legacy bridge gets ample time to
// cover the 1 ms probe and 10 ms calibration windows.
const TIMER_POLL_LIMIT: u32 = 1_000_000;

/// Snapshot the master PIC without leaving its OCW3 selector in IRR mode.
/// The short IF mask keeps the ISR/IRR/IMR readings in one interrupt epoch.
fn master_pic_state() -> (u8, u8, u8) {
    let restore_if = crate::x86::interrupts_enabled();
    crate::x86::cli();
    outb(MASTER_CMD, 0x0B);
    let isr = inb(MASTER_CMD);
    outb(MASTER_CMD, 0x0A);
    let irr = inb(MASTER_CMD);
    outb(MASTER_CMD, 0x0B);
    let imr = inb(MASTER_DATA);
    if restore_if { crate::x86::sti(); }
    (irr, isr, imr)
}

// ============================================================================
// PIC initialization
// ============================================================================

/// Initialize a PIC chip
fn init_pic(cmd_port: u16, data_port: u16, offset: u8, cascade: u8) {
    // ICW1: Initialize + ICW4 needed
    outb(cmd_port, 0x11);
    // ICW2: Interrupt vector offset
    outb(data_port, offset);
    // ICW3: Cascade identity
    outb(data_port, cascade);
    // ICW4: 8086 mode
    outb(data_port, 0x01);
    // Set PIC to ISR mode (for spurious IRQ detection)
    outb(cmd_port, 0x0B);
    // Mask all interrupts except cascade on master
    let mask = if cmd_port == MASTER_CMD { !cascade } else { 0xFF };
    outb(data_port, mask);
}

/// Remap PIC to use interrupts 32-47 instead of 0-15
pub fn remap_pic() {
    const CASCADE_IRQ: u8 = 2;
    init_pic(MASTER_CMD, MASTER_DATA, IRQ_OFFSET, 1 << CASCADE_IRQ);
    init_pic(SLAVE_CMD, SLAVE_DATA, IRQ_OFFSET + 8, CASCADE_IRQ);
}

/// Reserve physical PIT channel 2 as a free-running 16-bit clock. DOS sees a
/// fully virtual PIT/speaker, so the real speaker is disconnected and its
/// counter can use the maximum 65,536-cycle period (~54.9 ms).
fn init_pit2_clock() {
    outb(PIT_COMMAND, 0xB4); // channel 2, lo/hi, mode 2 rate generator
    outb(PIT_CHANNEL2, 0);
    outb(PIT_CHANNEL2, 0);   // zero encodes 65,536
    outb(0x61, (inb(0x61) | 0x01) & !0x02); // gate on, speaker disconnected
}

// ============================================================================
// Clock & LAPIC timer calibration
// ============================================================================

/// Wait for the HPET main counter to advance, with a finite bound. Firmware may
/// leave HPET disabled or decode it at a different base; a stationary counter
/// must select the PIT fallback instead of wedging early boot.
fn wait_hpet_delta(start: u64, target: u64, mask: u64) -> Option<u64> {
    for _ in 0..TIMER_POLL_LIMIT {
        let now = irq::hpet_counter(mask);
        if now.wrapping_sub(start) & mask >= target {
            return Some(now);
        }
    }
    None
}

fn wait_pit2_delta(start: u16, target: u16) -> Option<u16> {
    for _ in 0..TIMER_POLL_LIMIT {
        let now = irq::pit2_count();
        if start.wrapping_sub(now) >= target {
            return Some(now);
        }
    }
    None
}

/// Enable and describe the architectural HPET at its ACPI-provided base.
/// `None` leaves both the clock and LAPIC calibration on PIT paths.
fn init_hpet(physical_base: Option<u64>) -> Option<(u64, u64)> {
    let physical_base = physical_base?;
    let page_offset = (physical_base & (crate::paging2::PAGE_SIZE as u64 - 1)) as usize;
    if page_offset > crate::paging2::PAGE_SIZE - 0x100 {
        return None;
    }
    irq::set_hpet_register_offset(page_offset);
    irq::map_mmio_page(HPET_MMIO_VA, physical_base);
    let hpet_va = HPET_MMIO_VA + page_offset;
    let capabilities = unsafe {
        core::ptr::read_volatile(hpet_va as *const u64)
    };
    let period_fs = (capabilities >> 32) as u32;
    if period_fs == 0 || period_fs > 100_000_000 {
        return None;
    }
    let hz = 1_000_000_000_000_000u64 / u64::from(period_fs);
    let mask = if capabilities & (1 << 13) != 0 {
        u64::MAX
    } else {
        u64::from(u32::MAX)
    };
    let conf = unsafe {
        core::ptr::read_volatile((hpet_va + 0x10) as *const u64)
    };
    unsafe {
        core::ptr::write_volatile((hpet_va + 0x10) as *mut u64, conf | 1);
    }
    let start = irq::hpet_counter(mask);
    wait_hpet_delta(start, (hz / 1000).max(1), mask)?;
    Some((hz, mask))
}

/// A hypervisor owns the virtual CPU's TSC and this kernel runs only one CPU,
/// so there is neither package skew nor migration between counters. Calibrate
/// it against HPET just like an invariant hardware TSC, even when the virtual
/// CPU model neglects to advertise CPUID.80000007H:EDX.invariant_tsc.
fn stable_tsc() -> bool {
    let cpu = crate::x86::cpu_capabilities();
    // Hypervisor presence says nothing about instruction availability. Old
    // CPUs (and deliberately restricted VM models) must use HPET/PIT instead.
    cpu.tsc() && (cpu.invariant_tsc() || cpu.hypervisor())
}

fn calibrate_tsc(hpet: Option<(u64, u64)>) -> Option<u64> {
    if let Some((hpet_hz, mask)) = hpet {
        let window = (hpet_hz / 100).max(1);
        let h0 = irq::hpet_counter(mask);
        let t0 = crate::x86::rdtsc();
        let h1 = wait_hpet_delta(h0, window, mask)?;
        let t1 = crate::x86::rdtsc();
        let elapsed = h1.wrapping_sub(h0) & mask;
        return (elapsed != 0).then(||
            (u128::from(t1.wrapping_sub(t0)) * u128::from(hpet_hz)
                / u128::from(elapsed)) as u64);
    }

    // No HPET: channel 2 still provides a fixed calibration interval. The
    // 10 ms window is well below its 54.9 ms wrap, so modular subtraction is
    // unambiguous even when the initial count is near zero.
    let window = (PIT_INPUT_HZ / 100) as u16;
    let p0 = irq::pit2_count();
    let t0 = crate::x86::rdtsc();
    let p1 = wait_pit2_delta(p0, window)?;
    let t1 = crate::x86::rdtsc();
    let elapsed = u64::from(p0.wrapping_sub(p1));
    (elapsed != 0).then(||
        (u128::from(t1.wrapping_sub(t0)) * u128::from(PIT_INPUT_HZ)
            / u128::from(elapsed)) as u64)
}

fn init_monotonic_clock(hpet_base: Option<u64>) {
    init_pit2_clock();
    let mut hpet = init_hpet(hpet_base);
    let tsc_hz = if stable_tsc() {
        match calibrate_tsc(hpet) {
            Some(hz) => Some(hz),
            None if hpet.is_some() => {
                // A counter that passed the initial probe but stopped during
                // calibration is not a usable clock source. Retry against
                // PIT2 and keep the later LAPIC setup on its PIT fallback too.
                hpet = None;
                calibrate_tsc(None)
            }
            None => None,
        }
    } else {
        None
    };
    let (source, hz) = if let Some(hz) = tsc_hz.filter(|&hz| hz != 0) {
        (ClockSource::Tsc, hz)
    } else if let Some((hz, _)) = hpet {
        (ClockSource::Hpet, hz)
    } else {
        (ClockSource::Pit2, PIT_INPUT_HZ)
    };
    irq::set_clock(Clock {
        source,
        ns_mult: ((u128::from(1_000_000_000u64) << NS_SHIFT) / u128::from(hz)) as u64,
        epoch: 0,
        hpet_hz: hpet.map_or(0, |(hpet_hz, _)| hpet_hz),
        hpet_mask: hpet.map_or(0, |(_, mask)| mask),
    });
    let _ = irq::now(true);
    lib::compact_println!("Clock: {} {} Hz", match source {
        ClockSource::Tsc => "stable TSC",
        ClockSource::Hpet => "HPET",
        ClockSource::Pit2 => "PIT channel 2",
        ClockSource::Uninitialized => "uninitialized",
    }, hz);
}

/// Measure the LAPIC timer input frequency against the HPET (a fixed,
/// self-describing clock) and return its frequency in Hz.
/// Returns None when no usable HPET is present (then there is no fixed
/// reference and the caller falls back to the PIT).
fn calibrate_lapic_via_hpet() -> Option<u64> {
    let clock = irq::clock();
    let hpet_hz = clock.hpet_hz;
    let counter_mask = clock.hpet_mask;
    if hpet_hz == 0 { return None; }

    // One-shot, divide-by-1, masked, max count — just a free-running down-counter.
    irq::lapic_write(LAPIC_DIV_CONF, LAPIC_DIV_1);
    irq::lapic_write(LAPIC_LVT_TIMER, LVT_MASKED);
    irq::lapic_write(LAPIC_INIT_COUNT, 0xFFFF_FFFF);

    // Count LAPIC ticks over a 10 ms HPET window.
    let window = hpet_hz / 100;
    let t0 = irq::hpet_counter(counter_mask);
    let c0 = irq::lapic_read(LAPIC_CUR_COUNT);
    if wait_hpet_delta(t0, window, counter_mask).is_none() {
        irq::lapic_write(LAPIC_INIT_COUNT, 0);
        return None;
    }
    let c1 = irq::lapic_read(LAPIC_CUR_COUNT);
    let t1 = irq::hpet_counter(counter_mask);
    irq::lapic_write(LAPIC_INIT_COUNT, 0); // stop

    let elapsed = c0.wrapping_sub(c1); // counts down
    let hpet_elapsed = t1.wrapping_sub(t0) & counter_mask;
    if elapsed == 0 || hpet_elapsed == 0 {
        return None;
    }
    // Use the interval we actually observed. The vCPU can be preempted by the
    // host after the 10 ms deadline but before it samples the counters again;
    // treating such an overshot window as exactly 10 ms overestimates the
    // LAPIC frequency and makes the programmed system tick proportionally
    // slow. This was visible as a 44.1 kHz sink requiring a ~56 kHz numerical
    // mix rate to stay full on intermittent KVM boots.
    let lapic_hz = (elapsed as u128 * hpet_hz as u128 / hpet_elapsed as u128) as u64;
    Some(lapic_hz)
}

/// Calibrate the LAPIC timer against PIT channel 2 when firmware has no HPET
/// table. Channel 2 is polled, so this works even if PIC IRQ0 cannot reach the
/// CPU. Keeping the LAPIC timer active avoids disabling a firmware-enabled
/// APIC and assuming the chipset will reconnect the PIC to direct INTR.
fn calibrate_lapic_via_pit2() -> Option<u64> {
    let target = (PIT_INPUT_HZ / 100) as u16; // about 10 ms
    irq::lapic_write(LAPIC_DIV_CONF, LAPIC_DIV_1);
    irq::lapic_write(LAPIC_LVT_TIMER, LVT_MASKED);
    irq::lapic_write(LAPIC_INIT_COUNT, 0xFFFF_FFFF);

    let p0 = irq::pit2_count();
    let c0 = irq::lapic_read(LAPIC_CUR_COUNT);
    if wait_pit2_delta(p0, target).is_none() {
        irq::lapic_write(LAPIC_INIT_COUNT, 0);
        return None;
    }
    let c1 = irq::lapic_read(LAPIC_CUR_COUNT);
    let p1 = irq::pit2_count();
    irq::lapic_write(LAPIC_INIT_COUNT, 0);

    let pit_elapsed = u64::from(p0.wrapping_sub(p1));
    let lapic_elapsed = u64::from(c0.wrapping_sub(c1));
    if pit_elapsed < u64::from(target) || lapic_elapsed == 0 {
        return None;
    }
    let lapic_hz = (u128::from(lapic_elapsed) * u128::from(PIT_INPUT_HZ)
        / u128::from(pit_elapsed)) as u64;
    Some(lapic_hz)
}

fn init_lapic_alarm(tsc_deadline: bool) {
    irq::lapic_write(LAPIC_DIV_CONF, LAPIC_DIV_1);
    irq::lapic_write(LAPIC_INIT_COUNT, 0);
    if tsc_deadline {
        irq::lapic_write(LAPIC_LVT_TIMER, LAPIC_TIMER_VECTOR | (2 << 17));
        // Order the xAPIC mode write before accessing the deadline MSR.
        unsafe {
            crate::x86::mfence();
            crate::x86::wrmsr(IA32_TSC_DEADLINE, 0);
        }
    } else {
        irq::lapic_write(LAPIC_LVT_TIMER, LAPIC_TIMER_VECTOR);
    }
}

/// Bring up the LAPIC timer as the alarm source. Returns true on success; false
/// (no APIC, LAPIC globally disabled, or no usable reference clock) leaves
/// the caller on the legacy PIT path.
fn setup_lapic_timer() -> bool {
    // APIC-base MSR is architectural only from P6; a P5-class part #GPs on the
    // RDMSR (86Box pentium_p54c). Pre-P6 is a pure-PIC machine anyway.
    if crate::x86::cpu_capabilities().family < 6 {
        return false;
    }
    let base = crate::x86::rdmsr(IA32_APIC_BASE);
    if base & APIC_BASE_ENABLE == 0 {
        return false; // LAPIC globally disabled by firmware — stay on PIT.
    }
    // Keep the firmware-selected mode: x2APIC => MSRs, xAPIC => map the MMIO
    // page. We deliberately do NOT promote xAPIC->x2APIC (it would perturb the
    // legacy-input heuristic and is unnecessary).
    let x2 = base & APIC_BASE_X2 != 0;
    irq::set_lapic_x2(x2);
    if !x2 {
        irq::map_mmio_page(LAPIC_MMIO_VA, LAPIC_PHYS);
    }

    // Software-enable the LAPIC (required for the timer to count and for LVT
    // entries to unmask), then route LINT0 = ExtINT so 8259-delivered IRQs
    // (keyboard/mouse) still reach the CPU now that the LAPIC owns the local
    // interrupt pins.
    irq::lapic_write(LAPIC_SVR, LAPIC_SW_ENABLE | LAPIC_SPURIOUS_VECTOR);
    irq::lapic_write(LAPIC_LVT_LINT0, LVT_DELIVERY_EXTINT);

    let (frequency, reference) = if let Some(c) = calibrate_lapic_via_hpet() {
        (c, "HPET")
    } else if let Some(c) = calibrate_lapic_via_pit2() {
        (c, "PIT2")
    } else {
        return false;
    };

    let tsc_deadline = matches!(irq::clock().source, ClockSource::Tsc)
        && crate::x86::cpu_capabilities().tsc_deadline();
    irq::set_lapic_timer_config(frequency, tsc_deadline);
    // One interrupt checks delivery after IF is enabled. There is no boot heartbeat.
    init_lapic_alarm(tsc_deadline);
    irq::set_lapic_timer_active(true);
    if tsc_deadline {
        irq::arm_alarm(irq::now(false).saturating_add(1_000_000));
    } else {
        let init_count = (frequency / 1000).max(1).min(u32::MAX as u64) as u32;
        irq::lapic_write(LAPIC_INIT_COUNT, init_count);
    }
    lib::compact_println!(
        "IRQ: LAPIC alarm (hz={} ref={} tsc_deadline={})",
        frequency,
        reference,
        tsc_deadline
    );
    true
}

/// Legacy fallback: ensure the 8259 INTR reaches the CPU (the old APIC-routing
/// logic) and drive alarms from the PIT. Used when the LAPIC timer can't be
/// brought up (no APIC / no HPET reference).
fn legacy_intr_and_pit() {
    const X2APIC_SVR: u32 = 0x80F;
    const X2APIC_LVT_LINT0: u32 = 0x835;
    const APIC_SOFTWARE_ENABLE: u64 = 1 << 8;
    const APIC_DELIVERY_EXTINT: u64 = 7 << 8;

    let cpu = crate::x86::cpu_capabilities();
    if cpu.family >= 6 && cpu.apic() {
        let base = crate::x86::rdmsr(IA32_APIC_BASE);
        if base & (APIC_BASE_ENABLE | APIC_BASE_X2) == (APIC_BASE_ENABLE | APIC_BASE_X2) {
            let svr = crate::x86::rdmsr(X2APIC_SVR);
            unsafe {
                crate::x86::wrmsr(X2APIC_SVR, (svr & 0x3FF) | APIC_SOFTWARE_ENABLE);
                crate::x86::wrmsr(X2APIC_LVT_LINT0, APIC_DELIVERY_EXTINT);
            }
        } else if base & APIC_BASE_ENABLE != 0 {
            // Disable a firmware-enabled xAPIC so LINT0 reverts to the legacy
            // INTR wire (its MMIO page isn't mapped on this path).
            unsafe { crate::x86::wrmsr(IA32_APIC_BASE, base & !APIC_BASE_ENABLE) };
        }
    }
    lib::compact_println!("IRQ: PIT");
    irq::pit_alarm_count((PIT_INPUT_HZ / 1000) as u16); // one delivery-test alarm
    irq::unmask_irq(0);  // timer
}

// ============================================================================
// PS/2 mouse probe (8042 controller AUX port, IRQ 12)
// ============================================================================

/// Probe whether an 8042 keyboard controller is present. A board with no i8042
/// (USB-only modern laptop, legacy-free firmware) floats the status port high —
/// 0xFF. Read-only: we issue no command, since writing to a phantom 8042 traps
/// to SMM on some firmware. This replaces guessing "no keyboard" from x2APIC.
fn i8042_present() -> bool {
    inb(0x64) != 0xFF
}

/// Wait until the 8042 input buffer is empty so we can write a command/data.
/// BOUNDED: a machine with no i8042 (USB-only laptop keyboards) reads 0xFF
/// from port 0x64 — busy bits permanently set — and an unbounded spin hangs
/// the whole boot at a black screen. Give up after ~100k polls.
fn ps2_wait_in() -> bool {
    for _ in 0..100_000 {
        if inb(0x64) & 0x02 == 0 {
            return true;
        }
    }
    false
}

/// Wait until the 8042 output buffer has data ready (bounded, see above).
fn ps2_wait_out() -> bool {
    for _ in 0..100_000 {
        if inb(0x64) & 0x01 != 0 {
            return true;
        }
    }
    false
}

/// Initialize PS/2 mouse: enable AUX port, turn on AUX IRQ in the controller
/// config, kick the mouse into streaming mode (one 3-byte packet per motion
/// or button event), and unmask IRQ 12.
fn init_mouse() -> bool {
    // A machine without an 8042 commonly returns all ones for the unmapped
    // status port. Do not turn that into a fabricated controller config and
    // continue sending commands through firmware/SMM I/O emulation.
    if inb(0x64) == 0xFF {
        return false;
    }

    // Enable AUX (mouse) port on the 8042.
    if !ps2_wait_in() {
        return false;
    }
    outb(0x64, 0xA8);

    // Read controller config byte (cmd 0x20).
    if !ps2_wait_in() {
        return false;
    }
    outb(0x64, 0x20);
    if !ps2_wait_out() {
        return false;
    }
    let mut cfg = inb(0x60);
    if cfg == 0xFF {
        return false;
    }
    // bit 1 = AUX IRQ enable; bit 5 = AUX clock disable (must be 0 for AUX).
    cfg = (cfg | 0x02) & !0x20;
    // Write modified config back (cmd 0x60).
    if !ps2_wait_in() {
        return false;
    }
    outb(0x64, 0x60);
    if !ps2_wait_in() {
        return false;
    }
    outb(0x60, cfg);

    // Tell mouse to stream packets (mouse cmd 0xF4, sent via 0xD4 prefix).
    if !ps2_wait_in() {
        return false;
    }
    outb(0x64, 0xD4);
    if !ps2_wait_in() {
        return false;
    }
    outb(0x60, 0xF4);
    if !ps2_wait_out() || inb(0x60) != 0xFA {
        return false;
    }

    // IRQ12 line enable is left to the caller: IOAPIC route in APIC mode, or
    // unmask_irq(12) on the PIC in legacy mode.
    true
}

/// Initialize interrupts (PIC + alarm source + keyboard/mouse)
pub fn init_interrupts(
    hpet_base: Option<u64>,
    mut progress: impl FnMut(&str),
    input_sink: fn(Irq, u64),
) {
    // Installed before enabling BSP device interrupts.
    irq::set_input_sink(input_sink);
    progress("PIC setup");
    lib::compact_println!("IRQ: PIC");
    remap_pic();
    progress("clock calibration (PIT/HPET/TSC)");
    init_monotonic_clock(hpet_base);

    // Pick the interrupt mode ONCE: LAPIC timer succeeds ⇒ APIC mode (IOAPIC
    // routes device IRQs, LAPIC EOI); else the legacy 8259 path (PIT alarm, PIC
    // delivery). The keyboard and mouse below follow that same decision — the
    // half-state (LAPIC timer but PIC keyboard) is what left modern boxes with
    // a dead keyboard: the timer worked on the LAPIC while IRQ1 rode the PIC
    // whose INTR the firmware had cut.
    // Record the firmware APIC state before our fallback can disable xAPIC.
    // CPUID's APIC bit may itself clear after that transition, so the later
    // self-test alone cannot reveal what the firmware configured.
    let cpu = crate::x86::cpu_capabilities();
    if cpu.family >= 6 {
        lib::compact_println!(
            "IRQ: APIC initial cpuid={} base={:#x}",
            cpu.apic() as u8,
            crate::x86::rdmsr(IA32_APIC_BASE),
        );
    }
    progress("local APIC timer");
    let apic = setup_lapic_timer();
    if !apic {
        legacy_intr_and_pit();
    }

    progress("PS/2 keyboard and mouse");

    // Keyboard/mouse SOURCE is a separate axis from delivery: PROBE the i8042
    // rather than guessing "no keyboard" from x2APIC. A real controller (many
    // laptops expose the internal keyboard as PS/2 via the EC) is used either
    // way — routed through the IOAPIC in APIC mode, the PIC otherwise. A truly
    // legacy-free box (no i8042) relies on the kernel's other input drivers.
    if !i8042_present() {
        // No PS/2 controller, so there is no legacy device IRQ to route.
        lib::compact_println!("IRQ: no i8042 - using platform input devices");
        return;
    }

    // Drain any byte left in the 8042 output buffer by BIOS or a key pressed
    // before our handler is in place. Must happen BEFORE init_mouse: that
    // function reads 0x60 expecting the controller config byte, but if a
    // scancode is sitting in OBF it'd read that instead and write it back
    // as cfg — typically clearing bit 0 (KBD IRQ) and setting bit 4 (KBD
    // clock disable), silently killing the keyboard for the rest of the
    // boot. Also, the 8042 only edges IRQ1 when OBF transitions 0→1, so a
    // stuck OBF locks out subsequent keypresses regardless.
    lib::compact_println!("IRQ: keyboard");
    for _ in 0..1_000 {
        if inb(0x64) & 1 == 0 {
            break;
        }
        let _ = inb(0x60);
    }
    if apic {
        irq::ioapic_route(1, IRQ_OFFSET + 1); // keyboard GSI1
    } else {
        irq::unmask_irq(1);
    }

    lib::compact_println!("IRQ: mouse probe");
    if init_mouse() {
        lib::compact_println!("IRQ: mouse ready");
        // Only the mouse's own line. A device's interrupt is enabled by
        // whoever probed that device (`isa_enable_irq`), never as a side
        // effect of an unrelated probe — the SB lines used to be unmasked
        // here on the theory that a PS/2 mouse implies a legacy ISA machine.
        if apic {
            irq::ioapic_route(12, IRQ_OFFSET + 12); // mouse GSI12
        } else {
            irq::unmask_irq(12);
        }
    } else {
        lib::compact_println!("IRQ: mouse unavailable");
    }
}

// ============================================================================
// Boot diagnostics & AP worker timer bring-up
// ============================================================================

/// Boot diagnostic: with IF still 0 (interrupts not yet enabled), interrogate
/// the timer chain directly so a freeze-at-first-IRQ on real hardware becomes
/// readable on the VGA console instead of a black hang. Isolates the break:
///   1. Is the 8254 PIT counting?      (latch + sample channel 0 repeatedly)
///   2. Does the 8259 master see IRQ0?  (read IRR bit 0; the line is unmasked
///      only on the legacy PIT path, and IF is still 0)
///
/// If both pass but the kernel still freezes, the break is CPU delivery —
/// LINT0 / virtual-wire routing through the (x2)APIC, the known UEFI failure.
pub fn timer_selftest(screen: &mut lib::term::Term) {
    // --- 1. PIT channel 0 counting? Sample the latched counter several times.
    let mut samples = [0u16; 8];
    for s in samples.iter_mut() {
        outb(0x43, 0x00); // latch channel 0
        let lo = inb(0x40) as u16;
        let hi = inb(0x40) as u16;
        *s = lo | (hi << 8);
        // crude I/O delay so successive samples land in different counts
        for _ in 0..2000 { let _ = inb(0x80); }
    }
    let counting = samples.iter().any(|&v| v != samples[0]);
    lib::compact_screenln!(screen,
        "SELFTEST PIT counting={} samples={:04X} {:04X} {:04X} {:04X} {:04X} {:04X} {:04X} {:04X}",
        counting as u8,
        samples[0], samples[1], samples[2], samples[3],
        samples[4], samples[5], samples[6], samples[7],
    );

    // --- 2. 8259 master IRR — does the PIT pulse reach the PIC? The legacy
    // path unmasks IRQ0; LAPIC mode leaves it masked. With IF=0 a pending
    // legacy request remains in IRR.
    // OCW3 0x0A selects IRR for the next read; restore ISR mode (0x0B) after,
    // since handle_irq's spurious check relies on the default ISR read.
    let mut irr_seen = 0u8;
    for _ in 0..8 {
        outb(MASTER_CMD, 0x0A);
        irr_seen |= inb(MASTER_CMD);
        for _ in 0..2000 { let _ = inb(0x80); }
    }
    outb(MASTER_CMD, 0x0B);
    let mask = inb(MASTER_DATA);
    lib::compact_screenln!(screen,
        "SELFTEST PIC master IRR(seen)={:08b} IMR={:08b} IRQ0_pending={} IRQ0_masked={}",
        irr_seen, mask, irr_seen & 1, mask & 1,
    );

    // --- 3. APIC routing recap. CPUID may hide the APIC feature even when
    // IA32_APIC_BASE is readable. setup_lapic_timer() already reads this MSR
    // on family >= 6, so inspect the actual base and LINT0 state here too.
    let cpu = crate::x86::cpu_capabilities();
    let family = cpu.family;
    let cpuid_apic = cpu.apic();
    if family >= 6 {
        let base = crate::x86::rdmsr(IA32_APIC_BASE);
        if base & APIC_BASE_ENABLE != 0 {
            let mode = if base & APIC_BASE_X2 != 0 { "x2apic" } else { "xapic" };
            lib::compact_screenln!(screen,
                "SELFTEST APIC cpuid={} base={:#x} mode={} SVR={:#x} LINT0={:#x} timer_active={}",
                cpuid_apic as u8, base, mode,
                irq::lapic_read(LAPIC_SVR), irq::lapic_read(LAPIC_LVT_LINT0),
                irq::lapic_timer_active() as u8,
            );
        } else {
            lib::compact_screenln!(screen,
                "SELFTEST APIC cpuid={} base={:#x} mode=disabled (PIC needs direct INTR)",
                cpuid_apic as u8, base,
            );
        }
    } else {
        lib::compact_screenln!(screen, "SELFTEST APIC pre-P6 (PIC needs direct INTR)");
    }

    // --- 4. CPU timer capabilities — picks the LAPIC-timer calibration path
    // (no PIT means TSC/CPUID is the only fixed reference we have).
    lib::compact_screenln!(screen,
        "SELFTEST CPU vendor={} family={} tsc_deadline={} x2apic_cap={} invtsc={}",
        core::str::from_utf8(&cpu.vendor).unwrap_or("????????????"),
        family, cpu.tsc_deadline() as u8, cpu.x2apic() as u8, cpu.invariant_tsc() as u8,
    );
    if let Some(ratio) = cpu.tsc_ratio {
        lib::compact_screenln!(screen, "SELFTEST TSC den={} num={} crystal_hz={}",
            ratio.denominator, ratio.numerator, ratio.crystal_hz);
    } else {
        lib::compact_screenln!(screen, "SELFTEST TSC ratio unavailable");
    }
    if let Some(frequency) = cpu.frequency {
        lib::compact_screenln!(screen, "SELFTEST CPU base={}MHz max={}MHz bus={}MHz",
            frequency.base_mhz, frequency.max_mhz, frequency.bus_mhz);
    } else {
        lib::compact_screenln!(screen, "SELFTEST CPU frequency unavailable");
    }
}

/// Check the delivery side after `enter_ring1` has set IF. The pre-IRET
/// self-test cannot show whether the CPU accepts the selected timer interrupt
/// and enters our IRQ0 handler.
pub fn timer_delivery_selftest(screen: &mut lib::term::Term) {
    let if_on = crate::x86::interrupts_enabled();
    let (irr, isr, imr) = master_pic_state();
    lib::compact_screenln!(
        screen,
        "SELFTEST IRQ0 delivery count={} IF={} PIC IRR={:02X} ISR={:02X} IMR={:02X}",
        irq::irq0_handled_count(Ordering::Relaxed), if_on as u8, irr, isr, imr,
    );
}

/// Immutable BSP calibration for initializing another CPU's local alarm.
#[derive(Clone, Copy)]
pub struct WorkerTimer { hz: u64, deadline: bool }

pub fn worker_timer() -> Option<WorkerTimer> {
    if !irq::lapic_timer_active() || !matches!(irq::clock().source, ClockSource::Tsc) {
        return None;
    }
    let (hz, deadline) = irq::lapic_timer_config();
    Some(WorkerTimer { hz, deadline })
}

/// AP ring-0 bring-up; external device interrupts continue to target the BSP.
pub fn init_worker_timer(timer: WorkerTimer) {
    let base = crate::x86::rdmsr(IA32_APIC_BASE);
    irq::set_lapic_x2(base & APIC_BASE_X2 != 0);
    irq::set_lapic_timer_config(timer.hz, timer.deadline);
    irq::lapic_write(LAPIC_SVR, LAPIC_SW_ENABLE | LAPIC_SPURIOUS_VECTOR);
    irq::lapic_write(LAPIC_LVT_LINT0, LVT_MASKED);
    irq::lapic_write(0x360, LVT_MASKED); // LINT1: no firmware NMI routing on workers.
    init_lapic_alarm(timer.deadline);
    irq::set_lapic_timer_active(true);
}
