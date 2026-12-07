//! Runtime interrupt dispatch, monotonic clock, local-APIC / PIT alarm, and
//! interrupt-controller primitives.
//!
//! Boot-time calibration, PIC/LAPIC bring-up, PS/2 probing, and pre-ring-1
//! selftests live in `crate::boot_irq`.

use crate::x86::{inb, outb};
use arch_abi::Regs;
use core::sync::atomic::{AtomicU32, Ordering};

pub use crate::boot_irq::{
    WorkerTimer, init_interrupts, init_worker_timer, remap_pic, timer_delivery_selftest,
    timer_selftest, worker_timer,
};

/// PIC ports
pub(crate) const MASTER_CMD: u16 = 0x20;
pub(crate) const MASTER_DATA: u16 = 0x21;
pub(crate) const SLAVE_CMD: u16 = 0xA0;
pub(crate) const SLAVE_DATA: u16 = 0xA1;

/// End of Interrupt command
const EOI: u8 = 0x20;

/// Unified hardware interrupt range at the top of the IDT (`0xE0..=0xFF`, 32 vectors):
///   - `0xE0..=0xEF` (0..16) : legacy 8259 PIC / IOAPIC IRQs 0..15 + LAPIC timer (0xE0)
///   - `0xF0..=0xFE` (16..31): kernel MSI sources (15 sources)
///   - `0xFF`        (31)    : LAPIC spurious interrupt vector
pub const IRQ_OFFSET: u8 = 0xE0;

/// Typed IRQ event — the backend-agnostic contract, defined in `arch-abi` and
/// re-exported so `crate::Irq` keeps resolving.
pub use arch_abi::{Irq, KeyEvent, Ps2Decoder};

/// Kernel MSI sources immediately follow the 16 ISA/IOAPIC IRQs inside the
/// unified `0xE0..=0xFF` hardware-interrupt range.
pub const MSI_VECTOR_BASE: u8 = IRQ_OFFSET + 16;
pub const MSI_SOURCE_COUNT: u8 = 15;

/// True when `vector` lies in the unified hardware-interrupt range (`0xE0..=0xFE`,
/// excluding the `0xFF` LAPIC spurious vector handled in `entry.rs`).
pub const fn is_hardware_irq(vector: u64) -> bool {
    vector >= IRQ_OFFSET as u64 && vector < LAPIC_SPURIOUS_VECTOR as u64
}

/// Device-owned input sink installed during boot. Core retains no input data.
#[thread_local]
static mut INPUT_SINK: fn(Irq, u64) = |_, _| {};

pub(crate) fn set_input_sink(sink: fn(Irq, u64)) {
    unsafe { INPUT_SINK = sink; }
}

fn post(event: Irq, timestamp: u64) { unsafe { INPUT_SINK(event, timestamp); } }

#[thread_local]
static IRQ0_HANDLED: AtomicU32 = AtomicU32::new(0);

pub(crate) fn irq0_handled_count(order: Ordering) -> u32 {
    IRQ0_HANDLED.load(order)
}

pub(crate) const PIT_INPUT_HZ: u64 = 1_193_182;
pub(crate) const PIT_CHANNEL2: u16 = 0x42;
pub(crate) const PIT_COMMAND: u16 = 0x43;
pub(crate) const NS_SHIFT: u32 = 32;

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

static mut CLOCK: Clock = Clock {
    source: ClockSource::Uninitialized,
    ns_mult: 0,
    epoch: 0,
    hpet_hz: 0,
    hpet_mask: 0,
};

pub(crate) fn clock() -> Clock { unsafe { CLOCK } }
pub(crate) fn set_clock(clock: Clock) { unsafe { CLOCK = clock; } }

/// PS/2 keyboard Set-1 prefix decoder (i8042 ingress only).
static mut PS2_KBD: Ps2Decoder = Ps2Decoder::new();

/// PS/2 mouse 3-byte packet assembly state.
static mut MOUSE_PACKET: [u8; 3] = [0; 3];
static mut MOUSE_PACKET_IDX: u8 = 0;

/// Decode one PS/2 Set-1 byte from port 0x60 into an atomic [`Irq::Key`].
fn ps2_key_byte(byte: u8) -> Option<Irq> {
    unsafe { (*core::ptr::addr_of_mut!(PS2_KBD)).feed(byte).map(Irq::Key) }
}

/// Push a decoded key event into the queue from a non-IRQ source (xHCI USB-HID).
pub fn push_key(key: KeyEvent) {
    post(Irq::Key(key), now(false));
}

/// Push one already-decoded pointing-device report (USB HID / i8042).
pub fn push_mouse(dx: i16, dy: i16, buttons: u8) {
    post(Irq::Mouse { dx, dy, buttons }, now(false));
}

/// Program channel 0 as a one-shot interrupt source.
pub(crate) fn pit_alarm_count(count: u16) {
    outb(PIT_COMMAND, 0x30);
    outb(0x40, count as u8);
    outb(0x40, (count >> 8) as u8);
}

/// Atomically latch channel 2, then read its low/high count bytes.
pub(crate) fn pit2_count() -> u16 {
    outb(PIT_COMMAND, 0x80); // latch channel 2
    let lo = inb(PIT_CHANNEL2) as u16;
    lo | ((inb(PIT_CHANNEL2) as u16) << 8)
}

/// Unmask an IRQ on the 8259 PIC.
pub(crate) fn unmask_irq(irq: u8) {
    let (port, bit) = if irq < 8 {
        (MASTER_DATA, irq)
    } else {
        (SLAVE_DATA, irq - 8)
    };
    let mask = inb(port);
    outb(port, mask & !(1 << bit));
}

// ============================================================================
// Local APIC & HPET register access
// ============================================================================

// xAPIC MMIO register offsets (the x2APIC MSR is 0x800 + offset/16).
pub(crate) const LAPIC_SVR: u32 = 0xF0;
const LAPIC_EOI: u32 = 0xB0;
pub(crate) const LAPIC_LVT_TIMER: u32 = 0x320;
pub(crate) const LAPIC_LVT_LINT0: u32 = 0x350;
pub(crate) const LAPIC_DIV_CONF: u32 = 0x3E0;
pub(crate) const LAPIC_INIT_COUNT: u32 = 0x380;
pub(crate) const LAPIC_CUR_COUNT: u32 = 0x390;

pub(crate) const LAPIC_SW_ENABLE: u32 = 1 << 8;
pub(crate) const LVT_MASKED: u32 = 1 << 16;
pub(crate) const LVT_DELIVERY_EXTINT: u32 = 7 << 8;
pub(crate) const LAPIC_DIV_1: u32 = 0b1011;
pub(crate) const LAPIC_TIMER_VECTOR: u32 = IRQ_OFFSET as u32;
pub(crate) const LAPIC_SPURIOUS_VECTOR: u32 = 0xFF;
const _: () = assert!(MSI_VECTOR_BASE as u32 + MSI_SOURCE_COUNT as u32 == LAPIC_SPURIOUS_VECTOR);

pub(crate) const IA32_APIC_BASE: u32 = 0x1B;
pub(crate) const APIC_BASE_ENABLE: u64 = 1 << 11;
pub(crate) const APIC_BASE_X2: u64 = 1 << 10;

pub(crate) const LAPIC_MMIO_VA: usize = 0xFFF0_0000;
pub(crate) const LAPIC_PHYS: u64 = 0xFEE0_0000;
pub(crate) const HPET_MMIO_VA: usize = 0xFFF0_1000;
static mut HPET_REGISTER_OFFSET: usize = 0;

pub(crate) fn set_hpet_register_offset(offset: usize) {
    unsafe { core::ptr::write_volatile(&raw mut HPET_REGISTER_OFFSET, offset); }
}

// false => xAPIC (MMIO); true => x2APIC (MSR).
#[thread_local]
static mut LAPIC_X2: bool = false;
#[thread_local]
static mut LAPIC_TIMER_ACTIVE: bool = false;

pub(crate) fn set_lapic_x2(x2: bool) { unsafe { LAPIC_X2 = x2; } }
pub(crate) fn set_lapic_timer_active(active: bool) {
    unsafe { core::ptr::write_volatile(&raw mut LAPIC_TIMER_ACTIVE, active); }
}

pub fn lapic_timer_active() -> bool {
    unsafe { core::ptr::read_volatile(&raw const LAPIC_TIMER_ACTIVE) }
}

pub(crate) fn lapic_write(off: u32, val: u32) {
    unsafe {
        if LAPIC_X2 {
            crate::x86::wrmsr(0x800 + (off >> 4), val as u64);
        } else {
            core::ptr::write_volatile((LAPIC_MMIO_VA + off as usize) as *mut u32, val);
        }
    }
}

pub(crate) fn lapic_read(off: u32) -> u32 {
    unsafe {
        if LAPIC_X2 {
            crate::x86::rdmsr(0x800 + (off >> 4)) as u32
        } else {
            core::ptr::read_volatile((LAPIC_MMIO_VA + off as usize) as *const u32)
        }
    }
}

pub(crate) fn map_mmio_page(va: usize, phys: u64) {
    crate::paging2::map_kernel_page(
        va / crate::paging2::PAGE_SIZE,
        phys / crate::paging2::PAGE_SIZE as u64,
        crate::paging2::flags::CACHE_DISABLE,
    );
}

/// Read the HPET main counter without tearing on this 32-bit kernel.
pub(crate) fn hpet_counter(mask: u64) -> u64 {
    let offset = unsafe { core::ptr::read_volatile(&raw const HPET_REGISTER_OFFSET) };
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

// ============================================================================
// I/O APIC routing & masking
// ============================================================================

const IOAPIC_PHYS: u64 = 0xFEC0_0000;
const IOAPIC_MMIO_VA: usize = 0xFFF0_2000;
// Ring-0 MMIO pages sit between the framebuffer and USB windows, outside every
// window the ring-1 kernel may remap (`paging_core::ring1_window`).
const _: () = assert!(LAPIC_MMIO_VA >= arch_abi::FB_WINDOW_END
    && HPET_MMIO_VA >= arch_abi::FB_WINDOW_END
    && IOAPIC_MMIO_VA + crate::paging2::PAGE_SIZE <= arch_abi::USB_WINDOW_BASE);
static mut IOAPIC_READY: bool = false;

fn ioapic_write(reg: u32, val: u32) {
    unsafe {
        core::ptr::write_volatile(IOAPIC_MMIO_VA as *mut u32, reg);
        core::ptr::write_volatile((IOAPIC_MMIO_VA + 0x10) as *mut u32, val);
    }
}

fn ioapic_set_mask(irq: u8, masked: bool) {
    let restore_if = crate::x86::interrupts_enabled();
    crate::x86::cli();
    let reg = 0x10 + 2 * u32::from(irq);
    unsafe {
        core::ptr::write_volatile(IOAPIC_MMIO_VA as *mut u32, reg);
        let entry = core::ptr::read_volatile((IOAPIC_MMIO_VA + 0x10) as *const u32);
        let entry = if masked { entry | (1 << 16) } else { entry & !(1 << 16) };
        ioapic_write(reg, entry);
    }
    if restore_if {
        crate::x86::sti();
    }
}

fn bsp_apic_id() -> u32 {
    unsafe {
        if LAPIC_X2 {
            crate::x86::rdmsr(0x802) as u32
        } else {
            lapic_read(0x20) >> 24
        }
    }
}

pub(crate) fn ioapic_route(gsi: u8, vector: u8) {
    let restore_if = crate::x86::interrupts_enabled();
    crate::x86::cli();
    unsafe {
        if !IOAPIC_READY {
            map_mmio_page(IOAPIC_MMIO_VA, IOAPIC_PHYS);
            IOAPIC_READY = true;
        }
    }
    let idx = 0x10 + 2 * gsi as u32;
    ioapic_write(idx + 1, bsp_apic_id() << 24);
    ioapic_write(idx, vector as u32);
    if restore_if {
        crate::x86::sti();
    }
}

// ============================================================================
// IRQ dispatch
// ============================================================================

/// Handle an IRQ: controller ACK, read hardware data, push typed event to sink.
pub fn handle_irq(regs: &mut Regs) {
    let timestamp_ns = now(false);
    let vector = regs.int_num as u8;
    if vector >= MSI_VECTOR_BASE {
        let source = vector - MSI_VECTOR_BASE;
        post(Irq::Msi(source), timestamp_ns);
        lapic_write(LAPIC_EOI, 0);
        return;
    }
    let irq = vector - IRQ_OFFSET;
    if irq == 0 {
        unsafe { ARMED_DEADLINE = None; }
        IRQ0_HANDLED.fetch_add(1, Ordering::Relaxed);
        if let Some(interval) = clock_maintenance_interval() {
            arm_alarm(timestamp_ns.saturating_add(interval));
        }
    }

    if lapic_timer_active() {
        if !matches!(irq, 0 | 1 | 12) {
            ioapic_set_mask(irq, true);
        }
        lapic_write(LAPIC_EOI, 0);
        match irq {
            0 => {},
            1 => {
                if let Some(e) = ps2_key_byte(inb(0x60)) {
                    post(e, timestamp_ns);
                }
            }
            12 => {
                if let Some(e) = mouse_packet_byte(inb(0x60)) {
                    post(e, timestamp_ns);
                }
            }
            _ => { post(Irq::Hw(irq), timestamp_ns); },
        }
        return;
    }

    let (pic_port, irq_bit) = if irq < 8 {
        (MASTER_CMD, 1u8 << irq)
    } else {
        outb(MASTER_CMD, EOI);
        (SLAVE_CMD, 1u8 << (irq - 8))
    };

    // Check for spurious IRQ (IRQ 7 or 15)
    if irq_bit == 0x80 {
        let isr = inb(pic_port);
        if (isr & irq_bit) == 0 {
            return;
        }
    }

    let data_port = pic_port + 1;
    let mask = inb(data_port);
    outb(data_port, mask | irq_bit);
    outb(pic_port, EOI);

    let event = match irq {
        0 => None,
        1 => ps2_key_byte(inb(0x60)),
        12 => mouse_packet_byte(inb(0x60)),
        _ => Some(Irq::Hw(irq)),
    };

    if let Some(e) = event {
        post(e, timestamp_ns);
    }

    let inline_acked = matches!(irq, 0 | 1 | 12);
    if inline_acked {
        outb(data_port, mask);
    }
}

/// Unmask an ISA IRQ previously left masked by `handle_irq`.
pub fn isa_unmask_irq(irq: u8) {
    if lapic_timer_active() {
        ioapic_set_mask(irq, false);
    } else {
        unmask_irq(irq);
    }
}

/// Build an MSI `(message_address, message_data)` for `source`.
pub fn msi_target(source: u8) -> Option<(u64, u32)> {
    if !lapic_timer_active() || source >= MSI_SOURCE_COUNT {
        return None;
    }
    let addr = LAPIC_PHYS | ((bsp_apic_id() as u64) << 12);
    let data = (MSI_VECTOR_BASE + source) as u32;
    Some((addr, data))
}

/// Route and unmask an ISA edge-triggered, active-high line.
pub fn isa_enable_irq(line: u8) {
    if lapic_timer_active() {
        ioapic_route(line, IRQ_OFFSET + line);
    } else {
        unmask_irq(line);
    }
}

// ============================================================================
// Monotonic clock & PS/2 packet decoder
// ============================================================================

/// Frozen calibration for a user-space clock reader.
pub fn user_tsc_clock() -> Option<(u64, u64)> {
    let clock = unsafe { CLOCK };
    matches!(clock.source, ClockSource::Tsc).then_some((clock.epoch, clock.ns_mult))
}

/// High-resolution monotonic time in nanoseconds, also sampled at IRQ entry.
pub fn now(init: bool) -> u64 {
    static CLOCK_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    static mut PIT2_LAST_COUNT: u16 = 0;
    static mut PIT2_CYCLES: u64 = 0;
    static mut HPET_LAST_COUNTER: u64 = 0;
    static mut HPET_CYCLES: u64 = 0;

    let clock = unsafe { CLOCK };
    if init {
        unsafe {
            match clock.source {
                ClockSource::Tsc => CLOCK.epoch = crate::x86::rdtsc(),
                ClockSource::Hpet if clock.hpet_mask == u64::MAX =>
                    CLOCK.epoch = hpet_counter(clock.hpet_mask),
                ClockSource::Hpet => {
                    HPET_LAST_COUNTER = hpet_counter(clock.hpet_mask);
                    HPET_CYCLES = 0;
                }
                ClockSource::Pit2 => {
                    PIT2_LAST_COUNT = pit2_count();
                    PIT2_CYCLES = 0;
                }
                ClockSource::Uninitialized => {}
            }
        }
        return 0;
    }

    let ticks = match clock.source {
        ClockSource::Tsc => crate::x86::rdtsc().wrapping_sub(clock.epoch),
        ClockSource::Hpet if clock.hpet_mask == u64::MAX =>
            hpet_counter(clock.hpet_mask).wrapping_sub(clock.epoch),
        ClockSource::Hpet => {
            let restore_if = crate::x86::interrupts_enabled();
            crate::x86::cli();
            while CLOCK_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
                core::hint::spin_loop();
            }
            let total = unsafe {
                let count = hpet_counter(clock.hpet_mask);
                let elapsed = count.wrapping_sub(HPET_LAST_COUNTER) & clock.hpet_mask;
                HPET_LAST_COUNTER = count;
                HPET_CYCLES = HPET_CYCLES.wrapping_add(elapsed);
                HPET_CYCLES
            };
            CLOCK_LOCK.store(false, Ordering::Release);
            if restore_if { crate::x86::sti(); }
            total
        },
        ClockSource::Pit2 => {
            let restore_if = crate::x86::interrupts_enabled();
            crate::x86::cli();
            while CLOCK_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
                core::hint::spin_loop();
            }
            let count = pit2_count();
            let total = unsafe {
                let elapsed = PIT2_LAST_COUNT.wrapping_sub(count) as u64;
                PIT2_LAST_COUNT = count;
                PIT2_CYCLES = PIT2_CYCLES.wrapping_add(elapsed);
                PIT2_CYCLES
            };
            CLOCK_LOCK.store(false, Ordering::Release);
            if restore_if { crate::x86::sti(); }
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

fn mouse_packet_byte(byte: u8) -> Option<Irq> {
    unsafe {
        let idx = core::ptr::read_volatile(&raw const MOUSE_PACKET_IDX);
        if idx == 0 && byte & 0x08 == 0 {
            return None;
        }
        MOUSE_PACKET[idx as usize] = byte;
        if idx == 2 {
            let b0 = MOUSE_PACKET[0];
            let dx = MOUSE_PACKET[1] as i16 - if b0 & 0x10 != 0 { 0x100 } else { 0 };
            let dy = -(MOUSE_PACKET[2] as i16 - if b0 & 0x20 != 0 { 0x100 } else { 0 });
            core::ptr::write_volatile(&raw mut MOUSE_PACKET_IDX, 0);
            Some(Irq::Mouse { dx, dy, buttons: b0 & 0x07 })
        } else {
            core::ptr::write_volatile(&raw mut MOUSE_PACKET_IDX, idx + 1);
            None
        }
    }
}

// ============================================================================
// Alarm & IPI
// ============================================================================

#[thread_local]
static mut LAPIC_HZ: u64 = 0;
#[thread_local]
static mut TSC_DEADLINE: bool = false;
#[thread_local]
static mut ARMED_DEADLINE: Option<u64> = None;
pub(crate) const IA32_TSC_DEADLINE: u32 = 0x6e0;

pub(crate) fn lapic_timer_config() -> (u64, bool) { unsafe { (LAPIC_HZ, TSC_DEADLINE) } }
pub(crate) fn set_lapic_timer_config(hz: u64, deadline: bool) {
    unsafe { LAPIC_HZ = hz; TSC_DEADLINE = deadline; }
}

pub(crate) fn alarm_deadline() -> Option<u64> { unsafe { ARMED_DEADLINE } }

#[inline(never)]
pub(crate) fn arm_alarm(deadline: u64) {
    let current = now(false);
    let deadline = clock_maintenance_interval()
        .map_or(deadline, |interval| deadline.min(current.saturating_add(interval)));
    unsafe { ARMED_DEADLINE = Some(deadline); }
    if lapic_timer_active() {
        if unsafe { TSC_DEADLINE } {
            let clock = unsafe { CLOCK };
            let offset = ((u128::from(deadline) << 32).div_ceil(u128::from(clock.ns_mult)))
                .min(u128::from(u64::MAX)) as u64;
            let cycles = clock.epoch.saturating_add(offset).max(crate::x86::rdtsc().saturating_add(1));
            unsafe { crate::x86::wrmsr(IA32_TSC_DEADLINE, cycles); }
        } else {
            let count = (u128::from(deadline.saturating_sub(current)) * u128::from(unsafe { LAPIC_HZ }))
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

pub fn idle(max_ns: u64) {
    if max_ns == 0 { return; }
    arm_alarm(now(false).saturating_add(max_ns));
    unsafe { crate::x86::sti_hlt_cli(); }
}

fn clock_maintenance_interval() -> Option<u64> {
    let clock = unsafe { CLOCK };
    match clock.source {
        ClockSource::Pit2 => Some(20_000_000),
        ClockSource::Hpet if clock.hpet_mask != u64::MAX =>
            Some((u128::from(clock.hpet_mask) * 1_000_000_000
                / u128::from(clock.hpet_hz.max(1)) / 2).clamp(1, u128::from(u64::MAX)) as u64),
        _ => None,
    }
}

pub(crate) fn interrupt_processor(processor: u32) {
    if unsafe { LAPIC_X2 } {
        unsafe { crate::x86::wrmsr(0x830, (u64::from(processor) << 32) | u64::from(LAPIC_TIMER_VECTOR)); }
    } else {
        while lapic_read(0x300) & (1 << 12) != 0 { core::hint::spin_loop(); }
        lapic_write(0x310, processor << 24);
        lapic_write(0x300, LAPIC_TIMER_VECTOR);
    }
}
