//! Interrupt-controller primitives (8259 PIC, IOAPIC, LAPIC/x2APIC),
//! device-free Ring-0 ACK/mask, and synchronous Ring-1 IRQ drain.
//!
//! Boot-time calibration and bring-up live in `crate::boot_irq`; monotonic
//! clock and alarm timers live in `crate::clock`.

use crate::x86::{inb, outb};
use core::sync::atomic::{AtomicU32, Ordering};

pub use crate::boot_irq::{
    WorkerTimer, init_interrupts, init_worker_timer, remap_pic, timer_delivery_selftest,
    timer_selftest, worker_timer,
};
pub use crate::clock::{idle, now, user_tsc_clock};
pub(crate) use crate::clock::{
    Clock, ClockSource, HPET_MMIO_VA, IA32_TSC_DEADLINE, NS_SHIFT, PIT_CHANNEL2, PIT_COMMAND,
    PIT_INPUT_HZ, arm_alarm, clock, hpet_counter, lapic_timer_config, pit2_count, pit_alarm_count,
    prepare_execute, set_clock, set_hpet_register_offset, set_lapic_timer_config,
};

/// PIC ports
pub(crate) const MASTER_CMD: u16 = 0x20;
pub(crate) const MASTER_DATA: u16 = 0x21;
pub(crate) const SLAVE_CMD: u16 = 0xA0;
pub(crate) const SLAVE_DATA: u16 = 0xA1;

/// Unified hardware interrupt range at the top of the IDT (`0xE0..=0xFF`, 32 vectors):
///   - `0xE0..=0xEF` (0..16) : legacy 8259 PIC / IOAPIC IRQs 0..15 + LAPIC timer (0xE0)
///   - `0xF0..=0xFE` (16..31): kernel MSI sources (15 sources)
///   - `0xFF`        (31)    : LAPIC spurious interrupt vector
pub const IRQ_OFFSET: u8 = 0xE0;

/// Typed IRQ event — defined in `lib` and re-exported so `crate::Irq` keeps resolving.
pub use lib::{Irq, KeyEvent, Ps2Decoder};

/// Kernel MSI sources immediately follow the 16 ISA/IOAPIC IRQs inside the
/// unified `0xE0..=0xFF` hardware-interrupt range.
pub const MSI_VECTOR_BASE: u8 = IRQ_OFFSET + 16;
pub const MSI_SOURCE_COUNT: u8 = 15;

#[thread_local]
static IRQ0_HANDLED: AtomicU32 = AtomicU32::new(0);

pub(crate) fn irq0_handled_count(order: Ordering) -> u32 {
    IRQ0_HANDLED.load(order)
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
// Local APIC register access
// ============================================================================

// xAPIC MMIO register offsets (the x2APIC MSR is 0x800 + offset/16).
pub(crate) const LAPIC_SVR: u32 = 0xF0;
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

// false => xAPIC (MMIO); true => x2APIC (MSR).
#[thread_local]
static LAPIC_X2: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub(crate) fn set_lapic_x2(x2: bool) {
    LAPIC_X2.store(x2, Ordering::Relaxed);
}

pub(crate) fn set_lapic_timer_active(active: bool) {
    use arch_x86::traps::{IrqController, set_irq_controller};
    let ctrl = if !active {
        IrqController::Pic
    } else if LAPIC_X2.load(Ordering::Relaxed) {
        IrqController::ApicX2
    } else {
        IrqController::Apic
    };
    set_irq_controller(ctrl);
}

pub fn lapic_timer_active() -> bool {
    matches!(
        arch_x86::traps::irq_controller(),
        arch_x86::traps::IrqController::Apic | arch_x86::traps::IrqController::ApicX2
    )
}

#[inline]
fn msr_read(msr: u32) -> u64 {
    if crate::x86::cpl() == 0 {
        crate::x86::rdmsr(msr)
    } else {
        crate::calls::arch_rdmsr(msr)
    }
}

#[inline]
pub(crate) fn msr_write(msr: u32, val: u64) {
    if crate::x86::cpl() == 0 {
        unsafe { crate::x86::wrmsr(msr, val); }
    } else {
        crate::calls::arch_wrmsr(msr, val);
    }
}

pub(crate) fn lapic_write(off: u32, val: u32) {
    if LAPIC_X2.load(Ordering::Relaxed) {
        msr_write(0x800 + (off >> 4), val as u64);
    } else {
        unsafe { core::ptr::write_volatile((LAPIC_MMIO_VA + off as usize) as *mut u32, val); }
    }
}

pub(crate) fn lapic_read(off: u32) -> u32 {
    if LAPIC_X2.load(Ordering::Relaxed) {
        msr_read(0x800 + (off >> 4)) as u32
    } else {
        unsafe { core::ptr::read_volatile((LAPIC_MMIO_VA + off as usize) as *const u32) }
    }
}

pub(crate) fn map_mmio_page(va: usize, phys: u64) {
    crate::paging::map_kernel_page(
        va / crate::paging::PAGE_SIZE,
        phys / crate::paging::PAGE_SIZE as u64,
        crate::paging::flags::CACHE_DISABLE,
    );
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
    && IOAPIC_MMIO_VA + crate::paging::PAGE_SIZE <= arch_abi::USB_WINDOW_BASE);
static IOAPIC_READY: core::cell::SyncUnsafeCell<bool> = core::cell::SyncUnsafeCell::new(false);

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
    if LAPIC_X2.load(Ordering::Relaxed) {
        msr_read(0x802) as u32
    } else {
        lapic_read(0x20) >> 24
    }
}

pub(crate) fn ioapic_route(gsi: u8, vector: u8) {
    let restore_if = crate::x86::interrupts_enabled();
    crate::x86::cli();
    unsafe {
        if !*IOAPIC_READY.get() {
            map_mmio_page(IOAPIC_MMIO_VA, IOAPIC_PHYS);
            *IOAPIC_READY.get() = true;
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
// Synchronous Ring-1 IRQ drain (Ring 0 already ACKed/masked the controller)
// ============================================================================

/// Drain only timer IRQ 0 (used by the boot-time timer delivery self-test so
/// pending device IRQs remain queued for Ring 1's event loop).
pub(crate) fn drain_timer_irq() {
    if arch_x86::traps::take_pending_timer_irq() {
        IRQ0_HANDLED.fetch_add(1, Ordering::Relaxed);
        crate::clock::on_timer_irq(now(false));
    }
}

/// Drain all pending hardware IRQs queued by Ring 0 and pass device/MSI IRQs
/// synchronously to `consume` (called by the Ring-1 kernel loop).
pub fn drain_pending_irqs(mut consume: impl FnMut(Irq, u64)) -> bool {
    let mut bits = arch_x86::traps::take_pending_irqs();
    if bits == 0 {
        return false;
    }
    let timestamp_ns = now(false);
    while bits != 0 {
        let bit = bits.trailing_zeros() as u8;
        bits &= bits - 1;
        let vector = IRQ_OFFSET + bit;
        if vector >= MSI_VECTOR_BASE {
            consume(Irq::Msi(vector - MSI_VECTOR_BASE), timestamp_ns);
        } else if bit == 0 {
            IRQ0_HANDLED.fetch_add(1, Ordering::Relaxed);
            crate::clock::on_timer_irq(timestamp_ns);
        } else {
            consume(Irq::Hw(bit), timestamp_ns);
        }
    }
    true
}

/// Unmask an ISA IRQ previously left masked by `ack_irq_controller`.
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

pub(crate) fn interrupt_processor(processor: u32) {
    if LAPIC_X2.load(Ordering::Relaxed) {
        msr_write(0x830, (u64::from(processor) << 32) | u64::from(LAPIC_TIMER_VECTOR));
    } else {
        while lapic_read(0x300) & (1 << 12) != 0 { core::hint::spin_loop(); }
        lapic_write(0x310, processor << 24);
        lapic_write(0x300, LAPIC_TIMER_VECTOR);
    }
}
