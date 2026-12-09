//! i8042 PS/2 keyboard (IRQ 1) and mouse (IRQ 12) driver.
//!
//! Reads port `0x60` via `kernel::portio` when Ring 1 drains `Irq::Hw(1)` /
//! `Irq::Hw(12)` and decodes them into `Irq::Key` / `Irq::Mouse`.

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU8, Ordering};
use lib::{Irq, Ps2Decoder};
use spin::Mutex;

static PS2_KBD: Mutex<Ps2Decoder> = Mutex::new(Ps2Decoder::new());
static MOUSE_PACKET: [AtomicU8; 3] = [const { AtomicU8::new(0) }; 3];
static MOUSE_PACKET_IDX: AtomicU8 = AtomicU8::new(0);

/// Drain all pending bytes from the i8042 output buffer (routing AUX bytes
/// to the mouse decoder and keyboard bytes to the keyboard decoder).
pub fn drain_i8042(mut emit: impl FnMut(Irq)) {
    for _ in 0..64 {
        let status = crate::kernel::portio::inb(0x64);
        if status & 0x01 == 0 {
            break;
        }
        let byte = crate::kernel::portio::inb(0x60);
        if status & 0x20 != 0 {
            if let Some(ev) = feed_mouse(byte) {
                emit(ev);
            }
        } else if let Some(ev) = PS2_KBD.lock().feed(byte).map(Irq::Key) {
            emit(ev);
        }
    }
}

fn feed_mouse(byte: u8) -> Option<Irq> {
    let idx = MOUSE_PACKET_IDX.load(Ordering::Relaxed);
    if idx == 0 && byte & 0x08 == 0 {
        return None;
    }
    MOUSE_PACKET[idx as usize].store(byte, Ordering::Relaxed);
    if idx == 2 {
        let b0 = MOUSE_PACKET[0].load(Ordering::Relaxed);
        let b1 = MOUSE_PACKET[1].load(Ordering::Relaxed);
        let b2 = MOUSE_PACKET[2].load(Ordering::Relaxed);
        let dx = b1 as i16 - if b0 & 0x10 != 0 { 0x100 } else { 0 };
        let dy = -(b2 as i16 - if b0 & 0x20 != 0 { 0x100 } else { 0 });
        MOUSE_PACKET_IDX.store(0, Ordering::Relaxed);
        Some(Irq::Mouse { dx, dy, buttons: b0 & 0x07 })
    } else {
        MOUSE_PACKET_IDX.store(idx + 1, Ordering::Relaxed);
        None
    }
}
