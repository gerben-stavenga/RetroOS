//! Device-owned input storage. CPU interruption and queued data are independent.

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

const CAPACITY: usize = 256;
struct Slot {
    ready: AtomicBool,
    header: AtomicU32,
    motion: AtomicU32,
    timestamp_low: AtomicU32,
    timestamp_high: AtomicU32,
}

impl Slot {
    const fn new() -> Self {
        Self {
            ready: AtomicBool::new(false),
            header: AtomicU32::new(0),
            motion: AtomicU32::new(0),
            timestamp_low: AtomicU32::new(0),
            timestamp_high: AtomicU32::new(0),
        }
    }

    fn publish(&self, event: crate::Irq, timestamp: u64) {
        use crate::Irq;
        let (tag, value, motion) = match event {
            Irq::Key(key) => (0u32, u32::from(key.to_u16()), 0),
            Irq::Hw(line) => (1, u32::from(line), 0),
            Irq::Msi(source) => (2, u32::from(source), 0),
            Irq::Mouse { dx, dy, buttons } => {
                (3, u32::from(buttons), u32::from(dx as u16) | (u32::from(dy as u16) << 16))
            }
        };
        self.header.store((tag << 16) | value, Ordering::Relaxed);
        self.motion.store(motion, Ordering::Relaxed);
        self.timestamp_low.store(timestamp as u32, Ordering::Relaxed);
        self.timestamp_high.store((timestamp >> 32) as u32, Ordering::Relaxed);
        self.ready.store(true, Ordering::Release);
    }

    fn read(&self) -> (crate::Irq, u64) {
        use crate::Irq;
        let header = self.header.load(Ordering::Relaxed);
        let value = (header & 0xFFFF) as u16;
        let event = match header >> 16 {
            0 => Irq::Key(crate::KeyEvent::from_u16(value)),
            1 => Irq::Hw(value as u8),
            2 => Irq::Msi(value as u8),
            3 => {
                let motion = self.motion.load(Ordering::Relaxed);
                Irq::Mouse { dx: motion as i16, dy: (motion >> 16) as i16, buttons: value as u8 }
            }
            _ => unreachable!("invalid device event"),
        };
        let timestamp = u64::from(self.timestamp_low.load(Ordering::Relaxed))
            | (u64::from(self.timestamp_high.load(Ordering::Relaxed)) << 32);
        (event, timestamp)
    }
}

// Exclusive reservation and ready publication keep each event and timestamp
// together. The payload uses 32-bit atomics so producers never take a lock.
static INPUT: [Slot; CAPACITY] = [const { Slot::new() }; CAPACITY];
static READ: AtomicUsize = AtomicUsize::new(0);
static WRITE: AtomicUsize = AtomicUsize::new(0);
static DRAINING: AtomicBool = AtomicBool::new(false);

/// Device interrupt/host input sink. Allocation-free and never waits for a
/// consumer (which may be the interrupted thread). A full queue drops new input.
pub fn post(event: crate::Irq, timestamp_ns: u64) {
    let Ok(position) = WRITE.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |write| {
        (write.wrapping_sub(READ.load(Ordering::Acquire)) < CAPACITY)
            .then_some(write.wrapping_add(1))
    }) else { return; };
    let slot = &INPUT[position % CAPACITY];
    slot.publish(event, timestamp_ns);
}

fn drain(mut consume: impl FnMut(crate::Irq, u64)) {
    if DRAINING.swap(true, Ordering::Acquire) { return; }
    // Snapshot the boundary: callbacks or interrupt producers can post without
    // extending this drain indefinitely.
    let end = WRITE.load(Ordering::Relaxed);
    let mut position = READ.load(Ordering::Relaxed);
    while position != end {
        let slot = &INPUT[position % CAPACITY];
        if !slot.ready.load(Ordering::Acquire) { break; }
        let (event, timestamp) = slot.read();
        slot.ready.store(false, Ordering::Relaxed);
        position = position.wrapping_add(1);
        READ.store(position, Ordering::Release);
        consume(event, timestamp);
    }
    DRAINING.store(false, Ordering::Release);
}

/// Loop-owned storage for discrete events, retained across guest exits.
/// Timer alarms return directly from execute and never enter this queue; input bursts reuse the capacity from the preceding burst.
#[derive(Default)]
pub struct PendingEvents {
    pub events: alloc::vec::Vec<crate::Irq>,
}

/// Drain hardware IRQs queued by Ring 0 directly in the Ring-1 kernel loop.
pub fn drain_hardware_irqs() {
    #[cfg(target_arch = "x86")]
    crate::arch::irq::drain_pending_irqs(|event, timestamp_ns| match event {
        crate::Irq::Hw(1) => {
            if let Some(ev) = crate::kernel::drivers::ps2::on_keyboard_irq() {
                post(ev, timestamp_ns);
            }
            crate::arch::irq::isa_unmask_irq(1);
        }
        crate::Irq::Hw(12) => {
            if let Some(ev) = crate::kernel::drivers::ps2::on_mouse_irq() {
                post(ev, timestamp_ns);
            }
            crate::arch::irq::isa_unmask_irq(12);
        }
        other => post(other, timestamp_ns),
    });
}

impl PendingEvents {
    #[inline(never)]
    pub fn drain(&mut self) {
        drain_hardware_irqs();
        self.events.clear();
        drain(|event, timestamp_ns| {
            crate::kernel::random::interrupt_event(&event, timestamp_ns);
            self.push(event);
        });
    }

    fn push(&mut self, event: crate::Irq) {
        self.events.push(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_queue_preserves_order_timestamps_and_handles_full_and_reentrant_posts() {
        extern crate std;
        // Concurrent host devices reserve distinct slots; each producer's
        // arrival order and timestamps survive publication.
        let producers: alloc::vec::Vec<_> = (0..4).map(|device| std::thread::spawn(move || {
            for timestamp in 0..32 { post(crate::Irq::Hw(device), timestamp); }
        })).collect();
        for producer in producers { producer.join().unwrap(); }
        let mut expected = [0; 4];
        drain(|event, timestamp| {
            let crate::Irq::Hw(device) = event else { panic!("unexpected input") };
            assert_eq!(timestamp, expected[device as usize]);
            expected[device as usize] += 1;
        });
        assert_eq!(expected, [32; 4]);
        // Exercise wraparound, capacity and posts from inside a consumer.
        let a_down = crate::KeyEvent::press(0x1e);
        let a_up = crate::KeyEvent::release(0x1e);
        for _ in 0..3 {
            for timestamp in 0..CAPACITY as u64 { post(crate::Irq::Key(a_down), timestamp); }
            post(crate::Irq::Key(crate::KeyEvent::press(0xff)), 999); // full: drop new input
            let mut expected = 0;
            drain(|event, timestamp| {
                assert!(matches!(event, crate::Irq::Key(k) if k == a_down));
                assert_eq!(timestamp, expected);
                expected += 1;
                if timestamp == 0 { post(crate::Irq::Key(a_up), 1000); }
            });
            assert_eq!(expected, CAPACITY as u64);
            let mut received = 0;
            drain(|event, timestamp| {
                assert!(matches!(event, crate::Irq::Key(k) if k == a_up));
                assert_eq!(timestamp, 1000);
                received += 1;
            });
            assert_eq!(received, 1);
        }
    }

    #[test]
    fn slot_preserves_signed_motion_and_full_timestamp() {
        let slot = Slot::new();
        let time = 0xabcd_1234_9876_ffff;
        slot.publish(crate::Irq::Mouse { dx: i16::MIN, dy: i16::MAX, buttons: u8::MAX }, time);
        let (event, timestamp) = slot.read();
        assert!(matches!(event, crate::Irq::Mouse { dx: i16::MIN, dy: i16::MAX, buttons: u8::MAX }));
        assert_eq!(timestamp, time);
    }

    #[test]
    fn input_order_and_storage_survive_repeated_drains() {
        let mut pending = PendingEvents::default();
        let a_down = crate::KeyEvent::press(0x1e);
        let a_up = crate::KeyEvent::release(0x1e);
        pending.push(crate::Irq::Key(a_down));
        pending.push(crate::Irq::Hw(5));
        pending.push(crate::Irq::Key(a_up));
        assert!(matches!(pending.events.as_slice(),
            [crate::Irq::Key(k1), crate::Irq::Hw(5), crate::Irq::Key(k2)] if *k1 == a_down && *k2 == a_up));
        let capacity = pending.events.capacity();
        let storage = pending.events.as_ptr();
        pending.events.clear();
        pending.push(crate::Irq::Key(crate::KeyEvent::press(0x30)));
        assert_eq!(pending.events.capacity(), capacity);
        assert_eq!(pending.events.as_ptr(), storage);
    }
}
