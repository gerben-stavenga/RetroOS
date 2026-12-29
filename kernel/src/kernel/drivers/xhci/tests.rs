use lib::keyboard::{REPEAT_DELAY_NS, REPEAT_INTERVAL_NS};
mod input {
    extern crate std;
    std::thread_local! {
        pub static KEYS: std::cell::RefCell<alloc::vec::Vec<crate::KeyEvent>> = const { std::cell::RefCell::new(alloc::vec::Vec::new()) };
        pub static MOUSE: std::cell::RefCell<alloc::vec::Vec<(i16, i16, u8)>> = const { std::cell::RefCell::new(alloc::vec::Vec::new()) };
    }
}

pub(super) fn platform() -> super::Platform {
    super::Platform {
        pci_read32: |_, _, _, _| panic!("PCI read in host test"),
        pci_enable_memory: |_, _, _| panic!("PCI write in host test"),
        pci_enable_bus_master: |_, _, _| panic!("PCI bus master in host test"),
        map_uncached: |_, _| panic!("mapping in host test"),
        allocate_dma: |_| panic!("physical allocation in host test"),
        now: || panic!("clock in host test"),
        push_key: |key| input::KEYS.with(|keys| keys.borrow_mut().push(key)),
        push_mouse: |x, y, buttons| input::MOUSE.with(|events| events.borrow_mut().push((x, y, buttons))),
    }
}

use super::*;

struct Fixture {
    controller: Controller,
    _dma: alloc::vec::Vec<u64>,
    _mmio: alloc::vec::Vec<u64>,
}

impl Fixture {
    fn new() -> Self {
        let mut dma = alloc::vec![0u64; DMA_PAGES * 4096 / 8];
        let mut mmio = alloc::vec![0u64; 4096 / 8];
        let mut controller = Controller::new(0, (0, 0, 0));
        controller.dma = Some(unsafe {
            crate::kernel::drivers::dma::Region::test_mapping(
                dma.as_mut_ptr().cast(),
                0x100000,
                dma.len() * 8,
            )
        });
        controller.dma_phys = 0x100000;
        controller.mmio = Some(unsafe {
            crate::kernel::drivers::dma::Mmio::test_mapping(
                mmio.as_mut_ptr().cast(),
                mmio.len() * 8,
            )
        });
        controller.rt = 0x100;
        controller.db = 0x200;
        Self {
            controller,
            _dma: dma,
            _mmio: mmio,
        }
    }

    fn pipe(&mut self, index: usize, slot: u32, dci: u32, len: usize) {
        let c = &mut self.controller;
        c.init_int_ring(index);
        c.pipes[index].pipe = index;
        c.pipes[index].ready = true;
        c.pipes[index].slot = slot;
        c.pipes[index].dci = dci;
        c.pipes[index].report_len = len;
    }

    fn event(&mut self, index: usize, kind: u32, slot: u32, dci: u32, cc: u32, residual: u32) {
        let c = &self.controller;
        let off = EVT_OFF + index * 16;
        c.dma().write32(off + 8, (cc << 24) | residual);
        c.dma().write32(off + 12, c.evt_cycle | (kind << 10) | (dci << 16) | (slot << 24));
    }

    fn report(&mut self, index: usize, bytes: &[u8]) {
        self.controller.dma().write_bytes(report_off(index), bytes);
    }
}

#[test]
fn boot_mouse_report_preserves_signed_motion_and_buttons() {
    let mut report = [0u8; 16];
    report[..4].copy_from_slice(&[0b101, 0xfe, 0x7f, 1]);
    assert_eq!(decode_mouse_report(&report, 4), Some((-2, 127, 0b101)));
    assert_eq!(decode_mouse_report(&report, 2), None);
}

#[test]
fn setup_finishes_before_any_keyboard_or_mouse_transfer_is_published() {
    let mut f = Fixture::new();
    // A composite KVM uses one slot and separate keyboard/mouse endpoints.
    f.pipe(0, 1, 3, 8);
    f.pipe(MOUSE_PIPE, 1, 5, 8);
    // Setup can consume command completions, but no report has been submitted.
    f.event(0, 33, 1, 0, 1, 0);
    assert_eq!(f.controller.wait_event(33), Some((1, 1)));
    assert!(f.controller.pipes.iter().all(|p| p.enq == 0));
    f.controller.start_pipes();
    assert_eq!(f.controller.pipes[0].enq, 1);
    assert_eq!(f.controller.pipes[MOUSE_PIPE].enq, 1);
    assert!(f.controller.pipes[1..MOUSE_PIPE].iter().all(|p| p.enq == 0));
    f.report(0, &[0, 0, 4, 0, 0, 0, 0, 0]);
    f.report(MOUSE_PIPE, &[1, 2, 3]);
    f.event(1, 32, 1, 3, 1, 0);
    f.event(2, 32, 1, 5, 13, 5);
    f.controller.poll();
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [crate::KeyEvent::press(0x1e)]));
    input::MOUSE.with(|events| assert_eq!(*events.borrow(), [(2, 3, 1)]));
    assert_eq!(f.controller.pipes[0].enq, 2);
    assert_eq!(f.controller.pipes[MOUSE_PIPE].enq, 2);
}

#[test]
fn short_mouse_report_does_not_invent_motion_or_release_buttons() {
    let mut f = Fixture::new();
    f.pipe(MOUSE_PIPE, 1, 5, 8);
    f.controller.start_pipes();
    f.report(MOUSE_PIPE, &[1, 20]);
    f.event(0, 32, 1, 5, 13, 6); // only two bytes actually received
    f.controller.poll();
    input::MOUSE.with(|events| assert!(events.borrow().is_empty()));
    assert_eq!(f.controller.pipes[MOUSE_PIPE].enq, 2);
}

#[test]
fn every_mouse_pipe_delivers_and_wraps_without_an_idle_mouse_releasing_buttons() {
    let mut f = Fixture::new();
    for index in 0..DEVICE_LANES {
        f.pipe(MOUSE_PIPE + index, index as u32 + 1, 5, 8);
    }
    f.controller.start_pipes();
    // The first, idle composite interface must not suppress any later mouse.
    let mut event = 0;
    for _ in 0..HID_RING_TRBS + 1 {
        for index in 1..DEVICE_LANES {
            f.report(MOUSE_PIPE + index, &[1, index as u8, 0xfe]);
            f.event(event, 32, index as u32 + 1, 5, 13, 5);
            f.controller.poll();
            event = (event + 1) % RING_TRBS;
        }
    }
    f.report(MOUSE_PIPE, &[0, 0, 0]);
    f.event(event, 32, 1, 5, 13, 5);
    f.controller.poll();
    input::MOUSE.with(|events| {
        let events = events.borrow();
        assert_eq!(events.len(), (HID_RING_TRBS + 1) * (DEVICE_LANES - 1) + 1);
        for (index, &(dx, dy, buttons)) in events[..events.len() - 1].iter().enumerate() {
            assert_eq!((dx, dy, buttons), ((index % (DEVICE_LANES - 1) + 1) as i16, -2, 1));
        }
        assert_eq!(events.last(), Some(&(0, 0, 1)));
    });
    // Releasing the last held button releases the combined button state.
    for index in 1..DEVICE_LANES {
        f.report(MOUSE_PIPE + index, &[0, 0, 0]);
        event += 1;
        f.event(event, 32, index as u32 + 1, 5, 13, 5);
        f.controller.poll();
    }
    input::MOUSE.with(|events| assert_eq!(events.borrow().last(), Some(&(0, 0, 0))));
}

#[test]
fn mouse_buttons_from_another_controller_survive_idle_reports() {
    let mut f = Fixture::new();
    f.pipe(MOUSE_PIPE, 1, 3, 8);
    f.controller.start_pipes();
    f.report(MOUSE_PIPE, &[2, 4, 0]);
    f.event(0, 32, 1, 3, 13, 5);
    f.controller.poll_with_buttons(1, 0);
    f.report(MOUSE_PIPE, &[0, 0, 0]);
    f.event(1, 32, 1, 3, 13, 5);
    f.controller.poll_with_buttons(1, 0);
    input::MOUSE.with(|events| assert_eq!(*events.borrow(), [(4, 0, 3), (0, 0, 1)]));
}

#[test]
fn boot_keyboard_layout_is_independent_of_endpoint_packet_size() {
    let mut f = Fixture::new();
    f.pipe(0, 1, 3, 16);
    f.controller.start_pipes();
    // An eight-byte report on a sixteen-byte endpoint remains a boot report.
    f.report(0, &[2, 0, 4, 0, 0, 0, 0, 0]);
    f.event(0, 32, 1, 3, 13, 8);
    f.controller.poll();
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [
        crate::KeyEvent::press(0x2a),
        crate::KeyEvent::press(0x1e),
    ]));
    // A truncated next report must leave both held keys intact.
    f.report(0, &[0, 0]);
    f.event(1, 32, 1, 3, 13, 14);
    f.controller.poll();
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [
        crate::KeyEvent::press(0x2a),
        crate::KeyEvent::press(0x1e),
    ]));
    f.report(0, &[0; 8]);
    f.event(2, 32, 1, 3, 13, 8);
    f.controller.poll();
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [
        crate::KeyEvent::press(0x2a),
        crate::KeyEvent::press(0x1e),
        crate::KeyEvent::release(0x2a),
        crate::KeyEvent::release(0x1e),
    ]));
}

#[test]
fn legacy_report_id_keyboard_keeps_its_layout_for_short_packets() {
    let mut f = Fixture::new();
    f.pipe(0, 1, 3, 16);
    f.controller.pipes[0].keyboard_report_id = true;
    f.controller.start_pipes();
    f.report(0, &[1, 2, 4, 0, 0, 0, 0, 0]);
    f.event(0, 32, 1, 3, 13, 8);
    f.controller.poll();
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [
        crate::KeyEvent::press(0x2a),
        crate::KeyEvent::press(0x1e),
    ]));
    f.report(0, &[2, 0, 0, 0, 0, 0, 0, 0]); // unrelated consumer report
    f.event(1, 32, 1, 3, 13, 8);
    f.controller.poll();
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [
        crate::KeyEvent::press(0x2a),
        crate::KeyEvent::press(0x1e),
    ]));
}

#[test]
fn rollover_preserves_held_keys_until_a_valid_report() {
    let mut previous = [0; 16];
    let mut report = [0; 16];
    report[2] = 4;
    Controller::process_keyboard_report(&mut previous, &report, 8, false);
    report[2..8].fill(1);
    Controller::process_keyboard_report(&mut previous, &report, 8, false);
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [crate::KeyEvent::press(0x1e)]));
    Controller::process_keyboard_report(&mut previous, &[0; 16], 8, false);
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [
        crate::KeyEvent::press(0x1e),
        crate::KeyEvent::release(0x1e),
    ]));
}

#[test]
fn held_arrow_repeats_without_reports_and_release_at_deadline_stops_it() {
    let mut f = Fixture::new();
    let right_down = crate::KeyEvent::from_scan(0x4d, true, true);
    let right_up = crate::KeyEvent::from_scan(0x4d, true, false);
    f.pipe(0, 1, 3, 8);
    f.controller.start_pipes();
    f.report(0, &[0, 0, 0x4f, 0, 0, 0, 0, 0]); // Right
    f.event(0, 32, 1, 3, 1, 0);
    f.controller.poll_with_buttons(0, 0);
    f.controller.poll_with_buttons(0, REPEAT_DELAY_NS - 1);
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [right_down]));
    f.controller.poll_with_buttons(0, REPEAT_DELAY_NS);
    f.controller.poll_with_buttons(0, REPEAT_DELAY_NS + REPEAT_INTERVAL_NS - 1);
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [right_down, right_down]));
    f.controller.poll_with_buttons(0, REPEAT_DELAY_NS + REPEAT_INTERVAL_NS);
    f.report(0, &[0; 8]);
    f.event(1, 32, 1, 3, 1, 0);
    f.controller.poll_with_buttons(0, REPEAT_DELAY_NS + 2 * REPEAT_INTERVAL_NS);
    f.controller.poll_with_buttons(0, REPEAT_DELAY_NS * 10);
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(),
        [right_down, right_down, right_down, right_up]));
}

#[test]
fn unchanged_keyboard_reports_do_not_restart_repeat_delay() {
    let mut f = Fixture::new();
    f.pipe(0, 1, 3, 8);
    f.controller.start_pipes();
    for event in 0..3 {
        f.report(0, &[0, 0, 4, 0, 0, 0, 0, 0]);
        f.event(event, 32, 1, 3, 1, 0);
        f.controller.poll_with_buttons(0, event as u64 * REPEAT_DELAY_NS / 2);
    }
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [
        crate::KeyEvent::press(0x1e),
        crate::KeyEvent::press(0x1e),
    ]));
}

#[test]
fn newest_key_repeats_while_modifier_and_lock_keys_do_not_arm_repeat() {
    let mut repeat = KeyRepeat::empty();
    update_key_repeat(&mut repeat, &[], &[4], 0); // A
    update_key_repeat(&mut repeat, &[4], &[4, 5], 100); // B takes over
    update_key_repeat(&mut repeat, &[4, 5], &[4, 5, 0x39, 0x47, 0x53], 200);
    assert_eq!(repeat.poll(REPEAT_DELAY_NS), None);
    assert_eq!(repeat.poll(REPEAT_DELAY_NS + 100), Some((0x30, false)));
    update_key_repeat(&mut repeat, &[4, 5], &[4], REPEAT_DELAY_NS + 200);
    assert_eq!(repeat.poll(REPEAT_DELAY_NS * 10), None);
    update_key_repeat(&mut repeat, &[], &[0x39, 0x47, 0x53], 0);
    assert_eq!(repeat.poll(REPEAT_DELAY_NS), None);
}

#[test]
fn invalid_or_unrelated_reports_preserve_the_repeat_of_a_held_key() {
    let mut f = Fixture::new();
    f.pipe(0, 1, 3, 16);
    f.controller.pipes[0].keyboard_report_id = true;
    f.controller.start_pipes();
    for (event, report) in [[1, 0, 0x52, 0], [2, 0, 0, 0], [1, 0, 1, 1]].iter().enumerate() {
        f.report(0, report);
        f.event(event, 32, 1, 3, 13, 12);
        f.controller.poll_with_buttons(0, event as u64 * REPEAT_DELAY_NS / 2);
    }
    let up = crate::KeyEvent::from_scan(0x48, true, true);
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [up, up]));
}

#[test]
fn failed_keyboard_transfer_stops_repeat() {
    let mut f = Fixture::new();
    f.pipe(0, 1, 3, 8);
    f.controller.start_pipes();
    f.report(0, &[0, 0, 4, 0, 0, 0, 0, 0]);
    f.event(0, 32, 1, 3, 1, 0);
    f.controller.poll();
    f.event(1, 32, 1, 3, 6, 0);
    f.controller.poll_with_buttons(0, REPEAT_DELAY_NS);
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(), [crate::KeyEvent::press(0x1e)]));
}

#[test]
fn repeat_deadline_wraps_and_late_poll_does_not_flood_input() {
    let mut repeat = KeyRepeat::empty();
    let start = u64::MAX - REPEAT_DELAY_NS / 2;
    update_key_repeat(&mut repeat, &[], &[4], start);
    assert_eq!(repeat.poll(start), None);
    assert_eq!(repeat.poll(start.wrapping_add(REPEAT_DELAY_NS - 1)), None);
    assert_eq!(repeat.poll(start.wrapping_add(REPEAT_DELAY_NS)), Some((0x1e, false)));
    assert_eq!(repeat.poll(REPEAT_DELAY_NS * 10), Some((0x1e, false)));
    assert_eq!(repeat.poll(REPEAT_DELAY_NS * 10), None);
}

#[test]
fn boot_interfaces_negotiate_protocol_before_configuring_endpoints() {
    for (role, pipe) in [(HidRole::Keyboard, 0), (HidRole::Mouse, MOUSE_PIPE)] {
        let mut f = Fixture::new();
        let ep = EpInfo {
            iface: 3,
            boot: true,
            ep: 1,
            mps: 16,
            interval: 10,
        };
        let dev = PortDevice {
            lane: 0,
            port: 1,
            speed: 2,
            dev_class: 0,
            cfg_value: 1,
            keyboard: None,
            mouse: None,
        };
        f.event(0, 32, 1, 1, 1, 0); // SET_PROTOCOL
        f.event(1, 32, 1, 1, 1, 0); // SET_IDLE
        f.event(2, 33, 1, 0, 1, 0); // Configure Endpoint
        assert!(f.controller.configure_hid(1, &dev, ep, role, pipe, 32));
        let setup = f.controller.dma().read64(ep0_off(0));
        assert_eq!(setup, 0x0000_0003_0000_0b21); // interface 3, protocol 0
        assert!(!f.controller.pipes[pipe].keyboard_report_id);
        assert_eq!(f.controller.pipes[pipe].enq, 0);
        assert_eq!(f.controller.evt_deq, 3);
    }
}

#[test]
fn failed_boot_protocol_request_does_not_publish_an_input_pipe() {
    let mut f = Fixture::new();
    let ep = EpInfo {
        iface: 0,
        boot: true,
        ep: 1,
        mps: 8,
        interval: 10,
    };
    let dev = PortDevice {
        lane: 0,
        port: 1,
        speed: 2,
        dev_class: 0,
        cfg_value: 1,
        keyboard: None,
        mouse: None,
    };
    f.event(0, 32, 1, 1, 6, 0); // Stall Error
    assert!(
        !f.controller
            .configure_hid(1, &dev, ep, HidRole::Keyboard, 0, 32)
    );
    assert_eq!(f.controller.cmd_enq, 0);
    assert!(!f.controller.pipes[0].ready);
}

#[test]
fn downstream_address_context_keeps_route_and_transaction_translator() {
    for stride in [32, 64] {
        let mut f = Fixture::new();
        let route = Route::root(7)
            .child(3, 4, 3, 1)
            .unwrap()
            .child(2, 5, 1, 2)
            .unwrap();
        f.event(0, 33, 6, 0, 1, 0);
        assert!(f.controller.address_device(6, 7, route, 2, stride));
        let ctx = INCTX_OFF + stride;
        assert_eq!(f.controller.dma().read32(ctx), (1 << 27) | (2 << 20) | 0x23);
        assert_eq!(f.controller.dma().read32(ctx + 4), 7 << 16);
        assert_eq!(f.controller.dma().read32(ctx + 8), 4 | (3 << 8));
        assert_eq!(
            f.controller.dma().read64(DCBAA_OFF + 6 * 8),
            f.controller.dma_phys + device_context_off(7) as u64
        );
    }
}

#[test]
fn every_device_lane_can_deliver_keyboard_reports() {
    let mut f = Fixture::new();
    for index in 0..KEYBOARD_PIPES {
        f.pipe(index, index as u32 + 1, 3, 8);
    }
    f.controller.start_pipes();
    for index in 0..KEYBOARD_PIPES {
        f.report(index, &[0, 0, 4 + index as u8, 0, 0, 0, 0, 0]);
        f.event(index, 32, index as u32 + 1, 3, 1, 0);
    }
    f.controller.poll();
    input::KEYS.with(|keys| assert_eq!(*keys.borrow(),
        [0x1e, 0x30, 0x2e, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26]
            .map(crate::KeyEvent::press)));
    input::MOUSE.with(|events| assert!(events.borrow().is_empty()));
    assert!(f.controller.pipes[..KEYBOARD_PIPES].iter().all(|p| p.enq == 2));
}
