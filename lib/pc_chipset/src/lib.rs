//! Shared `no_std` PC chipset state (`vPIC`, `vPIT`, `vKBD`, `vRTC`) living on a
//! single 4 KiB page shared between Ring-3 `DOS.DLL` and the kernel.
#![no_std]

pub mod vkbd;
pub mod vpic;
pub mod vpit;
pub mod vrtc;

pub use vkbd::VirtualKeyboard;
pub use vpic::VirtualPic;
pub use vpit::VirtualPit;
pub use vrtc::VirtualRtc;

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

/// 4 KiB page shared between Ring-3 `DOS.DLL` (`DOS_CHIPSET_PAGE_BASE`) and
/// the kernel's `PcMachine`. All fields use fixed-width `#[repr(C)]` types so
/// 32-bit `DOS.DLL` and 64-bit hosted builds share the exact same layout.
#[repr(C, align(4096))]
pub struct PcChipset {
    pub vpic: VirtualPic,
    pub vpit: VirtualPit,
    pub vkbd: VirtualKeyboard,
    pub vrtc: VirtualRtc,
    armed_deadline_lo: AtomicU32,
    armed_deadline_hi: AtomicU32,
    pub cmos_index: u8,
    pub sb_hw_present: u8,
    pub active: u8,
    _pad: [u8; 5],
}

const _: () = assert!(core::mem::size_of::<PcChipset>() == 4096);

impl PcChipset {
    pub const fn new_zeroed() -> Self {
        Self {
            vpic: VirtualPic::new(),
            vpit: VirtualPit::new_at(0),
            vkbd: VirtualKeyboard::new(),
            vrtc: VirtualRtc::new_at(0),
            armed_deadline_lo: AtomicU32::new(0),
            armed_deadline_hi: AtomicU32::new(0),
            cmos_index: 0,
            sb_hw_present: 0,
            active: 0,
            _pad: [0; 5],
        }
    }

    pub const fn new_at(now_ns: u64, sb_hw_present: bool) -> Self {
        Self {
            vpic: VirtualPic::new(),
            vpit: VirtualPit::new_at(now_ns),
            vkbd: VirtualKeyboard::new(),
            vrtc: VirtualRtc::new_at(now_ns),
            armed_deadline_lo: AtomicU32::new(u32::MAX),
            armed_deadline_hi: AtomicU32::new(u32::MAX),
            cmos_index: 0,
            sb_hw_present: sb_hw_present as u8,
            active: 1,
            _pad: [0; 5],
        }
    }

    #[inline]
    pub fn armed_deadline_ns(&self) -> u64 {
        u64::from(self.armed_deadline_lo.load(Ordering::Relaxed))
            | (u64::from(self.armed_deadline_hi.load(Ordering::Relaxed)) << 32)
    }

    #[inline]
    pub fn set_armed_deadline_ns(&self, ns: u64) {
        self.armed_deadline_lo.store(ns as u32, Ordering::Relaxed);
        self.armed_deadline_hi.store((ns >> 32) as u32, Ordering::Relaxed);
    }

    #[inline]
    pub fn kbd_irq_busy(&self) -> bool {
        self.vpic.in_service(1)
            || ((self.vpic.master_imr() & 0x02) == 0 && (self.vpic.irr_mask() & 0x02) != 0)
    }

    pub fn next_deadline_ns(&self) -> u64 {
        let pit = self.vpit.irq_deadline_ns();
        let rtc = self.vrtc.irq_deadline_ns().unwrap_or(u64::MAX);
        let kbd = if !self.kbd_irq_busy() {
            self.vkbd.next_deadline().unwrap_or(u64::MAX)
        } else {
            u64::MAX
        };
        pit.min(rtc).min(kbd)
    }

    /// Reinterpret a page-aligned shared 4 KiB buffer as `&mut PcChipset`.
    /// Safety: caller must guarantee exclusive single-thread access to the page.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn from_page_mut(page: &[AtomicU8]) -> &mut Self {
        assert!(page.len() >= core::mem::size_of::<Self>());
        assert_eq!((page.as_ptr() as usize) % core::mem::align_of::<Self>(), 0);
        unsafe { &mut *(page.as_ptr() as *mut Self) }
    }

    /// Reinterpret a page-aligned shared 4 KiB buffer as `&PcChipset`.
    /// Safety: caller must guarantee no concurrent mutable reference.
    pub unsafe fn from_page(page: &[AtomicU8]) -> &Self {
        assert!(page.len() >= core::mem::size_of::<Self>());
        assert_eq!((page.as_ptr() as usize) % core::mem::align_of::<Self>(), 0);
        unsafe { &*(page.as_ptr() as *const Self) }
    }

    #[inline]
    fn pit_io<R>(&mut self, now_ns: u64, f: impl FnOnce(&mut VirtualPit) -> R) -> R {
        if self.vpit.take_pending_irqs(now_ns) > 0 {
            self.vpic.raise(0);
        }
        f(&mut self.vpit)
    }

    #[inline]
    fn sync_irq_sources(&mut self, now_ns: u64) {
        if self.vpit.take_pending_irqs(now_ns) > 0 {
            self.vpic.raise(0);
        }
        if self.vrtc.take_pending_irqs(now_ns) > 0 {
            self.vpic.raise(8);
        }
        if !self.kbd_irq_busy() && self.vkbd.try_surface(now_ns) {
            self.vpic.raise(1);
        }
    }

    /// Handle a byte `IN` on a PC chipset port (`0x20`/`0x21`/`0xA0`/`0xA1`,
    /// `0x40..=0x43`, `0x60`/`0x61`/`0x64`, `0x70`/`0x71`, `0x200..=0x20F`).
    /// Returns `None` if Ring 0 must handle it (e.g. non-A/B/C host CMOS or
    /// unmigrated device port).
    pub fn port_in(&mut self, port: u16, now_ns: u64) -> Option<u8> {
        if self.active == 0 {
            return None;
        }
        Some(match port {
            0x20 => {
                self.sync_irq_sources(now_ns);
                self.vpic.master_read_cmd()
            }
            0x21 => self.vpic.master_imr(),
            0xA0 => {
                self.sync_irq_sources(now_ns);
                self.vpic.slave_read_cmd()
            }
            0xA1 => self.vpic.slave_imr(),
            0x40 => self.pit_io(now_ns, |pit| pit.read_counter(0)),
            0x41 => 0,
            0x42 => self.pit_io(now_ns, |pit| pit.read_counter(2)),
            0x43 => 0xFF,
            0x60 => self.vkbd.read_port60(),
            0x61 => {
                let out = self.pit_io(now_ns, |pit| pit.ch2_output());
                (self.vkbd.read_port61() & !0x20) | if out { 0x20 } else { 0 }
            }
            0x64 => {
                if !self.kbd_irq_busy() && self.vkbd.try_surface(now_ns) {
                    self.vpic.raise(1);
                }
                if self.vkbd.has_data() { 1 } else { 0 }
            }
            0x70 => self.cmos_index,
            0x71 if VirtualRtc::owns(self.cmos_index) => {
                if self.vrtc.take_pending_irqs(now_ns) > 0 {
                    self.vpic.raise(8);
                }
                self.vrtc.read(self.cmos_index)
            }
            0x71 => match self.cmos_index {
                0x0E => 0x00,        // Diagnostic status: OK
                0x0F => 0x00,        // Shutdown status: normal
                0x10 => 0x40,        // Floppy drive A: 1.44M
                0x14 => 0x01,        // Equipment: 1 floppy, VGA
                0x15 => 0x80,        // Base memory low (640 KiB = 0x0280)
                0x16 => 0x02,        // Base memory high
                0x17 | 0x30 => 0x00, // Extended memory low (15 MiB = 0x3C00 KiB)
                0x18 | 0x31 => 0x3C, // Extended memory high
                0x32 => 0x20,        // Century BCD (20xx)
                _ => 0x00,
            },
            0x200..=0x20F => 0xFF,
            _ => return None,
        })
    }
}

/// Outcome of a PC chipset byte `OUT` handled in Ring 3 (`DOS.DLL`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PortOutResult {
    /// Fully handled in Ring 3; no Ring-0 notification needed.
    Handled,
    /// Handled in Ring 3; PIC/PIT/RTC state changed in a way that may have
    /// shortened `next_deadline_ns` or unmasked/retired a deliverable IRQ.
    SyncIrq,
    /// Port `0x42` write updated PIT channel 2 reload divisor.
    SpkDivisor(u16),
    /// Port `0x61` write changed PC speaker gate/data bits (`0..=1`).
    SpkGate(u8),
    /// Port `0x20` EOI retired `irq` while a physical Sound Blaster is present.
    SbEoi(u8),
    /// Port is not owned by `PcChipset`; decline to Ring 0.
    Declined,
}

impl PcChipset {
    /// Handle a byte `OUT` on a PC chipset port. Never rolls back chipset state;
    /// returns a `PortOutResult` indicating any Ring-0 side-effect needed.
    pub fn port_out_full(&mut self, port: u16, val: u8, now_ns: u64) -> PortOutResult {
        if self.active == 0 {
            return PortOutResult::Declined;
        }
        match port {
            0x20 => {
                let retired = self.vpic.master_ocw2(val);
                if self.sb_hw_present != 0
                    && let Some(irq) = retired
                {
                    return PortOutResult::SbEoi(irq);
                }
                let next_dl = self.next_deadline_ns();
                if next_dl < self.armed_deadline_ns() || self.vpic.peek().is_some() {
                    self.set_armed_deadline_ns(next_dl);
                    return PortOutResult::SyncIrq;
                }
            }
            0x21 => {
                self.vpic.set_master_imr(val);
                if self.vpic.peek().is_some() {
                    return PortOutResult::SyncIrq;
                }
            }
            0xA0 => {
                self.vpic.slave_ocw2(val);
                if self.vpic.peek().is_some() {
                    return PortOutResult::SyncIrq;
                }
            }
            0xA1 => {
                self.vpic.set_slave_imr(val);
                if self.vpic.peek().is_some() {
                    return PortOutResult::SyncIrq;
                }
            }
            0x40 => {
                self.pit_io(now_ns, |pit| pit.write_counter(0, val));
                let next_dl = self.next_deadline_ns();
                if next_dl < self.armed_deadline_ns() || self.vpic.peek().is_some() {
                    self.set_armed_deadline_ns(next_dl);
                    return PortOutResult::SyncIrq;
                }
            }
            0x41 => {}
            0x42 => {
                self.pit_io(now_ns, |pit| pit.write_counter(2, val));
                return PortOutResult::SpkDivisor(self.vpit.ch2_reload());
            }
            0x43 => {
                self.pit_io(now_ns, |pit| pit.write_command(val));
                let next_dl = self.next_deadline_ns();
                if next_dl < self.armed_deadline_ns() || self.vpic.peek().is_some() {
                    self.set_armed_deadline_ns(next_dl);
                    return PortOutResult::SyncIrq;
                }
            }
            0x60 => {
                self.vkbd.write_port60(val);
                let next_dl = self.next_deadline_ns();
                if next_dl < self.armed_deadline_ns() {
                    self.set_armed_deadline_ns(next_dl);
                    return PortOutResult::SyncIrq;
                }
            }
            0x61 => {
                let changed = (val ^ self.vkbd.port61) & 0x03 != 0;
                self.vkbd.write_port61(val);
                if changed {
                    return PortOutResult::SpkGate(val);
                }
            }
            0x64 => {}
            0x70 => self.cmos_index = val & 0x7F,
            0x71 if VirtualRtc::owns(self.cmos_index) => {
                if self.vrtc.take_pending_irqs(now_ns) > 0 {
                    self.vpic.raise(8);
                }
                self.vrtc.write(now_ns, self.cmos_index, val);
                let next_dl = self.next_deadline_ns();
                if next_dl < self.armed_deadline_ns() || self.vpic.peek().is_some() {
                    self.set_armed_deadline_ns(next_dl);
                    return PortOutResult::SyncIrq;
                }
            }
            0x71 => {}
            0x200..=0x20F => {}
            _ => return PortOutResult::Declined,
        }
        PortOutResult::Handled
    }
}
