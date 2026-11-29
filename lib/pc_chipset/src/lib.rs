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

    /// Handle a byte `IN` on a PC chipset port (`0x20`/`0x21`/`0xA0`/`0xA1`,
    /// `0x40..=0x43`, `0x60`/`0x61`/`0x64`, `0x70`/`0x71`, `0x200..=0x20F`).
    /// Returns `None` if Ring 0 must handle it (e.g. non-A/B/C host CMOS or
    /// unmigrated device port).
    pub fn port_in(&mut self, port: u16, now_ns: u64) -> Option<u8> {
        if self.active == 0 {
            return None;
        }
        Some(match port {
            0x20 => self.vpic.master_isr(),
            0x21 => self.vpic.master_imr(),
            0xA0 => self.vpic.slave_isr(),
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
                if !self.vpic.in_service(1) && self.vkbd.try_surface(now_ns) {
                    self.vpic.raise(1);
                }
                if self.vkbd.has_data() { 1 } else { 0 }
            }
            0x70 => self.cmos_index,
            0x71 if VirtualRtc::owns(self.cmos_index) => self.vrtc.read(self.cmos_index),
            0x200..=0x20F => 0xFF,
            _ => return None,
        })
    }

    /// Handle a byte `OUT` on a PC chipset port. Returns `false` if Ring 0 must
    /// handle it (hardware SB EOI, PC speaker gate/divisor change, PIT/RTC
    /// deadline shortened past `armed_deadline_ns`, or unmigrated port).
    pub fn port_out(&mut self, port: u16, val: u8, now_ns: u64) -> bool {
        if self.active == 0 {
            return false;
        }
        match port {
            0x20 => {
                if self.sb_hw_present != 0 {
                    return false;
                }
                let prev = self.vpic;
                self.vpic.master_ocw2(val);
                if self.vpic.peek().is_some() {
                    self.vpic = prev;
                    return false;
                }
            }
            0x21 => {
                let prev = self.vpic;
                self.vpic.set_master_imr(val);
                if self.vpic.peek().is_some() {
                    self.vpic = prev;
                    return false;
                }
            }
            0xA0 => {
                let prev = self.vpic;
                self.vpic.slave_ocw2(val);
                if self.vpic.peek().is_some() {
                    self.vpic = prev;
                    return false;
                }
            }
            0xA1 => {
                let prev = self.vpic;
                self.vpic.set_slave_imr(val);
                if self.vpic.peek().is_some() {
                    self.vpic = prev;
                    return false;
                }
            }
            0x40 => {
                let prev_pit = self.vpit;
                let prev_pic = self.vpic;
                self.pit_io(now_ns, |pit| pit.write_counter(0, val));
                let next_dl = self.vpit.irq_deadline_ns();
                if next_dl < self.armed_deadline_ns() || self.vpic.peek().is_some() {
                    self.vpit = prev_pit;
                    self.vpic = prev_pic;
                    return false;
                }
            }
            0x41 => {}
            0x42 => {
                // Speaker channel 2 reload feeds pc.audio.spk; decline to Ring 0.
                return false;
            }
            0x43 => {
                let channel = (val >> 6) & 0x03;
                let rw_mode = (val >> 4) & 0x03;
                if channel == 2 && rw_mode != 0 {
                    return false;
                }
                let prev_pit = self.vpit;
                let prev_pic = self.vpic;
                self.pit_io(now_ns, |pit| pit.write_command(val));
                if self.vpic.peek().is_some() {
                    self.vpit = prev_pit;
                    self.vpic = prev_pic;
                    return false;
                }
            }
            0x60 => self.vkbd.write_port60(val),
            0x61 => {
                // If PC speaker gate/data bits (0..=1) change, decline to Ring 0.
                if (val ^ self.vkbd.port61) & 0x03 != 0 {
                    return false;
                }
                self.vkbd.write_port61(val);
            }
            0x64 => {}
            0x70 => self.cmos_index = val & 0x7F,
            0x71 if VirtualRtc::owns(self.cmos_index) => {
                let prev = self.vrtc;
                self.vrtc.write(now_ns, self.cmos_index, val);
                if let Some(dl) = self.vrtc.irq_deadline_ns()
                    && dl < self.armed_deadline_ns()
                {
                    self.vrtc = prev;
                    return false;
                }
            }
            0x200..=0x20F => {}
            _ => return false,
        }
        true
    }
}
