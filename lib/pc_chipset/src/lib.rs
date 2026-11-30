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

/// Outcome of a Ring-3 `PcChipset::port_out_full` write.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PortOutResult {
    /// Handled completely in Ring 3; resume guest immediately.
    Handled,
    /// Handled in Ring 3; PIC/PIT/RTC state needs immediate IRQ/timer sync in Ring 0.
    SyncIrq,
    /// Handled in Ring 3; PC speaker PIT channel 2 reload divisor changed.
    SpkDivisor(u16),
    /// Handled in Ring 3; port 0x61 speaker gate/data bits changed.
    SpkGate(u8),
    /// Handled in Ring 3; physical Sound Blaster IRQ EOI retired.
    SbEoi(u8),
    /// Not a chipset port (or non-RTC host CMOS); decline to Ring 0.
    Declined,
}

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
    pub fn next_deadline_ns(&self) -> u64 {
        let mut dl = self.vpit.irq_deadline_ns();
        if let Some(rtc_dl) = self.vrtc.irq_deadline_ns() && rtc_dl < dl {
            dl = rtc_dl;
        }
        if let Some(kbd_dl) = self.vkbd.next_deadline() && kbd_dl < dl {
            dl = kbd_dl;
        }
        dl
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

    /// Handle a byte `OUT` on a PC chipset port (`0x20`/`0x21`/`0xA0`/`0xA1`,
    /// `0x40..=0x43`, `0x60`/`0x61`/`0x64`, `0x70`/`0x71`, `0x200..=0x20F`).
    /// Chipset state is always updated in Ring 3; returns `PortOutResult` to
    /// signal whether Ring 0 needs to sync timer/IRQ/speaker/SB-EOI state.
    pub fn port_out_full(&mut self, port: u16, val: u8, now_ns: u64) -> PortOutResult {
        if self.active == 0 {
            return PortOutResult::Declined;
        }
        match port {
            0x20 => {
                let retired = self.vpic.master_ocw2(val);
                if let Some(irq) = retired && self.sb_hw_present != 0 {
                    return PortOutResult::SbEoi(irq);
                }
                if self.vpic.peek().is_some() {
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
                let retired = self.vpic.slave_ocw2(val);
                if let Some(irq) = retired && self.sb_hw_present != 0 {
                    return PortOutResult::SbEoi(irq);
                }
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
                let next_dl = self.vpit.irq_deadline_ns();
                if next_dl < self.armed_deadline_ns() || self.vpic.peek().is_some() {
                    return PortOutResult::SyncIrq;
                }
            }
            0x41 => {}
            0x42 => {
                let div = self.pit_io(now_ns, |pit| {
                    pit.write_counter(2, val);
                    pit.ch2_reload()
                });
                return PortOutResult::SpkDivisor(div);
            }
            0x43 => {
                let channel = (val >> 6) & 0x03;
                let rw_mode = (val >> 4) & 0x03;
                let div = self.pit_io(now_ns, |pit| {
                    pit.write_command(val);
                    pit.ch2_reload()
                });
                if channel == 2 && rw_mode != 0 {
                    return PortOutResult::SpkDivisor(div);
                }
                if self.vpic.peek().is_some() {
                    return PortOutResult::SyncIrq;
                }
            }
            0x60 => self.vkbd.write_port60(val),
            0x61 => {
                let gate_changed = (val ^ self.vkbd.port61) & 0x03 != 0;
                self.vkbd.write_port61(val);
                if gate_changed {
                    return PortOutResult::SpkGate(val);
                }
            }
            0x64 => {}
            0x70 => self.cmos_index = val & 0x7F,
            0x71 if VirtualRtc::owns(self.cmos_index) => {
                self.vrtc.write(now_ns, self.cmos_index, val);
                if let Some(dl) = self.vrtc.irq_deadline_ns()
                    && dl < self.armed_deadline_ns()
                {
                    return PortOutResult::SyncIrq;
                }
            }
            0x200..=0x20F => {}
            _ => return PortOutResult::Declined,
        }
        PortOutResult::Handled
    }
}
