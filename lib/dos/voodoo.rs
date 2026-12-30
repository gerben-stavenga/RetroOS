//! Ring-3 3dfx Voodoo Graphics (SST-1) emulation inside `DOS.DLL`.
//!
//! Owns the fake PCI configuration space (bus 0 / dev 1 / fn 0, vendor `121A`,
//! device `0001`), the 2 MiB framebuffer + 2 MiB TMU RAM (mapped via anonymous
//! `SYS_MMAP` at `DOS_VOODOO_RAM_VA`), and `#PF` MMIO decoding via
//! `planar::instruction::emulate`. Presents finished RGB frames to the kernel
//! over the generic `UserToKernel` `SharedChannel` at `DOS_SURFACE_VA`.

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use dos_abi::{
    DISPLAY_SURFACE_MAP, DISPLAY_SURFACE_PRESENT, DOS_SURFACE_PAGES, DOS_SURFACE_VA,
    DOS_VOODOO_RAM_VA, SYS_DISPLAY,
};
use voodoo::{Beam, Dac, Events, Kind, Voodoo};

/// A retail Voodoo Graphics board: 2 MiB frame buffer + 2 MiB TMU.
const FB_BYTES: usize = 2 << 20;
const TEX_BYTES: usize = 2 << 20;

/// Synthetic PCI BAR0 physical address and 16 MiB aperture size.
pub(crate) const BAR_PHYS: u32 = 0xF800_0000;
pub(crate) const BAR_SIZE: u32 = 16 << 20;

const VENDOR_3DFX: u32 = 0x121A;
const DEVICE_SST1: u32 = 0x0001;
const VOODOO_BDF: u32 = 0x0000_0800; // bus 0, device 1, function 0

#[derive(Default)]
struct WriteCombine {
    dword_off: u32,
    bytes: [u8; 4],
    valid: u8,
}

struct Config {
    command: u32,
    bar0: u32,
    init_enable: u32,
}

impl Config {
    const fn new() -> Self {
        Self {
            command: 0,
            bar0: BAR_PHYS,
            init_enable: 0,
        }
    }

    fn read(&self, off: u8) -> u32 {
        match off & 0xFC {
            0x00 => (DEVICE_SST1 << 16) | VENDOR_3DFX,
            0x04 => 0x0200_0000 | (self.command & 0xFFFF),
            0x08 => 0x0000_0002,
            0x0C => 0,
            0x10 => self.bar0,
            0x2C => (DEVICE_SST1 << 16) | VENDOR_3DFX,
            0x3C => 0,
            0x40 => self.init_enable,
            _ => 0,
        }
    }

    fn write(&mut self, off: u8, val: u32) {
        match off & 0xFC {
            0x04 => self.command = val & 0xFFFF,
            0x10 => {
                self.bar0 = if val == 0xFFFF_FFFF {
                    !(BAR_SIZE - 1)
                } else {
                    (val & !(BAR_SIZE - 1)) | (BAR_PHYS & (BAR_SIZE - 1))
                };
            }
            0x40 => self.init_enable = val,
            _ => {}
        }
    }
}

struct VoodooState {
    pci_addr: u32,
    cfg: Config,
    linear_base: u32,
    wc: WriteCombine,
    card: Option<Box<Voodoo>>,
    ram_mapped: bool,
    surface_mapped: bool,
    dac: Dac,
    frame_ready: bool,
    presenting: bool,
    last_vblank_ns: u64,
}

impl VoodooState {
    const fn new() -> Self {
        Self {
            pci_addr: 0,
            cfg: Config::new(),
            linear_base: 0,
            wc: WriteCombine {
                dword_off: 0,
                bytes: [0; 4],
                valid: 0,
            },
            card: None,
            ram_mapped: false,
            surface_mapped: false,
            dac: Dac {
                r: (16, 8),
                g: (8, 8),
                b: (0, 8),
                bytes: 4,
            },
            frame_ready: false,
            presenting: false,
            last_vblank_ns: 0,
        }
    }

    fn ensure_card(&mut self) -> &mut Voodoo {
        if self.card.is_none() {
            self.card = Some(Voodoo::new_boxed(Kind::Voodoo1, FB_BYTES, TEX_BYTES));
        }
        self.card.as_mut().unwrap()
    }

    fn ensure_ram(&mut self) -> bool {
        if self.ram_mapped {
            return true;
        }
        let total = (FB_BYTES + TEX_BYTES) as u32;
        let rc = crate::os_syscall5(
            crate::SYS_MMAP,
            DOS_VOODOO_RAM_VA,
            total,
            3, // PROT_READ | PROT_WRITE
            0x32,
            u32::MAX,
        );
        if (rc as u32) == DOS_VOODOO_RAM_VA {
            self.ram_mapped = true;
            true
        } else {
            false
        }
    }

    fn ensure_surface(&mut self) -> bool {
        if self.surface_mapped {
            return true;
        }
        let rc = crate::os_syscall5(SYS_DISPLAY, DISPLAY_SURFACE_MAP, 0, 0, 0, 0);
        if rc != 0 {
            return false;
        }
        let ipc = unsafe { core::slice::from_raw_parts(crate::ipc_ptr() as *const u8, 8) };
        let bpp = ipc[0];
        if bpp == 2 || bpp == 3 || bpp == 4 {
            self.dac = Dac {
                r: (ipc[1], ipc[2]),
                g: (ipc[3], ipc[4]),
                b: (ipc[5], ipc[6]),
                bytes: bpp,
            };
        }
        self.surface_mapped = true;
        true
    }

    fn present_frame(&mut self) {
        if !self.ram_mapped || !self.ensure_surface() {
            return;
        }
        let dac = self.dac;
        let bpp = usize::from(dac.bytes);
        let Some(card) = self.card.as_mut() else { return };
        let (w, h) = card.dimensions();
        let (w, h) = (w as usize, h as usize);
        let bytes = w.saturating_mul(h).saturating_mul(bpp);
        let cap = DOS_SURFACE_PAGES * 4096;
        if bytes == 0 || bytes > cap {
            self.presenting = false;
            let _ = crate::os_syscall5(SYS_DISPLAY, DISPLAY_SURFACE_PRESENT, 0, 0, 0, 0);
            return;
        }
        unsafe {
            let fb = core::slice::from_raw_parts(DOS_VOODOO_RAM_VA as usize as *const u8, FB_BYTES);
            let dst = core::slice::from_raw_parts_mut(DOS_SURFACE_VA as usize as *mut u8, bytes);
            card.render(fb, &dac, dst, w * bpp);
        }
        self.presenting = true;
        let _ = crate::os_syscall5(SYS_DISPLAY, DISPLAY_SURFACE_PRESENT, w as u32, h as u32, 0, 0);
        self.frame_ready = false;
    }

    fn apply_events(&mut self, events: Events) {
        if events.swap {
            self.frame_ready = true;
            self.present_frame();
        } else if events.video_mode_changed {
            self.present_frame();
        }
    }

    fn write8(&mut self, off: u32, val: u8) {
        let dword = off & !3;
        if self.wc.valid != 0 && self.wc.dword_off != dword {
            self.flush();
        }
        self.wc.dword_off = dword;
        self.wc.bytes[(off & 3) as usize] = val;
        self.wc.valid |= 1 << (off & 3);
        if self.wc.valid == 0xF {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if self.wc.valid == 0 {
            return;
        }
        let data = u32::from_le_bytes(self.wc.bytes);
        let mut mask = 0u32;
        for b in 0..4 {
            if self.wc.valid & (1 << b) != 0 {
                mask |= 0xFF << (b * 8);
            }
        }
        let off = self.wc.dword_off;
        self.wc = WriteCombine::default();

        if !self.ensure_ram() {
            return;
        }
        let events = {
            let card = self.ensure_card();
            unsafe {
                let base = DOS_VOODOO_RAM_VA as usize as *mut u8;
                let fb = core::slice::from_raw_parts_mut(base, FB_BYTES);
                let tex = core::slice::from_raw_parts_mut(base.add(FB_BYTES), TEX_BYTES);
                card.write(fb, &mut [tex], off, data, mask)
            }
        };
        self.apply_events(events);
    }

    fn read8(&mut self, off: u32) -> u8 {
        self.flush();
        if !self.ensure_ram() {
            return 0;
        }
        let card = self.ensure_card();
        let dword = unsafe {
            let fb = core::slice::from_raw_parts(DOS_VOODOO_RAM_VA as usize as *const u8, FB_BYTES);
            card.read(fb, off & !3, Beam::default())
        };
        (dword >> ((off & 3) * 8)) as u8
    }
}

struct SyncState(UnsafeCell<VoodooState>);
unsafe impl Sync for SyncState {}

static VOODOO: SyncState = SyncState(UnsafeCell::new(VoodooState::new()));

#[inline]
fn state() -> &'static mut VoodooState {
    unsafe { &mut *VOODOO.0.get() }
}

#[inline]
pub(crate) fn enabled() -> bool {
    unsafe { core::ptr::read_volatile(&crate::irq::dos_runtime().voodoo_enabled) != 0 }
}

pub(crate) fn is_presenting() -> bool {
    state().presenting
}

pub(crate) fn set_linear_base(base: u32) {
    state().linear_base = base;
}

#[inline]
pub(crate) fn linear_base() -> u32 {
    state().linear_base
}

#[inline]
pub(crate) fn aperture_offset(addr: u32) -> Option<u32> {
    let base = state().linear_base;
    if base == 0 {
        return None;
    }
    let off = addr.wrapping_sub(base);
    (off < BAR_SIZE).then_some(off)
}

fn pci_addressed_device(addr: u32) -> Option<u8> {
    if addr & 0x8000_0000 == 0 {
        return None;
    }
    ((addr & 0x00FF_FF00) == VOODOO_BDF).then_some((addr & 0xFC) as u8)
}

/// Serve a Ring-3 `IN` from PCI config ports `0xCF8`/`0xCFC..=0xCFF`.
pub(crate) fn pci_in(port: u16, size: u32) -> Option<u32> {
    if !enabled() {
        return None;
    }
    let s = state();
    match port {
        0xCF8 if size == 4 => Some(s.pci_addr),
        0xCFC..=0xCFF => {
            let shift = u32::from(port - 0xCFC) * 8;
            let dword = match pci_addressed_device(s.pci_addr) {
                Some(off) => s.cfg.read(off),
                None => 0xFFFF_FFFF,
            };
            Some(dword >> shift)
        }
        _ => None,
    }
}

/// Serve a Ring-3 `OUT` to PCI config ports `0xCF8`/`0xCFC..=0xCFF`.
pub(crate) fn pci_out(port: u16, size: u32, val: u32) -> bool {
    if !enabled() {
        return false;
    }
    let s = state();
    match port {
        0xCF8 if size == 4 => {
            s.pci_addr = val;
            true
        }
        0xCFC..=0xCFF => {
            if let Some(off) = pci_addressed_device(s.pci_addr) {
                let shift = u32::from(port - 0xCFC) * 8;
                let next = if size == 4 && shift == 0 {
                    val
                } else {
                    let width = size * 8;
                    let mask = if width >= 32 { !0 } else { ((1u32 << width) - 1) << shift };
                    (s.cfg.read(off) & !mask) | ((val << shift) & mask)
                };
                s.cfg.write(off, next);
                if off & 0xFC == 0x40 {
                    s.ensure_card().set_init_enable(next);
                }
            }
            true
        }
        _ => false,
    }
}

/// Advance 60 Hz VBlank so deferred swaps complete cleanly.
pub(crate) fn tick_vblank(now_ns: u64) {
    let s = state();
    if s.linear_base == 0 || s.card.is_none() {
        return;
    }
    const PERIOD_NS: u64 = 16_666_667;
    if now_ns.saturating_sub(s.last_vblank_ns) < PERIOD_NS {
        return;
    }
    s.last_vblank_ns = now_ns;
    let events = s.card.as_mut().unwrap().vblank();
    s.apply_events(events);
}

struct VoodooBus;

impl planar::instruction::FaultBus for VoodooBus {
    fn read8(&mut self, off: u32) -> u8 {
        state().read8(off)
    }
    fn write8(&mut self, off: u32, value: u8) {
        state().write8(off, value);
    }
    fn offset(&self, address: u32) -> Option<u32> {
        aperture_offset(address)
    }
    fn accessible(&self, _: u32, _: u32, _: bool) -> bool {
        true
    }
    fn guest_read(&self, address: u32) -> u8 {
        unsafe { core::ptr::read_volatile(address as usize as *const u8) }
    }
    fn guest_read_bytes(&self, address: u32, bytes: &mut [u8]) {
        unsafe {
            core::ptr::copy_nonoverlapping(address as usize as *const u8, bytes.as_mut_ptr(), bytes.len());
        }
    }
    fn guest_write(&mut self, address: u32, value: u8) {
        unsafe { core::ptr::write_volatile(address as usize as *mut u8, value) }
    }
    fn fpu_st0(&self) -> [u8; 10] {
        let mut raw = MaybeUninit::<[u8; 10]>::uninit();
        unsafe {
            // Read ST(0) without popping: fstp + fld restores the live x87 top.
            core::arch::asm!(
                "fstp tbyte ptr [{ptr}]",
                "fld tbyte ptr [{ptr}]",
                ptr = in(reg) raw.as_mut_ptr(),
                options(nostack),
            );
            raw.assume_init()
        }
    }
    fn fpu_pop(&mut self) {
        unsafe {
            core::arch::asm!("fstp st(0)", options(nostack, nomem));
        }
    }
    fn end_instruction(&mut self) {
        state().flush();
    }
}

/// Emulate one faulting MMIO instruction against the Ring-3 Voodoo aperture.
pub(crate) fn handle_fault(
    regs: &mut arch_abi::Regs,
    segments: &[u32; 6],
    default32: bool,
    offset: u32,
) -> bool {
    let (mut ip, mut flags) = (regs.ip32(), regs.flags32());
    let handled = planar::instruction::emulate(
        &mut VoodooBus,
        &mut planar::instruction::Operands::wide(
            [
                &mut regs.rax,
                &mut regs.rcx,
                &mut regs.rdx,
                &mut regs.rbx,
                &mut regs.frame.rsp,
                &mut regs.rbp,
                &mut regs.rsi,
                &mut regs.rdi,
            ],
            &mut ip,
            &mut flags,
        ),
        segments[1],
        default32,
        segments,
        offset,
    );
    regs.set_ip32(ip);
    regs.set_flags32(flags);
    handled
}
