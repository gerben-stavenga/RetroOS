//! PC machine virtualization — the shared "PC age" machine model that both
//! the DOS and DPMI personalities run on top of.
//!
//! This module is policy-free: it owns the per-thread virtual peripherals
//! (8259 PIC, 8253 PIT, PS/2 keyboard, VGA register set) and the primitive
//! helpers that decode/execute the
//! handful of sensitive instructions that trap through the GP fault monitor
//! (I/O, CLI/STI, IRET, PUSHF/POPF, stack push/pop).
//!
//! Personalities call into this module; machine never calls back out.
//! The two personalities (`vm86` for DOS real-mode, `dpmi` for protected
//! mode) provide their own GP fault monitors that dispatch software INTs
//! to their own handlers, but the opcode decode and I/O emulation all
//! route through the primitives here.

extern crate alloc;

use alloc::{alloc::{Layout, handle_alloc_error}, boxed::Box};
use arch_abi::eflags;
use pinned_init::{InPlaceInit, init};
use crate::Regs;
use crate::kernel::bios_display::DosVideo;

/// IOPL=1 — the default *virtual* IOPL a process is born with at execv:
/// spec-CONFORMING (DPMI 0.9 §2.13), so CLI/STI are virtualized but POPF/IRET
/// are left ignored and no single-stepping is armed (full speed). It is NOT the
/// real run IOPL — every ring-3 exit pins the real IOPL to 1; this only rides
/// the saved flags as "the level the client is treated as having", read by the
/// PM gate (`virtual_if_stepping`). Non-conforming clients that re-enable IF via
/// POPF/IRET (DOOM/DOOM2/HEXEN, marked in RETROOS.INI [launch]) are launched at IOPL=3 so
/// the monitor steps those re-enables. VM86 is unaffected (the gate is PM-only).
/// HMA spans 16 pages (64KB) starting at page 0x100. Permanently aliased over
/// page 0 (A20 always wrapped) — see `Machine::new`.

// ============================================================================
// VM86 register helpers — 16-bit views of the 32-bit user frame
// ============================================================================

#[inline]
pub fn vm86_cs(regs: &Regs) -> u16 {
    regs.code_seg()
}

#[inline]
pub fn vm86_ip(regs: &Regs) -> u16 {
    regs.ip32() as u16
}

/// Initial EFLAGS for a new VM86 process or isolated BIOS context:
/// VM set, the guest's virtual IF on, canonical IF pinned to 1, and the
/// current virtual IOPL riding along. DPMI RM calls must instead load their
/// supplied flags with `set_vm86_flags`; raw switches preserve virtual IF.
#[inline]
pub fn vm86_entry_flags(current: u32) -> u32 {
    eflags::VM_FLAG | eflags::VIF_FLAG | eflags::IF_FLAG | (current & eflags::IOPL_MASK)
}

pub(super) mod vga;
// ============================================================================
// PcMachine — per-thread machine state
// ============================================================================
pub(super) mod vdma;
pub(super) use vdma::*;
pub(super) mod vsb;
pub(super) use vsb::*;

/// Look up `KEY` in a DOS environment block, returning its value bytes.
/// Shared by every card's `configure_from_env` (BLASTER, ULTRASND).
pub(super) fn env_var<'a>(env: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut i = 0;
    while i < env.len() && env[i] != 0 {
        let end = env[i..].iter().position(|&b| b == 0).map(|p| i + p)?;
        let entry = &env[i..end];
        if let Some(eq) = entry.iter().position(|&b| b == b'=')
            && entry[..eq].eq_ignore_ascii_case(key) {
                return Some(&entry[eq + 1..]);
            }
        i = end + 1;
    }
    None
}

pub(super) fn parse_uint(s: &[u8], radix: u32) -> Option<u32> {
    let mut acc: u32 = 0;
    let mut any = false;
    for &b in s {
        let d = (b as char).to_digit(radix)?;
        acc = acc.checked_mul(radix)?.checked_add(d)?;
        any = true;
    }
    any.then_some(acc)
}
/// Policy-free PC machine virtualization — per-thread peripheral state.
///
/// Holds the virtual 8259 PIC, 8253 PIT, PS/2 keyboard, VGA register set, and
/// small latches used by the monitor decoders (skip_irq, e0_pending).
///
/// DOS-specific state (PSP, DTA, heap/free segment, XMS/EMS, FindFirst model,
/// exec-parent chain) lives directly on `thread::DosState`, not here.
/// Lightweight kernel-side IRQ line latch synced to Ring-3 `PcChipset::vpic`
/// via `UserEventRing`. Keeps kernel-owned devices (`vsb`, `vgus`)
/// decoupled from `pc_chipset`.
#[derive(Clone, Copy, Default)]
pub struct IrqLines {
    /// Shadow of Ring-3 `vpic` IRR mask (updated on every `SYS_SIGRETURN(4/5)`
    /// and speculatively on local `raise`/`clear_request`).
    irr: u16,
    /// Lines raised since last flush to `UserEventRing`.
    raised: u16,
    /// Lines cleared since last flush to `UserEventRing`.
    cleared: u16,
}

impl IrqLines {
    pub const fn new() -> Self {
        Self { irr: 0, raised: 0, cleared: 0 }
    }

    #[inline]
    pub fn raise(&mut self, irq: u8) {
        if irq < 16 {
            let bit = 1u16 << irq;
            self.irr |= bit;
            self.raised |= bit;
            self.cleared &= !bit;
        }
    }

    #[inline]
    pub fn clear_request(&mut self, irq: u8) {
        if irq < 16 {
            let bit = 1u16 << irq;
            self.irr &= !bit;
            self.cleared |= bit;
            self.raised &= !bit;
        }
    }

    #[inline]
    pub fn is_requested(&self, irq: u8) -> bool {
        irq < 16 && (self.irr & (1u16 << irq)) != 0
    }

    #[inline]
    pub fn has_changes(&self) -> bool {
        (self.raised | self.cleared) != 0
    }

    #[inline]
    pub fn take_changes(&mut self) -> (u16, u16) {
        let r = core::mem::replace(&mut self.raised, 0);
        let c = core::mem::replace(&mut self.cleared, 0);
        (r, c)
    }

    #[inline]
    pub fn sync_irr(&mut self, irr: u16) {
        self.irr = (irr | self.raised) & !self.cleared;
    }

    #[inline]
    pub fn irr_mask(&self) -> u16 {
        self.irr
    }
}

pub struct PcMachine {
    pub irq_lines: IrqLines,
    pub next_timer_ns: u64,
    pub event_deferred: bool,
    pub key_queue: [u16; 32],
    pub key_head: u8,
    pub key_tail: u8,
    pub mouse_queue: [(i16, i16, u8); 16],
    pub mouse_head: u8,
    pub mouse_tail: u8,
    pub mouse: MouseState,
    pub vga: DosVideo,
    /// Optional `UserToKernel` RGB framebuffer surface owned by Ring-3 `DOS.DLL`
    /// (e.g. Ring-3 3dfx Voodoo scanout).
    pub user_surface: Option<(
        crate::kernel::channel::SharedChannel,
        alloc::sync::Arc<crate::kernel::display::UserSurface>,
    )>,
    /// Common packed scanout surface for every emulated display producer,
    /// plus VGA palette and render/publish timing state.
    pub scanout: alloc::boxed::Box<crate::kernel::display::Scanout>,
    /// Generic virtual 8237 DMA controller shadow — bus infrastructure
    /// shared by every DMA-using card model (SB today, GUS next), so it
    /// lives here rather than inside any one card.
    pub dma: Dma8237,
    pub audio: alloc::sync::Arc<crate::kernel::media::Shared<AudioDevices>>,
    /// Opaque `SharedPages` backing Ring-3 `DOS.DLL`'s emulated VGA/VBE VRAM
    /// (`VGA_USER_VRAM_BASE`, `SVGA_LFB_BASE`, and `0xA0000`/`0xB8000` aliases).
    pub vram_pool: Option<crate::kernel::memory::SharedPages>,
    pub ems: Option<crate::kernel::memory::SharedPages>,
}

impl PcMachine {
    #[inline]
    pub fn push_key(&mut self, key: crate::KeyEvent) {
        let next = (self.key_tail + 1) & 31;
        if next == self.key_head {
            return;
        }
        self.key_queue[self.key_tail as usize] = key.to_u16();
        self.key_tail = next;
    }

    #[inline]
    pub fn peek_key(&self) -> Option<crate::KeyEvent> {
        if self.key_head == self.key_tail {
            None
        } else {
            Some(crate::KeyEvent::from_u16(self.key_queue[self.key_head as usize]))
        }
    }

    pub fn recent_keys(&self) -> [u16; 16] {
        let mut out = [0u16; 16];
        let start = self.key_tail.wrapping_sub(16) & 31;
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.key_queue[((start as usize) + i) & 31];
        }
        out
    }

    #[inline]
    pub fn pop_key(&mut self) -> Option<crate::KeyEvent> {
        if self.key_head == self.key_tail {
            return None;
        }
        let key = crate::KeyEvent::from_u16(self.key_queue[self.key_head as usize]);
        self.key_head = (self.key_head + 1) & 31;
        Some(key)
    }

    #[inline]
    pub fn has_keys(&self) -> bool {
        self.key_head != self.key_tail
    }

    #[inline]
    pub fn push_mouse(&mut self, dx: i16, dy: i16, buttons: u8) {
        let next = (self.mouse_tail + 1) & 15;
        if next == self.mouse_head {
            return;
        }
        self.mouse_queue[self.mouse_tail as usize] = (dx, dy, buttons);
        self.mouse_tail = next;
    }

    #[inline]
    pub fn peek_mouse(&self) -> Option<(i16, i16, u8)> {
        if self.mouse_head == self.mouse_tail {
            None
        } else {
            Some(self.mouse_queue[self.mouse_head as usize])
        }
    }

    #[inline]
    pub fn pop_mouse(&mut self) -> Option<(i16, i16, u8)> {
        if self.mouse_head == self.mouse_tail {
            return None;
        }
        let m = self.mouse_queue[self.mouse_head as usize];
        self.mouse_head = (self.mouse_head + 1) & 15;
        Some(m)
    }

    #[inline]
    pub fn has_mouse(&self) -> bool {
        self.mouse_head != self.mouse_tail
    }

    #[inline]
    pub fn has_pending_ring_work(&self, now_ns: u64) -> bool {
        now_ns >= self.next_timer_ns
            || self.has_keys()
            || self.has_mouse()
            || self.irq_lines.has_changes()
            || crate::kernel::net::lan::serial_has_rx()
    }
}

/// Per-DOS-thread audio passthrough state (`NativeSb` + `BLASTER=Pxxx` base
/// for hardware MPU-401 IOPB grants). All emulated DOS audio (Speaker, GUS,
/// SB16/OPL3, MPU-401) runs in Ring-3 `DOS.DLL` over `sound::pcm`.
pub struct AudioDevices {
    pub sb: SoundBlaster,
    pub mpu_base: u16,
}
impl AudioDevices {
    fn new() -> Self {
        Self { sb: SoundBlaster::new(), mpu_base: 0 }
    }

    pub fn configure_mpu_from_env(&mut self, env: &[u8]) {
        self.mpu_base = 0;
        let Some(blaster) = env_var(env, b"BLASTER") else { return };
        for tok in blaster.split(|&b| b == b' ').filter(|t| !t.is_empty()) {
            if tok[0].eq_ignore_ascii_case(&b'P')
                && let Some(n) = parse_uint(&tok[1..], 16)
            {
                self.mpu_base = n as u16;
            }
        }
    }
}

/// Microsoft Mouse driver (INT 33h) state. Updated by the IRQ 12 packet
/// Ring-0 callback-in-flight bracket save for `INT 33h AX=000Ch`.
/// Mouse packets are delivered via `UserEventRing` (`USER_EV_MOUSE`) and
/// processed entirely in Ring-3 `DOS.DLL`.
pub struct MouseState {
}

impl MouseState {
    pub const fn new() -> Self {
        Self {
        }
    }
}

impl PcMachine {
    /// Back a DPMI client window with whatever the PC exposes at `physical`.
    /// The DPMI host owns the linear-window allocation and bookkeeping; the
    /// machine owns address decoding and therefore decides whether this is a
    /// real device mapping, a trapped aperture, or aliased emulated RAM.
    pub fn map_physical<A: crate::Core>(
        &mut self,
        machine: &mut A,
        physical: u32,
        size: u32,
        virtual_base: u32,
        page_count: u32,
        _returned_linear: u32,
    ) -> bool {
        if page_count == 0 { return false; }
        let first = u64::from(physical & !0xFFF);
        let end = first + u64::from(page_count) * 4096;

        if vga::svga_lfb_reserved_contains(physical, size) {
            let offset_pages = ((physical as usize & !0xFFF) - (dos_abi::SVGA_LFB_BASE as usize)) >> 12;
            let dst_vpage = (virtual_base >> 12) as usize;
            if !self.vga.is_native() {
                let vram = self.vram_pool.get_or_insert_with(|| {
                    crate::kernel::memory::SharedPages::allocate(vga::default_vram_pages())
                });
                let avail = (vram.bytes().len() >> 12).saturating_sub(offset_pages);
                let map_count = (page_count as usize).min(avail);
                if map_count > 0 {
                    vram.map_slice(machine, offset_pages, dst_vpage, map_count);
                    return true;
                }
                return false;
            }
            if let Some(mode) = crate::kernel::platform::get().vbe_mode {
                let mode = mode.mode();
                let base = u64::from(mode.physical_base);
                if base != 0 {
                    let phys_page = (base >> 12) + offset_pages as u64;
                    if crate::kernel::platform::physical_view_allowed(phys_page, page_count as usize) {
                        crate::kernel::memory::map_physical(
                            machine,
                            dst_vpage,
                            page_count as usize,
                            phys_page,
                            crate::kernel::memory::MAP_PHYS_CACHE_DISABLE | crate::kernel::memory::MAP_PHYS_FOREIGN,
                        );
                        return true;
                    }
                }
            }
            return false;
        }

        let vram_base = dos_abi::VGA_USER_VRAM_BASE;
        if physical >= vram_base
            && physical.saturating_add(size) <= vram_base.saturating_add(vga::PLANES_LEN as u32)
        {
            let offset_pages = ((physical as usize & !0xFFF) - (vram_base as usize)) >> 12;
            let dst_vpage = (virtual_base >> 12) as usize;
            if !self.vga.is_native() {
                let vram = self.vram_pool.get_or_insert_with(|| {
                    crate::kernel::memory::SharedPages::allocate(vga::default_vram_pages())
                });
                let avail = (vram.bytes().len() >> 12).saturating_sub(offset_pages);
                let map_count = (page_count as usize).min(avail);
                if map_count > 0 {
                    vram.map_slice(machine, offset_pages, dst_vpage, map_count);
                    return true;
                }
            }
            return false;
        }

        let ems_base = dos_abi::EMS_POOL_BASE;
        if physical >= ems_base
            && physical.saturating_add(size) <= ems_base.saturating_add(dos_abi::EMS_POOL_BYTES)
        {
            let ems_pages = (dos_abi::EMS_POOL_BYTES as usize) >> 12;
            let ems = self.ems.get_or_insert_with(|| crate::kernel::memory::SharedPages::allocate(ems_pages));
            let offset_pages = ((physical as usize & !0xFFF) - (ems_base as usize)) >> 12;
            let dst_vpage = (virtual_base >> 12) as usize;
            ems.map_slice(machine, offset_pages, dst_vpage, page_count as usize);
            return true;
        }

        // Physical requests from DPMI may expose the card apertures we
        // know about. They cannot select arbitrary host RAM or devices.
        let platform = crate::kernel::platform::get();
        let legacy = platform.vga_passthrough && first >= 0xA0000 && end <= 0xC0000;
        let linear = platform.vbe_mode.is_some_and(|mode| {
            let mode = mode.mode();
            let base = u64::from(mode.physical_base);
            let limit = (base + u64::from(mode.framebuffer_bytes)).next_multiple_of(4096);
            base != 0 && first >= (base & !0xFFF) && end <= limit
        });
        if (!legacy && !linear) || !crate::kernel::platform::physical_view_allowed(first >> 12, page_count as usize) {
            return false;
        }
        crate::kernel::memory::map_physical(machine,
            (virtual_base >> 12) as usize,
            page_count as usize,
            first >> 12,
            crate::kernel::memory::MAP_PHYS_CACHE_DISABLE | crate::kernel::memory::MAP_PHYS_FOREIGN,
        );
        true
    }

    /// Built straight into its heap slot: the struct is far too large to pass
    /// through a kernel stack frame (see `DosState::pc`).
    pub fn new_boxed<A: crate::Core>(
        machine: &mut A,
        vga: DosVideo,
    ) -> Box<Self> {
        let now_ns = machine.now();
        Box::init(init!(Self {
            irq_lines: IrqLines::new(),
            next_timer_ns: now_ns.saturating_add(54_925_400),
            event_deferred: false,
            key_queue: [0; 32],
            key_head: 0,
            key_tail: 0,
            mouse_queue: [(0, 0, 0); 16],
            mouse_head: 0,
            mouse_tail: 0,
            mouse: MouseState::new(),
            vga,
            user_surface: None,
            scanout: crate::kernel::display::Scanout::new_boxed(),
            dma: Dma8237::new(),
            audio: alloc::sync::Arc::new(crate::kernel::media::Shared::new(AudioDevices::new())),
            vram_pool: None,
            ems: None,
        }))
        .unwrap_or_else(|_| handle_alloc_error(Layout::new::<Self>()))
    }
}

const KBD_TRACE: bool = false;
// ============================================================================
// I/O port emulation
// ============================================================================

/// Log accesses to unmodeled ISA ports (`[port] … (unhandled)`) for
/// missing-device coverage. Off by default — DN and games hammer unmodeled
/// ports (CRTC mirrors, etc.), which floods the kernel log / `LOG` ring; flip
/// to true when hunting a genuinely missing device.
const PORT_TRACE: bool = false;

/// Emulate IN from a port using the virtual peripherals.
pub fn emulate_inb<A: crate::Core>(machine: &mut A, pc: &mut PcMachine, port: u16) -> u8 {
    match port {
        // Hardware VGA passthrough only; emulated VGA/VBE ports live in Ring-3 DOS.DLL.
        0x3DA if pc.vga.is_native() => {
            crate::kernel::drivers::vga_hw::track_ac_reset();
            machine.inb(0x3DA)
        }
        0x3C0..=0x3D9 | 0x3DB..=0x3DF if pc.vga.is_native() => machine.inb(port),
        // Chipset VBE ports remain private to firmware backends.
        0x01CE..=0x01D0 => 0xFF,
        // Physical ISA SB passthrough only (emulated SB/OPL3/MPU/GUS live in Ring-3 DOS.DLL).
        p if pc.audio.with(|audio| audio.sb.owns(p)) => {
            pc.audio.lock().sb.sb_read(machine, p)
        }
        // Physical ISA DMA passthrough only.
        p if Dma8237::owns(p) =>
            pc.audio.lock().sb.dma_read(machine, &mut pc.dma, p),
        // Unknown ports read as an unpopulated ISA bus and are logged for missing-device coverage.
        _ => {
            if PORT_TRACE {
                crate::compact_dbg_println!("[port] in  {:04X} -> 0xFF (unhandled)", port);
            }
            0xFF
        }
    }
}

/// Emulate OUT to a port.
pub fn emulate_outb<A: crate::Core>(machine: &mut A, pc: &mut PcMachine, _regs: &mut Regs, port: u16, val: u8) {
    match port {
        // Hardware VGA passthrough only; emulated VGA/VBE ports live in Ring-3 DOS.DLL.
        0x3C0 if pc.vga.is_native() => {
            crate::kernel::drivers::vga_hw::track_ac_write(val);
            machine.outb(port, val);
        }
        0x3C1..=0x3DF if pc.vga.is_native() => machine.outb(port, val),
        // Chipset VBE ports remain private to firmware backends.
        0x01CE..=0x01D0 => {}
        // Physical ISA SB passthrough only (emulated SB/OPL3/MPU/GUS live in Ring-3 DOS.DLL).
        p if pc.audio.with(|audio| audio.sb.owns(p)) => {
            pc.audio.lock().sb.sb_write(machine, &pc.dma, p, val);
        }
        // Physical ISA DMA passthrough only.
        p if Dma8237::owns(p) => {
            pc.dma.io_write(p, val);
            pc.audio.lock().sb.maybe_remap(machine, &mut pc.dma);
        }
        // Unknown port writes are dropped and logged for missing-device coverage.
        _ => {
            if PORT_TRACE {
                crate::compact_dbg_println!("[port] out {:04X} <- {:02X} (unhandled)", port, val);
            }
        }
    }
}

// ============================================================================
// Monitor event handlers — kernel-side completion of I/O bubbled from arch
// ============================================================================

/// Complete an `IN AL/AX/EAX, port` the arch monitor bubbled up.
pub fn handle_in_event<A: crate::Core>(machine: &mut A, pc: &mut PcMachine, regs: &mut Regs, port: u16, size: u32) {
    let mut val: u64 = 0;
    for i in 0..size {
        val |= (emulate_inb(machine, pc, port + i as u16) as u64) << (i * 8);
    }
    let mask: u64 = if size >= 4 { 0xFFFF_FFFF } else { (1u64 << (size * 8)) - 1 };
    regs.rax = (regs.rax & !mask) | (val & mask);
}

/// Complete an `OUT port, AL/AX/EAX` the arch monitor bubbled up.
pub fn handle_out_event<A: crate::Core>(machine: &mut A, pc: &mut PcMachine, regs: &mut Regs, port: u16, size: u32) {
    let val = regs.rax;
    for i in 0..size {
        emulate_outb(machine, pc, regs, port + i as u16, (val >> (i * 8)) as u8);
    }
}

// ============================================================================
// IRQ delivery — buffer hardware events, drain into the virtual PIC
// ============================================================================

/// The nominal canonical mix rate is deliberately *not* borrowed from
/// whichever device happens to be loudest: a DOS game commonly plays 11 kHz
/// SB effects over 44 kHz wavetable music, and letting the DSP own the rate
/// resampled the GUS down to the effects' bandwidth — Doom's music came out
/// of an 11 kHz pipe, band-limited to 5.5 kHz with the zero-order hold's
/// staircase images stacked on top. Every source now renders into this clock
/// and resamples itself at the producer's gently adjusted output rate. The
/// adjustment changes sample density, not source time or pitch.
/// Per-slice device service — the audio work whose LATENCY contract is the
/// event-loop slice, not the millisecond pump: the SB's latched 0xF2/0xF3
/// trigger IRQ, single-cycle DMA probe completions (MI2's driver expects
/// the completion back-to-back; a 1 ms floor loses it — see 35e3b27), the
/// GF1 rate timers + DMA-TC IRQ, and the MPU byte drain (stamped at the
/// production frontier — the frame the next produced block starts at, so a
/// note sounds within one millisecond of its OUT; a free-running arrival
/// clock here once stamped a program's first notes seconds ahead, the GM
/// start delay). Called on every event-loop slice, including between clock
/// wakeups when the PCM mixer does not run.
pub fn queue_irq<A: crate::Core>(machine: &mut A, pc: &mut PcMachine, _regs: &mut Regs, event: crate::Irq) {
    use crate::Irq;
    match event {
        Irq::Key(key) => {
            if KBD_TRACE {
                crate::compact_dbg_println!("[kbd] code={:02X}{}", key.code,
                    if !key.pressed { " REL" } else { "" });
            }
            pc.push_key(key);
        }
        Irq::Mouse { dx, dy, buttons } => {
            pc.push_mouse(dx, dy, buttons);
        }
        Irq::Hw(line) => {
            let mut audio = pc.audio.lock();
            let irq = audio.sb.blaster.irq;
            let SbDevice::Native { pt, .. } = &mut audio.sb.device else { return };
            if line != pt.card.irq {
                return;
            }
            if !pt.relay_irq(machine) {
                crate::kernel::platform::isa_unmask_irq(line);
                return;
            }
            if !pc.irq_lines.is_requested(irq) {
                pc.irq_lines.raise(irq);
            }
        }
        Irq::Msi(_) => {}
    }
}

// GP-fault monitor lives in `arch/monitor.rs` now. Kernel only sees the
// resulting `KernelEvent`s via `do_arch_execute()`; the completion helpers
// for In/Out live at the top of this file (handle_in_event, handle_out_event).
