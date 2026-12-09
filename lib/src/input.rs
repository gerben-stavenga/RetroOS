//! Atomic keyboard events, PS/2 Set-1 decoding, and typed hardware IRQ events.

/// Atomic keyboard event (one physical key press or release).
///
/// `code` uniquely identifies every physical key:
/// - `0x01..=0x7F`: standard PC Set-1 key position (e.g. `0x01` Esc, `0x1D` Left Ctrl, `0x38` Left Alt)
/// - `0x80..=0xFF`: extended key position (`0x80 | scan`, e.g. `0x9D` Right Ctrl, `0xB8` Right Alt, `0xCB` Left Arrow)
///
/// PS/2 `0xE0`/`0xE1` multi-byte framing is decoded at the PS/2 hardware ingress
/// ([`Ps2Decoder`]) and re-encoded only at the DOS emulated 8042 boundary; nothing
/// else in the kernel ever sees raw `0xE0` prefix bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    pub code: u8,
    pub pressed: bool,
}

impl KeyEvent {
    pub const fn new(code: u8, pressed: bool) -> Self {
        Self { code, pressed }
    }
    pub const fn press(code: u8) -> Self {
        Self { code, pressed: true }
    }
    pub const fn release(code: u8) -> Self {
        Self { code, pressed: false }
    }
    pub const fn from_scan(scan: u8, extended: bool, pressed: bool) -> Self {
        Self {
            code: (scan & 0x7F) | if extended { 0x80 } else { 0 },
            pressed,
        }
    }
    /// Base 7-bit Set-1 scancode (`0x00..=0x7F`).
    pub const fn scan(self) -> u8 {
        self.code & 0x7F
    }
    /// Whether this key is on the extended (`0xE0`) side (gray arrows, Right Ctrl/Alt, etc.).
    pub const fn extended(self) -> bool {
        self.code & 0x80 != 0
    }
    /// Compact 16-bit wire encoding for lock-free rings (`bits 0..8 = code`, `bit 8 = !pressed`).
    pub const fn to_u16(self) -> u16 {
        (self.code as u16) | if self.pressed { 0 } else { 0x0100 }
    }
    pub const fn from_u16(raw: u16) -> Self {
        Self { code: raw as u8, pressed: (raw & 0x0100) == 0 }
    }
}

/// Stateful PS/2 Set-1 byte-stream decoder for bare-metal i8042 ingress.
/// Converts `0xE0`/`0xE1` multi-byte sequences into atomic [`KeyEvent`]s and
/// drops PrintScreen's fake `0xE0 0x2A`/`0xE0 0x36` shifts.
#[derive(Clone, Copy, Default)]
pub struct Ps2Decoder {
    e0: bool,
    e1_skip: u8,
}

impl Ps2Decoder {
    pub const fn new() -> Self {
        Self { e0: false, e1_skip: 0 }
    }

    pub fn feed(&mut self, byte: u8) -> Option<KeyEvent> {
        if self.e1_skip != 0 {
            self.e1_skip -= 1;
            return None;
        }
        if byte == 0xE0 {
            self.e0 = true;
            return None;
        }
        if byte == 0xE1 {
            self.e0 = false;
            self.e1_skip = 2;
            return None;
        }
        let extended = core::mem::take(&mut self.e0);
        let scan = byte & 0x7F;
        let pressed = (byte & 0x80) == 0;
        if extended && matches!(scan, 0x2A | 0x36) {
            return None;
        }
        Some(KeyEvent::from_scan(scan, extended, pressed))
    }
}

/// Typed IRQ event. Each hardware IRQ captures its data and pushes one of these.
#[derive(Clone, Copy)]
pub enum Irq {
    /// One atomic physical key press or release (never a raw `0xE0` prefix byte).
    Key(KeyEvent),
    /// One physical mouse report decoded into deltas + button mask. `dx` / `dy`
    /// are signed motion since the previous report, normalized so `+dy` means
    /// screen-down. `buttons`: bit 0 left, bit 1 right, bit 2 middle. Consumer
    /// is responsible for accumulating position and clamping to a screen range.
    Mouse { dx: i16, dy: i16, buttons: u8 },
    /// An unmasked hardware IRQ line. IRQ0 is the kernel clock-resample
    /// wakeup; other lines are forwarded to their device owner.
    Hw(u8),
    /// A message-signalled interrupt identified by its platform-configured source.
    ///
    /// This is deliberately distinct from [`Irq::Hw`]: an MSI source is a
    /// kernel-owned vector identity, not an ISA IRQ/GSI line. Conflating the
    /// two lets (for example) an HDA MSI called "11" steal a real device's
    /// wired IRQ 11.
    Msi(u8),
}
