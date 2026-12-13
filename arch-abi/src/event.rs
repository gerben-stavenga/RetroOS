//! Canonical arch-to-kernel exit event returned by `Core::execute`.
//!
//! Pure `no_std` Rust with no unsafe code — extracted directly to Lean 4
//! (`ArchAbi/EventCore.lean`) via Charon + Aeneas so `ArchAbi.Spec.KernelEvent`
//! cannot diverge from Rust.

/// Canonical arch-to-kernel exit event returned by `Core::execute`.
///
/// All CPU exceptions reflect back to user space; only hardware interrupts
/// (`Irq`) and user arch syscalls (`Syscall`) return from `execute` to the
/// kernel.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KernelEvent {
    /// Hardware IRQ was ACK'd + queued inline by arch; scheduling point.
    Irq,
    /// User-executed arch syscall (`int3` in 32-bit/VM86/64-bit, or `SYSCALL` in 64-bit).
    Syscall,
}

impl KernelEvent {
    const IRQ:     u32 = 1;
    const SYSCALL: u32 = 2;

    /// Encode an event tag across the privilege / VM boundary.
    #[inline]
    pub fn encode(self) -> (u32, u64) {
        match self {
            KernelEvent::Irq     => (Self::IRQ, 0),
            KernelEvent::Syscall => (Self::SYSCALL, 0),
        }
    }

    /// Decode the `(event, extra)` pair produced by `encode`.
    pub fn try_decode(event: u32, _extra: u64) -> Option<Self> {
        match event & 0xFF {
            Self::IRQ     => Some(KernelEvent::Irq),
            Self::SYSCALL => Some(KernelEvent::Syscall),
            _ => None,
        }
    }

    /// Decode the `(event, extra)` pair produced by `encode`, panicking on an unknown tag.
    pub fn decode(event: u32, extra: u64) -> Self {
        Self::try_decode(event, extra).expect("KernelEvent::decode: unknown tag")
    }
}
