//! Canonical arch-to-kernel exit event returned by `Core::execute`.
//!
//! Pure `no_std` Rust with no unsafe code — extracted directly to Lean 4
//! (`ArchAbi/EventCore.lean`) via Charon + Aeneas so `ArchAbi.Spec.KernelEvent`
//! cannot diverge from Rust.

/// Canonical arch-to-kernel exit event returned by `Core::execute`.
///
/// Hardware interrupts (`Irq`), explicit user syscalls (`Syscall`), and
/// unreflected CPU exceptions (`Exception`) return from `execute` to the kernel.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KernelEvent {
    /// Hardware IRQ was ACK'd + queued inline by arch; scheduling point.
    Irq,
    /// User-executed arch syscall (`int3` in 32-bit/VM86/64-bit, or `SYSCALL` in 64-bit).
    Syscall,
    /// Unreflected CPU exception (`#PF`, `#GP`, `#UD`, `#DB`, …) or a fault while
    /// already running on the Ring-3 trap handler's stack page.
    ///
    /// Carries the x86 exception vector; `regs.err_code` and `regs.cr2` carry
    /// the hardware error code / DR6 and faulting address.
    Exception(u8),
}

impl KernelEvent {
    const IRQ:       u32 = 1;
    const SYSCALL:   u32 = 2;
    const EXCEPTION: u32 = 3;

    /// Encode an event tag across the privilege / VM boundary.
    #[inline]
    pub fn encode(self) -> (u32, u64) {
        match self {
            KernelEvent::Irq          => (Self::IRQ, 0),
            KernelEvent::Syscall      => (Self::SYSCALL, 0),
            KernelEvent::Exception(v) => (Self::EXCEPTION | ((v as u32) << 8), 0),
        }
    }

    /// Decode the `(event, extra)` pair produced by `encode`.
    pub fn try_decode(event: u32, _extra: u64) -> Option<Self> {
        match event & 0xFF {
            Self::IRQ       => Some(KernelEvent::Irq),
            Self::SYSCALL   => Some(KernelEvent::Syscall),
            Self::EXCEPTION => Some(KernelEvent::Exception(((event >> 8) & 0xFF) as u8)),
            _ => None,
        }
    }

    /// Decode the `(event, extra)` pair produced by `encode`, panicking on an unknown tag.
    pub fn decode(event: u32, extra: u64) -> Self {
        Self::try_decode(event, extra).expect("KernelEvent::decode: unknown tag")
    }
}
