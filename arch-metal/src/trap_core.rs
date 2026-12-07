//! Pure classification of a ring-3 trap: which path `traps::guest_trap` takes.
//!
//! `guest_trap` is glue: it reads the CPU state, calls [`classify`], and
//! performs the action for the returned [`TrapClass`]. Every decision about
//! which vector becomes which kernel event lives here, with no `unsafe` and no
//! memory access, and is extracted via Charon + Aeneas into Lean
//! (`RetroosPaging/TrapCore.lean`, proved in `RetroosPaging/TrapClassify.lean`).

#![allow(dead_code)]

/// `#DB`.
pub const VEC_DEBUG: u64 = 1;
/// `#BP` (INT3) and `#OF` (INTO): only reachable from user instructions.
pub const VEC_BREAKPOINT: u64 = 3;
pub const VEC_OVERFLOW: u64 = 4;
/// `#GP`.
pub const VEC_GP: u64 = 13;
/// `#PF`.
pub const VEC_PF: u64 = 14;
/// Last architecturally defined exception vector that RetroOS routes as a CPU
/// exception (`#XM`).
pub const LAST_EXCEPTION: u64 = 0x13;
/// `arch_abi::entry::TOGGLE_VM86_VECTOR` (checked equal in `traps.rs`).
pub const TOGGLE_VM86: u64 = 0xDF;
/// Synthetic vector `syscall_entry_64` tags the SYSCALL instruction with. It
/// is outside the IDT range, so it can never collide with `INT n`.
pub const SYSCALL: u64 = 256;
/// Largest IDT vector.
pub const LAST_IDT_VECTOR: u64 = 255;
/// Ring-3 soft-interrupt range `[USER_INT_FIRST, USER_INT_END)`, minus the
/// Linux kernel gate (`arch_abi::landing::user_gate` above the exception
/// vectors; `traps.rs` checks the two agree).
pub const USER_INT_FIRST: u64 = 0x14;
pub const USER_INT_END: u64 = 0xDF;
pub const LINUX_INT: u64 = 0x80;

/// The user execution mode at the time of the trap.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum TrapMode {
    Vm86,
    Mode32,
    Mode64,
}

/// What `guest_trap` does with the trap.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum TrapClass {
    /// A hardware interrupt: service it, then return `KernelEvent::Irq`.
    HardwareIrq,
    /// A `#DB` in 64-bit mode can only be a stale internal TF: clear TF, resume.
    ClearStaleTf,
    /// A protected-mode `#DB`: return `KernelEvent::DebugTrap`.
    DebugTrap,
    /// A `#GP` that may be a sensitive instruction: run the monitor.
    Monitor,
    /// A `#PF`: demand paging / COW, else reflect or return a page fault.
    PageFault,
    /// The VM86 mode-toggle vector: toggle, else return it as a soft interrupt.
    ToggleVm86,
    /// Return `KernelEvent::Exception(v)`.
    Exception(u8),
    /// Return `KernelEvent::SoftInt(v)`.
    SoftInt(u8),
    /// A ring-3 soft interrupt that had to enter ring 0 (long mode: an IDT64
    /// gate cannot target 32-bit code): resume at the landing reflection stub
    /// with the frame facts in the scratch page. Never reaches the kernel.
    Reflect(u8),
    /// Return `KernelEvent::Syscall`.
    Syscall,
    /// A vector `entry.asm` never produces.
    Impossible,
}

fn is_mode32(mode: TrapMode) -> bool {
    match mode {
        TrapMode::Mode32 => true,
        _ => false,
    }
}

/// Classify a ring-3 trap.
///
/// * `vector`: the trap vector (`0..=255` from the IDT, or [`SYSCALL`]).
/// * `hardware_irq`: whether `vector` is a hardware interrupt vector.
/// * `stepping`: whether TF was set for the trapping instruction. A stepped
///   soft interrupt stays a kernel `SoftInt`: the CPU would also take the
///   single-step trap at the handler, which the kernel's TF bookkeeping owns.
///
/// No fault-backing input: only the `#PF` handler consumes the page reserve,
/// and the exit path refills it before every resume, so it is always full
/// when a user trap arrives.
pub fn classify(vector: u64, mode: TrapMode, hardware_irq: bool, stepping: bool) -> TrapClass {
    if hardware_irq {
        return TrapClass::HardwareIrq;
    }
    if vector == VEC_DEBUG {
        // #DB has two owners. PM clients use TF for virtual-IF learning, while
        // VM86 programs may deliberately single-step through a hooked INT 1
        // vector (ST3's packer does this): DOS reflects it through the IVT.
        return match mode {
            TrapMode::Vm86 => TrapClass::Exception(1),
            TrapMode::Mode32 => TrapClass::DebugTrap,
            TrapMode::Mode64 => TrapClass::ClearStaleTf,
        };
    }
    if vector == VEC_GP {
        // The sensitive-instruction monitor decodes 32-bit addresses: a native
        // long-mode #GP keeps its full RIP and goes to the kernel as-is.
        return match mode {
            TrapMode::Mode64 => TrapClass::Exception(13),
            _ => TrapClass::Monitor,
        };
    }
    if vector == VEC_PF {
        return TrapClass::PageFault;
    }
    if vector == TOGGLE_VM86 {
        return TrapClass::ToggleVm86;
    }
    if vector == VEC_BREAKPOINT || vector == VEC_OVERFLOW {
        return TrapClass::SoftInt(vector as u8);
    }
    if vector <= LAST_EXCEPTION {
        return TrapClass::Exception(vector as u8);
    }
    if vector == SYSCALL {
        return TrapClass::Syscall;
    }
    if vector >= USER_INT_FIRST && vector < USER_INT_END && vector != LINUX_INT
        && is_mode32(mode) && !stepping
    {
        // A ring-3 soft interrupt from 32-bit code that entered ring 0 (only
        // IDT64 routes one here). 64-bit `INT n` stays with the kernel.
        return TrapClass::Reflect(vector as u8);
    }
    if vector <= LAST_IDT_VECTOR {
        // Direct-IDT soft interrupts 0x14..=0xFF (plus VM86 INT3 bypassing VME).
        return TrapClass::SoftInt(vector as u8);
    }
    TrapClass::Impossible
}
