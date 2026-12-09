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
/// Ring-3 soft-interrupt range `[USER_INT_FIRST, USER_INT_END)` (`arch_abi::landing::user_gate`
/// above the exception vectors; `traps.rs` checks the two agree).
pub const USER_INT_FIRST: u64 = 0x14;
pub const USER_INT_END: u64 = 0xDF;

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
    /// A VM86 or 32-bit `#GP`: route it from registers ([`gp_route`]).
    Gp,
    /// A `#PF`: demand paging / COW, else reflect or return a page fault.
    PageFault,
    /// The VM86 mode-toggle vector: toggle, else reflect to ring 3.
    ToggleVm86,
    /// Return `KernelEvent::Exception(v)` (or reflect to ring 3 in 32-bit/VM86).
    Exception(u8),
    /// A ring-3 soft interrupt that had to enter ring 0 (long mode: an IDT64
    /// gate cannot target 32-bit code): resume at the landing reflection stub
    /// with the frame facts in the scratch page. Never reaches the kernel.
    Reflect(u8),
    /// Return `KernelEvent::Syscall` (`int3` in 32-bit/VM86, `SYSCALL` in 64-bit).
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
///
/// No fault-backing input: only the `#PF` handler consumes the page reserve,
/// and the exit path refills it before every resume, so it is always full
/// when a user trap arrives.
pub fn classify(vector: u64, mode: TrapMode, hardware_irq: bool) -> TrapClass {
    if hardware_irq {
        return TrapClass::HardwareIrq;
    }
    // #DB is an ordinary exception: TF belongs to the personality.
    if vector == VEC_GP {
        // A long-mode #GP has no personality handler path: the kernel's.
        return match mode {
            TrapMode::Mode64 => TrapClass::Exception(13),
            _ => TrapClass::Gp,
        };
    }
    if vector == VEC_PF {
        return TrapClass::PageFault;
    }
    if vector == TOGGLE_VM86 {
        return TrapClass::ToggleVm86;
    }
    if vector == VEC_BREAKPOINT || vector == SYSCALL {
        return TrapClass::Syscall;
    }
    if vector <= LAST_EXCEPTION {
        return TrapClass::Exception(vector as u8);
    }
    if vector >= USER_INT_FIRST && vector < USER_INT_END && is_mode32(mode) {
        // A ring-3 soft interrupt from 32-bit code that entered ring 0 (only
        // IDT64 routes one here).
        return TrapClass::Reflect(vector as u8);
    }
    if vector <= LAST_IDT_VECTOR {
        return TrapClass::Exception(vector as u8);
    }
    TrapClass::Impossible
}

/// What a VM86 or 32-bit `#GP` does, decided from registers only: ring 0
/// never reads an instruction byte. Decoding is the personality's, in its
/// exception-13 handler.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum GpRoute {
    /// `INT v` through a DPL 0 gate (error code `v*8 + 2`): advance EIP past
    /// the 2-byte `CD ib` and return `KernelEvent::SoftInt(v)`.
    SoftInt(u8),
    /// The guest's virtual IF and VIP are both set: deliver the pending
    /// virtual interrupt (`KernelEvent::Irq`), leaving EIP on the instruction.
    Irq,
    /// Return `KernelEvent::Fault` unchanged: a selector fault (nonzero error
    /// code without the IDT bit), or a `#GP` no personality handler takes.
    Fault,
    /// Resume at the arch ring-3 `#GP` handler with the client state in the
    /// scratch record; it handles strict CLI/STI and passes the rest to the
    /// process's handler.
    Reflect,
}

/// Error-code bit 1: the selector index names an IDT gate.
pub const ERR_IDT: u64 = 2;
/// Error-code bit 0: the event was external (a hardware interrupt or NMI).
pub const ERR_EXT: u64 = 1;

/// Route a VM86 or 32-bit `#GP`.
///
/// * `err`: the CPU error code.
/// * `vif_vip`: virtual IF and VIP are both set.
/// * `client`: the code is a client's (VM86, or 32-bit outside the flat user
///   code segments, where the arch handler and the runtime libraries live).
pub fn gp_route(err: u64, vif_vip: bool, client: bool) -> GpRoute {
    if err & (ERR_IDT | ERR_EXT) == ERR_IDT {
        return GpRoute::SoftInt(((err >> 3) & 0xFF) as u8);
    }
    if vif_vip {
        return GpRoute::Irq;
    }
    if err == 0 && client {
        GpRoute::Reflect
    } else {
        GpRoute::Fault
    }
}

// ============================================================================
// Trap / reflection / MSR whitelist / vector normalization helpers
// ============================================================================

/// Hardware IRQ vector range reflected to Ring 1 (`0xE0..=0xFE`).
pub const HW_IRQ_FIRST: u64 = 0xE0;
pub const HW_IRQ_LAST: u64 = 0xFE;
/// LAPIC spurious interrupt vector (returned untouched).
pub const SPURIOUS_IRQ: u64 = 0xFF;

/// True iff `vector` is a hardware IRQ reflected to Ring 1 (`0xE0..=0xFE`).
pub const fn is_hw_irq(vector: u64) -> bool {
    vector >= HW_IRQ_FIRST && vector <= HW_IRQ_LAST
}

/// Normalize a raw saved interrupt vector from `entry.asm`:
/// `PUSH imm8` sign-extends vectors `128..=255`; `SYSCALL` uses sentinel `256`.
/// Every normalized vector lies in `0..=256`, so `classify` never returns `Impossible`.
pub fn normalize_vector_core(raw: u64) -> u64 {
    if raw == SYSCALL {
        SYSCALL
    } else {
        raw & LAST_IDT_VECTOR
    }
}

/// Ring-1 `RDMSR`/`WRMSR` whitelist: x2APIC register MSRs (`0x800..=0x83F`)
/// and `IA32_TSC_DEADLINE` (`0x6E0`). Blocks `EFER`, `STAR`/`LSTAR`/`CSTAR`/`SFMASK`,
/// `FS_BASE`/`GS_BASE`/`KERNEL_GS_BASE`, `SYSENTER_*`, `APIC_BASE`, `PAT`, etc.
pub fn is_allowed_ring1_msr(msr: u32) -> bool {
    (msr >= 0x800 && msr <= 0x83F) || msr == 0x6E0
}

/// Where `user_exception` routes a guest exception.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum ExceptionTarget {
    /// 64-bit guest: `UNHANDLED_VA` in 64-bit mode (`USER_CS64`).
    Unhandled64,
    /// 32-bit/VM86 client (or `#DB` in Mode32): `EXC_DISPATCH_VA` in flat 32-bit mode.
    ExcDispatch32,
    /// 32-bit flat runtime (non-`#DB`): `UNHANDLED_VA` in flat 32-bit mode.
    Unhandled32,
}

/// Decide the landing target for a guest exception in `traps::user_exception`.
pub fn classify_user_exception_target(
    mode: TrapMode,
    vector: u8,
    is_flat_code: bool,
) -> ExceptionTarget {
    match mode {
        TrapMode::Mode64 => ExceptionTarget::Unhandled64,
        TrapMode::Vm86 => ExceptionTarget::ExcDispatch32,
        TrapMode::Mode32 => {
            if vector == 1 || !is_flat_code {
                ExceptionTarget::ExcDispatch32
            } else {
                ExceptionTarget::Unhandled32
            }
        }
    }
}

/// EFLAGS bits cleared on 32-bit trap reflection (`TF | DF | NT | RF | AC | VM`).
pub const CLEAR_TRAP32_RFLAGS: u64 = 0x0007_4500;
/// EFLAGS bits cleared on 64-bit exception reflection (`TF | DF | NT | RF | AC`).
pub const CLEAR_EXC64_RFLAGS: u64 = 0x0005_4500;
/// EFLAGS bits cleared on soft-int reflection (`TF | NT | RF`).
pub const CLEAR_SOFTINT_RFLAGS: u64 = 0x0001_4100;
/// `EFLAGS.VM` (bit 17).
pub const EFLAGS_VM: u64 = 0x0002_0000;

/// Output frame produced by `reflect_user_trap_frame_core`.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct ReflectedTrapFrame {
    pub cs: u64,
    pub rip: u64,
    pub ss: u64,
    pub rsp: u64,
    pub rflags: u64,
}

/// Compute the Ring-3 landing frame for `traps::reflect_to_user_trap`.
/// Always sets flat Ring-3 segments (`user_cs`, `user_ds`), switches to
/// `arch_stack_top`, clears `TF | DF | NT | RF | AC | VM`, and masks to 32 bits.
pub fn reflect_user_trap_frame_core(
    rflags: u64,
    entry: u64,
    user_cs: u64,
    user_ds: u64,
    arch_stack_top: u64,
) -> ReflectedTrapFrame {
    ReflectedTrapFrame {
        cs: user_cs,
        rip: entry,
        ss: user_ds,
        rsp: arch_stack_top,
        rflags: rflags & (!CLEAR_TRAP32_RFLAGS & 0xFFFF_FFFF),
    }
}

/// Sanitize `rflags` for 64-bit exception reflection (`TF | DF | NT | RF | AC` clear).
pub fn reflect_user_exception64_rflags_core(rflags: u64) -> u64 {
    rflags & !CLEAR_EXC64_RFLAGS
}

/// Sanitize `rflags` for soft-int reflection (`TF | NT | RF` clear).
pub fn reflect_softint_rflags_core(rflags: u64) -> u64 {
    rflags & !CLEAR_SOFTINT_RFLAGS
}

/// Output frame produced by `try_toggle_vm86_core`.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Vm86ToggleFrame {
    pub cs: u64,
    pub rip: u64,
    pub ss: u64,
    pub rsp: u64,
    pub rflags: u64,
}

/// Pure PM16 → VM86 frame transformation for `traps::try_toggle_vm86`.
/// Requires `!is_vm86`, `seg_base < 0x10_0000`, and paragraph alignment `(seg_base & 0xF) == 0`.
pub fn try_toggle_vm86_core(
    is_vm86: bool,
    seg_base: u32,
    rip: u64,
    rsp: u64,
    rflags: u64,
) -> Option<Vm86ToggleFrame> {
    if is_vm86 || seg_base >= 0x10_0000 || (seg_base & 0xF) != 0 {
        return None;
    }
    Some(Vm86ToggleFrame {
        cs: (seg_base >> 4) as u64,
        rip: rip & 0xFFFF,
        ss: 0,
        rsp: rsp & 0xFFFF,
        rflags: rflags | EFLAGS_VM,
    })
}
