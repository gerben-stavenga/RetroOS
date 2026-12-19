//! Pure routing of ring-3 and ring-1 traps, hardware IRQ ACK planning, and
//! page-fault classification.
//! The safe supervisor in dispatch.rs executes these decisions.

#![forbid(unsafe_code)]

use arch_abi::{Regs, UserMode, eflags};

/// `#DB`.
pub const VEC_DEBUG: u64 = 1;
/// `#BP` (INT3): only reachable from user instructions.
pub const VEC_BREAKPOINT: u64 = 3;
/// `#GP`.
pub const VEC_GP: u64 = 13;
/// `#PF`.
pub const VEC_PF: u64 = 14;
/// Last architecturally defined exception vector that RetroOS routes as a CPU
/// exception (`#XM`).
pub const LAST_EXCEPTION: u64 = 0x13;
/// Synthetic vector `syscall_entry_64` tags the SYSCALL instruction with. It
/// is outside the IDT range, so it can never collide with `INT n`.
pub const SYSCALL: u64 = 256;
/// Number of IDT gates: the 32 exceptions, then the 32 hardware vectors.
pub const IDT_ENTRIES: usize = 64;
/// Largest IDT vector.
pub const LAST_IDT_VECTOR: u64 = IDT_ENTRIES as u64 - 1;

fn is_mode64(mode: UserMode) -> bool {
    match mode {
        UserMode::Mode64 => true,
        _ => false,
    }
}

// ============================================================================
// Trap / reflection / MSR whitelist / vector normalization helpers
// ============================================================================

/// Hardware IRQ vector range reflected to Ring 1 (`0x20..=0x3E`), right
/// after the 32 exception vectors.
pub const HW_IRQ_FIRST: u64 = 0x20;
pub const HW_IRQ_LAST: u64 = 0x3E;
/// LAPIC spurious interrupt vector (returned untouched). Its low four bits
/// are all ones, which P6-era APICs hardwire.
pub const SPURIOUS_IRQ: u64 = 0x3F;

/// True iff `vector` is a hardware IRQ reflected to Ring 1 (`0x20..=0x3E`).
pub const fn is_hw_irq(vector: u64) -> bool {
    vector >= HW_IRQ_FIRST && vector <= HW_IRQ_LAST
}

/// Normalize a raw saved interrupt vector from `entry.asm`: `PUSH imm8` of
/// `0..=63`, or the `SYSCALL` sentinel `256`.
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

/// EFLAGS bits cleared on 32-bit trap reflection (`TF | DF | NT | RF | AC | VM`).
pub const CLEAR_TRAP32_RFLAGS: u64 = (eflags::TF_FLAG
    | eflags::DF_FLAG
    | eflags::NT_FLAG
    | eflags::RF_FLAG
    | eflags::AC_FLAG
    | eflags::VM_FLAG) as u64;
/// EFLAGS bits cleared on 64-bit exception reflection (`TF | DF | NT | RF | AC | VM`).
pub const CLEAR_EXC64_RFLAGS: u64 = (eflags::TF_FLAG
    | eflags::DF_FLAG
    | eflags::NT_FLAG
    | eflags::RF_FLAG
    | eflags::AC_FLAG
    | eflags::VM_FLAG) as u64;

/// Pure decision for direct Ring-3 exception reflection via [`arch_abi::UserTrapConfig`].
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum ExceptionReflectionPlan {
    /// No Ring-3 handler configured or already running on the handler's stack page.
    Escalate,
    /// Reflect a 32-bit / VM86 exception to `USER_CS : entry_eip` with `Regs` at `frame_va`.
    Reflect32 { entry_eip: u32, frame_va: u32 },
    /// Reflect a 64-bit exception to `USER_CS64 : entry_rip` with `Regs` at `frame_va`.
    Reflect64 { entry_rip: u64, frame_va: u64 },
}

/// Decide whether a user exception should reflect directly to Ring 3 or escalate
/// to Ring 1 as `KernelEvent::Exception`. Pure, zero-unsafe, extracted to Lean.
pub fn plan_exception_reflection(
    regs: &Regs,
    cfg: &arch_abi::UserTrapConfig,
) -> ExceptionReflectionPlan {
    let mode = regs.mode();
    if is_mode64(mode) {
        match cfg.handler64 {
            Some((entry_rip, stack_page)) => {
                if arch_abi::trap_config::in_stack_page(regs.frame.rsp, stack_page) {
                    ExceptionReflectionPlan::Escalate
                } else {
                    let frame_va = stack_page
                        .wrapping_add(4096)
                        .wrapping_sub(arch_abi::trap_config::REGS_FRAME_STACK_SIZE);
                    ExceptionReflectionPlan::Reflect64 { entry_rip, frame_va }
                }
            }
            None => ExceptionReflectionPlan::Escalate,
        }
    } else {
        match cfg.handler32 {
            Some((entry_eip, stack_page)) => {
                let is_vm86 = (regs.frame.rflags & (eflags::VM_FLAG as u64)) != 0;
                let on_stack = !is_vm86
                    && (regs.frame.ss as u16) == arch_abi::USER_DS
                    && arch_abi::trap_config::in_stack_page(
                        regs.frame.rsp & 0xFFFF_FFFF,
                        stack_page as u64,
                    );
                if on_stack {
                    ExceptionReflectionPlan::Escalate
                } else {
                    let frame_va = stack_page
                        .wrapping_add(4096)
                        .wrapping_sub(arch_abi::trap_config::REGS_FRAME_STACK_SIZE as u32);
                    ExceptionReflectionPlan::Reflect32 { entry_eip, frame_va }
                }
            }
            None => ExceptionReflectionPlan::Escalate,
        }
    }
}

/// Rewrite `regs` to enter a 64-bit Ring-3 exception handler (`USER_CS64 : entry_rip`).
pub fn apply_reflect_exception64(regs: &mut Regs, entry_rip: u64, frame_va: u64, vector: u8) {
    regs.frame.cs = arch_abi::USER_CS64 as u64;
    regs.frame.rip = entry_rip;
    regs.frame.ss = arch_abi::USER_DS as u64;
    regs.frame.rsp = frame_va;
    regs.rdi = frame_va;
    regs.rsi = vector as u64;
    regs.frame.rflags = regs.frame.rflags & !CLEAR_EXC64_RFLAGS;
}

/// Rewrite `regs` to enter a 32-bit Ring-3 exception handler (`USER_CS : entry_eip`)
/// with flat segments and `ESP = frame_va`.
pub fn apply_reflect_exception32(regs: &mut Regs, entry_eip: u32, frame_va: u32, vector: u8) {
    let flat_ds = arch_abi::USER_DS as u64;
    regs.frame.cs = arch_abi::USER_CS as u64;
    regs.frame.rip = entry_eip as u64;
    regs.frame.ss = flat_ds;
    regs.frame.rsp = frame_va as u64;
    regs.ds = flat_ds;
    regs.es = flat_ds;
    regs.fs = flat_ds;
    regs.gs = flat_ds;
    regs.rax = vector as u64;
    regs.frame.rflags = (regs.frame.rflags & !CLEAR_TRAP32_RFLAGS)
        | ((eflags::IF_FLAG | eflags::FIXED_ONE) as u64);
}

/// Kernel-half base (virtual addresses `>= 0xC000_0000` are supervisor-only in 32-bit/PAE).
pub const KERNEL_HALF_BASE: u64 = 0xC000_0000;
/// First 64 KiB null-guard window in non-legacy 32-bit/64-bit modes.
pub const LOW_NULL_GUARD_END: u64 = 0x0001_0000;
/// Base vector of the 15 kernel MSI sources (`0x30..=0x3E`).
pub const MSI_VECTOR_BASE: u8 = 0x30;
/// Master and slave 8259 PIC command ports.
pub const PIC_MASTER_CMD: u16 = 0x20;
pub const PIC_SLAVE_CMD: u16 = 0xA0;

/// Direct action returned by [`route_guest_trap`].
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum GuestTrapAction {
    /// Hardware IRQ vector `0x20..=0x3E`: ACK controller, queue bit, return `KernelEvent::Irq`.
    HardwareIrq(u8),
    /// Protected-mode `int3` or `SYSCALL`: return `KernelEvent::Syscall`.
    Syscall,
    /// `#PF`: run page-fault resolution / user-PF reflection.
    PageFault,
    /// Reflect a CPU exception to registered Ring-3 handler, or return `KernelEvent::Exception(v)`.
    ReflectException(u8),
    /// Vector `entry.asm` never produces.
    Impossible,
}

/// Direct single-step guest-trap router used by `dispatch::guest_trap`.
pub fn route_guest_trap(vector: u64, mode: UserMode) -> GuestTrapAction {
    if is_hw_irq(vector) {
        return GuestTrapAction::HardwareIrq(vector as u8);
    }
    if vector == VEC_PF {
        return GuestTrapAction::PageFault;
    }
    // `int3` is the kernel call only from protected mode; a VM86 `int3` is
    // the program's own breakpoint, reflected like any other exception.
    if vector == VEC_BREAKPOINT && mode == UserMode::VM86 {
        return GuestTrapAction::ReflectException(3);
    }
    if vector == VEC_BREAKPOINT || vector == SYSCALL {
        return GuestTrapAction::Syscall;
    }
    if vector <= LAST_EXCEPTION {
        return GuestTrapAction::ReflectException(vector as u8);
    }
    // The spurious vector never reaches dispatch (`entry_path`).
    GuestTrapAction::Impossible
}

/// Active interrupt controller mode for Ring-0 ACK/mask.
#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum IrqController {
    /// No physical interrupt controller (hosted KVM preemption).
    None = 0,
    /// Legacy 8259 PIC.
    Pic = 1,
    /// xAPIC (MMIO) + IOAPIC.
    Apic = 2,
    /// x2APIC (MSR) + IOAPIC.
    ApicX2 = 3,
}

/// Pure controller ACK/mask plan produced by [`plan_irq_ack`].
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum IrqAckAction {
    /// No physical controller (or vector outside `0x20..=0x3E`): do nothing.
    Noop,
    /// Send LAPIC EOI (x2APIC MSR `0x80B` if `x2`, else MMIO `0xFFF0_00B0`) and set `pending_bit`.
    LapicEoi(bool, u8),
    /// Mask IOAPIC RTE `ioapic_reg`, send LAPIC EOI, and set `pending_bit`.
    IoapicMaskAndLapicEoi(u32, bool, u8),
    /// 8259 PIC: optionally send master EOI (if slave), check spurious (if bit `0x80`),
    /// mask `irq_bit` on `pic_port + 1`, send EOI to `pic_port`, and set `pending_bit`.
    PicMaskAndEoi(u16, u8, bool, bool, u8),
}

/// Decide the exact controller ACK/mask sequence and `PENDING_IRQS` bit index
/// for hardware IRQ `vector` (`0x20..=0x3E`).
pub fn plan_irq_ack(ctrl: IrqController, vector: u8) -> IrqAckAction {
    let v = vector as u64;
    if !is_hw_irq(v) {
        return IrqAckAction::Noop;
    }
    let pending_bit = vector - (HW_IRQ_FIRST as u8);
    match ctrl {
        IrqController::None => IrqAckAction::Noop,
        IrqController::Apic => {
            if vector >= MSI_VECTOR_BASE || pending_bit == 0 {
                IrqAckAction::LapicEoi(false, pending_bit)
            } else {
                let reg = 0x10u32 + 2u32 * (pending_bit as u32);
                IrqAckAction::IoapicMaskAndLapicEoi(reg, false, pending_bit)
            }
        }
        IrqController::ApicX2 => {
            if vector >= MSI_VECTOR_BASE || pending_bit == 0 {
                IrqAckAction::LapicEoi(true, pending_bit)
            } else {
                let reg = 0x10u32 + 2u32 * (pending_bit as u32);
                IrqAckAction::IoapicMaskAndLapicEoi(reg, true, pending_bit)
            }
        }
        IrqController::Pic => {
            if vector >= MSI_VECTOR_BASE {
                // MSI cannot be delivered via 8259 PIC; ignore safely.
                return IrqAckAction::Noop;
            }
            if pending_bit < 8 {
                let irq_bit = 1u8 << pending_bit;
                IrqAckAction::PicMaskAndEoi(
                    PIC_MASTER_CMD,
                    irq_bit,
                    false,
                    irq_bit == 0x80,
                    pending_bit,
                )
            } else {
                let irq_bit = 1u8 << (pending_bit - 8);
                IrqAckAction::PicMaskAndEoi(
                    PIC_SLAVE_CMD,
                    irq_bit,
                    true,
                    irq_bit == 0x80,
                    pending_bit,
                )
            }
        }
    }
}

/// Which paging path handles a guest `#PF`.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum PfRoute {
    /// Reject: reserved-bit error, supervisor kernel-half address, or null-guard fault.
    Unhandled,
    /// 64-bit high-half (`address >= high_start`).
    High,
    /// Low user space (`address < 0xC000_0000`).
    Low,
}

/// Pure `#PF` routing guard used by `dispatch::try_handle_page_fault`.
pub fn route_page_fault(
    address: u64,
    error: u64,
    legacy_mode: bool,
    high_start: u64,
) -> PfRoute {
    if (error & 8) != 0 {
        return PfRoute::Unhandled;
    }
    if address >= high_start {
        return PfRoute::High;
    }
    if address >= KERNEL_HALF_BASE {
        return PfRoute::Unhandled;
    }
    if !legacy_mode && address < LOW_NULL_GUARD_END && (error & 1) == 0 {
        return PfRoute::Unhandled;
    }
    PfRoute::Low
}

/// Direct action for Ring-1 (kernel) traps in `dispatch::isr_handler_ring1`.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Ring1TrapAction {
    /// Fault on `espfix_return`'s `iretd`: restore guest frame and reflect exception `v`.
    EspfixGuestFault(u8),
    /// `#DB` (vector 1): check kernel watchpoint, else panic.
    Debug,
    /// Hardware IRQ (`0x20..=0x3E`): ACK + queue bit, resume Ring 1 untouched.
    HardwareIrq(u8),
    /// `#PF` (vector 14): fatal kernel page fault.
    PageFaultPanic,
    /// Any other unexpected trap in Ring 1.
    UnexpectedPanic,
}

/// Pure Ring-1 trap router used by `dispatch::isr_handler_ring1`.
pub fn route_ring1_trap(vector: u64, ss: u16, espfix_ss: u16) -> Ring1TrapAction {
    if ss == espfix_ss && vector >= 10 && vector <= 13 {
        return Ring1TrapAction::EspfixGuestFault(vector as u8);
    }
    if vector == VEC_DEBUG {
        return Ring1TrapAction::Debug;
    }
    if vector == VEC_PF {
        return Ring1TrapAction::PageFaultPanic;
    }
    if is_hw_irq(vector) {
        return Ring1TrapAction::HardwareIrq(vector as u8);
    }
    Ring1TrapAction::UnexpectedPanic
}

// ============================================================================
// Pure Ring-0 entry dispatch (`glue/entry.rs::isr_handler`)
// ============================================================================

/// Execution privilege domain derived from CPU frame state.
/// VM86 runs at CPL=3 even when real-mode `CS & 3 != 3`, so it is always `Guest`.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Privilege {
    /// Ring 0 — arch / trap / paging core.
    Arch,
    /// Ring 1 — resident kernel.
    Kernel,
    /// Ring 3 or VM86 — unprivileged guest / user process.
    Guest,
}

/// Classify the privilege domain from `(vm86, cs)`.
pub const fn privilege_from_raw(vm86: bool, cs: u64) -> Privilege {
    if vm86 || (cs & 3) == 3 {
        Privilege::Guest
    } else if (cs & 3) == 0 {
        Privilege::Arch
    } else {
        Privilege::Kernel
    }
}

/// Only a cross-privilege entry may borrow the active tables and CoreState.
/// Same-ring 32-bit entries have no saved SS:ESP. Spurious IRQs need no
/// acknowledgement and may only require a stack fixup on guest return.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EntryPath {
    Resume,
    Fixup,
    Nested { vector: u64, dump_stack: bool },
    Dispatch(Privilege),
}

pub fn entry_path(raw: u64, cs: u64, vm86: bool, wide: bool) -> EntryPath {
    let vector = normalize_vector_core(raw);
    let from = privilege_from_raw(vm86, cs);
    match (from, vector) {
        (Privilege::Arch, SPURIOUS_IRQ) => EntryPath::Resume,
        (_, SPURIOUS_IRQ) => EntryPath::Fixup,
        (Privilege::Arch, _) => EntryPath::Nested {
            vector,
            dump_stack: !wide && vector != VEC_PF && !is_hw_irq(vector),
        },
        _ => EntryPath::Dispatch(from),
    }
}
