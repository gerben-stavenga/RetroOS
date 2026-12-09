//! Pure routing of ring-3 and ring-1 traps, hardware IRQ ACK planning, and
//! page-fault classification.
//!
//! `glue/traps.rs` is the thin hardware shell: it reads CPU registers, calls
//! [`route_guest_trap`] / [`plan_irq_ack`] / [`route_page_fault`] /
//! [`route_ring1_trap`], and applies the returned action. Every routing
//! decision lives here with `#![forbid(unsafe_code)]`, extracted via Charon +
//! Aeneas into Lean (`RetroosPaging/TrapCore.lean`).

#![forbid(unsafe_code)]
#![allow(dead_code)]

use arch_abi::{Regs, UserMode, eflags, landing};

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
/// Synthetic vector `syscall_entry_64` tags the SYSCALL instruction with. It
/// is outside the IDT range, so it can never collide with `INT n`.
pub const SYSCALL: u64 = 256;
/// Largest IDT vector.
pub const LAST_IDT_VECTOR: u64 = 255;

fn is_mode32(mode: UserMode) -> bool {
    match mode {
        UserMode::Mode32 => true,
        _ => false,
    }
}

fn is_mode64(mode: UserMode) -> bool {
    match mode {
        UserMode::Mode64 => true,
        _ => false,
    }
}

/// Error-code bit 1: the selector index names an IDT gate.
pub const ERR_IDT: u64 = 2;
/// Error-code bit 0: the event was external (a hardware interrupt or NMI).
pub const ERR_EXT: u64 = 1;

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
    mode: UserMode,
    vector: u8,
    is_flat_code: bool,
) -> ExceptionTarget {
    match mode {
        UserMode::Mode64 => ExceptionTarget::Unhandled64,
        UserMode::VM86 => ExceptionTarget::ExcDispatch32,
        UserMode::Mode32 => {
            if vector == 1 || !is_flat_code {
                ExceptionTarget::ExcDispatch32
            } else {
                ExceptionTarget::Unhandled32
            }
        }
    }
}

/// EFLAGS bits cleared on 32-bit trap reflection (`TF | DF | NT | RF | AC | VM`).
pub const CLEAR_TRAP32_RFLAGS: u64 = (eflags::TF_FLAG
    | eflags::DF_FLAG
    | eflags::NT_FLAG
    | eflags::RF_FLAG
    | eflags::AC_FLAG
    | eflags::VM_FLAG) as u64;
/// EFLAGS bits cleared on 64-bit exception reflection (`TF | DF | NT | RF | AC`).
pub const CLEAR_EXC64_RFLAGS: u64 = (eflags::TF_FLAG
    | eflags::DF_FLAG
    | eflags::NT_FLAG
    | eflags::RF_FLAG
    | eflags::AC_FLAG) as u64;
/// EFLAGS bits cleared on soft-int reflection (`TF | NT | RF`).
pub const CLEAR_SOFTINT_RFLAGS: u64 =
    (eflags::TF_FLAG | eflags::NT_FLAG | eflags::RF_FLAG) as u64;
/// EFLAGS bits cleared on user `#PF` reflection (`VM | DF | TF | RF | NT`).
pub const CLEAR_USER_PF_RFLAGS: u64 = (eflags::VM_FLAG
    | eflags::DF_FLAG
    | eflags::TF_FLAG
    | eflags::RF_FLAG
    | eflags::NT_FLAG) as u64;

/// True iff `regs` is executing in flat 32-bit user code (`USER_CS` or `USER_INT_SEL`,
/// neither VM86 nor 64-bit). Traps here are never a personality client's.
pub fn flat_code(regs: &Regs) -> bool {
    if (regs.frame.rflags & (eflags::VM_FLAG as u64)) != 0 {
        return false;
    }
    let cs = regs.frame.cs as u16;
    if cs == arch_abi::USER_CS64 {
        return false;
    }
    cs == arch_abi::USER_CS || cs == arch_abi::USER_INT_SEL
}

/// Hardware scratch-page write callbacks for [`apply_user_exception`].
pub trait TrapScratch {
    fn write_fault64_record(&mut self, regs: &Regs);
    fn write_gp_record(&mut self, regs: &Regs);
}

/// Rewrite `regs` to resume Ring 3 at `entry` (an arch trap handler in the landing
/// page) on the arch stack with flat Ring-3 segments and sanitized 32-bit `rflags`.
pub fn reflect_to_user_trap(regs: &mut Regs, entry: u64) {
    let flat = arch_abi::USER_DS as u64;
    regs.frame.cs = arch_abi::USER_CS as u64;
    regs.frame.rip = entry;
    regs.frame.ss = flat;
    regs.frame.rsp = landing::ARCH_STACK_TOP;
    regs.ds = flat;
    regs.es = flat;
    regs.fs = flat;
    regs.gs = flat;
    regs.frame.rflags = regs.frame.rflags & (!CLEAR_TRAP32_RFLAGS & 0xFFFF_FFFF);
}

/// Apply a guest exception to `regs`, writing the appropriate scratch record via
/// `hw` and redirecting execution to `UNHANDLED_VA` or `EXC_DISPATCH_VA`.
pub fn apply_user_exception<H: TrapScratch>(
    hw: &mut H,
    regs: &mut Regs,
    target: ExceptionTarget,
    vector: u8,
    detail: u32,
) {
    match target {
        ExceptionTarget::Unhandled64 => {
            regs.int_num = vector as u64;
            regs.err_code = detail as u64;
            hw.write_fault64_record(regs);
            regs.frame.cs = arch_abi::USER_CS64 as u64;
            regs.frame.rip = landing::UNHANDLED_VA;
            regs.frame.rflags = regs.frame.rflags & !CLEAR_EXC64_RFLAGS;
            regs.rax = vector as u64;
        }
        ExceptionTarget::ExcDispatch32 => {
            regs.err_code = detail as u64;
            hw.write_gp_record(regs);
            reflect_to_user_trap(regs, landing::EXC_DISPATCH_VA);
            regs.rax = vector as u64;
        }
        ExceptionTarget::Unhandled32 => {
            regs.err_code = detail as u64;
            hw.write_gp_record(regs);
            reflect_to_user_trap(regs, landing::UNHANDLED_VA);
            regs.rax = vector as u64;
        }
    }
}

/// Rewrite `regs` to enter the Ring-3 soft-interrupt reflection stub (`REFLECT_VA`).
pub fn reflect_softint_frame(regs: &mut Regs) {
    regs.frame.rflags = regs.frame.rflags & !CLEAR_SOFTINT_RFLAGS;
    regs.frame.cs = arch_abi::USER_CS as u64;
    regs.frame.rip = landing::REFLECT_VA;
}

/// Rewrite `regs` to enter a registered Ring-3 `USER_PF_HANDLER` with flat segments.
pub fn reflect_user_pf_frame(regs: &mut Regs, entry_eip: u32, stack_top: u32) {
    let flat_ds = arch_abi::USER_DS as u64;
    regs.frame.cs = arch_abi::USER_CS as u64;
    regs.frame.rip = entry_eip as u64;
    regs.frame.ss = flat_ds;
    regs.frame.rsp = stack_top as u64;
    regs.ds = flat_ds;
    regs.es = flat_ds;
    regs.fs = flat_ds;
    regs.gs = flat_ds;
    regs.frame.rflags = (regs.frame.rflags & !CLEAR_USER_PF_RFLAGS)
        | ((eflags::IF_FLAG | eflags::FIXED_ONE) as u64);
}

/// Pure PM16 → VM86 frame transformation for `TOGGLE_VM86_VECTOR`.
/// Requires `!is_vm86`, `seg_base < 0x10_0000`, and paragraph alignment `(seg_base & 0xF) == 0`.
pub fn try_toggle_vm86(regs: &mut Regs, seg_base: u32) -> bool {
    let vm = eflags::VM_FLAG as u64;
    if (regs.frame.rflags & vm) != 0 || seg_base >= 0x10_0000 || (seg_base & 0xF) != 0 {
        return false;
    }
    regs.frame.rflags = regs.frame.rflags | vm;
    regs.frame.cs = (seg_base >> 4) as u64;
    regs.frame.rip = regs.frame.rip & 0xFFFF;
    regs.frame.ss = 0;
    regs.frame.rsp = regs.frame.rsp & 0xFFFF;
    regs.ds = 0;
    regs.es = 0;
    regs.fs = 0;
    regs.gs = 0;
    true
}

/// Kernel-half base (virtual addresses `>= 0xC000_0000` are supervisor-only in 32-bit/PAE).
pub const KERNEL_HALF_BASE: u64 = 0xC000_0000;
/// First 64 KiB null-guard window in non-legacy 32-bit/64-bit modes.
pub const LOW_NULL_GUARD_END: u64 = 0x0001_0000;
/// Base vector of the 15 kernel MSI sources (`0xF0..=0xFE`).
pub const MSI_VECTOR_BASE: u8 = 0xF0;
/// Master and slave 8259 PIC command ports.
pub const PIC_MASTER_CMD: u16 = 0x20;
pub const PIC_SLAVE_CMD: u16 = 0xA0;

/// Direct action returned by [`route_guest_trap`], collapsing `classify`,
/// `gp_route`, and `classify_user_exception_target` into one pure decision.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum GuestTrapAction {
    /// Hardware IRQ vector `0xE0..=0xFE`: ACK controller, queue bit, return `KernelEvent::Irq`.
    HardwareIrq(u8),
    /// `#GP` with `VIF | VIP` set: return `KernelEvent::Irq` without advancing EIP.
    ReturnIrq,
    /// `int3` or `SYSCALL`: return `KernelEvent::Syscall`.
    Syscall,
    /// `#PF`: run page-fault resolution / user-PF reflection.
    PageFault,
    /// `TOGGLE_VM86` (`0xDF`): try PM16 → VM86 toggle, else reflect `0xDF`.
    ToggleVm86,
    /// Reflect a soft interrupt to Ring 3 (`advance_ip = true` for `#GP` `CD ib`, `false` for IDT64).
    ReflectSoftInt(u8, bool),
    /// Reflect a non-flat 32-bit/VM86 `#GP` to `GP_HANDLER_VA`.
    ReflectGp,
    /// Reflect an exception to Ring 3 (`target`, `vector`).
    ReflectException(ExceptionTarget, u8),
    /// Vector `entry.asm` never produces.
    Impossible,
}

/// Direct single-step guest-trap router used by `glue/traps.rs::guest_trap`.
pub fn route_guest_trap(
    vector: u64,
    mode: UserMode,
    err_code: u64,
    rflags: u64,
    flat_code: bool,
) -> GuestTrapAction {
    let vif_vip = (eflags::VIF_FLAG | eflags::VIP_FLAG) as u64;
    if is_hw_irq(vector) {
        return GuestTrapAction::HardwareIrq(vector as u8);
    }
    if vector == VEC_GP {
        if is_mode64(mode) {
            return GuestTrapAction::ReflectException(ExceptionTarget::Unhandled64, 13);
        }
        if err_code & (ERR_IDT | ERR_EXT) == ERR_IDT {
            return GuestTrapAction::ReflectSoftInt(((err_code >> 3) & 0xFF) as u8, true);
        }
        if (rflags & vif_vip) == vif_vip {
            return GuestTrapAction::ReturnIrq;
        }
        if err_code == 0 && !flat_code {
            return GuestTrapAction::ReflectGp;
        }
        let target = classify_user_exception_target(mode, 13, flat_code);
        return GuestTrapAction::ReflectException(target, 13);
    }
    if vector == VEC_PF {
        return GuestTrapAction::PageFault;
    }
    if vector == (arch_abi::TOGGLE_VM86_VECTOR as u64) {
        return GuestTrapAction::ToggleVm86;
    }
    if vector == VEC_BREAKPOINT || vector == SYSCALL {
        return GuestTrapAction::Syscall;
    }
    if vector <= LAST_EXCEPTION {
        let v = vector as u8;
        let target = classify_user_exception_target(mode, v, flat_code);
        return GuestTrapAction::ReflectException(target, v);
    }
    if vector >= (arch_abi::USER_INT_VEC_START as u64)
        && vector < (arch_abi::USER_INT_VEC_END as u64)
        && is_mode32(mode)
    {
        return GuestTrapAction::ReflectSoftInt(vector as u8, false);
    }
    if vector <= LAST_IDT_VECTOR {
        let v = vector as u8;
        let target = classify_user_exception_target(mode, v, flat_code);
        return GuestTrapAction::ReflectException(target, v);
    }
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
    /// No physical controller (or vector outside `0xE0..=0xFE`): do nothing.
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
/// for hardware IRQ `vector` (`0xE0..=0xFE`).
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

/// Pure `#PF` routing guard used by `glue/traps.rs::try_handle_page_fault`.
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

/// Pure eligibility check for reflecting an unresolved user `#PF` to the
/// registered Ring-3 `USER_PF_HANDLER` (planar VGA window).
pub fn should_reflect_user_pf(
    mode: UserMode,
    flat_code: bool,
    rflags: u64,
    addr: u64,
    range_start: u32,
    range_end: u32,
) -> bool {
    match mode {
        UserMode::Mode64 => return false,
        UserMode::Mode32 => {
            if flat_code {
                return false;
            }
        }
        UserMode::VM86 => {}
    }
    if (rflags & (eflags::TF_FLAG as u64)) != 0 {
        return false;
    }
    addr >= (range_start as u64) && addr < (range_end as u64)
}

/// Direct action for Ring-1 (kernel) traps in `glue/traps.rs::isr_handler_ring1`.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Ring1TrapAction {
    /// Fault on `espfix_return`'s `iretd`: restore guest frame and reflect exception `v`.
    EspfixGuestFault(u8),
    /// `#DB` (vector 1): check kernel watchpoint, else panic.
    Debug,
    /// Hardware IRQ (`0xE0..=0xFE`): ACK + queue bit, resume Ring 1 untouched.
    HardwareIrq(u8),
    /// `#PF` (vector 14): fatal kernel page fault.
    PageFaultPanic,
    /// Any other unexpected trap in Ring 1.
    UnexpectedPanic,
}

/// Pure Ring-1 trap router used by `glue/traps.rs::isr_handler_ring1`.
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

/// Hardware/runtime callbacks for [`dispatch_entry`].
/// Every control-flow decision in Ring-0 entry dispatch lives in `dispatch_entry`;
/// `glue/entry.rs` implements this trait as a thin hardware shell.
pub trait EntryHw {
    fn vme_enabled(&self) -> bool;
    fn load_vcpu(&self) -> u32;
    fn store_vcpu(&mut self, bits: u32);
    fn can_fault(&self) -> bool;
    fn handle_guest_trap(&mut self, regs: &mut arch_abi::Regs);
    fn handle_kernel_call(&mut self, regs: &mut arch_abi::Regs) -> bool;
    fn handle_kernel_trap(&mut self, regs: &mut arch_abi::Regs);
    fn bounce_to_kernel(&mut self, regs: &mut arch_abi::Regs);
    fn toggle_mode_if_needed(&mut self, regs: &arch_abi::Regs, from_64: bool) -> bool;
    fn sanitize_guest_exit(&self, cs: u64, rflags: u64, hardware_vif: bool) -> Option<u64>;
    fn is_espfix_resume(&self, cs: u64, ss: u64) -> bool;
}

/// Shared exit funnel for [`dispatch_entry`]:
/// 1. Bounces any under-funded Ring-3/VM86 exit (`!can_fault()`) back to Ring 1.
/// 2. Aligns CPU mode (`toggle_mode_if_needed`).
/// 3. Sanitizes Ring-3/VM86 `rflags` via `guest_exit_core` and syncs `VCPU`.
pub fn finish_entry<H: EntryHw>(hw: &mut H, regs: &mut arch_abi::Regs, from_64: bool) -> bool {
    let vm = eflags::VM_FLAG as u64;
    let vif_vip = eflags::VIF_FLAG | eflags::VIP_FLAG;
    let exit_vm86 = (regs.frame.rflags & vm) != 0;
    if privilege_from_raw(exit_vm86, regs.frame.cs) == Privilege::Guest && !hw.can_fault() {
        hw.bounce_to_kernel(regs);
    }

    let to_64 = hw.toggle_mode_if_needed(regs, from_64);

    let to_vm86 = (regs.frame.rflags & vm) != 0;
    let hardware_vif = to_vm86 && hw.vme_enabled();
    if let Some(sanitized) = hw.sanitize_guest_exit(regs.frame.cs, regs.frame.rflags, hardware_vif) {
        if !hardware_vif {
            hw.store_vcpu((regs.frame.rflags as u32) & vif_vip);
        }
        regs.frame.rflags = sanitized;
    }

    to_64
}

/// Pure, Lean-verified Ring-0 entry dispatch (after `isr_handler` has dropped
/// spurious IRQs, handled same-ring Ring-0 traps, and canonicalized
/// `StackFrame` into `Regs`).
///
/// Returns `Some(to_64)` on normal exit, or `None` if a kernel `EXECUTE`
/// handed Ring 0 a non-guest frame (which `isr_handler` rejects with a panic).
pub fn dispatch_entry<H: EntryHw>(
    hw: &mut H,
    regs: &mut arch_abi::Regs,
    from: Privilege,
    int_num: u64,
    vm86: bool,
    from_64: bool,
) -> Option<bool> {
    match from {
        Privilege::Guest => {
            let hardware_vif = vm86 && hw.vme_enabled();
            if !hardware_vif {
                let vif_vip = (eflags::VIF_FLAG | eflags::VIP_FLAG) as u64;
                let bits = hw.load_vcpu() as u64;
                regs.frame.rflags = (regs.frame.rflags & !vif_vip) | bits;
            }
            hw.handle_guest_trap(regs);
        }
        Privilege::Kernel => {
            if int_num == VEC_BREAKPOINT {
                let executes = hw.handle_kernel_call(regs);
                if executes
                    && hw.sanitize_guest_exit(regs.frame.cs, regs.frame.rflags, false).is_none()
                    && !hw.is_espfix_resume(regs.frame.cs, regs.frame.ss)
                {
                    return None;
                }
            } else {
                hw.handle_kernel_trap(regs);
            }
        }
        Privilege::Arch => {
            return Some(from_64);
        }
    }

    Some(finish_entry(hw, regs, from_64))
}
