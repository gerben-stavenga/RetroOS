//! One Ring-0 transition. Nested Ring-0 IRQs never borrow CoreState.
#![forbid(unsafe_code)]

use crate::call::{CallOutcome, KernelCall};
use crate::call::{Request, arch_call};
use crate::descriptors::RING1_CS;
use crate::kernel_call::arch_dispatch;
use crate::live_paging::{self as paging, NUM_PAGES};
use crate::mapping::{load_user_vcpu_in, store_user_vcpu_in, write_fault_context, write_user_bytes};
use crate::trap::{self, GuestTrapAction, IrqAckAction, PfRoute, Privilege, Ring1TrapAction, is_hw_irq};
use crate::x86_defs::ESPFIX_SS;
use crate::{
    core_state::CoreState,
    hardware::{Hardware, InterruptHardware},
};
use arch_abi::{ExecutionProfileStage as Stage, KernelEvent as KE, Regs, eflags};

use arch_abi::trap_config::VCPU_BITS;

// Keep the dispatch frame off the direct-to-IRET path.
#[inline(never)]
pub fn dispatch<H: Hardware, E: paging::Entry>(
    hw: &mut H,
    state: &mut CoreState,
    entries: &mut [E; NUM_PAGES],
    regs: &mut Regs,
    from: Privilege,
    vm86: bool,
    wide: bool,
    request: Request<'_, E, H::Fx>,
) -> bool {
    if from == Privilege::Guest {
        hw.time(Stage::Guest);
    }
    paging::refresh_kernel_mappings_for(hw, &mut state.paging, entries);
    let execute =
        from == Privilege::Kernel && regs.int_num == trap::VEC_BREAKPOINT && regs.rax == arch_call::EXECUTE;
    match from {
        Privilege::Guest => {
            if !(vm86 && hw.vme_enabled()) {
                if let Some(va) = state.user_trap_config.vcpu_va {
                    let bits = load_user_vcpu_in(hw, state, entries, va) & VCPU_BITS;
                    regs.frame.rflags = (regs.frame.rflags & !u64::from(VCPU_BITS)) | u64::from(bits);
                }
            }
            hw.time(Stage::Ring0ExitFrameIn);
            if let Outcome::ReturnToKernel(event) = guest_trap(hw, state, entries, regs) {
                return_to_kernel(hw, state, regs, event);
            }
            hw.time(Stage::Ring0ExitDispatch);
        }
        Privilege::Kernel if regs.int_num == trap::VEC_BREAKPOINT => {
            if execute {
                hw.time(Stage::Ring0EnterFrameIn);
            }
            let mut kcall = KernelCall::from_regs(regs);
            match arch_dispatch(hw, state, entries, &mut kcall, request) {
                CallOutcome::Complete => kcall.write_result(regs),
                CallOutcome::Execute => {
                    state.ring1_regs = *regs;
                    hw.load_guest(state.ring1_regs.rdx, regs);
                    let cs = regs.frame.cs;
                    let ss = regs.frame.ss;
                    let rflags = regs.frame.rflags;
                    let is_ring1_cs = cs == RING1_CS as u64;
                    let is_espfix_ss = ss == ESPFIX_SS as u64;
                    let espfix = is_ring1_cs & is_espfix_ss;
                    let valid = espfix | crate::descriptors::guest_exit_core(cs, rflags, false).is_some();
                    assert!(valid, "EXECUTE of a non-guest frame");
                }
            }
            if execute {
                hw.time(Stage::Ring0EnterDispatch);
            }
        }
        Privilege::Kernel => isr_handler_ring1(hw, state, entries, regs),
        Privilege::Arch => unreachable!(),
    }

    if trap::privilege_from_raw(regs.frame.rflags & u64::from(eflags::VM_FLAG) != 0, regs.frame.cs)
        == Privilege::Guest
        && !state.supply.core.can_fault()
    {
        return_to_kernel(hw, state, regs, KE::Irq);
    }
    let to_64 = toggle_mode_if_needed(hw, &mut state.paging, entries, regs, wide);
    let hardware_vif = regs.frame.rflags & u64::from(eflags::VM_FLAG) != 0 && hw.vme_enabled();
    if let Some(flags) = crate::descriptors::guest_exit_core(regs.frame.cs, regs.frame.rflags, hardware_vif) {
        if !hardware_vif {
            if let Some(va) = state.user_trap_config.vcpu_va {
                store_user_vcpu_in(hw, state, entries, va, regs.frame.rflags as u32 & VCPU_BITS);
            }
        }
        regs.frame.rflags = flags;
    }
    if from == Privilege::Guest {
        hw.time(Stage::Ring0ExitFrameOut);
    } else if execute {
        hw.time(Stage::Ring0EnterFrameOut);
    }
    to_64
}

fn toggle_mode_if_needed<H: Hardware, E: paging::Entry>(
    hw: &mut H,
    cpu: &mut paging::CpuPaging,
    entries: &mut [E; NUM_PAGES],
    regs: &Regs,
    is_long: bool,
) -> bool {
    let current = cpu.mode;
    debug_assert_eq!(
        is_long,
        crate::paging::mode_geometry_core(current).is_long,
        "entry wrapper mode desynced from CPU_MODE"
    );
    let want_64 = regs.mode() == arch_abi::UserMode::Mode64;
    let is_vm86 = regs.is_vm86();
    let decision = crate::paging::decide_mode_toggle_core(current, want_64, is_vm86)
        .expect("impossible mode transition for active CPU paging mode");
    if !decision.need_toggle {
        return decision.to_64;
    }
    paging::flush_tlb_for(hw, cpu, entries);
    let saved = paging::ensure_trampoline_mapped(hw, cpu, entries);
    let new_cr3 = paging::toggle_cr3(hw, cpu, entries, decision.to_64);
    crate::segments::toggle_mode(hw, cpu, new_cr3);
    paging::clear_trampoline(hw, cpu, entries, saved);
    decision.to_64
}

fn lapic_eoi(hw: &mut impl InterruptHardware, x2: bool) {
    if x2 {
        hw.write_msr(0x80B, 0);
    } else {
        hw.lapic_eoi();
    }
}

/// Execute the pure [`trap::plan_irq_ack`] decision: controller-only EOI/mask
/// (zero device I/O, zero locks) and set the bit in `PENDING_IRQS`.
#[inline]
fn ack_and_queue_irq(hw: &mut impl InterruptHardware, vector: u8) {
    const EOI: u8 = 0x20;
    let pending_bit = match trap::plan_irq_ack(hw.irq_controller(), vector) {
        IrqAckAction::Noop => return,
        IrqAckAction::LapicEoi(x2, bit) => {
            lapic_eoi(hw, x2);
            bit
        }
        IrqAckAction::IoapicMaskAndLapicEoi(reg, x2, bit) => {
            let entry = hw.read_ioapic(reg);
            hw.write_ioapic(reg, entry | (1 << 16));
            lapic_eoi(hw, x2);
            bit
        }
        IrqAckAction::PicMaskAndEoi(pic_port, irq_bit, send_master_eoi, check_spurious, bit) => {
            if send_master_eoi {
                hw.outb(trap::PIC_MASTER_CMD, EOI);
            }
            if check_spurious && (hw.inb(pic_port) & irq_bit) == 0 {
                return;
            }
            let data_port = pic_port + 1;
            let mask = hw.inb(data_port);
            hw.outb(data_port, mask | irq_bit);
            hw.outb(pic_port, EOI);
            bit
        }
    };
    hw.queue_irq(pending_bit);
}

fn return_to_kernel<H: Hardware>(hw: &mut H, state: &CoreState, regs: &mut Regs, event: KE) {
    hw.save_guest(state.ring1_regs.rdx, regs);
    *regs = state.ring1_regs;
    let (tag, extra) = event.encode();
    regs.rax = u64::from(tag);
    regs.rdx = u64::from(extra as u32);
    regs.rcx = extra >> 32;
}

enum Outcome {
    Resume,
    ReturnToKernel(KE),
}

/// Reflect a user exception directly to Ring 3 via `UserTrapConfig`, or return
/// `KernelEvent::Exception(vector)` directly to the kernel when unset, unmapped,
/// or already executing on the handler's stack page.
fn reflect_or_escalate_exception<H: Hardware, E: paging::Entry>(
    hw: &mut H,
    state: &mut CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    regs: &mut Regs,
    vector: u8,
    error_code: u32,
    cr2: u64,
) -> Outcome {
    let escalate = |regs: &mut Regs| {
        regs.int_num = u64::from(vector);
        regs.err_code = u64::from(error_code);
        regs.cr2 = cr2;
        Outcome::ReturnToKernel(KE::Exception(vector))
    };
    match trap::plan_exception_reflection(regs, &state.user_trap_config) {
        trap::ExceptionReflectionPlan::Escalate => escalate(regs),
        trap::ExceptionReflectionPlan::Reflect64 { entry_rip, frame_va } => {
            regs.int_num = u64::from(vector);
            regs.err_code = u64::from(error_code);
            regs.cr2 = cr2;
            let bytes = H::regs_bytes(regs);
            if !write_user_bytes(hw, state, entries, frame_va, bytes) {
                return Outcome::ReturnToKernel(KE::Exception(vector));
            }
            trap::apply_reflect_exception64(regs, entry_rip, frame_va, vector);
            Outcome::Resume
        }
        trap::ExceptionReflectionPlan::Reflect32 { entry_eip, frame_va } => {
            let frame = arch_abi::TrapFrame32::from_regs(regs, vector, error_code, cr2 as u32);
            if !write_user_bytes(hw, state, entries, u64::from(frame_va), &frame.to_bytes()) {
                return escalate(regs);
            }
            trap::apply_reflect_exception32(regs, entry_eip, frame_va, vector);
            Outcome::Resume
        }
    }
}

/// Reflect a 32-bit `INT v` directly to `LANDING_CS : (v * 8)` when `softint_base`
/// is configured, pushing `[EIP, CS, EFLAGS]` onto the guest's `SS:ESP`/`SS:SP`.
fn reflect_softint_via_landing_cs<H: Hardware, E: paging::Entry>(
    hw: &mut H,
    state: &mut CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    regs: &mut Regs,
    vector: u8,
    advance_ip: bool,
) -> Outcome {
    // VM86 SS is a segment number. The protected-mode landing stub needs
    // a descriptor-backed stack, so use the exception stack for VM86.
    if regs.is_vm86() || state.user_trap_config.softint_base.is_none() {
        return reflect_or_escalate_exception(hw, state, entries, regs, 13, regs.err_code as u32, 0);
    }
    let ss = regs.frame.ss as u16;
    let ss_base = crate::segments::seg_base(hw, ss);
    let is_32 = crate::segments::seg_is_32(hw, ss);
    let (new_sp, lin, ret_eip) = trap::plan_softint_push(regs, ss_base, is_32, advance_ip);
    let pushed_fl = crate::descriptors::sanitize_ring3_rflags_core(regs.frame.rflags, false) as u32;
    let mut frame = [0u8; 12];
    frame[0..4].copy_from_slice(&ret_eip.to_le_bytes());
    frame[4..8].copy_from_slice(&u32::from(regs.code_seg()).to_le_bytes());
    frame[8..12].copy_from_slice(&pushed_fl.to_le_bytes());
    if !write_user_bytes(hw, state, entries, lin, &frame) {
        return reflect_or_escalate_exception(hw, state, entries, regs, 14, 0, lin);
    }
    trap::apply_reflect_softint(regs, vector, new_sp, is_32);
    Outcome::Resume
}

/// Dispatch a guest trap over canonical registers via the single-step pure
/// router [`trap::route_guest_trap`].
fn guest_trap<H: Hardware, E: paging::Entry>(
    hw: &mut H,
    state: &mut CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    regs: &mut Regs,
) -> Outcome {
    match trap::route_guest_trap(regs.int_num, regs.mode(), regs.err_code, regs.frame.rflags) {
        GuestTrapAction::HardwareIrq(v) => {
            ack_and_queue_irq(hw, v);
            Outcome::ReturnToKernel(KE::Irq)
        }
        GuestTrapAction::ReturnIrq => Outcome::ReturnToKernel(KE::Irq),
        GuestTrapAction::Syscall => Outcome::ReturnToKernel(KE::Syscall),
        GuestTrapAction::PageFault => {
            assert!(state.supply.core.can_fault(), "guest page fault without reserved backing");
            let addr = hw.read_cr2(state.paging.mode == paging::CpuMode::Compat);
            if try_handle_page_fault(
                hw,
                state,
                entries,
                addr,
                regs.err_code,
                regs.is_vm86() || regs.frame.cs & 4 != 0,
            )
            .is_some()
            {
                return Outcome::Resume;
            }
            if try_reflect_user_pf(hw, state, entries, regs, addr) {
                return Outcome::Resume;
            }
            reflect_or_escalate_exception(hw, state, entries, regs, 14, regs.err_code as u32, addr)
        }
        GuestTrapAction::ToggleVm86 => {
            let base = if regs.is_vm86() { 0 } else { crate::segments::seg_base(hw, regs.code_seg()) };
            if !trap::try_toggle_vm86(regs, base) {
                return reflect_softint_via_landing_cs(
                    hw,
                    state,
                    entries,
                    regs,
                    arch_abi::TOGGLE_VM86_VECTOR,
                    false,
                );
            }
            Outcome::Resume
        }
        GuestTrapAction::ReflectSoftInt(v, advance_ip) => {
            reflect_softint_via_landing_cs(hw, state, entries, regs, v, advance_ip)
        }
        GuestTrapAction::ReflectException(v) => {
            let detail = if v == 1 {
                let status = hw.read_dr6();
                hw.write_dr6(0);
                status
            } else {
                regs.err_code as u32
            };
            reflect_or_escalate_exception(hw, state, entries, regs, v, detail, 0)
        }
        GuestTrapAction::Impossible => {
            hw.panic_with_regs(&state.paging, "trap vector entry.asm never produces", regs);
            panic!("trap vector entry.asm never produces")
        }
    }
}

/// Ring-1 (kernel) trap dispatch via [`trap::route_ring1_trap`].
fn isr_handler_ring1<H: Hardware, E: paging::Entry>(
    hw: &mut H,
    state: &mut CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    regs: &mut Regs,
) {
    match trap::route_ring1_trap(regs.int_num, regs.frame.ss as u16, ESPFIX_SS) {
        Ring1TrapAction::EspfixGuestFault(v) => {
            let slot = hw.espfix_slot();
            hw.espfix_fault(v, regs, slot);
            regs.frame.rip = u64::from(slot[1]);
            regs.frame.cs = u64::from(slot[2]);
            regs.frame.rflags = u64::from(slot[3]);
            regs.frame.rsp = u64::from(slot[4]);
            regs.frame.ss = u64::from(slot[5]);
            if let Outcome::ReturnToKernel(ev) =
                reflect_or_escalate_exception(hw, state, entries, regs, v, regs.err_code as u32, 0)
            {
                return_to_kernel(hw, state, regs, ev);
            }
        }
        Ring1TrapAction::Debug => hw.panic_with_regs(&state.paging, "Unexpected debug exception in kernel", regs),
        Ring1TrapAction::HardwareIrq(v) => ack_and_queue_irq(hw, v),
        Ring1TrapAction::PageFaultPanic => hw.panic_with_regs(&state.paging, "Page fault in resident kernel", regs),
        Ring1TrapAction::UnexpectedPanic => {
            hw.panic_with_regs(&state.paging, "Unexpected interrupt in kernel", regs)
        }
    }
}

// =============================================================================
// Page fault handler (arch-level: demand paging + COW)
// =============================================================================

/// Try to handle a page fault via [`trap::route_page_fault`].
fn try_handle_page_fault<H: Hardware, E: paging::Entry>(
    hw: &mut H,
    state: &mut CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    address: u64,
    error: u64,
    legacy_mode: bool,
) -> Option<()> {
    let _paging = hw.lock();
    let _sample = hw.sample_fault();
    match trap::route_page_fault(address, error, legacy_mode, crate::high_paging::START) {
        PfRoute::Unhandled => None,
        PfRoute::High => {
            if crate::high_paging::fault(hw, state, entries, address, error) {
                Some(())
            } else {
                None
            }
        }
        PfRoute::Low => {
            if paging::handle_low_pf(hw, state, entries, address as usize, error, legacy_mode) {
                Some(())
            } else {
                None
            }
        }
    }
}

/// Ring-0 interrupt handler. No frame conversion, no canonicalization.
/// Called before from_32/to_32 since 32-bit same-privilege interrupts
/// don't push ESP/SS.
pub fn handle_ring0(hw: &mut impl InterruptHardware, int_num: u64, error: u64, cs: u64, eip: u64, wide: bool) {
    match int_num {
        14 => panic!(
            "Page fault in resident arch: addr={:#x} err={:#x} at {cs:#x}:{eip:#x}",
            hw.read_cr2(wide),
            error
        ),
        v if is_hw_irq(v) => ack_and_queue_irq(hw, v as u8),
        _ => {
            panic!("Unhandled exception in arch: int={:#x} err={:#x} at {:#06x}:{:#010x}", int_num, error, cs, eip)
        }
    }
}

fn try_reflect_user_pf<H: Hardware, E: paging::Entry>(
    hw: &mut H,
    state: &mut CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    regs: &mut Regs,
    addr: u64,
) -> bool {
    let Some((entry_eip, ctx_va, stack_top, range_start, range_end, _)) = state.user_pf_handler else {
        return false;
    };
    let is_flat = !regs.is_vm86()
        && matches!(regs.code_seg(), arch_abi::USER_CS | arch_abi::USER_INT_SEL | arch_abi::LANDING_CS);
    if !trap::should_reflect_user_pf(regs.mode(), is_flat, regs.frame.rflags, addr, range_start, range_end) {
        return false;
    }
    let mut user_regs = *regs;
    user_regs.cr2 = addr;
    user_regs.err_code = regs.err_code;
    if !write_fault_context(hw, state, entries, u64::from(ctx_va), H::regs_bytes(&user_regs)) {
        return false;
    }
    trap::reflect_user_pf_frame(regs, entry_eip, stack_top);
    true
}

// =============================================================================
// Panic helper (no kernel dependencies)
// =============================================================================
