//! One Ring-0 transition. Nested Ring-0 IRQs never borrow CoreState.
#![forbid(unsafe_code)]

use crate::call::{CallOutcome, KernelCall};
use crate::glue::descriptors;
use crate::kernel_call::arch_dispatch;
use crate::live_paging::{self as paging, NUM_PAGES};
use crate::mapping::{load_user_vcpu_in, store_user_vcpu_in, write_fault_context, write_user_bytes};
use crate::trap::{self, GuestTrapAction, IrqAckAction, PfRoute, Privilege, Ring1TrapAction, is_hw_irq};
use crate::traps::{arch_call, load_guest, regs_bytes, save_guest};
use crate::{core_state::CoreState, exec_profile, hardware::Hardware, x86};
use arch_abi::{ExecutionProfileStage as Stage, KernelEvent as KE, Regs, eflags};

use arch_abi::trap_config::VCPU_BITS;

// Keep the dispatch frame off the direct-to-IRET path.
#[inline(never)]
pub(crate) fn dispatch<E: paging::Entry>(
    hw: &mut impl Hardware,
    core: &mut CoreState,
    entries: &mut [E; NUM_PAGES],
    regs: &mut Regs,
    from: Privilege,
    vm86: bool,
    wide: bool,
) -> bool {
    if from == Privilege::Guest {
        exec_profile::time(Stage::Guest);
    }
    paging::refresh_kernel_mappings_for(&mut core.paging, entries);
    let execute =
        from == Privilege::Kernel && regs.int_num == trap::VEC_BREAKPOINT && regs.rax == arch_call::EXECUTE;
    match from {
        Privilege::Guest => {
            if !(vm86 && hw.vme_enabled()) {
                if let Some(va) = core.user_trap_config.vcpu_va {
                    let bits = load_user_vcpu_in(core, entries, va) & VCPU_BITS;
                    regs.frame.rflags = (regs.frame.rflags & !u64::from(VCPU_BITS)) | u64::from(bits);
                }
            }
            exec_profile::time(Stage::Ring0ExitFrameIn);
            if let Outcome::ReturnToKernel(event) = guest_trap(hw, core, entries, regs) {
                return_to_kernel(core, regs, event);
            }
            exec_profile::time(Stage::Ring0ExitDispatch);
        }
        Privilege::Kernel if regs.int_num == trap::VEC_BREAKPOINT => {
            if execute {
                exec_profile::time(Stage::Ring0EnterFrameIn);
            }
            let mut call = KernelCall::from_regs(regs);
            match arch_dispatch(hw, core, entries, &mut call) {
                CallOutcome::Complete => call.write_result(regs),
                CallOutcome::Execute => {
                    core.ring1_regs = *regs;
                    load_guest(core.ring1_regs.rdx, regs);
                    let f = &regs.frame;
                    let espfix =
                        f.cs == u64::from(descriptors::RING1_CS) && f.ss == u64::from(descriptors::ESPFIX_SS);
                    if !espfix && crate::descriptors::guest_exit_core(f.cs, f.rflags, false).is_none() {
                        lib::compact_panic!("EXECUTE of a non-guest frame: cs {:#x} rflags {:#x}", f.cs, f.rflags);
                    }
                }
            }
            if execute {
                exec_profile::time(Stage::Ring0EnterDispatch);
            }
        }
        Privilege::Kernel => isr_handler_ring1(hw, core, entries, regs),
        Privilege::Arch => unreachable!(),
    }

    if trap::privilege_from_raw(regs.frame.rflags & u64::from(eflags::VM_FLAG) != 0, regs.frame.cs)
        == Privilege::Guest
        && !core.supply.core.can_fault()
    {
        return_to_kernel(core, regs, KE::Irq);
    }
    let to_64 = toggle_mode_if_needed(&mut core.paging, entries, regs, wide);
    let hardware_vif = regs.frame.rflags & u64::from(eflags::VM_FLAG) != 0 && hw.vme_enabled();
    if let Some(flags) = crate::descriptors::guest_exit_core(regs.frame.cs, regs.frame.rflags, hardware_vif) {
        if !hardware_vif {
            if let Some(va) = core.user_trap_config.vcpu_va {
                store_user_vcpu_in(core, entries, va, regs.frame.rflags as u32 & VCPU_BITS);
            }
        }
        regs.frame.rflags = flags;
    }
    if from == Privilege::Guest {
        exec_profile::time(Stage::Ring0ExitFrameOut);
    } else if execute {
        exec_profile::time(Stage::Ring0EnterFrameOut);
    }
    to_64
}

fn toggle_mode_if_needed<E: paging::Entry>(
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
    paging::flush_tlb_for(cpu, entries);
    let saved = paging::ensure_trampoline_mapped(cpu, entries);
    let new_cr3 = paging::toggle_cr3(cpu, entries, decision.to_64);
    crate::segments::toggle_mode(cpu, new_cr3);
    paging::clear_trampoline(cpu, entries, saved);
    decision.to_64
}

fn lapic_eoi(hw: &mut impl Hardware, x2: bool) {
    if x2 {
        hw.write_msr(0x80B, 0);
    } else {
        hw.lapic_eoi();
    }
}

/// Execute the pure [`trap::plan_irq_ack`] decision: controller-only EOI/mask
/// (zero device I/O, zero locks) and set the bit in `PENDING_IRQS`.
#[inline]
fn ack_and_queue_irq(hw: &mut impl Hardware, vector: u8) {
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

fn return_to_kernel(core: &CoreState, regs: &mut Regs, event: KE) {
    save_guest(core.ring1_regs.rdx, regs);
    *regs = core.ring1_regs;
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
fn reflect_or_escalate_exception<E: paging::Entry>(
    core: &mut CoreState,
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
    match trap::plan_exception_reflection(regs, &core.user_trap_config) {
        trap::ExceptionReflectionPlan::Escalate => escalate(regs),
        trap::ExceptionReflectionPlan::Reflect64 { entry_rip, frame_va } => {
            regs.int_num = u64::from(vector);
            regs.err_code = u64::from(error_code);
            regs.cr2 = cr2;
            let bytes = regs_bytes(regs);
            if !write_user_bytes(core, entries, frame_va, bytes) {
                return Outcome::ReturnToKernel(KE::Exception(vector));
            }
            trap::apply_reflect_exception64(regs, entry_rip, frame_va, vector);
            Outcome::Resume
        }
        trap::ExceptionReflectionPlan::Reflect32 { entry_eip, frame_va } => {
            let frame = arch_abi::TrapFrame32::from_regs(regs, vector, error_code, cr2 as u32);
            if !write_user_bytes(core, entries, u64::from(frame_va), &frame.to_bytes()) {
                return escalate(regs);
            }
            trap::apply_reflect_exception32(regs, entry_eip, frame_va, vector);
            Outcome::Resume
        }
    }
}

/// Reflect a 32-bit `INT v` directly to `LANDING_CS : (v * 8)` when `softint_base`
/// is configured, pushing `[EIP, CS, EFLAGS]` onto the guest's `SS:ESP`/`SS:SP`.
fn reflect_softint_via_landing_cs<E: paging::Entry>(
    core: &mut CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    regs: &mut Regs,
    vector: u8,
    advance_ip: bool,
) -> Outcome {
    if core.user_trap_config.softint_base.is_none() {
        return reflect_or_escalate_exception(core, entries, regs, 13, regs.err_code as u32, 0);
    }
    let ss = regs.frame.ss as u16;
    let ss_base = crate::segments::seg_base(ss);
    let is_32 = crate::segments::seg_is_32(ss);
    let (new_sp, lin, ret_eip) = trap::plan_softint_push(regs, ss_base, is_32, advance_ip);
    let pushed_fl = crate::descriptors::sanitize_ring3_rflags_core(regs.frame.rflags, false) as u32;
    let mut frame = [0u8; 12];
    frame[0..4].copy_from_slice(&ret_eip.to_le_bytes());
    frame[4..8].copy_from_slice(&u32::from(regs.code_seg()).to_le_bytes());
    frame[8..12].copy_from_slice(&pushed_fl.to_le_bytes());
    if !write_user_bytes(core, entries, lin, &frame) {
        return reflect_or_escalate_exception(core, entries, regs, 14, 0, lin);
    }
    trap::apply_reflect_softint(regs, vector, new_sp, is_32);
    Outcome::Resume
}

/// Dispatch a guest trap over canonical registers via the single-step pure
/// router [`trap::route_guest_trap`].
fn guest_trap<E: paging::Entry>(
    hw: &mut impl Hardware,
    core: &mut CoreState,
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
            assert!(core.supply.core.can_fault(), "guest page fault without reserved backing");
            let addr = hw.read_cr2(core.paging.mode == paging::CpuMode::Compat);
            if try_handle_page_fault(core, entries, addr, regs.err_code, regs.is_vm86() || regs.frame.cs & 4 != 0)
                .is_some()
            {
                return Outcome::Resume;
            }
            if try_reflect_user_pf(core, entries, regs, addr) {
                return Outcome::Resume;
            }
            reflect_or_escalate_exception(core, entries, regs, 14, regs.err_code as u32, addr)
        }
        GuestTrapAction::ToggleVm86 => {
            let base = if regs.is_vm86() { 0 } else { crate::segments::seg_base(regs.code_seg()) };
            if !trap::try_toggle_vm86(regs, base) {
                return reflect_softint_via_landing_cs(core, entries, regs, arch_abi::TOGGLE_VM86_VECTOR, false);
            }
            Outcome::Resume
        }
        GuestTrapAction::ReflectSoftInt(v, advance_ip) => {
            reflect_softint_via_landing_cs(core, entries, regs, v, advance_ip)
        }
        GuestTrapAction::ReflectException(v) => {
            let detail = if v == 1 {
                let status = hw.read_dr6();
                hw.write_dr6(0);
                status
            } else {
                regs.err_code as u32
            };
            reflect_or_escalate_exception(core, entries, regs, v, detail, 0)
        }
        GuestTrapAction::Impossible => panic_with_regs(&core.paging, "trap vector entry.asm never produces", regs),
    }
}

/// Ring-1 (kernel) trap dispatch via [`trap::route_ring1_trap`].
fn isr_handler_ring1<E: paging::Entry>(
    hw: &mut impl Hardware,
    core: &mut CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    regs: &mut Regs,
) {
    match trap::route_ring1_trap(regs.int_num, regs.frame.ss as u16, descriptors::ESPFIX_SS) {
        Ring1TrapAction::EspfixGuestFault(v) => {
            let slot = crate::entry::espfix_slot();
            lib::compact_println!(
                "[espfix] guest iret fault vec={} err={:#x} target={:04x}:{:#x} ss:sp={:04x}:{:#x} fl={:#x}",
                v,
                regs.err_code,
                slot[2] as u16,
                slot[1],
                slot[5] as u16,
                slot[4],
                slot[3],
            );
            regs.frame.rip = u64::from(slot[1]);
            regs.frame.cs = u64::from(slot[2]);
            regs.frame.rflags = u64::from(slot[3]);
            regs.frame.rsp = u64::from(slot[4]);
            regs.frame.ss = u64::from(slot[5]);
            if let Outcome::ReturnToKernel(ev) =
                reflect_or_escalate_exception(core, entries, regs, v, regs.err_code as u32, 0)
            {
                return_to_kernel(core, regs, ev);
            }
        }
        Ring1TrapAction::Debug => panic_with_regs(&core.paging, "Unexpected debug exception in kernel", regs),
        Ring1TrapAction::HardwareIrq(v) => ack_and_queue_irq(hw, v),
        Ring1TrapAction::PageFaultPanic => panic_with_regs(&core.paging, "Page fault in resident kernel", regs),
        Ring1TrapAction::UnexpectedPanic => panic_with_regs(&core.paging, "Unexpected interrupt in kernel", regs),
    }
}

// =============================================================================
// Page fault handler (arch-level: demand paging + COW)
// =============================================================================

/// Try to handle a page fault via [`trap::route_page_fault`].
fn try_handle_page_fault<E: paging::Entry>(
    core: &mut CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    address: u64,
    error: u64,
    legacy_mode: bool,
) -> Option<()> {
    let _paging = paging::PagingGuard::lock();
    let _sample = crate::exec_profile::FaultSample::start(true);
    match trap::route_page_fault(address, error, legacy_mode, crate::high_paging::START) {
        PfRoute::Unhandled => None,
        PfRoute::High => crate::high_paging::fault(core, entries, address, error).then_some(()),
        PfRoute::Low => paging::handle_low_pf(core, entries, address as usize, error, legacy_mode).then_some(()),
    }
}

/// Ring-0 interrupt handler. No frame conversion, no canonicalization.
/// Called before from_32/to_32 since 32-bit same-privilege interrupts
/// don't push ESP/SS.
pub(crate) fn handle_ring0(hw: &mut impl Hardware, int_num: u64, error: u64, cs: u64, eip: u64, wide: bool) {
    match int_num {
        14 => panic!(
            "Page fault in resident arch: addr={:#x} err={:#x} at {cs:#x}:{eip:#x}",
            hw.read_cr2(wide),
            error
        ),
        v if is_hw_irq(v) => ack_and_queue_irq(hw, v as u8),
        _ => lib::compact_panic!(
            "Unhandled exception in arch: int={:#x} err={:#x} at {:#06x}:{:#010x}",
            int_num,
            error,
            cs,
            eip
        ),
    }
}

fn try_reflect_user_pf<E: paging::Entry>(
    core: &mut CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    regs: &mut Regs,
    addr: u64,
) -> bool {
    let Some((entry_eip, ctx_va, stack_top, range_start, range_end, _)) = core.user_pf_handler else {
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
    if !write_fault_context(core, entries, u64::from(ctx_va), regs_bytes(&user_regs)) {
        return false;
    }
    trap::reflect_user_pf_frame(regs, entry_eip, stack_top);
    true
}

// =============================================================================
// Panic helper (no kernel dependencies)
// =============================================================================

#[track_caller]
fn panic_with_regs(cpu: &paging::CpuPaging, msg: &str, regs: &Regs) -> ! {
    x86::cli();
    let cr2 = x86::read_cr2_full_for(cpu);
    lib::compact_println!(
        "INT: {:#04x}  ERR: {:#010x}  CR2: {:#x}\nIP:  {:#010x}  CS: {:#06x}  FL: {:#010x}\nSP:  {:#010x}  SS: {:#06x}\nRAX: {:#018x}  RBX: {:#018x}\nRCX: {:#018x}  RDX: {:#018x}\nRSI: {:#018x}  RDI: {:#018x}\nRBP: {:#018x}  DS: {:#06x}  ES: {:#06x}  FS: {:#06x}  GS: {:#06x}",
        regs.int_num,
        regs.err_code,
        cr2,
        regs.ip(),
        regs.code_seg(),
        regs.flags(),
        regs.sp(),
        regs.stack_seg(),
        regs.rax,
        regs.rbx,
        regs.rcx,
        regs.rdx,
        regs.rsi,
        regs.rdi,
        regs.rbp,
        regs.ds as u16,
        regs.es as u16,
        regs.fs as u16,
        regs.gs as u16,
    );
    lib::compact_panic!(
        "{}: cr2={:#x} err={:#x} at {:#x}:{:#x} esp={:#x} ebp={:#x}",
        msg,
        cr2,
        regs.err_code,
        regs.frame.cs,
        regs.frame.rip,
        regs.frame.rsp,
        regs.rbp,
    );
}
