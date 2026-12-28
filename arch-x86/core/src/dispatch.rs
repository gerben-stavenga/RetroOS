//! One Ring-0 transition. Nested Ring-0 IRQs never borrow CoreState.
#![forbid(unsafe_code)]

use crate::call::{CallOutcome, KernelCall, Request, arch_call};
use crate::core_state::Core;
use crate::descriptors::RING1_CS;
use crate::hardware::Hardware;
use crate::live_paging as paging;
use crate::trap::{self, IrqController, Privilege, is_hw_irq};
use crate::x86_defs::{ESPFIX_SS, KERNEL_BASE};
use arch_abi::{ExecutionProfileStage as Stage, KernelEvent as KE, Regs, UserMode, eflags};

const LAPIC_EOI: usize = 0xFFF0_00B0;
const IOAPIC_SELECT: usize = 0xFFF0_2000;
const IOAPIC_WINDOW: usize = 0xFFF0_2010;
const MSI_VECTOR_BASE: u8 = 0x30;
const PIC_MASTER_CMD: u16 = 0x20;
const PIC_SLAVE_CMD: u16 = 0xA0;
const CLEAR_EXC_RFLAGS: u64 = (eflags::TF_FLAG | eflags::DF_FLAG | eflags::NT_FLAG | eflags::RF_FLAG | eflags::AC_FLAG | eflags::VM_FLAG) as u64;

#[inline(never)]
pub fn dispatch<H: Hardware<Slot = E>, E: paging::Entry>(
    ctx: &mut Core<H>,
    regs: &mut Regs,
    from: Privilege,
    wide: bool,
    request: Request<'_, E>,
) -> bool {
    if from == Privilege::Guest { ctx.hw.time(Stage::Guest); }
    paging::refresh_kernel_mappings_for(ctx);
    let execute = from == Privilege::Kernel && regs.int_num == trap::VEC_BREAKPOINT && regs.rax == arch_call::EXECUTE;
    match from {
        Privilege::Guest => {
            ctx.hw.time(Stage::Ring0ExitFrameIn);
            if let Some(event) = guest_trap(ctx, regs, request) {
                return_to_kernel(ctx, regs, event);
            }
            ctx.hw.time(Stage::Ring0ExitDispatch);
            finish_dispatch(ctx, regs, from, wide, execute)
        }
        Privilege::Kernel => {
            if regs.int_num == trap::VEC_BREAKPOINT {
                if execute { ctx.hw.time(Stage::Ring0EnterFrameIn); }
                let mut kcall = KernelCall::from_regs(regs);
                match arch_dispatch(ctx, &mut kcall, request) {
                    CallOutcome::Complete => kcall.write_result(regs),
                    CallOutcome::Execute => {
                        ctx.state.ring1_regs = *regs;
                        swap_guest_fx(ctx);
                        *regs = ctx.hw.load::<Regs>(guest_frame(ctx.state.ring1_regs.rdx));
                        let espfix = regs.frame.cs == RING1_CS as u64 && regs.frame.ss == ESPFIX_SS as u64;
                        assert!(
                            espfix || crate::descriptors::guest_exit_core(regs.frame.cs, regs.frame.rflags, false).is_some(),
                            "EXECUTE of a non-guest frame"
                        );
                    }
                }
                if execute { ctx.hw.time(Stage::Ring0EnterDispatch); }
                finish_dispatch(ctx, regs, from, wide, execute)
            } else {
                isr_handler_ring1(ctx, regs, request);
                finish_dispatch(ctx, regs, from, wide, execute)
            }
        }
        Privilege::Arch => unreachable!(),
    }
}

fn finish_dispatch<H: Hardware<Slot = E>, E: paging::Entry>(
    ctx: &mut Core<H>,
    regs: &mut Regs,
    from: Privilege,
    wide: bool,
    execute: bool,
) -> bool {
    if trap::privilege_from_raw(regs.frame.rflags & u64::from(eflags::VM_FLAG) != 0, regs.frame.cs) == Privilege::Guest
        && !ctx.state.supply.core.can_fault()
    {
        return_to_kernel(ctx, regs, KE::Irq);
    }
    let to_64 = toggle_mode_if_needed(ctx, regs, wide);
    let hardware_vif = regs.frame.rflags & u64::from(eflags::VM_FLAG) != 0 && crate::cpu::vme_enabled(&ctx.hw);
    if let Some(flags) = crate::descriptors::guest_exit_core(regs.frame.cs, regs.frame.rflags, hardware_vif) {
        regs.frame.rflags = flags;
    }
    if from == Privilege::Guest { ctx.hw.time(Stage::Ring0ExitFrameOut); }
    else if execute { ctx.hw.time(Stage::Ring0EnterFrameOut); }
    to_64
}

fn toggle_mode_if_needed<H: Hardware<Slot = E>, E: paging::Entry>(ctx: &mut Core<H>, regs: &Regs, is_long: bool) -> bool {
    let mode = ctx.state.paging.mode;
    debug_assert_eq!(is_long, mode == paging::CpuMode::Compat, "entry wrapper mode desynced");
    let (want_64, is_vm86) = (regs.mode() == UserMode::Mode64, regs.is_vm86());
    let to_64 = match mode {
        paging::CpuMode::Legacy => { assert!(!want_64, "64-bit guest on legacy CPU"); return false; }
        paging::CpuMode::Pae => if want_64 { true } else { return false; }
        paging::CpuMode::Compat => if is_vm86 { false } else { return true; }
    };
    paging::flush_tlb_for(ctx);
    let saved = paging::ensure_trampoline_mapped(ctx);
    let new_cr3 = paging::toggle_cr3(ctx, to_64);
    crate::segments::toggle_mode(ctx, new_cr3);
    paging::clear_trampoline(ctx, saved);
    to_64
}

fn guest_frame(address: u64) -> usize {
    assert!(address as u32 as usize >= KERNEL_BASE, "EXECUTE regs outside kernel half");
    address as u32 as usize
}

fn lapic_eoi(hw: &mut impl Hardware, x2: bool) {
    if x2 { hw.wrmsr(0x80B, 0); } else { hw.store::<u32>(LAPIC_EOI, 0); }
}

/// Controller-only EOI/mask (zero device I/O, zero locks) and queue bit in `PENDING_IRQS`.
#[inline]
fn ack_and_queue_irq(hw: &mut impl Hardware, vector: u8) {
    const EOI: u8 = 0x20;
    if !is_hw_irq(u64::from(vector)) { return; }
    let bit = vector - trap::HW_IRQ_FIRST as u8;
    match hw.irq_controller() {
        IrqController::None => return,
        ctrl @ (IrqController::Apic | IrqController::ApicX2) => {
            let x2 = ctrl == IrqController::ApicX2;
            if vector < MSI_VECTOR_BASE && bit != 0 {
                hw.store::<u32>(IOAPIC_SELECT, 0x10 + 2 * u32::from(bit));
                let entry = hw.load::<u32>(IOAPIC_WINDOW);
                hw.store::<u32>(IOAPIC_WINDOW, entry | (1 << 16));
            }
            lapic_eoi(hw, x2);
        }
        IrqController::Pic => {
            if vector >= MSI_VECTOR_BASE { return; }
            let (port, irq_bit, slave) = if bit < 8 {
                (PIC_MASTER_CMD, 1u8 << bit, false)
            } else {
                (PIC_SLAVE_CMD, 1u8 << (bit - 8), true)
            };
            if slave { hw.outb(PIC_MASTER_CMD, EOI); }
            if irq_bit == 0x80 && (hw.inb(port) & irq_bit) == 0 { return; }
            let mask = hw.inb(port + 1);
            hw.outb(port + 1, mask | irq_bit);
            hw.outb(port, EOI);
        }
    }
    hw.queue_irq(bit);
}

#[inline(never)]
fn swap_guest_fx<H: Hardware>(ctx: &mut Core<H>) {
    let addr = guest_frame(ctx.state.ring1_regs.rcx);
    let mut fx = ctx.hw.load::<crate::x86_defs::FxState>(addr);
    crate::cpu::switch_fx(ctx, &mut fx);
    ctx.hw.store::<crate::x86_defs::FxState>(addr, fx);
}

fn return_to_kernel<H: Hardware>(ctx: &mut Core<H>, regs: &mut Regs, event: KE) {
    swap_guest_fx(ctx);
    ctx.hw.store::<Regs>(guest_frame(ctx.state.ring1_regs.rdx), *regs);
    *regs = ctx.state.ring1_regs;
    let (tag, extra) = event.encode();
    regs.rax = u64::from(tag);
    regs.rdx = u64::from(extra as u32);
    regs.rcx = extra >> 32;
}

/// Reflect a user exception directly to Ring 3 via `UserTrapConfig`, or return
/// `Some(KE::Exception(vector))` to escalate to Ring 1.
fn reflect_or_escalate<H: Hardware<Slot = E>, E: paging::Entry>(
    ctx: &mut Core<H>,
    regs: &mut Regs,
    request: Request<'_, E>,
    vector: u8,
    error_code: u32,
    cr2: u64,
) -> Option<KE> {
    regs.int_num = u64::from(vector);
    regs.err_code = u64::from(error_code);
    regs.cr2 = cr2;
    let Request::TrapRegs(dst) = request else { return Some(KE::Exception(vector)); };
    let cfg = ctx.state.user_trap_config;
    if regs.mode() == UserMode::Mode64 {
        let Some((entry_rip, stack_page)) = cfg.handler64 else { return Some(KE::Exception(vector)); };
        if arch_abi::trap_config::in_stack_page(regs.frame.rsp, stack_page) {
            return Some(KE::Exception(vector));
        }
        let frame_va = stack_page.wrapping_add(4096).wrapping_sub(arch_abi::trap_config::REGS_FRAME_STACK_SIZE);
        *dst = *regs;
        regs.frame.cs = arch_abi::USER_CS64 as u64;
        regs.frame.rip = entry_rip;
        regs.frame.ss = arch_abi::USER_DS as u64;
        regs.frame.rsp = frame_va;
        regs.rdi = frame_va;
        regs.rsi = u64::from(vector);
        regs.frame.rflags &= !CLEAR_EXC_RFLAGS;
        return None;
    }
    let Some((entry_eip, stack_page)) = cfg.handler32 else { return Some(KE::Exception(vector)); };
    let on_stack = !regs.is_vm86()
        && regs.frame.ss as u16 == arch_abi::USER_DS
        && arch_abi::trap_config::in_stack_page(regs.frame.rsp & 0xFFFF_FFFF, u64::from(stack_page));
    if on_stack { return Some(KE::Exception(vector)); }
    let frame_va = stack_page.wrapping_add(4096).wrapping_sub(arch_abi::trap_config::REGS_FRAME_STACK_SIZE as u32);
    *dst = *regs;
    let flat_ds = arch_abi::USER_DS as u64;
    regs.frame.cs = arch_abi::USER_CS as u64;
    regs.frame.rip = u64::from(entry_eip);
    regs.frame.ss = flat_ds;
    regs.frame.rsp = u64::from(frame_va);
    regs.ds = flat_ds;
    regs.es = flat_ds;
    regs.fs = flat_ds;
    regs.gs = flat_ds;
    regs.rax = u64::from(vector);
    regs.frame.rflags = (regs.frame.rflags & !CLEAR_EXC_RFLAGS) | u64::from(eflags::IF_FLAG | eflags::FIXED_ONE);
    None
}

fn guest_trap<H: Hardware<Slot = E>, E: paging::Entry>(
    ctx: &mut Core<H>,
    regs: &mut Regs,
    request: Request<'_, E>,
) -> Option<KE> {
    let v = regs.int_num;
    if is_hw_irq(v) {
        ack_and_queue_irq(&mut ctx.hw, v as u8);
        return Some(KE::Irq);
    }
    if v == trap::VEC_PF {
        assert!(ctx.state.supply.core.can_fault(), "guest page fault without reserved backing");
        let addr = crate::cpu::fault_address(&ctx.hw, ctx.state.paging.mode == paging::CpuMode::Compat);
        let legacy = regs.is_vm86() || regs.frame.cs & 4 != 0;
        if try_handle_page_fault(ctx, addr, regs.err_code, legacy) {
            return None;
        }
        return reflect_or_escalate(ctx, regs, request, 14, regs.err_code as u32, addr);
    }
    if v == trap::VEC_BREAKPOINT && regs.mode() == UserMode::VM86 {
        return reflect_or_escalate(ctx, regs, request, 3, regs.err_code as u32, 0);
    }
    if v == trap::VEC_BREAKPOINT || v == trap::SYSCALL {
        return Some(KE::Syscall);
    }
    if v <= trap::LAST_EXCEPTION {
        let detail = if v == trap::VEC_DEBUG {
            let status = ctx.hw.read_dr6();
            ctx.hw.write_dr6(0);
            status
        } else {
            regs.err_code as u32
        };
        return reflect_or_escalate(ctx, regs, request, v as u8, detail, 0);
    }
    ctx.hw.panic_with_regs(&ctx.state.paging, "trap vector entry.asm never produces", regs);
    panic!("trap vector entry.asm never produces")
}

fn isr_handler_ring1<H: Hardware<Slot = E>, E: paging::Entry>(
    ctx: &mut Core<H>,
    regs: &mut Regs,
    request: Request<'_, E>,
) {
    let v = regs.int_num;
    if regs.frame.ss as u16 == ESPFIX_SS && (10..=13).contains(&v) {
        let slot = ctx.state.espfix;
        ctx.hw.espfix_fault(v as u8, regs, slot);
        regs.frame.rip = u64::from(slot[1]);
        regs.frame.cs = u64::from(slot[2]);
        regs.frame.rflags = u64::from(slot[3]);
        regs.frame.rsp = u64::from(slot[4]);
        regs.frame.ss = u64::from(slot[5]);
        if let Some(ev) = reflect_or_escalate(ctx, regs, request, v as u8, regs.err_code as u32, 0) {
            return_to_kernel(ctx, regs, ev);
        }
    } else if is_hw_irq(v) {
        ack_and_queue_irq(&mut ctx.hw, v as u8);
    } else {
        let msg = match v {
            trap::VEC_DEBUG => "Unexpected debug exception in kernel",
            trap::VEC_PF => "Page fault in resident kernel",
            _ => "Unexpected interrupt in kernel",
        };
        ctx.hw.panic_with_regs(&ctx.state.paging, msg, regs);
    }
}

fn try_handle_page_fault<H: Hardware<Slot = E>, E: paging::Entry>(
    ctx: &mut Core<H>,
    address: u64,
    error: u64,
    legacy: bool,
) -> bool {
    let _paging = ctx.hw.lock();
    let _sample = ctx.hw.sample_fault();
    if error & 8 != 0 { return false; }
    if address >= crate::high_paging::START {
        return crate::high_paging::fault(ctx, address, error);
    }
    if address >= KERNEL_BASE as u64 || (!legacy && address < 0x1_0000 && error & 1 == 0) {
        return false;
    }
    paging::handle_low_pf(ctx, address as usize, error, legacy)
}

pub fn handle_ring0(hw: &mut impl Hardware, int_num: u64, error: u64, cs: u64, eip: u64, wide: bool) {
    match int_num {
        14 => panic!("Page fault in resident arch: addr={:#x} err={:#x} at {cs:#x}:{eip:#x}", crate::cpu::fault_address(hw, wide), error),
        v if is_hw_irq(v) => ack_and_queue_irq(hw, v as u8),
        _ => panic!("Unhandled exception in arch: int={:#x} err={:#x} at {cs:#06x}:{eip:#010x}", int_num, error),
    }
}

fn is_allowed_ring1_msr(msr: u32) -> bool {
    (0x800..=0x83F).contains(&msr) || msr == 0x6E0
}

#[inline(never)]
pub(crate) fn arch_dispatch<H: Hardware<Slot = E>, E: paging::Entry>(
    ctx: &mut Core<H>,
    regs: &mut KernelCall,
    request: Request<'_, E>,
) -> CallOutcome {
    match request {
        Request::Edit(req) => crate::mapping::edit_mappings(ctx, req),
        Request::Replace { page, entries, result } => *result = crate::mapping::replace_mappings(ctx, page, entries),
        Request::Resolve(req) => crate::mapping::resolve_user_page(ctx, req),
        Request::Frame(req) => crate::frames::handle(ctx, req),
        Request::Supply(req) => {
            let (needed, unused) = crate::core_state::supply_pages_in(ctx, core::mem::take(&mut req.0));
            req.0 = unused;
            req.1 = needed;
        }
        Request::Activate(root) => paging::swap_and_activate(ctx, root),
        Request::Fork(root) => paging::fork_current(ctx, root),
        Request::TrapConfig(cfg) => {
            cfg.assert_well_formed();
            core::mem::swap(&mut ctx.state.user_trap_config, cfg);
        }
        Request::TrapRegs(_) => unreachable!(),
        Request::Registers => match regs.rax {
            arch_call::REFRESH_KERNEL => {
                paging::refresh_kernel_mappings_for(ctx);
                paging::reload_cr3(&mut ctx.hw);
            }
            arch_call::EXECUTE => {
                if ctx.hw.has_pending_irqs() {
                    let (tag, extra) = KE::Irq.encode();
                    regs.rax = u64::from(tag);
                    regs.rdx = u64::from(extra as u32);
                    regs.rcx = extra >> 32;
                    return CallOutcome::Complete;
                }
                return CallOutcome::Execute;
            }
            arch_call::CLEAN => paging::free_user_pages(ctx),
            arch_call::LOAD_LDT => crate::segments::load_ldt(ctx, regs.rdx as u32, regs.rcx as u32),
            arch_call::MAP_KERNEL_PHYSICAL => {
                let (vpage, count) = (regs.rdx as usize, regs.rcx as usize);
                let ppage = u64::from(regs.rbx as u32) | (u64::from(regs.rsi as u32) << 32);
                let mode = arch_abi::KernelMapMode::from_u32(regs.rdi as u32).expect("MAP_KERNEL_PHYSICAL invalid mode");
                let in_image = matches!(mode, arch_abi::KernelMapMode::Unmap)
                    && vpage >= KERNEL_BASE / paging::PAGE_SIZE
                    && vpage.checked_add(count).is_some_and(|end| end <= H::heap_base() / paging::PAGE_SIZE);
                assert!(crate::paging::ring1_window(vpage, count) || in_image, "MAP_KERNEL_PHYSICAL outside allowed range");
                paging::map_supervisor(ctx, vpage, count, ppage, mode, false, None);
            }
            arch_call::HALT_UNTIL_IRQ => {
                if !ctx.hw.has_pending_irqs() { ctx.hw.wait_for_irq(); }
                regs.rax = 0;
            }
            arch_call::HALT => ctx.hw.halt_forever(),
            arch_call::RDMSR => {
                let msr = regs.rdx as u32;
                assert!(is_allowed_ring1_msr(msr), "RDMSR outside x2APIC/TSC-deadline");
                let val = ctx.hw.rdmsr(msr);
                regs.rax = u64::from(val as u32);
                regs.rdx = val >> 32;
            }
            arch_call::WRMSR => {
                let msr = regs.rdx as u32;
                assert!(is_allowed_ring1_msr(msr), "WRMSR outside x2APIC/TSC-deadline");
                ctx.hw.wrmsr(msr, u64::from(regs.rcx as u32) | (u64::from(regs.rbx as u32) << 32));
            }
            arch_call::SET_TLS_ENTRY => {
                let idx = crate::segments::set_tls_entry(ctx, regs.rdx as i32, regs.rcx as u32, regs.rbx as u32, regs.rdi != 0);
                regs.rax = idx as u64;
                if ctx.hw.machine().caps.long_mode() { ctx.hw.wrmsr(0xC000_0100, u64::from(regs.rcx as u32)); }
            }
            _ => panic!("Unknown arch call"),
        },
    }
    CallOutcome::Complete
}
