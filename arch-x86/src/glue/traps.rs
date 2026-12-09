//! Core interrupt dispatch
//!
//! Ring-0 interrupt handler. Zero imports from kernel/ — all policy decisions
//! are returned to the ring-1 kernel as events via the execute() interface.

use core::cell::UnsafeCell;
use arch_abi::eflags;
use crate::glue::paging;
use crate::x86;
use arch_abi::{Regs, UserMode, KernelEvent as KE};
use crate::entry::{KernelCall, CallOutcome};
use crate::trap::{
    self, ExceptionTarget, GuestTrapAction, IrqAckAction, PfRoute, Ring1TrapAction, TrapMode,
};
pub use crate::trap::IrqController;

// The ring-3 soft-interrupt range trap reflects is the landing one.
const _: () = {
    let mut v = trap::USER_INT_FIRST;
    while v < 256 {
        let reflected = v < trap::USER_INT_END;
        assert!(reflected == (v >= 0x14 && arch_abi::landing::user_gate(v as u8)));
        v += 1;
    }
};
const _: () = assert!(trap::TOGGLE_VM86 == arch_abi::TOGGLE_VM86_VECTOR as u64);
const _: () = assert!(trap::EFLAGS_VM == eflags::VM_FLAG as u64);
const _: () = assert!(
    trap::CLEAR_TRAP32_RFLAGS
        == (eflags::TF_FLAG | eflags::DF_FLAG | eflags::NT_FLAG | eflags::RF_FLAG | eflags::AC_FLAG | eflags::VM_FLAG) as u64
);
const _: () = assert!(
    trap::CLEAR_EXC64_RFLAGS
        == (eflags::TF_FLAG | eflags::DF_FLAG | eflags::NT_FLAG | eflags::RF_FLAG | eflags::AC_FLAG) as u64
);
const _: () = assert!(
    trap::CLEAR_SOFTINT_RFLAGS == (eflags::TF_FLAG | eflags::NT_FLAG | eflags::RF_FLAG) as u64
);

// =============================================================================
// Core call interface (ring-1 kernel → ring-0 arch via INT 0x80)
// =============================================================================

// =============================================================================
// Core state (Ring 0 maintains state for Ring 1 and Ring 3)
// =============================================================================

/// Parked app frame between kernel calls. During a syscall it holds the
/// kernel continuation while the app frame is on the physical trap stack.
#[thread_local]
static REGS: UnsafeCell<Regs> = UnsafeCell::new(Regs::empty());

// While Core::execute is in flight, point directly at the event loop's
// register object.  The ring-1 entry and ring-3 exit can then exchange their
// physical trap frames with that object instead of bouncing the same 216-byte
// register file through REGS before and after every run.
#[thread_local]
static EXECUTE_REGS: UnsafeCell<*mut Regs> = UnsafeCell::new(core::ptr::null_mut());

pub fn set_execute_regs(regs: *mut Regs) {
    unsafe {
        // Once execute returns, retain the current app frame for ordinary
        // kernel calls too. The caller-owned register borrow ends here.
        let cur = *EXECUTE_REGS.get();
        if regs.is_null() && !cur.is_null() {
            *REGS.get() = *cur;
        }
        *EXECUTE_REGS.get() = regs;
    }
}


/// Hardware IRQ vector range (`0xE0..=0xFE`), plus LAPIC spurious vector `0xFF`.
/// Both bare metal and KVM use `0xE0` as the base hardware/preemption vector.
pub use trap::{HW_IRQ_FIRST, HW_IRQ_LAST, SPURIOUS_IRQ, is_hw_irq};

/// Per-core pending hardware IRQ bitmap (bit `i` = vector `HW_IRQ_FIRST + i`).
/// Ring 0 ACKs/masks the interrupt controller and sets the bit here; Ring 1
/// drains and services devices synchronously (never via async stack signaling).
#[thread_local]
static PENDING_IRQS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[thread_local]
static IRQ_CONTROLLER: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

pub fn set_irq_controller(ctrl: IrqController) {
    IRQ_CONTROLLER.store(ctrl as u8, core::sync::atomic::Ordering::Relaxed);
}

pub fn irq_controller() -> IrqController {
    match IRQ_CONTROLLER.load(core::sync::atomic::Ordering::Relaxed) {
        1 => IrqController::Pic,
        2 => IrqController::Apic,
        3 => IrqController::ApicX2,
        _ => IrqController::None,
    }
}

#[inline]
pub fn has_pending_irqs() -> bool {
    PENDING_IRQS.load(core::sync::atomic::Ordering::Acquire) != 0
}

/// Atomically take and clear all pending hardware IRQ bits for this core.
#[inline]
pub fn take_pending_irqs() -> u32 {
    PENDING_IRQS.swap(0, core::sync::atomic::Ordering::AcqRel)
}

/// Atomically take and clear only bit 0 (timer IRQ 0) without disturbing
/// pending device IRQs.
#[inline]
pub fn take_pending_timer_irq() -> bool {
    PENDING_IRQS.fetch_and(!1u32, core::sync::atomic::Ordering::AcqRel) & 1 != 0
}

#[inline]
fn send_lapic_eoi(x2: bool) {
    const LAPIC_MMIO_EOI: usize = 0xFFF0_00B0;
    if x2 {
        unsafe { x86::wrmsr(0x80B, 0); }
    } else {
        unsafe { core::ptr::write_volatile(LAPIC_MMIO_EOI as *mut u32, 0); }
    }
}

/// Execute the pure [`trap::plan_irq_ack`] decision: controller-only EOI/mask
/// (zero device I/O, zero locks) and set the bit in `PENDING_IRQS`.
#[inline]
fn ack_and_queue_irq(vector: u8) {
    const IOAPIC_MMIO_VA: usize = 0xFFF0_2000;
    const EOI: u8 = 0x20;
    let pending_bit = match trap::plan_irq_ack(irq_controller(), vector) {
        IrqAckAction::Noop => return,
        IrqAckAction::LapicEoi(x2, bit) => {
            send_lapic_eoi(x2);
            bit
        }
        IrqAckAction::IoapicMaskAndLapicEoi(reg, x2, bit) => {
            unsafe {
                core::ptr::write_volatile(IOAPIC_MMIO_VA as *mut u32, reg);
                let entry = core::ptr::read_volatile((IOAPIC_MMIO_VA + 0x10) as *const u32);
                core::ptr::write_volatile(IOAPIC_MMIO_VA as *mut u32, reg);
                core::ptr::write_volatile((IOAPIC_MMIO_VA + 0x10) as *mut u32, entry | (1 << 16));
            }
            send_lapic_eoi(x2);
            bit
        }
        IrqAckAction::PicMaskAndEoi(pic_port, irq_bit, send_master_eoi, check_spurious, bit) => {
            if send_master_eoi {
                x86::outb(trap::PIC_MASTER_CMD, EOI);
            }
            if check_spurious && (x86::inb(pic_port) & irq_bit) == 0 {
                return;
            }
            let data_port = pic_port + 1;
            let mask = x86::inb(data_port);
            x86::outb(data_port, mask | irq_bit);
            x86::outb(pic_port, EOI);
            bit
        }
    };
    PENDING_IRQS.fetch_or(1u32 << pending_bit, core::sync::atomic::Ordering::Release);
}

#[inline]
fn is_allowed_ring1_msr(msr: u32) -> bool {
    trap::is_allowed_ring1_msr(msr)
}

/// Core call numbers (ring-1 kernel → ring-0, via `int3` with EAX=call#)
pub mod arch_call {
    pub const SUPPLY_PAGES: u64 = 0x138;
    pub const SET_USER_PF_HANDLER: u64 = 0x137;
    pub const EDIT_MAPPINGS: u64 = 0x135;
    pub const UNMAP_KERNEL_IMAGE: u64 = 0x136; // EDX=virtual byte address, ECX=page count
    pub const REARRANGE_MAPPINGS: u64 = 0x133;
    pub const READ_MAPPINGS: u64 = 0x12E;
    pub const REPLACE_MAPPINGS: u64 = 0x12F;
    pub const FILL_MAPPINGS: u64 = 0x130;
    pub const READ_MAPPING_RUN: u64 = 0x131;
    pub const REFRESH_KERNEL: u64 = 0x12C;
    pub const FRAME_OPERATION: u64 = 0x129; // EDX=frame request
    pub const TRANSFER_MEM: u64 = 0x128; // EDX=request pointer
    pub const EXECUTE: u64 = 0x100;      // Swap kernel↔user regs
    pub const ACTIVATE: u64 = 0x101;     // EDX=in/out page-table root
    pub const CHECK_ADDRESS_SPACE: u64 = 0x132; // EDX=in/out diagnostic hash
    pub const SWITCH_FX: u64 = 0x102;    // Swap live FPU/SSE with EDX save area
    pub const FORK: u64 = 0x105;         // COW fork. EDX=out AddressSpace. Returns new root phys in EAX.
    pub const CLEAN: u64 = 0x106;        // Free all user pages + flush TLB
    pub const LOAD_LDT: u64 = 0x115;    // EDX=base, ECX=limit → load LDT
    pub const MAP_KERNEL_PHYSICAL: u64 = 0x116; // EDX=vpage_start ECX=num_pages EBX=ppage_lo ESI=ppage_hi EDI=flags
    pub const SET_TLS_ENTRY: u64 = 0x117; // EDX=index(-1=auto), ECX=base, EBX=limit, ESI=flags. Returns index in EAX.
    #[allow(dead_code)]
    pub const HASH_PHYS_PAGE: u64 = 0x118; // EDX=phys_page_num. Returns FNV-1a u64 hash of that physical page in EAX.
    pub const HALT: u64 = 0x11F;              // cli + hlt forever at ring 0 (never returns)
    pub const RELEASE_HEAP: u64 = 0x122; // EDX=heap address, ECX=byte length
    pub const HALT_UNTIL_IRQ: u64 = 0x126; // sti; hlt; cli → returns wake IRQ vector in EAX
    pub const RDMSR: u64 = 0x139; // EDX=msr → returns low in EAX, high in EDX (x2APIC / TSC-deadline only)
    pub const WRMSR: u64 = 0x13A; // EDX=msr, ECX=lo, EBX=hi (x2APIC / TSC-deadline only)
}

// Architecture calls include operations with page-sized scratch storage.
// They are a distinct phase of trap handling: do not let fat LTO reserve that
// scratch in the common ISR frame used by every hardware interrupt.
#[inline(never)]
pub(crate) fn arch_dispatch(regs: &mut KernelCall) -> CallOutcome {
    match regs.rax {
        arch_call::REARRANGE_MAPPINGS => crate::mapping::rearrange_mappings(unsafe { &mut *(regs.rdx as *mut crate::mapping::Rearrange) }),
        arch_call::EDIT_MAPPINGS => crate::mapping::edit_mappings(unsafe { &mut *(regs.rdx as *mut crate::mapping::Edit) }),
        arch_call::READ_MAPPINGS => crate::mapping::read_mappings(unsafe { &mut *(regs.rdx as *mut crate::mapping::Read) }),
        arch_call::REPLACE_MAPPINGS => crate::mapping::replace_mappings(unsafe { &mut *(regs.rdx as *mut crate::mapping::Replace) }),
        arch_call::FILL_MAPPINGS => crate::mapping::fill_mappings(unsafe { &mut *(regs.rdx as *mut crate::mapping::Fill) }),
        arch_call::READ_MAPPING_RUN => crate::mapping::read_mapping_run(unsafe { &mut *(regs.rdx as *mut crate::mapping::ReadRun) }),
        arch_call::REFRESH_KERNEL => { paging::refresh_kernel_mappings(); x86::flush_tlb(); }
        arch_call::SUPPLY_PAGES => {
            let req = unsafe { &mut *(regs.rdx as u32 as *mut (arch_abi::page_supply::PageInput, usize)) };
            let (needed, unused) = crate::memory::supply_pages(core::mem::take(&mut req.0));
            req.0 = unused;
            req.1 = needed;
        }
        arch_call::TRANSFER_MEM => {
            let request = unsafe { &mut *(regs.rdx as u32 as *mut crate::high_paging::Request) };
            request.result = crate::high_paging::request(request);
        }
        arch_call::EXECUTE => {
            if has_pending_irqs() {
                let (tag, extra) = KE::Irq.encode();
                regs.rax = tag as u64;
                regs.rdx = extra as u32 as u64;
                regs.rcx = (extra >> 32) as u32 as u64;
                return CallOutcome::Complete;
            }
            crate::fixed_pages::ensure();
            return CallOutcome::Execute;
        },
        arch_call::ACTIVATE => unsafe {
            (&mut *(regs.rdx as *mut paging::AddressSpace)).swap_and_activate();
        },
        arch_call::CHECK_ADDRESS_SPACE => {
            let hash = unsafe { &mut *(regs.rdx as *mut u64) };
            let actual = paging::hash_address_space();
            if *hash != 0 && *hash != actual {
                lib::compact_println!("HASH MISMATCH expected {:#018x} got {:#018x}", *hash, actual);
            }
            *hash = actual;
        },
        arch_call::SWITCH_FX => {
            let fx = regs.rdx as u32 as *mut crate::x86::FxState;
            let mut tmp = crate::x86::FxState::zeroed();
            tmp.save();
            unsafe { (*fx).restore(); }
            unsafe { *fx = tmp; }
        }
        // FORK: EDX=child_root out. COW fork and fill the caller's root.
        arch_call::FORK => {
            let child_root = regs.rdx as usize as *mut paging::AddressSpace;
            // Some callers provide uninitialized output storage.  fork_current
            // replaces entries (and releases any displaced mapping), so make
            // the output an empty root before exposing it as a reference.  Do
            // this in place: constructing an AddressSpace value here costs a
            // 3 KiB interrupt-stack temporary after fat LTO.
            unsafe {
                child_root.write_bytes(0, 1);
                paging::fork_current(&mut *child_root);
            }
        }
        arch_call::CLEAN => paging::free_user_pages(),
        arch_call::RELEASE_HEAP => paging::release_heap_pages(regs.rdx as usize, regs.rcx as usize),
        arch_call::UNMAP_KERNEL_IMAGE => {
            paging::unmap_kernel_image_pages(regs.rdx as usize, regs.rcx as usize);
        }
        arch_call::LOAD_LDT => {
            crate::glue::descriptors::load_ldt(regs.rdx as u32, regs.rcx as u32);
        }
        arch_call::FRAME_OPERATION => {
            crate::frames::handle(unsafe { &mut *(regs.rdx as *mut crate::frames::Request) });
        }
        arch_call::MAP_KERNEL_PHYSICAL => {
            let vpage_start = regs.rdx as usize;
            let num_pages = regs.rcx as usize;
            // 64-bit physical page: low 32 in EBX, high 32 in ESI (firmware can
            // place an NVMe BAR above 4 GB on a wide-MAXPHYADDR CPU).
            let ppage_start = (regs.rbx as u32 as u64) | ((regs.rsi as u32 as u64) << 32);
            let flags = regs.rdi;
            // Ring 1 may only remap its physical windows, never the image,
            // heap, APIC pages or page tables (proved disjoint in
            // RetroosPaging/KernelHalf.lean).
            assert!(crate::paging::ring1_window(vpage_start, num_pages),
                "MAP_KERNEL_PHYSICAL outside the ring-1 physical windows");
            paging::map_kernel_physical(vpage_start, num_pages, ppage_start, flags);
        }
        // HALT: the ring-1 kernel cannot `hlt` (CPL-0-only, #GPs); panic and
        // shutdown funnel here to die quietly at ring 0.
        arch_call::HALT_UNTIL_IRQ => {
            if !has_pending_irqs() {
                unsafe { x86::sti_hlt_cli(); }
            }
            regs.rax = 0;
        }
        arch_call::HALT => {
            x86::cli();
            loop { x86::hlt(); }
        }
        arch_call::RDMSR => {
            let msr = regs.rdx as u32;
            assert!(is_allowed_ring1_msr(msr), "RDMSR outside x2APIC/TSC-deadline: {msr:#x}");
            let val = x86::rdmsr(msr);
            regs.rax = val as u32 as u64;
            regs.rdx = val >> 32;
        }
        arch_call::WRMSR => {
            let msr = regs.rdx as u32;
            assert!(is_allowed_ring1_msr(msr), "WRMSR outside x2APIC/TSC-deadline: {msr:#x}");
            let val = (regs.rcx as u32 as u64) | ((regs.rbx as u32 as u64) << 32);
            unsafe { x86::wrmsr(msr, val); }
        }
        arch_call::SET_TLS_ENTRY => {
            let index = regs.rdx as i32;
            let base = regs.rcx as u32;
            let limit = regs.rbx as u32;
            let limit_in_pages = regs.rdi != 0;
            regs.rax = crate::glue::descriptors::set_tls_entry(index, base, limit, limit_in_pages) as u64;
            // Also write FS_BASE MSR so 32-bit compat mode picks up the
            // correct hidden base (the 32-bit iret path doesn't touch the MSR).
            // CPUs without long mode have no FS_BASE MSR; the GDT suffices.
            if paging::cpu_supports_long_mode() {
                unsafe { crate::x86::wrmsr(0xC000_0100, base as u64); }
            }
        }
        arch_call::SET_USER_PF_HANDLER => unsafe {
            set_user_pf_handler(*(regs.rdx as *const Option<(u32, u32, u32, u32, u32, u32)>));
        },
        _ => lib::compact_panic!("Unknown arch call: {:#x}", regs.rax),
    }
    CallOutcome::Complete
}

pub(crate) fn dispatch_parked_call() -> CallOutcome {
    let execute = unsafe { *EXECUTE_REGS.get() };
    let parked = if execute.is_null() { REGS.get() } else { execute };
    let mut call = KernelCall::from_regs(unsafe { &*parked });
    let outcome = arch_dispatch(&mut call);
    call.write_result(unsafe { &mut *parked });
    outcome
}

pub(crate) fn swap_regs(regs: &mut Regs) {
    let execute = unsafe { *EXECUTE_REGS.get() };
    if execute.is_null() {
        unsafe { core::ptr::swap(regs, REGS.get()); }
    } else {
        unsafe { core::ptr::swap(regs, execute); }
    }
}

/// Native kernel handoff: save the user frame and restore the suspended caller.
pub(crate) fn return_to_kernel(regs: &mut Regs, event: arch_abi::KernelEvent, irq_vec: u64) {
    crate::traps::swap_regs(regs);
    let (event_tag, _) = event.encode();
    regs.rax = event_tag as u64;
    regs.rdx = irq_vec as u32 as u64;
    regs.rcx = 0;
}

// =============================================================================
// Interrupt dispatch
// =============================================================================

pub(crate) enum Outcome {
    Resume,
    ReturnToKernel(KE, u64),
}

fn reflect_softint(regs: &mut Regs, vector: u8, advance_ip: bool) {
    if advance_ip {
        regs.set_ip32(regs.ip32().wrapping_add(2));
    }
    let pushed = crate::descriptors::sanitize_ring3_rflags_core(regs.frame.rflags, false) as u32;
    let record = arch_abi::landing::reflect_record(vector, regs.code_seg(), regs.ip32(), pushed);
    crate::fixed_pages::write_scratch(&record);
    regs.frame.rflags = trap::reflect_softint_rflags_core(regs.frame.rflags);
    regs.set_cs32(arch_abi::USER_CS as u32);
    regs.set_ip32(arch_abi::landing::REFLECT_VA as u32);
}

fn trap_mode(regs: &Regs) -> TrapMode {
    match regs.mode() {
        UserMode::VM86 => TrapMode::Vm86,
        UserMode::Mode32 => TrapMode::Mode32,
        UserMode::Mode64 => TrapMode::Mode64,
    }
}

/// Dispatch a guest trap over canonical registers via the single-step pure
/// router [`trap::route_guest_trap`].
pub(crate) fn guest_trap(regs: &mut Regs) -> Outcome {
    match trap::route_guest_trap(regs.int_num, trap_mode(regs), regs.err_code, regs.frame.rflags, flat_code(regs)) {
        GuestTrapAction::HardwareIrq(v) => {
            ack_and_queue_irq(v);
            Outcome::ReturnToKernel(KE::Irq, 0)
        }
        GuestTrapAction::ReturnIrq => Outcome::ReturnToKernel(KE::Irq, 0),
        GuestTrapAction::Syscall => Outcome::ReturnToKernel(KE::Syscall, 0),
        GuestTrapAction::PageFault => {
            assert!(crate::memory::can_fault(), "guest page fault without reserved backing");
            if try_handle_page_fault(regs.err_code, regs.is_vm86() || regs.frame.cs & 4 != 0).is_some() {
                return Outcome::Resume;
            }
            let addr = x86::read_cr2_full();
            if try_reflect_user_pf(regs, addr) {
                return Outcome::Resume;
            }
            regs.cr2 = addr;
            let target = trap::classify_user_exception_target(trap_mode(regs), 14, flat_code(regs));
            apply_user_exception(regs, target, 14, regs.err_code as u32)
        }
        GuestTrapAction::ToggleVm86 => {
            if !try_toggle_vm86(regs) {
                reflect_softint(regs, arch_abi::TOGGLE_VM86_VECTOR, false);
            }
            Outcome::Resume
        }
        GuestTrapAction::ReflectSoftInt(v, advance_ip) => {
            reflect_softint(regs, v, advance_ip);
            Outcome::Resume
        }
        GuestTrapAction::ReflectGp => {
            reflect_to_user_trap(regs, arch_abi::landing::GP_HANDLER_VA);
            Outcome::Resume
        }
        GuestTrapAction::ReflectException(target, v) => {
            let detail = if v == 1 {
                let dr6 = unsafe { x86::read_dr6() };
                unsafe { x86::write_dr6(0); }
                dr6
            } else {
                regs.err_code as u32
            };
            apply_user_exception(regs, target, v, detail)
        }
        GuestTrapAction::Impossible => panic_with_regs("trap vector entry.asm never produces", regs),
    }
}

/// Ring-1 (kernel) trap dispatch via [`trap::route_ring1_trap`].
pub(crate) fn isr_handler_ring1(regs: &mut Regs) {
    match trap::route_ring1_trap(regs.int_num, regs.frame.ss as u16, crate::glue::descriptors::ESPFIX_SS) {
        Ring1TrapAction::EspfixGuestFault(v) => {
            let core = crate::current_core_id() as usize;
            let slot = unsafe { crate::entry::ESPFIX.get().cast::<[u32; 6]>().add(core).read() };
            lib::compact_println!(
                "[espfix] guest iret fault vec={} err={:#x} target={:04x}:{:#x} ss:sp={:04x}:{:#x} fl={:#x}",
                v, regs.err_code, slot[2] as u16, slot[1], slot[5] as u16, slot[4], slot[3],
            );
            regs.frame.rip = u64::from(slot[1]);
            regs.frame.cs = u64::from(slot[2]);
            regs.frame.rflags = u64::from(slot[3]);
            regs.frame.rsp = u64::from(slot[4]);
            regs.frame.ss = u64::from(slot[5]);
            let target = trap::classify_user_exception_target(trap_mode(regs), v, flat_code(regs));
            let _ = apply_user_exception(regs, target, v, regs.err_code as u32);
        }
        Ring1TrapAction::Debug => panic_with_regs("Unexpected debug exception in kernel", regs),
        Ring1TrapAction::HardwareIrq(v) => ack_and_queue_irq(v),
        Ring1TrapAction::PageFaultPanic => panic_with_regs("Page fault in resident kernel", regs),
        Ring1TrapAction::UnexpectedPanic => panic_with_regs("Unexpected interrupt in kernel", regs),
    }
}

// =============================================================================
// Page fault handler (arch-level: demand paging + COW)
// =============================================================================

/// Try to handle a page fault via [`trap::route_page_fault`].
fn try_handle_page_fault(error: u64, legacy_mode: bool) -> Option<()> {
    let _paging = paging::PagingGuard::lock();
    let _sample = crate::exec_profile::FaultSample::start(true);
    let address = x86::read_cr2_full();
    match trap::route_page_fault(address, error, legacy_mode, crate::high_paging::START) {
        PfRoute::Unhandled => None,
        PfRoute::High => crate::high_paging::fault(address, error).then_some(()),
        PfRoute::Low => paging::handle_low_pf(address as usize, error, legacy_mode).then_some(()),
    }
}

// =============================================================================
// VM86 segment helpers
// =============================================================================

/// Ring-0 interrupt handler. No frame conversion, no canonicalization.
/// Called before from_32/to_32 since 32-bit same-privilege interrupts
/// don't push ESP/SS.
pub(crate) fn handle_ring0(int_num: u64, error: u64, cs: u64, eip: u64) {
    match int_num {
        14 => panic!("Page fault in resident arch: addr={:#x} err={:#x} at {cs:#x}:{eip:#x}", x86::read_cr2_full(), error),
        v if is_hw_irq(v) => ack_and_queue_irq(v as u8),
        _ => lib::compact_panic!("Unhandled exception in arch: int={:#x} err={:#x} at {:#06x}:{:#010x}", int_num, error, cs, eip),
    }
}

#[thread_local]
static USER_PF_HANDLER: UnsafeCell<Option<(u32, u32, u32, u32, u32, u32)>> = UnsafeCell::new(None);

pub(crate) fn set_user_pf_handler(cfg: Option<(u32, u32, u32, u32, u32, u32)>) {
    unsafe {
        *USER_PF_HANDLER.get() = cfg;
    }
}

fn try_reflect_user_pf(regs: &mut Regs, addr: u64) -> bool {
    let Some((entry_eip, ctx_va, stack_top, range_start, range_end, _)) = (unsafe { *USER_PF_HANDLER.get() }) else {
        return false;
    };
    if !trap::should_reflect_user_pf(
        trap_mode(regs),
        flat_code(regs),
        regs.frame.rflags,
        addr,
        range_start,
        range_end,
    ) {
        return false;
    }
    let mut user_regs = *regs;
    user_regs.cr2 = addr;
    user_regs.err_code = regs.err_code;
    if !crate::high_paging::copy_user_bytes(
        u64::from(ctx_va),
        (&user_regs as *const Regs).cast_mut().cast(),
        core::mem::size_of::<Regs>(),
        true,
    ) {
        return false;
    }
    const CLEAR_ON_REFLECT: u64 =
        (eflags::VM_FLAG | eflags::DF_FLAG | eflags::TF_FLAG | eflags::RF_FLAG | eflags::NT_FLAG)
            as u64;
    let flat_ds = u64::from(arch_abi::USER_DS);
    regs.frame.cs = u64::from(arch_abi::USER_CS);
    regs.frame.rip = u64::from(entry_eip);
    regs.frame.ss = flat_ds;
    regs.frame.rsp = u64::from(stack_top);
    regs.ds = flat_ds;
    regs.es = flat_ds;
    regs.fs = flat_ds;
    regs.gs = flat_ds;
    regs.frame.rflags = (regs.frame.rflags & !CLEAR_ON_REFLECT) | u64::from(eflags::IF_FLAG | 0x2);
    true
}

/// The flat user code segments: the arch landing code and the ring-3
/// runtimes (DOS.DLL). Their traps are never a personality's client's.
fn flat_code(regs: &Regs) -> bool {
    regs.mode() == UserMode::Mode32
        && matches!(regs.code_seg(), arch_abi::USER_CS | arch_abi::USER_INT_SEL)
}

fn apply_user_exception(regs: &mut Regs, target: ExceptionTarget, vector: u8, detail: u32) -> Outcome {
    match target {
        ExceptionTarget::Unhandled64 => {
            regs.int_num = u64::from(vector);
            regs.err_code = u64::from(detail);
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (regs as *const Regs).cast::<u8>(),
                    core::mem::size_of::<Regs>(),
                )
            };
            crate::fixed_pages::write_scratch_at(
                (arch_abi::landing::FAULT64_RECORD_VA - arch_abi::landing::SCRATCH_VA) as usize,
                bytes,
            );
            regs.frame.cs = u64::from(arch_abi::USER_CS64);
            regs.frame.rip = arch_abi::landing::UNHANDLED_VA;
            regs.frame.rflags = trap::reflect_user_exception64_rflags_core(regs.frame.rflags);
            regs.rax = u64::from(vector);
            Outcome::Resume
        }
        ExceptionTarget::ExcDispatch32 => {
            regs.err_code = u64::from(detail);
            reflect_to_user_trap(regs, arch_abi::landing::EXC_DISPATCH_VA);
            regs.rax = u64::from(vector);
            Outcome::Resume
        }
        ExceptionTarget::Unhandled32 => {
            regs.err_code = u64::from(detail);
            reflect_to_user_trap(regs, arch_abi::landing::UNHANDLED_VA);
            regs.rax = u64::from(vector);
            Outcome::Resume
        }
    }
}

/// Record the client state in the scratch page and resume ring 3 at `entry`
/// (an arch trap handler in the landing page) on the arch stack.
fn reflect_to_user_trap(regs: &mut Regs, entry: u64) {
    use arch_abi::landing::{self, GpRecord};
    let record = GpRecord {
        eip: regs.ip32(),
        cs: u32::from(regs.code_seg()),
        eflags: regs.flags32(),
        esp: regs.sp32(),
        ss: u32::from(regs.stack_seg()),
        ds: regs.ds as u32,
        es: regs.es as u32,
        fs: regs.fs as u32,
        gs: regs.gs as u32,
        eax: regs.rax as u32,
        ebx: regs.rbx as u32,
        ecx: regs.rcx as u32,
        edx: regs.rdx as u32,
        esi: regs.rsi as u32,
        edi: regs.rdi as u32,
        ebp: regs.rbp as u32,
        err: regs.err_code as u32,
        cr2: regs.cr2 as u32,
    };
    crate::fixed_pages::write_scratch_at(
        (landing::GP_RECORD_VA - landing::SCRATCH_VA) as usize,
        &record.to_bytes(),
    );
    let flat = u64::from(arch_abi::USER_DS);
    let out = trap::reflect_user_trap_frame_core(
        regs.frame.rflags,
        entry,
        u64::from(arch_abi::USER_CS),
        flat,
        landing::ARCH_STACK_TOP,
    );
    regs.frame.cs = out.cs;
    regs.frame.rip = out.rip;
    regs.frame.ss = out.ss;
    regs.frame.rsp = out.rsp;
    regs.ds = flat;
    regs.es = flat;
    regs.fs = flat;
    regs.gs = flat;
    regs.frame.rflags = out.rflags;
}

/// OS-agnostic Ring-0 PM16 -> VM86 mode toggle (`TOGGLE_VM86_VECTOR`, a
/// DPL 3 gate): requires `CS` to have a paragraph-aligned base `< 1 MiB`;
/// sets `EFLAGS.VM = 1`, `CS = base >> 4`, `SS = DS = ES = FS = GS = 0`, and
/// masks `RIP`/`RSP` to 16 bits. The way back (`INT 0xDF` in VM86 `#GP`s) is
/// the personality's, in its `#GP` handler.
fn try_toggle_vm86(regs: &mut Regs) -> bool {
    let base = if regs.is_vm86() { 0 } else { crate::glue::descriptors::seg_base(regs.code_seg()) };
    let Some(out) = trap::try_toggle_vm86_core(
        regs.is_vm86(),
        base,
        regs.frame.rip,
        regs.frame.rsp,
        regs.frame.rflags,
    ) else {
        return false;
    };
    regs.frame.rflags = out.rflags;
    regs.frame.cs = out.cs;
    regs.frame.rip = out.rip;
    regs.frame.ss = out.ss;
    regs.frame.rsp = out.rsp;
    regs.ds = 0;
    regs.es = 0;
    regs.fs = 0;
    regs.gs = 0;
    true
}

// =============================================================================
// Panic helper (no kernel dependencies)
// =============================================================================

#[track_caller]
fn panic_with_regs(msg: &str, regs: &Regs) -> ! {
    x86::cli();
    let cr2 = x86::read_cr2_full();
    lib::compact_println!(
        "INT: {:#04x}  ERR: {:#010x}  CR2: {:#x}\nIP:  {:#010x}  CS: {:#06x}  FL: {:#010x}\nSP:  {:#010x}  SS: {:#06x}\nRAX: {:#018x}  RBX: {:#018x}\nRCX: {:#018x}  RDX: {:#018x}\nRSI: {:#018x}  RDI: {:#018x}\nRBP: {:#018x}  DS: {:#06x}  ES: {:#06x}  FS: {:#06x}  GS: {:#06x}",
        regs.int_num, regs.err_code, cr2, regs.ip(), regs.code_seg(), regs.flags(),
        regs.sp(), regs.stack_seg(), regs.rax, regs.rbx, regs.rcx, regs.rdx,
        regs.rsi, regs.rdi, regs.rbp, regs.ds as u16, regs.es as u16, regs.fs as u16, regs.gs as u16,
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
