//! Core interrupt dispatch
//!
//! Ring-0 interrupt handler. Zero imports from kernel/ — all policy decisions
//! are returned to the ring-1 kernel as events via the execute() interface.

#![allow(static_mut_refs)]

use arch_abi::eflags;
use crate::paging;
use crate::x86;
use arch_abi::{Regs, UserMode, KernelEvent as KE};
use crate::entry_frame::{KernelCall, CallOutcome};
use crate::trap_core::{self, TrapClass, TrapMode};

// The ring-3 soft-interrupt range trap_core reflects is the landing one.
const _: () = {
    let mut v = trap_core::USER_INT_FIRST;
    while v < 256 {
        let reflected = v < trap_core::USER_INT_END;
        assert!(reflected == (v >= 0x14 && arch_abi::landing::user_gate(v as u8)));
        v += 1;
    }
};
const _: () = assert!(trap_core::TOGGLE_VM86 == arch_abi::TOGGLE_VM86_VECTOR as u64);
const _: () = assert!(trap_core::EFLAGS_VM == eflags::VM_FLAG as u64);
const _: () = assert!(
    trap_core::CLEAR_TRAP32_RFLAGS
        == (eflags::TF_FLAG | eflags::DF_FLAG | eflags::NT_FLAG | eflags::RF_FLAG | eflags::AC_FLAG | eflags::VM_FLAG) as u64
);
const _: () = assert!(
    trap_core::CLEAR_EXC64_RFLAGS
        == (eflags::TF_FLAG | eflags::DF_FLAG | eflags::NT_FLAG | eflags::RF_FLAG | eflags::AC_FLAG) as u64
);
const _: () = assert!(
    trap_core::CLEAR_SOFTINT_RFLAGS == (eflags::TF_FLAG | eflags::NT_FLAG | eflags::RF_FLAG) as u64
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
static mut REGS: Regs = Regs::empty();

// While Core::execute is in flight, point directly at the event loop's
// register object.  The ring-1 entry and ring-3 exit can then exchange their
// physical trap frames with that object instead of bouncing the same 216-byte
// register file through REGS before and after every run.
#[thread_local]
static mut EXECUTE_REGS: *mut Regs = core::ptr::null_mut();

pub fn set_execute_regs(regs: *mut Regs) {
    unsafe {
        // Once execute returns, retain the current app frame for ordinary
        // kernel calls too. The caller-owned register borrow ends here.
        if regs.is_null() && !EXECUTE_REGS.is_null() {
            REGS = *EXECUTE_REGS;
        }
        EXECUTE_REGS = regs;
    }
}


/// Hardware IRQ vector range (`0xE0..=0xFE`), plus LAPIC spurious vector `0xFF`.
/// Both bare metal and KVM use `0xE0` as the base hardware/preemption vector.
pub use trap_core::{HW_IRQ_FIRST, HW_IRQ_LAST, SPURIOUS_IRQ, is_hw_irq};

/// Per-core pending hardware IRQ bitmap (bit `i` = vector `HW_IRQ_FIRST + i`).
/// Ring 0 ACKs/masks the interrupt controller and sets the bit here; Ring 1
/// drains and services devices synchronously (never via async stack signaling).
#[thread_local]
static PENDING_IRQS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Interrupt controller mode for Ring-0 ACK/mask.
/// Defaults to `None` (hosted KVM injects `0xE0` with no physical PIC/APIC);
/// bare-metal `arch-metal` selects `Pic` during PIC remap and `Apic`/`ApicX2`
/// during Local APIC bring-up.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IrqController {
    None = 0,
    Pic = 1,
    Apic = 2,
    ApicX2 = 3,
}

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

/// Controller-only ACK/mask (PIC/IOAPIC/LAPIC EOI + mask; zero device I/O,
/// zero locks). Returns `false` for spurious 8259 PIC IRQs (7 / 15).
fn ack_irq_controller(vector: u8) -> bool {
    const MSI_VECTOR_BASE: u8 = HW_IRQ_FIRST as u8 + 16;
    const LAPIC_MMIO_EOI: usize = 0xFFF0_00B0;
    const IOAPIC_MMIO_VA: usize = 0xFFF0_2000;
    const MASTER_CMD: u16 = 0x20;
    const SLAVE_CMD: u16 = 0xA0;
    const EOI: u8 = 0x20;

    let ctrl = irq_controller();
    if ctrl == IrqController::None {
        return false;
    }

    let lapic_eoi = || {
        if ctrl == IrqController::ApicX2 {
            unsafe { x86::wrmsr(0x80B, 0); }
        } else {
            unsafe { core::ptr::write_volatile(LAPIC_MMIO_EOI as *mut u32, 0); }
        }
    };

    if vector >= MSI_VECTOR_BASE {
        lapic_eoi();
        return true;
    }
    let irq = vector - HW_IRQ_FIRST as u8;
    if matches!(ctrl, IrqController::Apic | IrqController::ApicX2) {
        if irq != 0 {
            let reg = 0x10 + 2 * u32::from(irq);
            unsafe {
                core::ptr::write_volatile(IOAPIC_MMIO_VA as *mut u32, reg);
                let entry = core::ptr::read_volatile((IOAPIC_MMIO_VA + 0x10) as *const u32);
                core::ptr::write_volatile(IOAPIC_MMIO_VA as *mut u32, reg);
                core::ptr::write_volatile((IOAPIC_MMIO_VA + 0x10) as *mut u32, entry | (1 << 16));
            }
        }
        lapic_eoi();
        return true;
    }

    let (pic_port, irq_bit) = if irq < 8 {
        (MASTER_CMD, 1u8 << irq)
    } else {
        x86::outb(MASTER_CMD, EOI);
        (SLAVE_CMD, 1u8 << (irq - 8))
    };
    if irq_bit == 0x80 && (x86::inb(pic_port) & irq_bit) == 0 {
        return false;
    }
    let data_port = pic_port + 1;
    let mask = x86::inb(data_port);
    x86::outb(data_port, mask | irq_bit);
    x86::outb(pic_port, EOI);
    true
}

#[inline]
fn ack_and_queue_irq(vector: u8) {
    if !ack_irq_controller(vector) {
        return;
    }
    let bit = vector.wrapping_sub(HW_IRQ_FIRST as u8);
    if bit < 31 {
        PENDING_IRQS.fetch_or(1u32 << bit, core::sync::atomic::Ordering::Release);
    }
}

#[inline]
fn is_allowed_ring1_msr(msr: u32) -> bool {
    trap_core::is_allowed_ring1_msr(msr)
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
    pub const SET_DEBUG_WATCH: u64 = 0x119; // EBX=count, EDX/ECX=watched linear addrs
    pub const HALT: u64 = 0x11F;              // cli + hlt forever at ring 0 (never returns)
    pub const REMAP_PHYSICAL_APERTURE: u64 = 0x121; // EDX/ECX=physical base low/high
    pub const RELEASE_HEAP: u64 = 0x122; // EDX=heap address, ECX=byte length
    pub const HALT_UNTIL_IRQ: u64 = 0x126; // sti; hlt; cli → returns wake IRQ vector in EAX
    pub const RDMSR: u64 = 0x139; // EDX=msr → returns low in EAX, high in EDX (x2APIC / TSC-deadline only)
    pub const WRMSR: u64 = 0x13A; // EDX=msr, ECX=lo, EBX=hi (x2APIC / TSC-deadline only)
}

#[thread_local]
static DEBUG_WATCH_COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[thread_local]
static DEBUG_WATCH_ADDR0: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[thread_local]
static DEBUG_WATCH_ADDR1: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[thread_local]
static DEBUG_WATCH_USER_HITS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[thread_local]
static DEBUG_WATCH_KERNEL_HITS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Debug-register watchpoint hit (`debug_watch=` boot arg). Ring 0 never reads
/// memory here: the watched addresses and the trapping code may be user
/// memory, so the report is registers only.
fn debug_watch_trap(regs: &Regs, dr6: u32, kernel: bool) -> bool {
    use core::sync::atomic::Ordering;

    let count = DEBUG_WATCH_COUNT.load(Ordering::Relaxed);
    if count == 0 || dr6 & 0x3 == 0 {
        return false;
    }

    let addr0 = DEBUG_WATCH_ADDR0.load(Ordering::Relaxed);
    let addr1 = DEBUG_WATCH_ADDR1.load(Ordering::Relaxed);
    let hits = if kernel {
        DEBUG_WATCH_KERNEL_HITS.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        DEBUG_WATCH_USER_HITS.fetch_add(1, Ordering::Relaxed) + 1
    };

    if hits <= 32 {
        lib::compact_dbg_println!(
            "[WATCH{}] hit={} dr6={:08X} after {:04X}:{:08X} watch0={:08X} watch1={:08X} AX={:08X} BX={:08X} CX={:08X} DX={:08X} SI={:08X} DI={:08X} BP={:08X} DS={:04X} ES={:04X} SS:SP={:04X}:{:08X}",
            if kernel { "-K" } else { "" },
            hits, dr6, regs.code_seg(), regs.ip32(), addr0, addr1,
            regs.rax as u32, regs.rbx as u32, regs.rcx as u32, regs.rdx as u32,
            regs.rsi as u32, regs.rdi as u32, regs.rbp as u32,
            regs.ds as u16, regs.es as u16, regs.stack_seg(), regs.sp32(),
        );
    }

    unsafe { x86::write_dr6(0); }
    true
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
            crate::descriptors::load_ldt(regs.rdx as u32, regs.rcx as u32);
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
            // heap, aperture, APIC pages or page tables (proved disjoint in
            // RetroosPaging/KernelHalf.lean).
            assert!(crate::paging_core::ring1_window(vpage_start, num_pages),
                "MAP_KERNEL_PHYSICAL outside the ring-1 physical windows");
            paging::map_kernel_physical(vpage_start, num_pages, ppage_start, flags);
        }
        arch_call::REMAP_PHYSICAL_APERTURE => {
            let physical_base = (regs.rdx as u32 as u64)
                | ((regs.rcx as u32 as u64) << 32);
            regs.rax = crate::aperture::remap(physical_base) as u64;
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
            regs.rax = crate::descriptors::set_tls_entry(index, base, limit, limit_in_pages) as u64;
            // Also write FS_BASE MSR so 32-bit compat mode picks up the
            // correct hidden base (the 32-bit iret path doesn't touch the MSR).
            // CPUs without long mode have no FS_BASE MSR; the GDT suffices.
            if paging::cpu_supports_long_mode() {
                unsafe { crate::x86::wrmsr(0xC000_0100, base as u64); }
            }
        }
        arch_call::SET_DEBUG_WATCH => {
            unsafe {
                let count = (regs.rbx as u32).min(2);
                DEBUG_WATCH_COUNT.store(count, core::sync::atomic::Ordering::Relaxed);
                DEBUG_WATCH_ADDR0.store(regs.rdx as u32, core::sync::atomic::Ordering::Relaxed);
                DEBUG_WATCH_ADDR1.store(regs.rcx as u32, core::sync::atomic::Ordering::Relaxed);
                DEBUG_WATCH_USER_HITS.store(0, core::sync::atomic::Ordering::Relaxed);
                DEBUG_WATCH_KERNEL_HITS.store(0, core::sync::atomic::Ordering::Relaxed);
                if count != 0 {
                    x86::write_dr0(regs.rdx as u32);
                    if count > 1 {
                        x86::write_dr1(regs.rcx as u32);
                    }
                    x86::write_dr6(0);
                    x86::write_dr7(if count > 1 { 0x0055_0005 } else { 0x0005_0001 });
                } else {
                    x86::write_dr7(0);
                    x86::write_dr6(0);
                }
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
    let execute = unsafe { EXECUTE_REGS };
    let parked = if execute.is_null() { &raw mut REGS } else { execute };
    let mut call = KernelCall::from_regs(unsafe { &*parked });
    let outcome = arch_dispatch(&mut call);
    call.write_result(unsafe { &mut *parked });
    outcome
}

pub(crate) fn swap_regs(regs: &mut Regs) {
    let execute = unsafe { EXECUTE_REGS };
    if execute.is_null() {
        let p = &raw mut REGS;
        unsafe { core::ptr::swap(regs, p); }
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

/// Dispatch a guest trap over canonical registers. Entry owns the return frame
/// and the transition to the kernel, on both metal and KVM.
pub(crate) fn guest_trap(regs: &mut Regs) -> Outcome {
    if regs.int_num == 1 && debug_watch_trap(regs, unsafe { x86::read_dr6() }, false) {
        return Outcome::Resume;
    }
    let hardware_irq = is_hw_irq(regs.int_num);
    let mode = match regs.mode() {
        UserMode::VM86 => TrapMode::Vm86,
        UserMode::Mode32 => TrapMode::Mode32,
        UserMode::Mode64 => TrapMode::Mode64,
    };
    let class = trap_core::classify(regs.int_num, mode, hardware_irq);
    let event = match class {
        TrapClass::HardwareIrq => {
            ack_and_queue_irq(regs.int_num as u8);
            return Outcome::ReturnToKernel(KE::Irq, 0);
        }
        TrapClass::Gp => {
            // VME and the STI shadow raise #GP with VIF = VIP = 1 to ask for
            // the pending virtual interrupt, possibly on the instruction after
            // the STI (the Bochs BIOS INT 9 `push ds`): a delivery request, not
            // a fault. IP stays put; the instruction re-runs after the handler.
            const VIF_VIP: u32 = eflags::VIF_FLAG | eflags::VIP_FLAG;
            let route = trap_core::gp_route(
                regs.err_code,
                regs.flags32() & VIF_VIP == VIF_VIP,
                !flat_code(regs),
            );
            match route {
                trap_core::GpRoute::SoftInt(v) => {
                    regs.set_ip32(regs.ip32().wrapping_add(2));
                    let pushed = crate::descriptors_core::sanitize_ring3_rflags_core(regs.frame.rflags, false) as u32;
                    let record = arch_abi::landing::reflect_record(v, regs.code_seg(), regs.ip32(), pushed);
                    crate::fixed_pages::write_scratch(&record);
                    regs.frame.rflags = trap_core::reflect_softint_rflags_core(regs.frame.rflags);
                    regs.set_cs32(arch_abi::USER_CS as u32);
                    regs.set_ip32(arch_abi::landing::REFLECT_VA as u32);
                    return Outcome::Resume;
                }
                trap_core::GpRoute::Irq => KE::Irq,
                trap_core::GpRoute::Fault => return user_exception(regs, 13, regs.err_code as u32),
                trap_core::GpRoute::Reflect => {
                    reflect_gp(regs);
                    return Outcome::Resume;
                }
            }
        }
        TrapClass::PageFault => {
            assert!(crate::memory::can_fault(), "guest page fault without reserved backing");
            if try_handle_page_fault(regs.err_code, regs.is_vm86() || regs.frame.cs & 4 != 0).is_some() {
                return Outcome::Resume;
            } else {
                let addr = x86::read_cr2_full();
                if try_reflect_user_pf(regs, addr) {
                    return Outcome::Resume;
                }
                regs.cr2 = addr;
                return user_exception(regs, 14, regs.err_code as u32);
            }
        }
        TrapClass::ToggleVm86 => {
            if try_toggle_vm86(regs) {
                return Outcome::Resume;
            }
            let pushed = crate::descriptors_core::sanitize_ring3_rflags_core(regs.frame.rflags, false) as u32;
            let record = arch_abi::landing::reflect_record(arch_abi::TOGGLE_VM86_VECTOR, regs.code_seg(), regs.ip32(), pushed);
            crate::fixed_pages::write_scratch(&record);
            regs.frame.rflags = trap_core::reflect_softint_rflags_core(regs.frame.rflags);
            regs.set_cs32(arch_abi::USER_CS as u32);
            regs.set_ip32(arch_abi::landing::REFLECT_VA as u32);
            return Outcome::Resume;
        }
        TrapClass::Exception(v) => {
            let dr6 = if v == 1 {
                let dr6 = unsafe { x86::read_dr6() };
                unsafe { x86::write_dr6(0); }
                dr6
            } else {
                regs.err_code as u32
            };
            return user_exception(regs, v, dr6);
        }
        TrapClass::Reflect(v) => {
            // Long mode: a 32-bit `INT v` the IDT64 gate could not deliver to
            // ring 3 directly. Hand the frame facts to the landing reflection
            // stub, which pushes the gate frame and continues at slot v.
            // The frame carries the flags the CPU would push (TF included);
            // the handler runs with TF/NT/RF clear, as behind a trap gate.
            let pushed = crate::descriptors_core::sanitize_ring3_rflags_core(regs.frame.rflags, false) as u32;
            let record = arch_abi::landing::reflect_record(v, regs.code_seg(), regs.ip32(), pushed);
            crate::fixed_pages::write_scratch(&record);
            regs.frame.rflags = trap_core::reflect_softint_rflags_core(regs.frame.rflags);
            regs.set_cs32(arch_abi::USER_CS as u32);
            regs.set_ip32(arch_abi::landing::REFLECT_VA as u32);
            return Outcome::Resume;
        }
        TrapClass::Syscall => KE::Syscall,
        TrapClass::Impossible => panic_with_regs("trap vector entry.asm never produces", regs),
    };
    Outcome::ReturnToKernel(event, 0)
}

/// Ring-1 (kernel) trap dispatch: hardware IRQs ACK/mask the controller and
/// record the vector in `PENDING_IRQS` without touching Ring 1's stack; Ring 1
/// drains the bitmap synchronously in its event loop. Page faults are bugs.
pub(crate) fn isr_handler_ring1(regs: &mut Regs) {
    // A fault on `espfix_return`'s `iretd` means the guest's 16-bit-stack IRET
    // frame itself was invalid (e.g., EIP > CS.limit or bad CS/SS selector).
    // Restore the guest frame from the core's ESPFIX slot and hand the fault
    // back to Ring 1 as a guest exception instead of panicking the kernel.
    if regs.frame.ss as u16 == crate::descriptors::ESPFIX_SS
        && matches!(regs.int_num, 10..=13)
    {
        let core = crate::current_core_id() as usize;
        let slot = unsafe { (&raw const crate::entry::ESPFIX).cast::<[u32; 6]>().add(core).read() };
        lib::compact_println!(
            "[espfix] guest iret fault vec={} err={:#x} target={:04x}:{:#x} ss:sp={:04x}:{:#x} fl={:#x}",
            regs.int_num, regs.err_code, slot[2] as u16, slot[1], slot[5] as u16, slot[4], slot[3],
        );
        regs.frame.rip = u64::from(slot[1]);
        regs.frame.cs = u64::from(slot[2]);
        regs.frame.rflags = u64::from(slot[3]);
        regs.frame.rsp = u64::from(slot[4]);
        regs.frame.ss = u64::from(slot[5]);
        let _ = user_exception(regs, regs.int_num as u8, regs.err_code as u32);
        return;
    }
    match regs.int_num {
        1 => {
            let dr6 = unsafe { x86::read_dr6() };
            if debug_watch_trap(regs, dr6, true) {
                return;
            }
            panic_with_regs("Unexpected debug exception in kernel", regs);
        }
        14 => panic_with_regs("Page fault in resident kernel", regs),
        v if is_hw_irq(v) => ack_and_queue_irq(v as u8),
        3 => unreachable!("kernel calls enter through entry::kernel_call"),
        _ => panic_with_regs("Unexpected interrupt in kernel", regs),
    }
}

// =============================================================================
// Page fault handler (arch-level: demand paging + COW)
// =============================================================================

/// Try to handle a page fault. Returns Some(()) if resolved, None if not.
fn try_handle_page_fault(error: u64, legacy_mode: bool) -> Option<()> {
    let _paging = paging::PagingGuard::lock();
    let _sample = crate::exec_profile::FaultSample::start(true);
    let address = x86::read_cr2_full();
    if error & 8 != 0 { return None; }
    if address >= crate::high_paging::START {
        return crate::high_paging::fault(address, error).then_some(());
    }
    if address >= 0xc0000000 || !legacy_mode && address < 0x10000 && error & 1 == 0 { return None; }
    paging::handle_low_pf(address as usize, error, legacy_mode).then_some(())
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
static mut USER_PF_HANDLER: Option<(u32, u32, u32, u32, u32, u32)> = None;

pub(crate) fn set_user_pf_handler(cfg: Option<(u32, u32, u32, u32, u32, u32)>) {
    unsafe {
        USER_PF_HANDLER = cfg;
    }
}

fn reflect_to_user(regs: &mut Regs, cr2: u64, err_code: u64) -> bool {
    let Some((entry_eip, ctx_va, stack_top, _, _, _)) = (unsafe { USER_PF_HANDLER }) else {
        return false;
    };
    if regs.mode() == arch_abi::UserMode::Mode64 {
        return false;
    }
    if !regs.is_vm86()
        && matches!(regs.code_seg(), arch_abi::USER_CS | arch_abi::USER_INT_SEL)
    {
        return false;
    }
    let mut user_regs = *regs;
    user_regs.cr2 = cr2;
    user_regs.err_code = err_code;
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

fn try_reflect_user_pf(regs: &mut Regs, addr: u64) -> bool {
    let Some((_, _, _, range_start, range_end, _)) = (unsafe { USER_PF_HANDLER }) else {
        return false;
    };
    if regs.flags32() & eflags::TF_FLAG != 0
        || addr < u64::from(range_start)
        || addr >= u64::from(range_end)
    {
        return false;
    }
    reflect_to_user(regs, addr, regs.err_code)
}

/// The flat user code segments: the arch landing code and the ring-3
/// runtimes (DOS.DLL). Their traps are never a personality's client's.
fn flat_code(regs: &Regs) -> bool {
    regs.mode() == UserMode::Mode32
        && matches!(regs.code_seg(), arch_abi::USER_CS | arch_abi::USER_INT_SEL)
}

/// A user exception (`detail`: DR6 for `#DB`, else the error code). If the
/// code is a client's (VM86 or non-flat 32-bit, or `#DB`), ring 0
/// unconditionally records the client in the scratch page and resumes at
/// arch-ring3's `EXC_DISPATCH_VA` with `eax = vector`; arch-ring3 reads the
/// process's table and stack, and unhandled entries trap back to the kernel
/// through `UNHANDLED_VA`. Ring 0 never reads the process's table or stack.
fn user_exception(regs: &mut Regs, vector: u8, detail: u32) -> Outcome {
    let mode = match regs.mode() {
        UserMode::VM86 => TrapMode::Vm86,
        UserMode::Mode32 => TrapMode::Mode32,
        UserMode::Mode64 => TrapMode::Mode64,
    };
    match trap_core::classify_user_exception_target(mode, vector, flat_code(regs)) {
        trap_core::ExceptionTarget::Unhandled64 => {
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
            regs.frame.rflags = trap_core::reflect_user_exception64_rflags_core(regs.frame.rflags);
            regs.rax = u64::from(vector);
            Outcome::Resume
        }
        trap_core::ExceptionTarget::ExcDispatch32 => {
            regs.err_code = u64::from(detail);
            reflect_to_user_trap(regs, arch_abi::landing::EXC_DISPATCH_VA);
            regs.rax = u64::from(vector);
            Outcome::Resume
        }
        trap_core::ExceptionTarget::Unhandled32 => {
            regs.err_code = u64::from(detail);
            reflect_to_user_trap(regs, arch_abi::landing::UNHANDLED_VA);
            regs.rax = u64::from(vector);
            Outcome::Resume
        }
    }
}

/// Hand a protected-mode `#GP` to the arch ring-3 handler. The client state
/// goes to the scratch page; the client stack is never touched. The handler
/// runs in flat user segments on the arch stack, with TF/DF/NT/AC/RF clear.
fn reflect_gp(regs: &mut Regs) {
    reflect_to_user_trap(regs, arch_abi::landing::GP_HANDLER_VA);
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
    let out = trap_core::reflect_user_trap_frame_core(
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
    let base = if regs.is_vm86() { 0 } else { crate::descriptors::seg_base(regs.code_seg()) };
    let Some(out) = trap_core::try_toggle_vm86_core(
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
