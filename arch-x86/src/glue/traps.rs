//! Core interrupt dispatch
//!
//! Ring-0 interrupt handler. Zero imports from kernel/ — all policy decisions
//! are returned to the ring-1 kernel as events via the execute() interface.

use crate::glue::paging;
use crate::x86;
use arch_abi::{Regs, KernelEvent as KE};
use crate::entry::{KernelCall, CallOutcome};
use crate::trap::{
    self, GuestTrapAction, IrqAckAction, PfRoute, Ring1TrapAction, TrapScratch,
};
pub use crate::trap::IrqController;

// =============================================================================
// Core call interface (ring-1 kernel → ring-0 arch via INT 0x80)
// =============================================================================

// =============================================================================
// Core state (Ring 0 maintains state for Ring 1 and Ring 3; stored in `core_state::CORE`)
// =============================================================================


/// Hardware IRQ vector range (`0xE0..=0xFE`), plus LAPIC spurious vector `0xFF`.
/// Both bare metal and KVM use `0xE0` as the base hardware/preemption vector.
pub use trap::{HW_IRQ_FIRST, HW_IRQ_LAST, SPURIOUS_IRQ, is_hw_irq};

/// Per-core pending hardware IRQ bitmap (bit `i` = vector `HW_IRQ_FIRST + i`).
/// Ring 0 ACKs/masks the interrupt controller and sets the bit here; Ring 1
/// drains and services devices synchronously (never via async stack signaling).
#[thread_local]
pub(crate) static PENDING_IRQS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[thread_local]
pub(crate) static IRQ_CONTROLLER: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

pub fn set_irq_controller(ctrl: IrqController) {
    IRQ_CONTROLLER.store(ctrl as u8, core::sync::atomic::Ordering::Relaxed);
}

pub use crate::ring1::{has_pending_irqs, irq_controller, take_pending_irqs, take_pending_timer_irq};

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
    pub const SET_USER_TRAP_CONFIG: u64 = 0x13C;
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
    pub const SWITCH_FX: u64 = 0x102;    // Swap live FPU/SSE with EDX save area
    pub const FORK: u64 = 0x105;         // COW fork. EDX=out AddressSpace. Returns new root phys in EAX.
    pub const CLEAN: u64 = 0x106;        // Free all user pages + flush TLB
    pub const LOAD_LDT: u64 = 0x115;    // EDX=base, ECX=limit → load LDT
    pub const MAP_KERNEL_PHYSICAL: u64 = 0x116; // EDX=vpage_start ECX=num_pages EBX=ppage_lo ESI=ppage_hi EDI=flags
    pub const SET_TLS_ENTRY: u64 = 0x117; // EDX=index(-1=auto), ECX=base, EBX=limit, ESI=flags. Returns index in EAX.
    pub const HALT: u64 = 0x11F;              // cli + hlt forever at ring 0 (never returns)
    pub const RELEASE_HEAP: u64 = 0x122; // EDX=heap address, ECX=byte length
    pub const HALT_UNTIL_IRQ: u64 = 0x126; // sti; hlt; cli → returns wake IRQ vector in EAX
    pub const RDMSR: u64 = 0x139; // EDX=msr → returns low in EAX, high in EDX (x2APIC / TSC-deadline only)
    pub const WRMSR: u64 = 0x13A; // EDX=msr, ECX=lo, EBX=hi (x2APIC / TSC-deadline only)
    pub const RESOLVE_USER_PAGE: u64 = 0x13B; // EDX=&mut ResolveUserPage → check perms, privatize if write, return ptr
}

// Architecture calls include operations with page-sized scratch storage.
// They are a distinct phase of trap handling: do not let fat LTO reserve that
// scratch in the common ISR frame used by every hardware interrupt.
#[inline(never)]
pub(crate) fn arch_dispatch<E: paging::Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], regs: &mut KernelCall) -> CallOutcome {
    match regs.rax {
        arch_call::REARRANGE_MAPPINGS => crate::mapping::rearrange_mappings(core, entries, unsafe { &mut *(regs.rdx as *mut crate::mapping::Rearrange) }),
        arch_call::EDIT_MAPPINGS => crate::mapping::edit_mappings(core, entries, unsafe { &mut *(regs.rdx as *mut crate::mapping::Edit) }),
        arch_call::READ_MAPPINGS => crate::mapping::read_mappings(core, entries, unsafe { &mut *(regs.rdx as *mut crate::mapping::Read) }),
        arch_call::REPLACE_MAPPINGS => crate::mapping::replace_mappings(core, entries, unsafe { &mut *(regs.rdx as *mut crate::mapping::Replace) }),
        arch_call::FILL_MAPPINGS => crate::mapping::fill_mappings(core, entries, unsafe { &mut *(regs.rdx as *mut crate::mapping::Fill) }),
        arch_call::READ_MAPPING_RUN => crate::mapping::read_mapping_run(core, entries, unsafe { &mut *(regs.rdx as *mut crate::mapping::ReadRun) }),
        arch_call::REFRESH_KERNEL => { paging::refresh_kernel_mappings_for(&mut core.paging, entries); x86::flush_tlb(); }
        arch_call::RESOLVE_USER_PAGE => crate::mapping::resolve_user_page(core, entries, unsafe { &mut *(regs.rdx as *mut crate::mapping::ResolveUserPage) }),
        arch_call::SUPPLY_PAGES => {
            let req = unsafe { &mut *(regs.rdx as u32 as *mut (arch_abi::page_supply::PageInput, usize)) };
            let (needed, unused) = crate::memory::supply_pages_in(&mut core.supply, entries, core::mem::take(&mut req.0));
            req.0 = unused;
            req.1 = needed;
        }
        arch_call::TRANSFER_MEM => {
            let request = unsafe { &mut *(regs.rdx as u32 as *mut crate::high_paging::Request) };
            request.result = crate::high_paging::request(core, entries, request);
        }
        arch_call::EXECUTE => {
            if has_pending_irqs() {
                let (tag, extra) = KE::Irq.encode();
                regs.rax = tag as u64;
                regs.rdx = extra as u32 as u64;
                regs.rcx = (extra >> 32) as u32 as u64;
                return CallOutcome::Complete;
            }
            crate::fixed_pages::ensure(core, entries);
            return CallOutcome::Execute;
        },
        arch_call::ACTIVATE => unsafe {
            (&mut *(regs.rdx as *mut paging::AddressSpace)).swap_and_activate(core, entries);
        },
        arch_call::SWITCH_FX => {
            let fx = regs.rdx as u32 as *mut crate::x86::FxState;
            let mut tmp = crate::x86::FxState::zeroed();
            tmp.save_for(&core.paging);
            unsafe { (*fx).restore_for(&core.paging); }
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
                paging::fork_current(core, entries, &mut *child_root);
            }
        }
        arch_call::CLEAN => paging::free_user_pages(core, entries),
        arch_call::RELEASE_HEAP => paging::release_heap_pages(core, entries, regs.rdx as usize, regs.rcx as usize),
        arch_call::UNMAP_KERNEL_IMAGE => {
            paging::unmap_kernel_image_pages_for(core, entries, regs.rdx as usize, regs.rcx as usize);
        }
        arch_call::LOAD_LDT => {
            crate::glue::descriptors::load_ldt(regs.rdx as u32, regs.rcx as u32);
        }
        arch_call::FRAME_OPERATION => {
            crate::frames::handle(core, entries, unsafe { &mut *(regs.rdx as *mut crate::frames::Request) });
        }
        arch_call::MAP_KERNEL_PHYSICAL => {
            let vpage_start = regs.rdx as usize;
            let num_pages = regs.rcx as usize;
            // 64-bit physical page: low 32 in EBX, high 32 in ESI (firmware can
            // place an NVMe BAR above 4 GB on a wide-MAXPHYADDR CPU).
            let ppage_start = (regs.rbx as u32 as u64) | ((regs.rsi as u32 as u64) << 32);
            let mode = arch_abi::KernelMapMode::from_u32(regs.rdi as u32)
                .expect("MAP_KERNEL_PHYSICAL invalid KernelMapMode");
            // Ring 1 may only remap its physical windows, never the image,
            // heap, APIC pages or page tables (proved disjoint in
            // RetroosPaging/KernelHalf.lean).
            assert!(crate::paging::ring1_window(vpage_start, num_pages),
                "MAP_KERNEL_PHYSICAL outside the ring-1 physical windows");
            paging::map_kernel_physical(core, entries, vpage_start, num_pages, ppage_start, mode);
        }
        // HALT: the ring-1 kernel cannot `hlt` (CPL-0-only, #GPs); panic and
        // shutdown funnel here to die quietly at ring 0.
        arch_call::HALT_UNTIL_IRQ => {
            if !has_pending_irqs() {
                unsafe { x86::sti_hlt_cli(); }
            }
            regs.rax = 0;
        }
        arch_call::HALT => x86::halt_forever(),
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
            if crate::x86::cpu_capabilities().long_mode() {
                unsafe { crate::x86::wrmsr(0xC000_0100, base as u64); }
            }
        }
        arch_call::SET_USER_PF_HANDLER => unsafe {
            core.user_pf_handler = *(regs.rdx as *const Option<(u32, u32, u32, u32, u32, u32)>);
        },
        arch_call::SET_USER_TRAP_CONFIG => unsafe {
            let cfg = *(regs.rdx as *const arch_abi::UserTrapConfig);
            core.user_trap_config = cfg;
            crate::glue::descriptors::set_landing_cs(cfg.softint_base);
        },
        _ => lib::compact_panic!("Unknown arch call: {:#x}", regs.rax),
    }
    CallOutcome::Complete
}

/// Park the Ring-1 continuation in Ring-0 `CoreState.ring1_regs` and load the
/// caller-supplied guest `Regs` (pointed to by `frame.rdx`) onto the trap stack.
pub(crate) fn enter_guest(core: &mut crate::core_state::CoreState, frame: &mut Regs) {
    let guest = frame.rdx as u32 as *const Regs;
    assert!(!guest.is_null() && (guest as usize) >= paging::KERNEL_BASE, "EXECUTE regs outside kernel half");
    core.ring1_regs = *frame;
    unsafe { *frame = *guest; }
}

/// Native kernel handoff: write the updated guest `Regs` back to the caller's
/// buffer (`CoreState.ring1_regs.rdx`) and restore the parked Ring-1 continuation.
pub(crate) fn return_to_kernel(core: &mut crate::core_state::CoreState, regs: &mut Regs, event: arch_abi::KernelEvent, irq_vec: u64) {
    let parked = core.ring1_regs;
    let guest = parked.rdx as u32 as *mut Regs;
    unsafe { *guest = *regs; }
    *regs = parked;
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

/// Write `data` into writable user-mapped memory at `va` (handling COW and
/// page boundaries). Returns `false` if any target page is not user-writable.
pub(crate) fn write_user_bytes_in<E: paging::Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    va: u64,
    data: &[u8],
) -> bool {
    let _paging = paging::PagingGuard::lock();
    let mut off = 0usize;
    while off < data.len() {
        let cur = va.wrapping_add(off as u64);
        let page_va = cur & !4095;
        let page_off = (cur & 4095) as usize;
        let chunk = (4096 - page_off).min(data.len() - off);
        let Ok(page) = arch_abi::UserPage::new(page_va) else { return false; };
        let Ok(base) = crate::glue::mapping::resolve_user_page_in(core, entries, page, true) else {
            return false;
        };
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr().add(off),
                (base + page_off) as *mut u8,
                chunk,
            );
        }
        if page_va >= crate::high_paging::START {
            crate::fixed_pages::clear_ipc_alias_in(entries);
        }
        off += chunk;
    }
    true
}

/// Read the optional 4-byte user `vcpu_va` word (`VIF`/`VIP`) when configured.
pub(crate) fn load_user_vcpu_in<E: paging::Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    vcpu_va: u32,
) -> u32 {
    let _paging = paging::PagingGuard::lock();
    let page_va = u64::from(vcpu_va & !4095);
    let Ok(page) = arch_abi::UserPage::new(page_va) else { return 0; };
    let Ok(base) = crate::glue::mapping::resolve_user_page_in(core, entries, page, false) else {
        return 0;
    };
    let val = unsafe { core::ptr::read_volatile((base + (vcpu_va as usize & 4095)) as *const u32) };
    val & arch_abi::trap_config::VCPU_BITS
}

/// Write the optional 4-byte user `vcpu_va` word (`VIF`/`VIP`) when configured.
pub(crate) fn store_user_vcpu_in<E: paging::Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    vcpu_va: u32,
    bits: u32,
) {
    let _paging = paging::PagingGuard::lock();
    let page_va = u64::from(vcpu_va & !4095);
    let Ok(page) = arch_abi::UserPage::new(page_va) else { return; };
    let Ok(base) = crate::glue::mapping::resolve_user_page_in(core, entries, page, true) else {
        return;
    };
    let val = bits & arch_abi::trap_config::VCPU_BITS;
    unsafe { core::ptr::write_volatile((base + (vcpu_va as usize & 4095)) as *mut u32, val); }
}

/// Try to reflect a user exception directly to Ring 3 via `UserTrapConfig`.
/// Returns `Some(Outcome)` if handled (either reflected to Ring 3 or escalated
/// directly as `KernelEvent::Exception`), or `None` to fall back to legacy landing.
fn try_reflect_user_exception<E: paging::Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    regs: &mut Regs,
    vector: u8,
    error_code: u32,
    cr2: u64,
) -> Option<Outcome> {
    match regs.mode() {
        arch_abi::UserMode::Mode64 => {
            regs.int_num = u64::from(vector);
            regs.err_code = u64::from(error_code);
            regs.cr2 = cr2;
            let Some((entry_rip, stack_page)) = core.user_trap_config.handler64 else {
                return Some(Outcome::ReturnToKernel(KE::Exception(vector), 0));
            };
            if arch_abi::trap_config::in_stack_page(regs.frame.rsp, stack_page) {
                return Some(Outcome::ReturnToKernel(KE::Exception(vector), 0));
            }
            let frame_va = stack_page
                .wrapping_add(4096)
                .wrapping_sub(arch_abi::trap_config::TRAP_FRAME64_STACK_SIZE);
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (regs as *const Regs).cast::<u8>(),
                    core::mem::size_of::<Regs>(),
                )
            };
            if !write_user_bytes_in(core, entries, frame_va, bytes) {
                return Some(Outcome::ReturnToKernel(KE::Exception(vector), 0));
            }
            regs.frame.cs = u64::from(arch_abi::USER_CS64);
            regs.frame.rip = entry_rip;
            regs.frame.ss = u64::from(arch_abi::USER_DS);
            regs.frame.rsp = frame_va;
            regs.rdi = frame_va;
            regs.rsi = u64::from(vector);
            regs.frame.rflags &= !trap::CLEAR_EXC64_RFLAGS;
            Some(Outcome::Resume)
        }
        arch_abi::UserMode::Mode32 | arch_abi::UserMode::VM86 => {
            let (entry_eip, stack_page) = core.user_trap_config.handler32?;
            let on_stack = !regs.is_vm86()
                && (regs.frame.ss as u16) == arch_abi::USER_DS
                && arch_abi::trap_config::in_stack_page(
                    regs.frame.rsp & 0xFFFF_FFFF,
                    u64::from(stack_page),
                );
            if on_stack {
                regs.int_num = u64::from(vector);
                regs.err_code = u64::from(error_code);
                regs.cr2 = cr2;
                return Some(Outcome::ReturnToKernel(KE::Exception(vector), 0));
            }
            let frame = arch_abi::TrapFrame32::from_regs(regs, vector, error_code, cr2 as u32);
            let frame_va = stack_page
                .wrapping_add(4096)
                .wrapping_sub(arch_abi::trap_config::TRAP_FRAME32_STACK_SIZE);
            if !write_user_bytes_in(core, entries, u64::from(frame_va), &frame.to_bytes()) {
                regs.int_num = u64::from(vector);
                regs.err_code = u64::from(error_code);
                regs.cr2 = cr2;
                return Some(Outcome::ReturnToKernel(KE::Exception(vector), 0));
            }
            let flat_ds = u64::from(arch_abi::USER_DS);
            regs.frame.cs = u64::from(arch_abi::USER_CS);
            regs.frame.rip = u64::from(entry_eip);
            regs.frame.ss = flat_ds;
            regs.frame.rsp = u64::from(frame_va);
            regs.ds = flat_ds;
            regs.es = flat_ds;
            regs.fs = flat_ds;
            regs.gs = flat_ds;
            regs.rax = u64::from(vector);
            regs.frame.rflags = (regs.frame.rflags & !trap::CLEAR_TRAP32_RFLAGS)
                | u64::from(arch_abi::eflags::IF_FLAG | arch_abi::eflags::FIXED_ONE);
            Some(Outcome::Resume)
        }
    }
}

/// Reflect a 32-bit `INT v` directly to `LANDING_CS : (v * 8)` when `softint_base`
/// is configured, pushing `[EIP, CS, EFLAGS]` onto the guest's `SS:ESP`/`SS:SP`.
fn try_reflect_softint_via_landing_cs<E: paging::Entry>(
    core: &mut crate::core_state::CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    regs: &mut Regs,
    vector: u8,
    advance_ip: bool,
) -> Option<Outcome> {
    core.user_trap_config.softint_base?;
    let ret_eip = if advance_ip {
        regs.ip32().wrapping_add(2)
    } else {
        regs.ip32()
    };
    let ss = regs.frame.ss as u16;
    let ss_base = crate::glue::descriptors::seg_base(ss);
    let is_32 = crate::glue::descriptors::seg_is_32(ss);
    let new_sp = if is_32 {
        (regs.frame.rsp as u32).wrapping_sub(12)
    } else {
        u32::from((regs.frame.rsp as u16).wrapping_sub(12))
    };
    let pushed_fl = crate::descriptors::sanitize_ring3_rflags_core(regs.frame.rflags, false) as u32;
    let mut frame = [0u8; 12];
    frame[0..4].copy_from_slice(&ret_eip.to_le_bytes());
    frame[4..8].copy_from_slice(&u32::from(regs.code_seg()).to_le_bytes());
    frame[8..12].copy_from_slice(&pushed_fl.to_le_bytes());
    let lin = u64::from(ss_base.wrapping_add(new_sp));
    if !write_user_bytes_in(core, entries, lin, &frame) {
        regs.int_num = 14;
        regs.cr2 = lin;
        return Some(Outcome::ReturnToKernel(KE::Exception(14), 0));
    }
    if is_32 {
        regs.frame.rsp = u64::from(new_sp);
    } else {
        regs.frame.rsp = (regs.frame.rsp & !0xFFFF) | u64::from(new_sp as u16);
    }
    regs.frame.rflags &= !trap::CLEAR_SOFTINT_RFLAGS;
    regs.frame.cs = u64::from(arch_abi::LANDING_CS);
    regs.frame.rip = u64::from(vector) * u64::from(arch_abi::trap_config::SOFTINT_SLOT_STRIDE);
    Some(Outcome::Resume)
}

fn reflect_softint(regs: &mut Regs, vector: u8, advance_ip: bool) {
    if advance_ip {
        regs.set_ip32(regs.ip32().wrapping_add(2));
    }
    let pushed = crate::descriptors::sanitize_ring3_rflags_core(regs.frame.rflags, false) as u32;
    let record = arch_abi::landing::reflect_record(vector, regs.code_seg(), regs.ip32(), pushed);
    crate::fixed_pages::write_scratch(&record);
    trap::reflect_softint_frame(regs);
}

/// Dispatch a guest trap over canonical registers via the single-step pure
/// router [`trap::route_guest_trap`].
pub(crate) fn guest_trap<E: paging::Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], regs: &mut Regs) -> Outcome {
    match trap::route_guest_trap(regs.int_num, regs.mode(), regs.err_code, regs.frame.rflags, trap::flat_code(regs)) {
        GuestTrapAction::HardwareIrq(v) => {
            ack_and_queue_irq(v);
            Outcome::ReturnToKernel(KE::Irq, 0)
        }
        GuestTrapAction::ReturnIrq => Outcome::ReturnToKernel(KE::Irq, 0),
        GuestTrapAction::Syscall => Outcome::ReturnToKernel(KE::Syscall, 0),
        GuestTrapAction::PageFault => {
            assert!(core.supply.core.can_fault(), "guest page fault without reserved backing");
            if try_handle_page_fault(core, entries, regs.err_code, regs.is_vm86() || regs.frame.cs & 4 != 0).is_some() {
                return Outcome::Resume;
            }
            let addr = x86::read_cr2_full_for(&core.paging);
            if try_reflect_user_pf(core, entries, regs, addr) {
                return Outcome::Resume;
            }
            if let Some(out) = try_reflect_user_exception(core, entries, regs, 14, regs.err_code as u32, addr) {
                return out;
            }
            regs.cr2 = addr;
            let target = trap::classify_user_exception_target(regs.mode(), 14, trap::flat_code(regs));
            trap::apply_user_exception(&mut X86Scratch, regs, target, 14, regs.err_code as u32);
            Outcome::Resume
        }
        GuestTrapAction::ToggleVm86 => {
            let base = if regs.is_vm86() { 0 } else { crate::glue::descriptors::seg_base(regs.code_seg()) };
            if !trap::try_toggle_vm86(regs, base) {
                if let Some(out) = try_reflect_softint_via_landing_cs(core, entries, regs, arch_abi::TOGGLE_VM86_VECTOR, false) {
                    return out;
                }
                reflect_softint(regs, arch_abi::TOGGLE_VM86_VECTOR, false);
            }
            Outcome::Resume
        }
        GuestTrapAction::ReflectSoftInt(v, advance_ip) => {
            if let Some(out) = try_reflect_softint_via_landing_cs(core, entries, regs, v, advance_ip) {
                return out;
            }
            reflect_softint(regs, v, advance_ip);
            Outcome::Resume
        }
        GuestTrapAction::ReflectGp => {
            if let Some(out) = try_reflect_user_exception(core, entries, regs, 13, 0, 0) {
                return out;
            }
            X86Scratch.write_gp_record(regs);
            trap::reflect_to_user_trap(regs, arch_abi::landing::GP_HANDLER_VA);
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
            if let Some(out) = try_reflect_user_exception(core, entries, regs, v, detail, 0) {
                return out;
            }
            trap::apply_user_exception(&mut X86Scratch, regs, target, v, detail);
            Outcome::Resume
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
            let target = trap::classify_user_exception_target(regs.mode(), v, trap::flat_code(regs));
            trap::apply_user_exception(&mut X86Scratch, regs, target, v, regs.err_code as u32);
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
fn try_handle_page_fault<E: paging::Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], error: u64, legacy_mode: bool) -> Option<()> {
    let _paging = paging::PagingGuard::lock();
    let _sample = crate::exec_profile::FaultSample::start(true);
    let address = x86::read_cr2_full_for(&core.paging);
    match trap::route_page_fault(address, error, legacy_mode, crate::high_paging::START) {
        PfRoute::Unhandled => None,
        PfRoute::High => crate::high_paging::fault(core, entries, address, error).then_some(()),
        PfRoute::Low => paging::handle_low_pf(core, entries, address as usize, error, legacy_mode).then_some(()),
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

fn try_reflect_user_pf<E: paging::Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], regs: &mut Regs, addr: u64) -> bool {
    let Some((entry_eip, ctx_va, stack_top, range_start, range_end, _)) = core.user_pf_handler else {
        return false;
    };
    if !trap::should_reflect_user_pf(
        regs.mode(),
        trap::flat_code(regs),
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
        core,
        entries,
        u64::from(ctx_va),
        (&user_regs as *const Regs).cast_mut().cast(),
        core::mem::size_of::<Regs>(),
        true,
    ) {
        return false;
    }
    trap::reflect_user_pf_frame(regs, entry_eip, stack_top);
    true
}

struct X86Scratch;

impl TrapScratch for X86Scratch {
    fn write_fault64_record(&mut self, regs: &Regs) {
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
    }

    fn write_gp_record(&mut self, regs: &Regs) {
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
    }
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
