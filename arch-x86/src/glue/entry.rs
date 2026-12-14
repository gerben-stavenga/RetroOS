//! Native entry/return adaptation and stack-frame layout for `entry.asm`.

use arch_abi::{eflags, Regs};

#[cfg(test)]
#[path = "../trap.rs"]
mod trap;

/// Hybrid 32-bit entry layout. Assembly saves the segments and general
/// registers in the low halves of their canonical `Regs` slots, then leaves a
/// 28-byte expansion gap before the native dword interrupt/IRET tail. Rust
/// widens only that tail for cross-privilege entries. Same-ring ring-0 entries
/// return before widening: their ESP/SS slots do not describe saved registers.
///
/// VM86 segs (es, ds, fs, gs) the CPU pushes above the IRET frame for VM86
/// entries are *not* part of `Raw32` — they form the second component of the
/// 32-bit `StackFrame` arm `Frame32`, meaningful only when EFLAGS.VM is
/// set on entry/exit.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Raw32 {
    pub gs: u64, pub fs: u64, pub es: u64, pub ds: u64,
    pub r15: u64, pub r14: u64, pub r13: u64, pub r12: u64,
    pub r11: u64, pub r10: u64, pub r9: u64, pub r8: u64,
    pub edi: u64, pub esi: u64, pub ebp: u64, pub esp_dummy: u64,
    pub ebx: u64, pub edx: u64, pub ecx: u64, pub eax: u64,
    pub _expand: [u8; 28],
    pub int_num: u32, pub err_code: u32,
    pub eip: u32, pub cs: u32, pub eflags: u32, pub esp: u32, pub ss: u32,
}

/// 4 VM86 segment selectors the CPU pushes above the IRET frame on a VM86
/// trap. Values describe registers only when EFLAGS.VM is set; otherwise
/// kernel-stack residue.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Vm86Segs {
    pub es: u32, pub ds: u32, pub fs: u32, pub gs: u32,
}

/// Explicit C layout: the reserved VM86 words immediately follow Raw32.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Frame32 {
    pub raw: Raw32,
    pub vm86: Vm86Segs,
}

/// Stack-side view of a saved interrupt frame. Two arms: `regs` is the
/// canonical 64-bit form (216B); the 32-bit arm is `Frame32` — its
/// 216-byte hybrid slot plus the reserved VM86 seg tail. `isr_handler` picks
/// the live arm via `from_64`.
///
/// Assembly hands Rust an exclusive borrow of the entire initialized frame,
/// including the reserved VM86 tail. Unsaved fields contain unspecified values;
/// their storage exists even when the selected mode does not use them.
/// Same-ring 32-bit traps must bypass canonicalization because ESP/SS are unsaved.
#[repr(C)]
pub union StackFrame {
    pub regs: Regs,
    pub raw32: Frame32,
}

const _: () = {
    assert!(core::mem::offset_of!(Frame32, vm86) == 216);
    assert!(core::mem::size_of::<Raw32>() == core::mem::size_of::<Regs>());
    assert!(core::mem::offset_of!(Raw32, int_num) == 188);
    assert!(core::mem::offset_of!(Raw32, cs) == 200);
    assert!(core::mem::offset_of!(Raw32, gs) == core::mem::offset_of!(Regs, gs));
    assert!(core::mem::offset_of!(Raw32, edi) == core::mem::offset_of!(Regs, rdi));
    assert!(core::mem::offset_of!(Raw32, eax) == core::mem::offset_of!(Regs, rax));
};

impl StackFrame {
    /// Canonicalize a cross-privilege frame without moving its register prefix.
    ///
    /// # Safety
    /// `wide` must select the saved assembly layout. A 32-bit frame must be a
    /// cross-privilege entry, with saved SS:ESP and VM86 segments if VM is set.
    pub unsafe fn canonicalize(&mut self, wide: bool) -> &mut Regs {
        if !wide {
            let raw = unsafe { &mut self.raw32.raw };
            for selector in [&mut raw.gs, &mut raw.fs, &mut raw.es, &mut raw.ds] {
                *selector &= 0xffff;
            }
            for reg in [&mut raw.r15, &mut raw.r14, &mut raw.r13, &mut raw.r12,
                &mut raw.r11, &mut raw.r10, &mut raw.r9, &mut raw.r8, &mut raw.esp_dummy] {
                *reg = 0;
            }
            for reg in [&mut raw.edi, &mut raw.esi, &mut raw.ebp, &mut raw.ebx,
                &mut raw.edx, &mut raw.ecx, &mut raw.eax] {
                *reg &= 0xffff_ffff;
            }
            let (vector, error, ip, cs, flags, sp, ss) =
                (raw.int_num, raw.err_code, raw.eip, raw.cs, raw.eflags, raw.esp, raw.ss);
            let vm = if flags & eflags::VM_FLAG != 0 { Some(unsafe { self.raw32.vm86 }) } else { None };
            let regs = unsafe { &mut self.regs };
            regs.int_num = vector as u64;
            regs.err_code = error as u64;
            regs.frame = arch_abi::Frame64 { rip: ip as u64, cs: cs as u64,
                rflags: flags as u64, rsp: sp as u64, ss: ss as u64 };
            if let Some(vm) = vm {
                regs.es = vm.es as u64; regs.ds = vm.ds as u64;
                regs.fs = vm.fs as u64; regs.gs = vm.gs as u64;
            }
        }
        let regs = unsafe { &mut self.regs };
        // PUSH imm8 sign-extends vectors 128..255. SYSCALL uses sentinel 256.
        regs.int_num = crate::trap::normalize_vector_core(regs.int_num);
        regs
    }

    /// Convert canonical registers to the layout consumed by the IRET path.
    ///
    /// # Safety
    /// The frame must contain canonical register values in the `regs` arm.
    pub unsafe fn decanonicalize(&mut self, wide: bool) {
        if wide { return; }
        let regs = unsafe { self.regs };
        let vm = regs.frame.rflags & u64::from(eflags::VM_FLAG) != 0;
        let raw = unsafe { &mut self.raw32.raw };
        if vm { raw.gs = 0; raw.fs = 0; raw.es = 0; raw.ds = 0; }
        raw.int_num = regs.int_num as u32;
        raw.err_code = regs.err_code as u32;
        raw.eip = regs.frame.rip as u32;
        raw.cs = regs.frame.cs as u32;
        raw.eflags = regs.frame.rflags as u32;
        raw.esp = regs.frame.rsp as u32;
        raw.ss = regs.frame.ss as u32;
        if vm {
            self.raw32.vm86 = Vm86Segs { es: regs.es as u32, ds: regs.ds as u32,
                fs: regs.fs as u32, gs: regs.gs as u32 };
        }
    }
}

/// Kernel-call arguments and results, independent of the caller's CPU frame.
/// Fixed-width C layout is identical in the 64-bit host and 32-bit supervisor.
/// Address-valued arguments name supervisor-accessible storage, not host pointers.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KernelCall {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
}

impl KernelCall {
    pub fn from_regs(regs: &Regs) -> Self {
        Self { rax: regs.rax, rbx: regs.rbx, rcx: regs.rcx,
            rdx: regs.rdx, rsi: regs.rsi, rdi: regs.rdi }
    }

    pub fn write_result(self, regs: &mut Regs) {
        regs.rax = self.rax;
        regs.rbx = self.rbx;
        regs.rcx = self.rcx;
        regs.rdx = self.rdx;
        regs.rsi = self.rsi;
        regs.rdi = self.rdi;
    }
}

/// Only Execute may leave kernel request processing for the guest IRET path.
#[must_use]
pub enum CallOutcome {
    Complete,
    Execute,
}

const _: () = {
    assert!(core::mem::size_of::<KernelCall>() == 48);
    assert!(core::mem::offset_of!(KernelCall, rdx) == 24);
    assert!(core::mem::offset_of!(KernelCall, rdi) == 40);
};

#[cfg(not(test))]
pub(crate) use runtime::{ESPFIX, ESPFIX_BYTES};

#[cfg(not(test))]
mod runtime {
use super::{CallOutcome, StackFrame};
use arch_abi::Regs;
use arch_abi::eflags::{IF_FLAG, TF_FLAG, NT_FLAG, VM_FLAG};
use crate::core_state::CoreState;
use crate::glue::{descriptors, paging::{self, EntriesMut, NUM_PAGES}, x86};
use crate::trap::{self, EntryHw, Privilege};
use crate::traps::return_to_kernel;
use crate::traps::{arch_call, handle_ring0, isr_handler_ring1, guest_trap, Outcome};
fn toggle_mode_if_needed<E: paging::Entry>(cpu: &mut paging::CpuPaging, entries: &mut [E; NUM_PAGES], regs: &Regs, is_long: bool) -> bool {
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
    crate::glue::descriptors::toggle_mode(cpu, new_cr3);
    paging::clear_trampoline(cpu, entries, saved);
    decision.to_64
}

/// Main interrupt service routine.
///
/// Ring 1 (kernel): IRQ → ACK+queue+return. INT 0x80 → arch call. Trap → panic.
/// Ring 3 (user): save state, return event to ring-1 kernel.
/// Ring 0 (boot): IRQ → ACK+queue. Exceptions, including page faults, panic.
///
/// `stack` is the raw saved state on the kernel stack. `from_64` tells us which
/// union arm holds live data:
/// the 64-bit form pushed by `entry_wrapper_64`, or the 32-bit form pushed by
/// `entry_wrapper_32`. We canonicalize to `Regs` (always the 64-bit form), let
/// the kernel run on it, then denormalize back if exiting to 32-bit user.
///
/// Returns true if the kernel wants to iret to long mode (the 64-bit exit path).
///
/// # Safety
/// Assembly supplies exclusive, initialized storage for the entire `StackFrame`,
/// including the reserved VM86 tail. Unsaved fields contain unspecified values.
/// `from_64` selects the saved layout; core TLS and flat segments are installed.
#[unsafe(no_mangle)]
#[allow(private_interfaces)]
pub unsafe extern "C" fn isr_handler(stack: &mut StackFrame, from_64: bool) -> bool {
    // Peek raw fields before canonicalizing: same-ring Ring-0 traps don't push
    // SS/ESP and never reach VM86 segs, so canonicalizing would read residue.
    let (vm86, raw_cs, raw_int_num, raw_err_code, raw_eip) = if from_64 {
        let r = unsafe { &stack.regs };
        (false, r.frame.cs, r.int_num, r.err_code, r.frame.rip)
    } else {
        let r = unsafe { &stack.raw32.raw };
        (r.eflags & VM_FLAG != 0, r.cs as u64, r.int_num as u64, r.err_code as u64, r.eip as u64)
    };
    let raw_int_num = trap::normalize_vector_core(raw_int_num);
    // LAPIC spurious delivery: resume untouched frame at any privilege level.
    if raw_int_num == crate::traps::SPURIOUS_IRQ {
        unsafe { prepare_espfix(stack, from_64); }
        return from_64;
    }

    let from = trap::privilege_from_raw(vm86, raw_cs);
    if from == Privilege::Guest {
        crate::exec_profile::time(arch_abi::ExecutionProfileStage::Guest);
    }
    if from == Privilege::Arch {
        let is_hw_irq = crate::traps::is_hw_irq(raw_int_num);
        if !from_64 && !(raw_int_num == 14 || is_hw_irq) {
            let p = unsafe { core::ptr::addr_of!(stack.raw32.raw.esp) };
            lib::compact_println!("ring0 fault: words above the trap frame (iret-target frame):");
            for i in 0..10 {
                lib::compact_println!("  [esp+{:2}] = {:#010x}", i * 4, unsafe { p.add(i).read_volatile() });
            }
        }
        handle_ring0(raw_int_num, raw_err_code, raw_cs, raw_eip);
        unsafe { prepare_espfix(stack, from_64); }
        return from_64;
    }

    // Single exclusive borrow of `CoreState` + active fixed-length page-table array for the entire Ring-0 transition.
    let core = unsafe { &mut *crate::glue::core_ptr() };
    let to_64 = match unsafe { paging::entries_mut(core.paging.is_pae()) } {
        EntriesMut::E32(e) => run_isr(core, e, stack, from, raw_int_num, vm86, from_64),
        EntriesMut::E64(e) => run_isr(core, e, stack, from, raw_int_num, vm86, from_64),
    };
    unsafe { prepare_espfix(stack, to_64); }
    to_64
}

fn run_isr<E: paging::Entry>(
    core: &mut CoreState,
    entries: &mut [E; NUM_PAGES],
    stack: &mut StackFrame,
    from: Privilege,
    raw_int_num: u64,
    vm86: bool,
    from_64: bool,
) -> bool {
    paging::refresh_kernel_mappings_for(&mut core.paging, entries);

    let regs = unsafe { stack.canonicalize(from_64) };
    let execute_entry = from == Privilege::Kernel
        && raw_int_num == 3
        && regs.rax == arch_call::EXECUTE;
    let to_64 = dispatch(core, entries, regs, from, raw_int_num, vm86, from_64);
    unsafe { stack.decanonicalize(to_64); }
    if from == Privilege::Guest {
        crate::exec_profile::time(arch_abi::ExecutionProfileStage::Ring0ExitFrameOut);
    } else if execute_entry {
        crate::exec_profile::time(arch_abi::ExecutionProfileStage::Ring0EnterFrameOut);
    }
    to_64
}

// One fixed buffer, one six-dword slot per core. The shared SS descriptor
// addresses it through SP; no pointers or per-core descriptors are needed.
pub(crate) const ESPFIX_BYTES: usize = 24 * crate::MAX_CORES;
pub(crate) static ESPFIX: core::cell::SyncUnsafeCell<[[u32; 6]; crate::MAX_CORES]> =
    core::cell::SyncUnsafeCell::new([[0; 6]; crate::MAX_CORES]);
const _: () = assert!(ESPFIX_BYTES <= 65536);
unsafe extern "C" {
    fn espfix_return();
}

// Work on the native tail so handled hooks need not canonicalize registers.
unsafe fn prepare_espfix(stack: &mut StackFrame, long_mode: bool) {
    if long_mode {
        let frame = unsafe { &mut stack.regs.frame };
        if frame.cs & 3 == 0 || frame.cs as u16 == arch_abi::USER_CS64 { return; }
        if frame.ss as u16 == descriptors::ESPFIX_SS {
            // Resume the existing slot by repeating POP ESP.
            frame.rip = espfix_return as *const () as u64;
            frame.rsp = u64::from(crate::current_core_id() * 24);
            return;
        }
        if frame.cs & 3 != 3 || frame.ss as u16 == arch_abi::USER_DS { return; }
        let descriptor = descriptors::read_descriptor(frame.ss as u16);
        if descriptor == 0 || descriptor & (1 << 54) != 0 { return; }
        if descriptors::read_descriptor(frame.cs as u16) & (1 << 53) != 0 { return; }
        let core = crate::current_core_id() as usize;
        let offset = (core * 24) as u32;
        // This core exclusively owns its slot.
        unsafe { ESPFIX.get().cast::<[u32; 6]>().add(core).write([
            (frame.rsp as u32 & 0xffff0000) | (offset + 4),
            frame.rip as u32, frame.cs as u32, frame.rflags as u32,
            frame.rsp as u32, frame.ss as u32,
        ]); }
        frame.rip = espfix_return as *const () as u64;
        frame.cs = u64::from(descriptors::RING1_CS);
        frame.rflags &= !u64::from(VM_FLAG | NT_FLAG | IF_FLAG | TF_FLAG);
        frame.rsp = u64::from(offset);
        frame.ss = u64::from(descriptors::ESPFIX_SS);
    } else {
        let frame = unsafe { &mut stack.raw32.raw };
        // Ring-0 entries do not save SS:ESP. VM86 restores the whole ESP.
        if frame.eflags & VM_FLAG != 0 || frame.cs & 3 == 0 { return; }
        if frame.ss as u16 == descriptors::ESPFIX_SS {
            // Resume the existing slot by repeating POP ESP.
            frame.eip = espfix_return as *const () as u32;
            frame.esp = crate::current_core_id() * 24;
            return;
        }
        if frame.cs & 3 != 3 || frame.ss as u16 == arch_abi::USER_DS { return; }
        let descriptor = descriptors::read_descriptor(frame.ss as u16);
        if descriptor == 0 || descriptor & (1 << 54) != 0 { return; }
        let core = crate::current_core_id() as usize;
        let offset = (core * 24) as u32;
        // This core exclusively owns its slot.
        unsafe { ESPFIX.get().cast::<[u32; 6]>().add(core).write([
            (frame.esp & 0xffff0000) | (offset + 4),
            frame.eip, frame.cs, frame.eflags, frame.esp, frame.ss,
        ]); }
        frame.eip = espfix_return as *const () as u32;
        frame.cs = u32::from(descriptors::RING1_CS);
        frame.eflags &= !(VM_FLAG | NT_FLAG | IF_FLAG | TF_FLAG);
        frame.esp = offset;
        frame.ss = u32::from(descriptors::ESPFIX_SS);
    }
}

struct X86Entry<'a, E: paging::Entry>(&'a mut CoreState, &'a mut [E; NUM_PAGES]);

impl<E: paging::Entry> EntryHw for X86Entry<'_, E> {
    fn vme_enabled(&self) -> bool { x86::read_cr4() & x86::cr4::VME != 0 }
    fn load_vcpu(&mut self) -> u32 {
        if let Some(va) = self.0.user_trap_config.vcpu_va {
            crate::glue::traps::load_user_vcpu_in(self.0, self.1, va)
        } else {
            crate::fixed_pages::load_vcpu()
        }
    }
    fn store_vcpu(&mut self, bits: u32) {
        if let Some(va) = self.0.user_trap_config.vcpu_va {
            crate::glue::traps::store_user_vcpu_in(self.0, self.1, va, bits);
        } else {
            crate::fixed_pages::store_vcpu(bits);
        }
    }
    fn can_fault(&self) -> bool { self.0.supply.core.can_fault() }

    fn handle_guest_trap(&mut self, regs: &mut Regs) {
        crate::exec_profile::time(arch_abi::ExecutionProfileStage::Ring0ExitFrameIn);
        match guest_trap(self.0, self.1, regs) {
            Outcome::ReturnToKernel(event, irq_vec) => return_to_kernel(self.0, regs, event, irq_vec),
            Outcome::Resume => {}
        }
        crate::exec_profile::time(arch_abi::ExecutionProfileStage::Ring0ExitDispatch);
    }

    fn handle_kernel_call(&mut self, regs: &mut Regs) -> bool {
        let is_execute = regs.rax == arch_call::EXECUTE;
        if is_execute {
            crate::exec_profile::time(arch_abi::ExecutionProfileStage::Ring0EnterFrameIn);
        }
        let executes = kernel_call(self.0, self.1, regs);
        if is_execute {
            crate::exec_profile::time(arch_abi::ExecutionProfileStage::Ring0EnterDispatch);
        }
        executes
    }

    fn handle_kernel_trap(&mut self, regs: &mut Regs) {
        isr_handler_ring1(regs);
    }

    fn bounce_to_kernel(&mut self, regs: &mut Regs) {
        return_to_kernel(self.0, regs, arch_abi::KernelEvent::Irq, 0);
    }

    fn toggle_mode_if_needed(&mut self, regs: &Regs, from_64: bool) -> bool {
        toggle_mode_if_needed(&mut self.0.paging, self.1, regs, from_64)
    }

    fn sanitize_guest_exit(&self, cs: u64, rflags: u64, hardware_vif: bool) -> Option<u64> {
        crate::descriptors::guest_exit_core(cs, rflags, hardware_vif)
    }

    fn is_espfix_resume(&self, cs: u64, ss: u64) -> bool {
        cs == u64::from(descriptors::RING1_CS) && ss == u64::from(descriptors::ESPFIX_SS)
    }
}

// Keep the full dispatch's stack frame off the direct-to-IRET path.
#[inline(never)]
fn dispatch<E: paging::Entry>(
    core: &mut CoreState,
    entries: &mut [E; NUM_PAGES],
    regs: &mut Regs,
    from: Privilege,
    int_num: u64,
    vm86: bool,
    from_64: bool,
) -> bool {
    let mut hw = X86Entry(core, entries);
    match trap::dispatch_entry(&mut hw, regs, from, int_num, vm86, from_64) {
        Some(to_64) => to_64,
        None => lib::compact_panic!(
            "EXECUTE of a non-guest frame: cs {:#x} rflags {:#x}",
            regs.frame.cs,
            regs.frame.rflags
        ),
    }
}


/// Dispatch a Ring-1 `int3` arch call directly on `frame`.
/// Returns whether the call was an `EXECUTE` that parked Ring 1 in `CoreState.ring1_regs`
/// and loaded the guest `Regs` onto `frame` for the assembly IRET epilogue.
fn kernel_call<E: paging::Entry>(core: &mut CoreState, entries: &mut [E; NUM_PAGES], frame: &mut Regs) -> bool {
    let mut call = super::KernelCall::from_regs(frame);
    match crate::traps::arch_dispatch(core, entries, &mut call) {
        CallOutcome::Complete => {
            call.write_result(frame);
            false
        }
        CallOutcome::Execute => {
            crate::traps::enter_guest(core, frame);
            true
        }
    }
}
} // mod runtime

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_call_updates_results_without_touching_the_return_frame() {
        let mut regs = Regs::empty();
        regs.frame.rip = 0x12345678;
        regs.frame.rsp = 0x87654321;
        regs.frame.cs = 0x19;
        regs.frame.ss = 0x21;
        regs.frame.rflags = 0x202;
        regs.rbp = 0xabcdef;
        regs.r8 = 0x123456789;
        regs.rax = 0x100;
        regs.rdx = 0xfeed;
        let mut call = KernelCall::from_regs(&regs);
        assert_eq!(call.rax, 0x100);
        assert_eq!(call.rdx, 0xfeed);
        call.rax = 7;
        call.rdx = 0xabcdef0123456789;
        call.write_result(&mut regs);
        assert_eq!(regs.rax, 7);
        assert_eq!(regs.rdx, 0xabcdef0123456789);
        assert_eq!(regs.frame.rip, 0x12345678);
        assert_eq!(regs.frame.rsp, 0x87654321);
        assert_eq!(regs.frame.cs, 0x19);
        assert_eq!(regs.frame.ss, 0x21);
        assert_eq!(regs.frame.rflags, 0x202);
        assert_eq!(regs.rbp, 0xabcdef);
        assert_eq!(regs.r8, 0x123456789);
    }

    #[test]
    fn compact_frame_round_trip_and_edit() {
        for vm86 in [false, true] {
            let mut expected = Regs::empty();
            expected.rax = 0x12345678;
            expected.rdi = 0xabcdef01;
            expected.ds = 0x1234;
            expected.es = 0x2345;
            expected.fs = 0x3456;
            expected.gs = 0x4567;
            expected.int_num = 0x80;
            expected.err_code = 0x42;
            expected.frame = arch_abi::Frame64 {
                rip: 0x123456, cs: 0x23, rflags: 2 | if vm86 { u64::from(eflags::VM_FLAG) } else { 0 },
                rsp: 0xabcdef, ss: 0x2b,
            };
            let mut frame: StackFrame = unsafe { core::mem::zeroed() };
            frame.regs = expected;
            unsafe {
                frame.decanonicalize(false);
                assert_eq!(frame.raw32.raw.eip, 0x123456);
                assert_eq!(frame.raw32.raw.esp, 0xabcdef);
                if vm86 {
                    assert_eq!(frame.raw32.raw.ds, 0);
                    assert_eq!(frame.raw32.vm86.ds, 0x1234);
                }
                frame.raw32.raw.int_num = 0xffffff80;
                let regs = frame.canonicalize(false);
                assert_eq!(regs.int_num, 0x80);
                assert_eq!(regs.err_code, 0x42);
                assert_eq!(regs.rax, expected.rax);
                assert_eq!(regs.rdi, expected.rdi);
                assert_eq!([regs.ds, regs.es, regs.fs, regs.gs],
                    [expected.ds, expected.es, expected.fs, expected.gs]);
                assert_eq!(regs.frame.rflags, expected.frame.rflags);
                regs.frame.rip += 2;
                regs.gs = 0x5678;
                frame.decanonicalize(false);
                assert_eq!(frame.raw32.raw.eip, 0x123458);
                let regs = frame.canonicalize(false);
                assert_eq!(regs.gs, 0x5678);
                assert_eq!(regs.frame.rsp, expected.frame.rsp);
            }
        }
    }

    #[test]
    fn narrow_entry_normalizes_unsaved_slots_only_during_canonicalization() {
        let mut frame = core::mem::MaybeUninit::<StackFrame>::uninit();
        unsafe {
            frame.as_mut_ptr().cast::<u8>().write_bytes(0xa5, core::mem::size_of::<StackFrame>());
            let stack = frame.as_mut_ptr();
            let raw = &raw mut (*stack).raw32.raw;
            macro_rules! low { ($field:ident, $value:expr) => {
                (&raw mut (*raw).$field).cast::<u32>().write($value);
            }; }
            low!(gs, 0xa5a50033); low!(fs, 0xa5a50043);
            low!(es, 0xa5a5002b); low!(ds, 0xa5a5002b);
            low!(edi, 1); low!(esi, 2); low!(ebp, 3); low!(ebx, 4);
            low!(edx, 5); low!(ecx, 6); low!(eax, 0x87654321);
            (*raw).int_num = 0xffffff80; (*raw).err_code = 0;
            (*raw).eip = 0x1234; (*raw).cs = 0x23; (*raw).eflags = 0x202;
            (*raw).esp = 0x12345678; (*raw).ss = 0x2b;
            let regs = (*stack).canonicalize(false);
            assert_eq!(regs.rax, 0x87654321);
            assert_eq!([regs.rdi, regs.rsi, regs.rbp, regs.rbx, regs.rdx, regs.rcx], [1, 2, 3, 4, 5, 6]);
            assert_eq!([regs.gs, regs.fs, regs.es, regs.ds], [0x33, 0x43, 0x2b, 0x2b]);
            assert_eq!([regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15], [0; 8]);
            assert_eq!(regs.cr2, 0);
            assert_eq!(regs.int_num, 0x80);
            assert_eq!(regs.frame.rsp, 0x12345678);
            assert_eq!(regs.frame.rip, 0x1234);
            (*stack).decanonicalize(false);
            assert_eq!((*raw).eip, 0x1234);
            assert_eq!((*raw).eax, 0x87654321);
        }
    }

    #[test]
    fn wide_frame_preserves_full_addresses_and_syscall_sentinel() {
        let mut frame: StackFrame = unsafe { core::mem::zeroed() };
        let mut regs = Regs::empty();
        regs.frame.rip = 0x7fff12345678;
        regs.frame.rsp = 0x7fff87654321;
        regs.fs = 0x7fffabcd0000;
        regs.int_num = 256;
        frame.regs = regs;
        unsafe {
            assert_eq!(frame.canonicalize(true).int_num, 256);
            frame.decanonicalize(true);
            assert_eq!(frame.regs.frame.rip, regs.frame.rip);
            assert_eq!(frame.regs.frame.rsp, regs.frame.rsp);
            assert_eq!(frame.regs.fs, regs.fs);
            frame.regs.int_num = 0xfffffffffffffffe;
            assert_eq!(frame.canonicalize(true).int_num, 254);
        }
    }
}
