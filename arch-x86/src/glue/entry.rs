//! Native entry/return adaptation and stack-frame layout for `entry.asm`.

use crate::native_frame::Frame32;
use arch_abi::Regs;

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

impl StackFrame {
    /// Canonicalize a cross-privilege frame without moving its register prefix.
    ///
    /// # Safety
    /// `wide` must select the saved assembly layout. A 32-bit frame must be a
    /// cross-privilege entry, with saved SS:ESP and VM86 segments if VM is set.
    pub unsafe fn canonicalize(&mut self, wide: bool) -> &mut Regs {
        if !wide {
            let tail = unsafe { self.raw32.expand() };
            tail.apply(unsafe { &mut self.regs });
        }
        let regs = unsafe { &mut self.regs };
        // PUSH imm8 of the vector 0..=63; SYSCALL uses sentinel 256.
        regs.int_num = crate::trap::normalize_vector_core(regs.int_num);
        regs
    }

    /// Convert canonical registers to the layout consumed by the IRET path.
    ///
    /// # Safety
    /// The frame must contain canonical register values in the `regs` arm.
    unsafe fn decanonicalize(&mut self, wide: bool) {
        if wide {
            return;
        }
        let regs = unsafe { self.regs };
        unsafe {
            self.raw32.pack(&regs);
        }
    }
}

use crate::dispatch::{dispatch, handle_ring0};
use crate::glue::paging;
use crate::trap::{self, EntryPath};
use arch_abi::eflags::VM_FLAG;

fn transition<E: paging::NativeEntry>(
    ctx: &mut crate::core_state::Core<crate::glue::Cpu<E>>,
    regs: &mut arch_abi::Regs,
    from: trap::Privilege,
    wide: bool,
) -> bool {
    let request = if from == trap::Privilege::Kernel && regs.int_num == trap::VEC_BREAKPOINT {
        // Only the trusted Ring-1 stubs issue kernel INT3 calls.
        unsafe { crate::traps::decode(crate::call::KernelCall::from_regs(regs)) }
    } else if from == trap::Privilege::Guest
        || (from == trap::Privilege::Kernel && regs.frame.ss as u16 == crate::x86_defs::ESPFIX_SS)
    {
        let raw = ctx.state.ring1_regs.rbx as u32 as usize;
        if raw != 0 {
            assert!(raw >= crate::x86_defs::KERNEL_BASE, "EXECUTE trap outside kernel half");
            let trap = unsafe { &mut *(raw as *mut arch_abi::UserTrap<'_>) };
            assert!(
                core::ptr::from_mut(trap.regs) as usize >= crate::x86_defs::KERNEL_BASE,
                "EXECUTE trap.regs outside kernel half"
            );
            crate::call::Request::Trap(arch_abi::UserTrap {
                entry: trap.entry,
                stack_page: trap.stack_page,
                regs: &mut *trap.regs,
            })
        } else {
            crate::call::Request::Registers
        }
    } else {
        crate::call::Request::Registers
    };
    dispatch(ctx, regs, from, wide, request)
}

/// Main interrupt service routine.
///
/// Ring 1 (kernel): IRQ → ACK+queue+return. INT3 → arch call. Trap → panic.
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
    let from = match trap::entry_path(raw_int_num, raw_cs, vm86, from_64) {
        EntryPath::Resume => return from_64,
        EntryPath::Nested { vector, dump_stack } => {
            if dump_stack {
                let p = unsafe { core::ptr::addr_of!(stack.raw32.raw.esp) };
                lib::compact_println!("ring0 fault: words above the trap frame (iret-target frame):");
                for i in 0..10 {
                    lib::compact_println!("  [esp+{:2}] = {:#010x}", i * 4, unsafe {
                        p.add(i).read_volatile()
                    });
                }
            }
            // HALT_UNTIL_IRQ can nest an IRQ in a live dispatch: never touch Core here.
            handle_ring0(&mut crate::glue::Cpu::<crate::paging::Entry32>::native(), vector, raw_err_code, raw_cs, raw_eip, from_64);
            return from_64;
        }
        EntryPath::Fixup => None,
        EntryPath::Dispatch(from) => Some(from),
    };

    // Only the outer transition borrows the core state.
    let regs = unsafe { stack.canonicalize(from_64) };
    let to_64 = match from {
        None => from_64,
        Some(from) if unsafe { (*crate::glue::core_ptr()).paging.is_pae() } => {
            transition(unsafe { crate::glue::core::<crate::paging::Entry64>() }, regs, from, from_64)
        }
        Some(from) => transition(unsafe { crate::glue::core::<crate::paging::Entry32>() }, regs, from, from_64),
    };
    let ctx = unsafe { crate::glue::core::<crate::paging::Entry32>() };
    crate::segments::prepare_return(ctx, &mut regs.frame, to_64);
    unsafe {
        stack.decanonicalize(to_64);
    }
    to_64
}
