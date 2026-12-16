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
        // PUSH imm8 sign-extends vectors 128..255. SYSCALL uses sentinel 256.
        regs.int_num = crate::trap::normalize_vector_core(regs.int_num);
        regs
    }

    /// Convert canonical registers to the layout consumed by the IRET path.
    ///
    /// # Safety
    /// The frame must contain canonical register values in the `regs` arm.
    pub unsafe fn decanonicalize(&mut self, wide: bool) {
        if wide {
            return;
        }
        let regs = unsafe { self.regs };
        unsafe {
            self.raw32.pack(&regs);
        }
    }
}

#[cfg(test)]
use arch_x86_core::{call, native_frame, trap};

#[cfg(not(test))]
pub(crate) use runtime::{ESPFIX, ESPFIX_BYTES, espfix_return, espfix_slot, write_espfix};

#[cfg(not(test))]
mod runtime {
    use super::StackFrame;
    use crate::dispatch::{dispatch, handle_ring0};
    use crate::glue::paging;
    use crate::trap::{self, EntryPath};
    use arch_abi::eflags::VM_FLAG;

    fn transition<E: paging::NativeEntry>(
        hw: &mut crate::glue::X86<'_, E>,
        core: &mut crate::core_state::CoreState,
        regs: &mut arch_abi::Regs,
        from: trap::Privilege,
        vm86: bool,
        wide: bool,
    ) -> bool {
        let request = if from == trap::Privilege::Kernel && regs.int_num == trap::VEC_BREAKPOINT {
            // Only the trusted Ring-1 stubs issue kernel INT3 calls.
            unsafe { crate::traps::decode(crate::call::KernelCall::from_regs(regs)) }
        } else {
            crate::call::Request::Registers
        };
        dispatch(hw, core, regs, from, vm86, wide, request)
    }

    pub(crate) fn espfix_slot() -> [u32; 6] {
        // This CPU exclusively owns its ESPFIX slot.
        let id = crate::current_core_id() as usize;
        unsafe { ESPFIX.get().cast::<[u32; 6]>().add(id).read() }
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
        // HALT_UNTIL_IRQ can nest an IRQ in a live dispatch. Only the
        // atomic pending bitmap is shared with the interrupted handler.
        let mut hw: crate::glue::X86<'_> =
            crate::glue::X86 { slot: core::marker::PhantomData, pending: &crate::traps::PENDING_IRQS, controller: crate::traps::irq_controller() };
        let from = match trap::entry_path(raw_int_num, raw_cs, vm86, from_64) {
            EntryPath::Resume => return from_64,
            EntryPath::Fixup => {
                let regs = unsafe { stack.canonicalize(from_64) };
                crate::segments::prepare_return(&mut hw, &mut regs.frame, from_64);
                unsafe {
                    stack.decanonicalize(from_64);
                }
                return from_64;
            }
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
                handle_ring0(&mut hw, vector, raw_err_code, raw_cs, raw_eip, from_64);
                return from_64;
            }
            EntryPath::Dispatch(from) => from,
        };

        // Only the outer transition borrows CoreState. Live slots are accessed individually.
        let core = unsafe { &mut *crate::glue::core_ptr() };
        let regs = unsafe { stack.canonicalize(from_64) };
        let to_64 = if core.paging.is_pae() {
            let mut wide_hw = crate::glue::X86::<crate::paging::Entry64> {
                slot: core::marker::PhantomData, pending: hw.pending, controller: hw.controller,
            };
            transition(&mut wide_hw, core, regs, from, vm86, from_64)
        } else {
            transition(&mut hw, core, regs, from, vm86, from_64)
        };
        crate::segments::prepare_return(&mut hw, &mut regs.frame, to_64);
        unsafe {
            stack.decanonicalize(to_64);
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
        pub(crate) fn espfix_return();
    }

    pub(crate) fn write_espfix(id: usize, slot: [u32; 6]) {
        // Only this CPU writes its own slot.
        assert!(id < crate::MAX_CORES);
        unsafe {
            ESPFIX.get().cast::<[u32; 6]>().add(id).write(slot);
        }
    }
} // mod runtime

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call::KernelCall;
    use arch_abi::eflags;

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
                rip: 0x123456,
                cs: 0x23,
                rflags: 2 | if vm86 { u64::from(eflags::VM_FLAG) } else { 0 },
                rsp: 0xabcdef,
                ss: 0x2b,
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
                assert_eq!(
                    [regs.ds, regs.es, regs.fs, regs.gs],
                    [expected.ds, expected.es, expected.fs, expected.gs]
                );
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
            macro_rules! low {
                ($field:ident, $value:expr) => {
                    (&raw mut (*raw).$field).cast::<u32>().write($value);
                };
            }
            low!(gs, 0xa5a50033);
            low!(fs, 0xa5a50043);
            low!(es, 0xa5a5002b);
            low!(ds, 0xa5a5002b);
            low!(edi, 1);
            low!(esi, 2);
            low!(ebp, 3);
            low!(ebx, 4);
            low!(edx, 5);
            low!(ecx, 6);
            low!(eax, 0x87654321);
            (*raw).int_num = 0xffffff80;
            (*raw).err_code = 0;
            (*raw).eip = 0x1234;
            (*raw).cs = 0x23;
            (*raw).eflags = 0x202;
            (*raw).esp = 0x12345678;
            (*raw).ss = 0x2b;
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
