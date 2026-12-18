//! Ring-1 buffers, user memory and CPU access.

use crate::hardware::X86 as _;
use crate::glue::{Cpu, paging};
use crate::hardware::Hardware;
use crate::mapping;
use crate::trap;
pub use crate::trap::IrqController;
use crate::x86;
use arch_abi::Regs;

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

pub use crate::call::arch_call;

use crate::call::Request;
/// # Safety
/// Only a Ring-1 INT3 with the resident, exclusive buffers of the matching
/// call stub may reach this decoder.
pub(crate) unsafe fn decode<'a, E: paging::NativeEntry>(
    call: crate::call::KernelCall,
) -> Request<'a, E, x86::FxState> {
    use arch_call::*;
    let ptr = call.rdx as u32 as *mut u8;
    // The trusted Ring-1 stubs supply aligned, resident storage of the
    // indicated type. Only the selected arm creates a reference.
    unsafe {
        match call.rax {
            REARRANGE_MAPPINGS => Request::Rearrange(&mut *ptr.cast()),
            EDIT_MAPPINGS => Request::Edit(&mut *ptr.cast()),
            REPLACE_MAPPINGS => {
                let req: &mut mapping::Replace<'_> = &mut *ptr.cast();
                Request::Replace { page: req.page, entries: req.entries, result: &mut req.result }
            }
            FILL_MAPPINGS => Request::Fill(&mut *ptr.cast()),
            RESOLVE_USER_PAGE => Request::Resolve(&mut *ptr.cast()),
            SUPPLY_PAGES => Request::Supply(&mut *ptr.cast()),
            TRANSFER_MEM => Request::Transfer(&mut *ptr.cast()),
            ACTIVATE => Request::Activate(E::saved(&mut *ptr.cast())),
            SWITCH_FX => Request::SwitchFx(&mut *ptr.cast()),
            FRAME_OPERATION => Request::Frame(&mut *ptr.cast()),
            FORK => {
                // Output can be uninitialized. Zero in place to avoid a 3 KiB ISR temporary.
                let root = ptr.cast::<paging::AddressSpace>();
                root.write_bytes(0, 1);
                Request::Fork(E::saved(&mut *root))
            }
            SET_USER_PF_HANDLER => Request::PfHandler(ptr.cast::<Option<crate::core_state::PfHandler>>().read()),
            SET_USER_TRAP_CONFIG => Request::TrapConfig(ptr.cast::<arch_abi::UserTrapConfig>().read()),
            _ => Request::Registers,
        }
    }
}

// entry.asm and linker-script symbols; only their addresses are used.
mod symbols {
    unsafe extern "C" {
        pub static syscall_entry_64: u8;
        pub static espfix_return: u8;
        pub static _etext: u8;
        pub static _erodata: u8;
        pub static _end: u8;
    }
}

impl<T: crate::paging::Entry> Hardware for Cpu<T> {
    type Slot = T;
    type Guard = paging::PagingGuard;
    fn lock(&self) -> Self::Guard {
        paging::PagingGuard::lock()
    }
    fn generation(&self) -> u32 {
        paging::KERNEL_GENERATION.load(core::sync::atomic::Ordering::Acquire)
    }
    fn publish_generation(&mut self) {
        paging::KERNEL_GENERATION.fetch_add(1, core::sync::atomic::Ordering::Release);
    }
    fn irq_controller(&self) -> IrqController {
        irq_controller()
    }
    fn queue_irq(&mut self, bit: u8) {
        PENDING_IRQS.fetch_or(1u32 << bit, core::sync::atomic::Ordering::Release);
    }
    fn machine(&self) -> &'static crate::core_state::Machine {
        crate::glue::machine()
    }
    fn zero_page() -> usize {
        &raw const crate::ZERO_PAGE as usize
    }
    fn heap_base() -> usize {
        &raw const symbols::_end as usize
    }
    fn rodata() -> (usize, usize) {
        (&raw const symbols::_etext as usize, &raw const symbols::_erodata as usize)
    }
    fn syscall_entry() -> u64 {
        &raw const symbols::syscall_entry_64 as u64
    }
    fn espfix_return() -> u64 {
        &raw const symbols::espfix_return as u64
    }
    fn root_window() -> usize {
        paging::root_address()
    }
    fn pml4_window() -> usize {
        paging::pml4_address()
    }
    fn temp_window() -> usize {
        paging::temp_address()
    }
    fn ipc_alias() -> usize {
        crate::ring1::ipc_alias_va()
    }
    type FaultSample = crate::exec_profile::FaultSample;
    fn regs_bytes(regs: &Regs) -> &[u8] {
        // The ABI frame contains only contiguous 64-bit words.
        unsafe { core::slice::from_raw_parts(core::ptr::from_ref(regs).cast(), core::mem::size_of::<Regs>()) }
    }
    fn time(&mut self, stage: arch_abi::ExecutionProfileStage) {
        crate::exec_profile::time(stage)
    }
    fn sample_fault(&self) -> Self::FaultSample {
        crate::exec_profile::FaultSample::start(true)
    }
    fn halt_forever(&mut self) {
        x86::halt_forever()
    }
    fn espfix_fault(&mut self, v: u8, regs: &Regs, slot: [u32; 6]) {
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
    }
    fn panic_with_regs(&self, cpu: &paging::CpuPaging, msg: &str, regs: &Regs) {
        x86::cpu().cli();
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
    fn has_pending_irqs(&self) -> bool {
        PENDING_IRQS.load(core::sync::atomic::Ordering::Acquire) != 0
    }
    fn wait_for_irq(&mut self) {
        self.sti_hlt_cli();
    }
}

