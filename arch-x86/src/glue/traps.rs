//! Ring-1 buffers, user memory and CPU access.

use crate::glue::{X86, paging};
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
            READ_MAPPINGS => {
                let req: &mut mapping::Read<'_> = &mut *ptr.cast();
                Request::Read { page: req.page, entries: req.entries, result: &mut req.result }
            }
            REPLACE_MAPPINGS => {
                let req: &mut mapping::Replace<'_> = &mut *ptr.cast();
                Request::Replace { page: req.page, entries: req.entries, result: &mut req.result }
            }
            FILL_MAPPINGS => Request::Fill(&mut *ptr.cast()),
            READ_MAPPING_RUN => Request::ReadRun(&mut *ptr.cast()),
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

// The EXECUTE stub keeps its exclusive guest frame resident until Ring 1
// resumes. Never retain a Rust reference across the guest interval.
fn guest_ptr(address: u64) -> *mut Regs {
    let ptr = address as u32 as *mut Regs;
    assert!((ptr as usize) >= paging::KERNEL_BASE, "EXECUTE regs outside kernel half");
    ptr
}

const IOREGSEL: *mut u32 = 0xFFF0_2000 as *mut u32;
const IOWIN: *mut u32 = 0xFFF0_2010 as *mut u32;

impl<T: crate::paging::Entry> Hardware for X86<'_, T> {
    type Fx = x86::FxState;
    type FaultSample = crate::exec_profile::FaultSample;
    fn load_guest(&self, address: u64, regs: &mut Regs) {
        unsafe {
            *regs = *guest_ptr(address);
        }
    }
    fn save_guest(&mut self, address: u64, regs: &Regs) {
        unsafe {
            *guest_ptr(address) = *regs;
        }
    }
    fn regs_bytes(regs: &Regs) -> &[u8] {
        // The ABI frame contains only contiguous 64-bit words.
        unsafe { core::slice::from_raw_parts(core::ptr::from_ref(regs).cast(), core::mem::size_of::<Regs>()) }
    }
    fn espfix_slot(&self) -> [u32; 6] {
        crate::entry::espfix_slot()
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
    fn switch_fx(&mut self, fx: &mut x86::FxState, cpu: &crate::paging::CpuPaging) {
        let mut tmp = x86::FxState::zeroed();
        tmp.save_for(cpu);
        fx.restore_for(cpu);
        *fx = tmp;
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
    fn has_pending_irqs(&self) -> bool {
        self.pending.load(core::sync::atomic::Ordering::Acquire) != 0
    }
    fn wait_for_irq(&mut self) {
        unsafe {
            x86::sti_hlt_cli();
        }
    }
    fn read_msr(&self, msr: u32) -> u64 {
        x86::rdmsr(msr)
    }
    fn vme_enabled(&self) -> bool {
        x86::read_cr4() & x86::cr4::VME != 0
    }
    fn read_dr6(&self) -> u32 {
        unsafe { x86::read_dr6() }
    }
    fn write_dr6(&mut self, value: u32) {
        unsafe {
            x86::write_dr6(value);
        }
    }
}

impl<T: crate::paging::Entry> crate::hardware::InterruptHardware for X86<'_, T> {
    fn read_cr2(&self, wide: bool) -> u64 {
        x86::fault_address(wide)
    }
    fn write_msr(&mut self, msr: u32, value: u64) {
        unsafe {
            x86::wrmsr(msr, value);
        }
    }
    fn irq_controller(&self) -> IrqController {
        self.controller
    }
    fn queue_irq(&mut self, bit: u8) {
        self.pending.fetch_or(1u32 << bit, core::sync::atomic::Ordering::Release);
    }
    fn inb(&mut self, port: u16) -> u8 {
        x86::inb(port)
    }
    fn outb(&mut self, port: u16, value: u8) {
        x86::outb(port, value);
    }
    fn read_ioapic(&mut self, reg: u32) -> u32 {
        unsafe {
            IOREGSEL.write_volatile(reg);
            IOWIN.read_volatile()
        }
    }

    fn write_ioapic(&mut self, reg: u32, value: u32) {
        unsafe {
            IOREGSEL.write_volatile(reg);
            IOWIN.write_volatile(value);
        }
    }
    fn lapic_eoi(&mut self) {
        const LAPIC_MMIO_EOI: usize = 0xFFF0_00B0;
        unsafe {
            core::ptr::write_volatile(LAPIC_MMIO_EOI as *mut u32, 0);
        }
    }
}
