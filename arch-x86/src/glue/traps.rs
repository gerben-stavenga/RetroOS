//! Ring-1 buffers, user memory and CPU access.
use crate::call::KernelCall;
use crate::glue::{X86, paging};
use crate::hardware::Hardware;
pub use crate::trap::IrqController;
use crate::x86;
use crate::{mapping, trap};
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

/// The caller owns these buffers for the duration of the synchronous INT3.
/// No reference may survive the return to Ring 1.
pub(crate) enum Request<'a> {
    Rearrange(&'a mut mapping::Rearrange),
    Edit(&'a mut mapping::Edit),
    Read(&'a mut mapping::Read<'a>),
    Replace(&'a mut mapping::Replace<'a>),
    Fill(&'a mut mapping::Fill),
    ReadRun(&'a mut mapping::ReadRun),
    Resolve(&'a mut mapping::ResolveUserPage),
    Supply(&'a mut (arch_abi::page_supply::PageInput, usize)),
    Transfer(&'a mut crate::high_paging::Request),
    Activate(&'a mut paging::AddressSpace),
    SwitchFx(&'a mut x86::FxState),
    Fork(&'a mut paging::AddressSpace),
    Frame(&'a mut crate::frames::Request),
    PfHandler(Option<crate::core_state::PfHandler>),
    TrapConfig(arch_abi::UserTrapConfig),
    Registers(&'a mut KernelCall),
}

pub(crate) fn decode(call: &mut KernelCall) -> Request<'_> {
    use arch_call::*;
    let ptr = call.rdx as u32 as *mut u8;
    // The trusted Ring-1 stubs supply aligned, resident storage of the
    // indicated type. Only the selected arm creates a reference.
    unsafe {
        match call.rax {
            REARRANGE_MAPPINGS => Request::Rearrange(&mut *ptr.cast()),
            EDIT_MAPPINGS => Request::Edit(&mut *ptr.cast()),
            READ_MAPPINGS => Request::Read(&mut *ptr.cast()),
            REPLACE_MAPPINGS => Request::Replace(&mut *ptr.cast()),
            FILL_MAPPINGS => Request::Fill(&mut *ptr.cast()),
            READ_MAPPING_RUN => Request::ReadRun(&mut *ptr.cast()),
            RESOLVE_USER_PAGE => Request::Resolve(&mut *ptr.cast()),
            SUPPLY_PAGES => Request::Supply(&mut *ptr.cast()),
            TRANSFER_MEM => Request::Transfer(&mut *ptr.cast()),
            ACTIVATE => Request::Activate(&mut *ptr.cast()),
            SWITCH_FX => Request::SwitchFx(&mut *ptr.cast()),
            FRAME_OPERATION => Request::Frame(&mut *ptr.cast()),
            FORK => {
                // Output can be uninitialized. Zero in place to avoid a 3 KiB ISR temporary.
                let root = ptr.cast::<paging::AddressSpace>();
                root.write_bytes(0, 1);
                Request::Fork(&mut *root)
            }
            SET_USER_PF_HANDLER => Request::PfHandler(ptr.cast::<Option<crate::core_state::PfHandler>>().read()),
            SET_USER_TRAP_CONFIG => Request::TrapConfig(ptr.cast::<arch_abi::UserTrapConfig>().read()),
            _ => Request::Registers(call),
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

pub(crate) fn load_guest(address: u64, regs: &mut Regs) { unsafe { *regs = *guest_ptr(address); } }
pub(crate) fn save_guest(address: u64, regs: &Regs) { unsafe { *guest_ptr(address) = *regs; } }

impl mapping::UserAccess {
    pub(crate) fn copy_from(self, bytes: &[u8]) {
        let addr = self.address();
        assert!(bytes.len() <= paging::PAGE_SIZE - (addr & (paging::PAGE_SIZE - 1)));
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len()); }
    }

    pub(crate) fn load(self) -> u32 {
        assert!(self.address() & 3 == 0);
        unsafe { core::ptr::read_volatile(self.address() as *const u32) }
    }

    pub(crate) fn store(self, value: u32) {
        assert!(self.address() & 3 == 0);
        unsafe { core::ptr::write_volatile(self.address() as *mut u32, value); }
    }
}

pub(crate) fn regs_bytes(regs: &Regs) -> &[u8] {
    // The ABI frame contains only contiguous 64-bit words.
    unsafe { core::slice::from_raw_parts(core::ptr::from_ref(regs).cast(), core::mem::size_of::<Regs>()) }
}

const IOREGSEL: *mut u32 = 0xFFF0_2000 as *mut u32;
const IOWIN: *mut u32 = 0xFFF0_2010 as *mut u32;

impl Hardware for X86<'_> {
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
    fn vme_enabled(&self) -> bool {
        x86::read_cr4() & x86::cr4::VME != 0
    }
    fn read_cr2(&self, wide: bool) -> u64 {
        x86::fault_address(wide)
    }
    fn read_dr6(&self) -> u32 { unsafe { x86::read_dr6() } }
    fn write_dr6(&mut self, value: u32) { unsafe { x86::write_dr6(value); } }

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
        unsafe { core::ptr::write_volatile(LAPIC_MMIO_EOI as *mut u32, 0); }
    }
}
