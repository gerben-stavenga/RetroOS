//! Register ABI shared by Ring 1 and the supervisor.
#![forbid(unsafe_code)]
use arch_abi::Regs;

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
        Self { rax: regs.rax, rbx: regs.rbx, rcx: regs.rcx, rdx: regs.rdx, rsi: regs.rsi, rdi: regs.rdi }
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
    pub const EXECUTE: u64 = 0x100; // Swap kernel↔user regs
    pub const ACTIVATE: u64 = 0x101; // EDX=in/out page-table root
    pub const SWITCH_FX: u64 = 0x102; // Swap live FPU/SSE with EDX save area
    pub const FORK: u64 = 0x105; // COW fork. EDX=out AddressSpace. Returns new root phys in EAX.
    pub const CLEAN: u64 = 0x106; // Free all user pages + flush TLB
    pub const LOAD_LDT: u64 = 0x115; // EDX=base, ECX=limit → load LDT
    pub const MAP_KERNEL_PHYSICAL: u64 = 0x116; // EDX=vpage_start ECX=num_pages EBX=ppage_lo ESI=ppage_hi EDI=flags
    pub const SET_TLS_ENTRY: u64 = 0x117; // EDX=index(-1=auto), ECX=base, EBX=limit, ESI=flags. Returns index in EAX.
    pub const HALT: u64 = 0x11F; // cli + hlt forever at ring 0 (never returns)
    pub const RELEASE_HEAP: u64 = 0x122; // EDX=heap address, ECX=byte length
    pub const HALT_UNTIL_IRQ: u64 = 0x126; // sti; hlt; cli → returns wake IRQ vector in EAX
    pub const RDMSR: u64 = 0x139; // EDX=msr → returns low in EAX, high in EDX (x2APIC / TSC-deadline only)
    pub const WRMSR: u64 = 0x13A; // EDX=msr, ECX=lo, EBX=hi (x2APIC / TSC-deadline only)
    pub const RESOLVE_USER_PAGE: u64 = 0x13B; // EDX=&mut ResolveUserPage → check perms, privatize if write, return ptr
}

use crate::mapping;
/// The active paging format selects the union arm before entering core.
pub struct SavedRoot<'a, E> {
    pub low: &'a mut [E],
    pub pml4: Option<&'a mut u64>,
    pub high: &'a mut [crate::paging::Entry64],
}

/// The caller owns these buffers for the duration of the synchronous INT3.
/// No reference may survive the return to Ring 1.
pub enum Request<'a, E, Fx> {
    Rearrange(&'a mut mapping::Rearrange),
    Edit(&'a mut mapping::Edit),
    Read {
        page: arch_abi::UserPage,
        entries: &'a mut [arch_abi::page_entry::PageEntry],
        result: &'a mut Result<(), arch_abi::MappingFailure>,
    },
    Replace {
        page: arch_abi::UserPage,
        entries: &'a [arch_abi::page_entry::PageEntry],
        result: &'a mut Result<(), arch_abi::MappingFailure>,
    },
    Fill(&'a mut mapping::Fill),
    ReadRun(&'a mut mapping::ReadRun),
    Resolve(&'a mut mapping::ResolveUserPage),
    Supply(&'a mut (arch_abi::page_supply::PageInput, usize)),
    Transfer(&'a mut crate::high_paging::Request),
    Activate(SavedRoot<'a, E>),
    SwitchFx(&'a mut Fx),
    Fork(SavedRoot<'a, E>),
    Frame(&'a mut crate::frames::Request),
    PfHandler(Option<crate::core_state::PfHandler>),
    TrapConfig(arch_abi::UserTrapConfig),
    Registers,
}
