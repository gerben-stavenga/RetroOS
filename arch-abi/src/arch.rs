//! The combined architecture interface and saved CPU context.
//!
//! Core owns execution and lifecycle. X86, Memory and Diagnostics
//! group its supporting capabilities.

use crate::page_supply::{PageInput, SupplyStatus};
use crate::{Regs, KernelEvent};
use crate::profile::Diagnostics;
use crate::mapping::{MappingError, MappingFailure, UserPage};

/// Execution and lifecycle of one core. A concrete core handle stays on its
/// owning CPU or host thread. Parked address spaces can move between cores.
pub trait Core: Sized + X86 + Memory + Diagnostics + 'static {
    /// Run the active space with `regs` until an interruption (IRQ, syscall,
    /// exception, or monitored instruction), and return that event with the
    /// post-run registers and page-supply status. Replenish the reserve from
    /// this status before executing again. The time limit bounds this call only; zero returns
    /// `Irq` without executing instructions. IRQ data belongs to device drivers.
    fn execute(&mut self, regs: &mut Regs, io: &crate::IoPolicy, max_time: core::time::Duration) -> (KernelEvent, SupplyStatus);

    /// Halt this core until an interruption or max_time elapses. Zero returns
    /// immediately. Device data remains with its owner; this returns `Irq`.
    fn idle(&mut self, max_time: core::time::Duration) -> KernelEvent;

    /// Interrupt one processor to end its current CPU loan.
    fn interrupt_processor(&mut self, _processor: u32) {}

    /// Monotonic time in nanoseconds.
    fn now(&self) -> u64;

    /// Power off / leave the host.
    fn shutdown(&mut self) -> !;

    /// Disable interrupts and halt forever (panic / shutdown failure).
    fn halt_forever(&mut self) -> !;
}

/// x86 registers, port I/O, descriptor tables and ISA interrupt control.
pub trait X86 {
    // Port I/O

    fn inb(&mut self, port: u16) -> u8;

    fn inw(&mut self, port: u16) -> u16;

    fn inl(&mut self, port: u16) -> u32;

    fn outb(&mut self, port: u16, val: u8);

    fn outw(&mut self, port: u16, val: u16);

    fn outl(&mut self, port: u16, val: u32);

    // Native interrupt-controller operations

    /// Unmask a physical ISA IRQ line left masked after interrupt delivery.
    /// Physical EOI has already been sent; this does not send another EOI.
    fn isa_unmask_irq(&mut self, line: u8);

    /// Configure and enable an ISA IRQ line (edge-triggered, active-high).
    fn isa_enable_irq(&mut self, line: u8) {
        let _ = line;
    }

    // Segments and descriptor tables

    /// Load the LDT (write base+limit into the GDT slot and `LLDT`).
    fn load_ldt(&mut self, ldt: &[u64]);

    /// Notify the backend that the active thread's LDT descriptors changed
    /// (a DPMI descriptor edit). Metal reads the live hardware LDT, so the
    /// default is a no-op; the interpreter uses it to re-materialize its
    /// software copy of the descriptor tables before the next guest entry.
    fn on_ldt_changed(&mut self) {}

    /// Set a per-thread TLS GDT entry. Returns the GDT index or -1 on error.
    fn set_tls_entry(&mut self, index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32;

    /// Linear base of selector `sel` from the current descriptor tables.
    fn seg_base(sel: u16) -> u32;

    /// Whether selector `sel` is a 32-bit (D=1) segment.
    fn seg_is_32(sel: u16) -> bool;

    // FPU/SSE state

    /// Backend FPU/SSE save area (FXSAVE blob on metal; host snapshot on interp).
    type Fx: Copy + Default + Send + 'static;

    /// Swap the live FPU/SSE image with `fx`, independently of the address space.
    fn switch_fx(&mut self, fx: &mut Self::Fx);

    /// Standard x86 FXSAVE image for a Linux signal frame, when supported.
    fn fx_state_bytes(_fx: &Self::Fx) -> Option<&[u8; 512]> { None }

    fn fx_state_bytes_mut(_fx: &mut Self::Fx) -> Option<&mut [u8; 512]> { None }

    /// A clean FPU/SSE save area for a fresh thread.
    fn clean_fx_template(&self) -> Self::Fx;

    /// The guest's current x87 top-of-stack register, ST(0), as the raw 80-bit
    /// extended value.
    ///
    /// The MMIO instruction decoder needs it: an x87 store (`fstp [mmio]`) to a
    /// trapped aperture faults like any other write, and the value being stored
    /// lives nowhere in the general registers. Reading it must not disturb the
    /// stack — `fpu_pop` is the separate half, for the popping forms.
    fn fpu_st0(&self) -> [u8; 10];

    /// Pop the guest's x87 stack, discarding ST(0).
    fn fpu_pop(&mut self);

    // CPU capabilities and native registers

    /// Whether this CPU/backend supports executing 64-bit user code.
    fn user_64_supported(&self) -> bool;

    /// Register a Ring-3 handler `(entry_eip, ctx_va, stack_top, range_start, range_end, io_range_packed)`
    /// for direct Ring-0 → Ring-3 `#PF` / `OUT` reflection (0 kernel/KVM exits).
    fn set_user_pf_handler(&mut self, _cfg: Option<(u32, u32, u32, u32, u32, u32)>) {}


}

/// User address spaces, their mappings and supplied backing storage.
///
/// Each address space has one active owner. Different cores may concurrently
/// operate on different spaces, including spaces sharing COW tables and frames.
/// The backend synchronizes table ownership transitions; callers need neither
/// detach tables before scheduling nor stop other spaces to change mappings.
/// Synchronizing accesses to explicitly shared writable data remains the caller's
/// responsibility.
pub trait Memory {
    /// An opaque owned address space. Backends must give it move semantics.
    /// The scheduler may transfer a parked space between cores. Guest memory
    /// is accessible through the core where the space is active.
    /// `Default` constructs an empty space.
    type AddressSpace: Default + Send;

    /// Edit a virtual range using only supplied pages. On NeedPages, resume
    /// at the returned prefix with more frames. Strict modes validate the
    /// entire range before the first mutation.
    fn edit_mappings(&mut self, start: UserPage, count: usize, edit: crate::mapping::Edit, pages: PageInput)
        -> (Result<(), MappingFailure>, PageInput);

    /// Alias a source range with memmove overlap semantics. COW sources first
    /// become private writable RAM. Uses only supplied pages. NeedPages leaves
    /// destinations unchanged (source COW preparation may have completed) and
    /// the entire operation can be retried with a fresh batch.
    fn alias_mappings(&mut self, source: UserPage, destination: UserPage, count: usize,
        pages: crate::page_supply::PageInput) -> (Result<(), MappingError>, crate::page_supply::PageInput);

    /// Swap consecutive pairs in ascending order, including overlapping ranges.
    /// NeedPages leaves mappings unchanged apart from private table preparation;
    /// retry the entire operation. Lifetime bookkeeping is internal to arch.
    fn swap_mappings(&mut self, a: UserPage, b: UserPage, count: usize,
        pages: crate::page_supply::PageInput) -> (Result<(), MappingError>, crate::page_supply::PageInput);

    /// Replace consecutive entries with authorized backing. Returns unused
    /// table storage and reports the committed prefix on a partial failure.
    fn replace_mappings(&mut self, start: UserPage, entries: &[crate::mapping::Install<'_>], pages: PageInput)
        -> (Result<(), MappingFailure>, PageInput);

    /// Repeat the authorized entry across a range, retaining a reference for
    /// each owned occurrence.
    fn fill_mappings(&mut self, start: UserPage, count: usize, entry: crate::mapping::Install<'_>, pages: PageInput)
        -> (Result<(), MappingFailure>, PageInput);

    /// Install `incoming` as the active address space and return the displaced
    /// one. Registers and FPU state are unchanged.
    fn activate(&mut self, incoming: Self::AddressSpace) -> Self::AddressSpace;

    /// COW-fork the current address space into `child` (fills the child root).
    fn user_fork(&mut self, child: &mut Self::AddressSpace, pages: PageInput) -> ((), PageInput);

    /// Tear down a dead thread's address space entirely. `free_user_pages`
    /// (called at exit, while the space is still active) returns its page
    /// FRAMES; this releases the space OBJECT itself — on the interpreter
    /// the host VA reservation + per-page bookkeeping, on metal a no-op
    /// (the saved-entries buffer lives in the Thread and drops with it).
    /// Called at reap, after execution has switched away.
    fn destroy_space(&mut self, root: &mut Self::AddressSpace);

    /// Free user pages in the current address space (the CLEAN call).
    fn free_user_pages(&mut self);

    /// Transfer owned pages into this core's private fault reserve.
    /// Returns its remaining capacity and a batch of rejected or retired pages.
    /// Call again with an empty batch to drain further retired pages.
    fn supply_pages(&mut self, pages: PageInput) -> (usize, PageInput);

    /// Direct read-only slice into a readable user page of the active address
    /// space (`ReadOnly`, `Writable`, or `CopyOnWrite`).
    fn user_page(&mut self, page: UserPage) -> Result<&[u8; crate::PAGE_SIZE], MappingError>;

    /// Direct writable slice into a writable user page of the active address
    /// space (`Writable` or `CopyOnWrite`), privatizing COW tables/frames using
    /// only `pages`.
    fn user_page_mut(
        &mut self,
        page: UserPage,
        pages: PageInput,
    ) -> (Result<&mut [u8; crate::PAGE_SIZE], MappingError>, PageInput);

    /// Direct kernel-memory access to the active address space's 4 KiB IPC page
    /// (`landing::IPC_VA`), which must already be privatized and writable.
    fn ipc(&mut self) -> &mut [u8; crate::PAGE_SIZE] {
        let page = UserPage::new(crate::landing::IPC_VA).expect("IPC_VA is a user page");
        let (res, _) = self.user_page_mut(page, PageInput::new());
        res.expect("Memory::ipc called before IPC page was privatized")
    }

    /// Direct read-only kernel-memory access to the active address space's
    /// arch-owned landing scratch page (`landing::SCRATCH_VA`), which holds
    /// `GP_RECORD_VA` and `FAULT64_RECORD_VA`.
    fn landing_scratch(&mut self) -> &[u8; crate::PAGE_SIZE] {
        let page = UserPage::new(crate::landing::SCRATCH_VA).expect("SCRATCH_VA is a user page");
        self.user_page(page).expect("Memory::landing_scratch called before landing page install")
    }

}

// =============================================================================
// Vcpu — a thread's PARKED context (registers + its owned, inactive space)
// =============================================================================

/// A thread's saved execution context: its registers plus the OWNED address
/// space they run in. This is the *parked* form — what a non-running thread
/// stores. It is deliberately NOT the live/active context: the running thread's
/// registers live in the event loop (a plain `&mut Regs`) and its address space
/// is moved *into* the backend as the single active space ([`crate::Memory::activate`]).
///
/// `space` is `A::AddressSpace` — an OWNED, move-only address-space handle.
pub struct Vcpu<A: Core> {
    /// Architectural register state (program counter, mode, GPRs).
    pub regs: Regs,
    /// The thread's OWNED address space, dormant while parked. Activated by
    /// moving it into the backend ([`crate::Memory::activate`]); the displaced space
    /// comes back and is re-parked here.
    pub space: A::AddressSpace,
}

// `Vcpu` is NOT `Copy`/`Clone`: `space` is an owned, move-only resource, so a
// `Vcpu` names exactly one address space and aliasing is a type error. `Regs`
// is plain data and is snapshotted on its own; the space moves.

impl<A: Core> core::ops::Deref for Vcpu<A> {
    type Target = Regs;
    fn deref(&self) -> &Regs { &self.regs }
}
impl<A: Core> core::ops::DerefMut for Vcpu<A> {
    fn deref_mut(&mut self) -> &mut Regs { &mut self.regs }
}

impl<A: Core> Vcpu<A> {
    /// Bundle registers with an owned address space (re-park after a switch).
    pub const fn new(regs: Regs, space: A::AddressSpace) -> Self {
        Vcpu { regs, space }
    }
    /// A cleared context with a default (empty) address space.
    pub fn empty() -> Self {
        Vcpu { regs: Regs::empty(), space: A::AddressSpace::default() }
    }
}
