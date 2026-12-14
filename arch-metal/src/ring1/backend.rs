//! `Metal` — the bare-metal `arch_abi::Core` implementor.
//!
//! Mirror of `arch-interp`'s `Interp`: every method delegates to the existing
//! ring-0 surface (the `int 0x80` call wrappers in `calls.rs`, the `x86`
//! primitives, the timer/IRQ controllers in `irq.rs`, the descriptor/monitor helpers).
//! CPU execution state lives in arch-owned Rust TLS. The handle addresses the
//! current CPU; it does not own or synchronize the remaining shared devices.

use crate::calls::{self, invoke};
use crate::mapping::{Edit, Replace, Fill};
use arch_abi::{MappingFailure, UserPage};
use crate::paging::AddressSpace;
use crate::x86::FxState;
use arch_abi::{Core, Diagnostics, ExecutionProfile, ExecutionProfileStage, KernelEvent, Memory, Regs, X86};

/// Zero-sized handle to the current CPU. Trap state lives in CPU-local TLS;
/// machine-wide resources remain shared.
pub struct Metal {
    _local: core::marker::PhantomData<*mut ()>,
}

impl Metal {
    /// Bind the handle to the current processor.
    ///
    /// # Safety
    /// The caller must have exclusive access to this core for the entire
    /// lifetime of the handle. A trap may borrow access while execution is
    /// suspended and must return it before resuming.
    pub const unsafe fn bind_current() -> Self {
        Self { _local: core::marker::PhantomData }
    }
}

impl X86 for Metal {
    fn set_user_pf_handler(&mut self, mut cfg: Option<(u32, u32, u32, u32, u32, u32)>) {
        unsafe { invoke(crate::arch_call::SET_USER_PF_HANDLER, &mut cfg); }
    }

    fn set_user_trap_config(&mut self, mut cfg: arch_abi::UserTrapConfig) {
        unsafe { invoke(crate::arch_call::SET_USER_TRAP_CONFIG, &mut cfg); }
    }
    fn isa_unmask_irq(&mut self, line: u8) {
        crate::irq::isa_unmask_irq(line);
    }

    fn isa_enable_irq(&mut self, line: u8) {
        crate::irq::isa_enable_irq(line);
    }

    type Fx = FxState;

    fn fx_state_bytes(fx: &Self::Fx) -> Option<&[u8; 512]> { Some(&fx.0) }

    fn fx_state_bytes_mut(fx: &mut Self::Fx) -> Option<&mut [u8; 512]> { Some(&mut fx.0) }

    fn inb(&mut self, port: u16) -> u8 { crate::x86::inb(port) }

    fn inw(&mut self, port: u16) -> u16 { crate::x86::inw(port) }

    fn inl(&mut self, port: u16) -> u32 { crate::x86::inl(port) }

    fn outb(&mut self, port: u16, val: u8) { crate::x86::outb(port, val) }

    fn outw(&mut self, port: u16, val: u16) { crate::x86::outw(port, val) }

    fn outl(&mut self, port: u16, val: u32) { crate::x86::outl(port, val) }

    fn user_64_supported(&self) -> bool {
        // Long mode is toggled per-thread on demand (traps::toggle_mode_if_needed),
        // so CPU support is the whole capability.
        arch_x86::x86::cpu_capabilities().long_mode()
    }

    fn switch_fx(&mut self, fx: &mut Self::Fx) {
        calls::arch_switch_fx(fx);
    }

    fn load_ldt(&mut self, ldt: &[u64]) { calls::arch_load_ldt(ldt) }

    fn set_tls_entry(&mut self, index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
        calls::arch_set_tls_entry(index, base, limit, limit_in_pages)
    }

    fn clean_fx_template(&self) -> FxState { crate::x86::clean_fx_template() }

    fn fpu_st0(&self) -> [u8; 10] { crate::x86::fpu_st0() }

    fn fpu_pop(&mut self) { crate::x86::fpu_pop() }

    fn seg_base(sel: u16) -> u32 { crate::descriptors::seg_base(sel) }

    fn seg_is_32(sel: u16) -> bool { crate::descriptors::seg_is_32(sel) }

}

impl Memory for Metal {
    fn alias_mappings(&mut self, a: arch_abi::UserPage, b: arch_abi::UserPage, count: usize,
        pages: arch_abi::page_supply::PageInput) -> (Result<(), arch_abi::MappingError>, arch_abi::page_supply::PageInput) {
        crate::memory::with_input(pages, || {
            let mut args = crate::mapping::Rearrange { a, b, count, swap: false, result: Ok(()) };
            unsafe { invoke(crate::arch_call::REARRANGE_MAPPINGS, &mut args); }
            args.result
        })
    }

    fn swap_mappings(&mut self, a: arch_abi::UserPage, b: arch_abi::UserPage, count: usize,
        pages: arch_abi::page_supply::PageInput) -> (Result<(), arch_abi::MappingError>, arch_abi::page_supply::PageInput) {
        crate::memory::with_input(pages, || {
            let mut args = crate::mapping::Rearrange { a, b, count, swap: true, result: Ok(()) };
            unsafe { invoke(crate::arch_call::REARRANGE_MAPPINGS, &mut args); }
            args.result
        })
    }

    fn edit_mappings(&mut self, page: UserPage, count: usize, operation: arch_abi::mapping::Edit,
        pages: arch_abi::page_supply::PageInput) -> (Result<(), MappingFailure>, arch_abi::page_supply::PageInput) {
        crate::memory::with_input(pages, || {
            let mut arguments = Edit { page, count, operation, result: Ok(()) };
            unsafe { invoke(crate::arch_call::EDIT_MAPPINGS, &mut arguments); }
            arguments.result
        })
    }

    fn replace_mappings(&mut self, page: UserPage, entries: &[arch_abi::mapping::Install<'_>], pages: arch_abi::page_supply::PageInput) -> (Result<(), MappingFailure>, arch_abi::page_supply::PageInput) {
        crate::memory::with_input(pages, || {
            let mut arguments = Replace { page, entries: arch_abi::mapping::Install::entries(entries), result: Ok(()) };
            unsafe { invoke(crate::arch_call::REPLACE_MAPPINGS, &mut arguments); }
            arguments.result
        })
    }

    fn fill_mappings(&mut self, page: UserPage, count: usize, entry: arch_abi::mapping::Install<'_>, pages: arch_abi::page_supply::PageInput) -> (Result<(), MappingFailure>, arch_abi::page_supply::PageInput) {
        crate::memory::with_input(pages, || {
            let mut arguments = Fill { page, count, entry: entry.entry(), result: Ok(()) };
            unsafe { invoke(crate::arch_call::FILL_MAPPINGS, &mut arguments); }
            arguments.result
        })
    }

    type AddressSpace = AddressSpace;

    fn activate(&mut self, mut incoming: AddressSpace) -> AddressSpace {
        calls::arch_activate(&mut incoming);
        incoming
    }

    fn user_fork(&mut self, child: &mut AddressSpace, pages: arch_abi::page_supply::PageInput) -> ((), arch_abi::page_supply::PageInput) {
        crate::memory::with_input(pages, || {
            calls::arch_user_fork(child)
        })
    }

    fn free_user_pages(&mut self) { calls::arch_free_user_pages() }

    fn destroy_space(&mut self, _root: &mut AddressSpace) {}


    fn supply_pages(&mut self, pages: arch_abi::page_supply::PageInput) -> (usize, arch_abi::page_supply::PageInput) {
        crate::memory::supply_pages(pages)
    }

    fn user_page(&mut self, page: arch_abi::UserPage) -> Result<&[u8; arch_abi::PAGE_SIZE], arch_abi::MappingError> {
        let ptr = calls::arch_resolve_user_page(page, false)?;
        Ok(unsafe { &*(ptr as *const [u8; arch_abi::PAGE_SIZE]) })
    }

    fn user_page_mut(
        &mut self,
        page: arch_abi::UserPage,
        pages: arch_abi::page_supply::PageInput,
    ) -> (Result<&mut [u8; arch_abi::PAGE_SIZE], arch_abi::MappingError>, arch_abi::page_supply::PageInput) {
        let (res, unused) = crate::memory::with_input(pages, || calls::arch_resolve_user_page(page, true));
        (res.map(|ptr| unsafe { &mut *(ptr as *mut [u8; arch_abi::PAGE_SIZE]) }), unused)
    }
}

impl Core for Metal {
    fn interrupt_processor(&mut self, processor: u32) {
        crate::irq::interrupt_processor(processor);
    }

    #[allow(clippy::deref_addrof)]
    fn execute(&mut self, regs: &mut Regs, io: &arch_abi::IoPolicy, max_time: core::time::Duration) -> (KernelEvent, arch_abi::page_supply::SupplyStatus) {
        let max_ns = max_time.as_nanos().min(u64::MAX as u128) as u64;
        if arch_x86::traps::has_pending_irqs() || !crate::irq::prepare_execute(max_ns) {
            return (KernelEvent::Irq, crate::memory::supply_status());
        }
        crate::descriptors::install_io_policy(io);
        crate::exec_profile::time(ExecutionProfileStage::PolicyInstall);
        crate::exec_profile::time(ExecutionProfileStage::BridgeIn);
        let (event, irq_vec) = calls::do_arch_execute_raw(regs);
        crate::exec_profile::time(ExecutionProfileStage::BridgeOut);
        let ev = KernelEvent::decode(event, irq_vec);
        crate::exec_profile::time(ExecutionProfileStage::Decode);
        (ev, crate::memory::supply_status())
    }

    fn now(&self) -> u64 { crate::irq::now(false) }

    fn tsc_clock(&self) -> Option<(u64, u64)> { crate::irq::user_tsc_clock() }

    fn idle(&mut self, max_time: core::time::Duration) -> KernelEvent {
        crate::irq::idle(max_time.as_nanos().min(u64::MAX as u128) as u64);
        KernelEvent::Irq
    }

    fn shutdown(&mut self) -> ! { crate::x86::shutdown() }

    fn halt_forever(&mut self) -> ! { crate::halt_forever() }
}

impl Diagnostics for Metal {
    fn execution_profile_set(&mut self, enabled: bool) { crate::exec_profile::set(enabled) }

    fn execution_profile_reset(&mut self) { crate::exec_profile::reset() }

    fn execution_profile_begin(&mut self) { crate::exec_profile::begin() }

    fn execution_profile_time(&mut self, stage: ExecutionProfileStage) { crate::exec_profile::time(stage) }

    fn execution_profile(&self) -> ExecutionProfile { crate::exec_profile::snapshot() }
}
