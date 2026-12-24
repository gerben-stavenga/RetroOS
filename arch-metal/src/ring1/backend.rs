//! `Metal` — the bare-metal `arch_abi::Core` implementor.
//!
//! Mirror of `arch-interp`'s `Interp`: every method delegates to the existing
//! ring-0 surface (the `int 0x80` call wrappers in `calls.rs`, the `x86`
//! primitives, the timer/IRQ controllers in `irq.rs`, the descriptor/monitor helpers).
//! CPU execution state lives in arch-owned Rust TLS. The handle addresses the
//! current CPU; it does not own or synchronize the remaining shared devices.

use crate::x86::X86 as _;
use crate::calls::{self, invoke};
use crate::mapping::{Edit, Replace};
use arch_abi::{MappingError, UserPage};
use crate::paging::AddressSpace;
use arch_abi::{Core, Diagnostics, ExecutionProfile, ExecutionProfileStage, FxState, KernelEvent, Memory, Regs, X86};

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
    fn swap_user_trap_config(&mut self, mut cfg: arch_abi::UserTrapConfig) -> arch_abi::UserTrapConfig {
        unsafe { invoke(crate::arch_call::SET_USER_TRAP_CONFIG, &mut cfg); }
        cfg
    }
    fn inb(&mut self, port: u16) -> u8 { crate::x86::cpu().inb(port) }

    fn inw(&mut self, port: u16) -> u16 { crate::x86::cpu().inw(port) }

    fn inl(&mut self, port: u16) -> u32 { crate::x86::cpu().inl(port) }

    fn outb(&mut self, port: u16, val: u8) { crate::x86::cpu().outb(port, val) }

    fn outw(&mut self, port: u16, val: u16) { crate::x86::cpu().outw(port, val) }

    fn outl(&mut self, port: u16, val: u32) { crate::x86::cpu().outl(port, val) }

    fn user_64_supported(&self) -> bool {
        // Long mode is toggled per-thread on demand (traps::toggle_mode_if_needed),
        // so CPU support is the whole capability.
        arch_x86::x86::cpu_capabilities().long_mode()
    }

    fn load_ldt(&mut self, ldt: &[u64]) { calls::arch_load_ldt(ldt) }

    fn set_tls_entry(&mut self, index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
        calls::arch_set_tls_entry(index, base, limit, limit_in_pages)
    }
}

impl Memory for Metal {
    fn edit_mappings(
        &mut self,
        page: UserPage,
        count: usize,
        operation: arch_abi::mapping::Edit,
        tables: &mut [Option<arch_abi::page_supply::OwnedPage>; 3],
    ) -> Result<(), MappingError> {
        if !page.within_pt_window(count) {
            return Err(MappingError::InvalidAddress);
        }
        arch_ring0::with_budget(tables, |pages| {
            crate::memory::with_input(pages, || {
                let mut arguments = Edit { page, count, operation, result: Ok(()) };
                unsafe { invoke(crate::arch_call::EDIT_MAPPINGS, &mut arguments); }
                arguments.result.map_err(|f| f.error)
            })
        })
    }

    fn map_pages(
        &mut self,
        page: UserPage,
        mappings: &[arch_abi::mapping::PageMapping<'_>],
        tables: &mut [Option<arch_abi::page_supply::OwnedPage>; 3],
    ) -> Result<(), MappingError> {
        if !page.within_pt_window(mappings.len()) {
            return Err(MappingError::InvalidAddress);
        }
        arch_ring0::with_budget(tables, |pages| {
            crate::memory::with_input(pages, || {
                let mut buf = [arch_ring0::page_entry::PageEntry::Absent; 64];
                for (base, chunk) in mappings.chunks(buf.len()).enumerate() {
                    let offset = base * buf.len();
                    let chunk_page = match page.offset(offset) {
                        Ok(p) => p,
                        Err(error) => return Err(error),
                    };
                    for (slot, &m) in buf.iter_mut().zip(chunk) {
                        *slot = arch_ring0::to_page_entry(m);
                    }
                    let mut arguments = Replace { page: chunk_page, entries: &buf[..chunk.len()], result: Ok(()) };
                    unsafe { invoke(crate::arch_call::REPLACE_MAPPINGS, &mut arguments); }
                    if let Err(failure) = arguments.result {
                        return Err(failure.error);
                    }
                }
                Ok(())
            })
        })
    }

    type AddressSpace = AddressSpace;

    fn activate(&mut self, mut incoming: AddressSpace) -> AddressSpace {
        calls::arch_activate(&mut incoming);
        incoming
    }

    fn user_fork(&mut self, child: &mut AddressSpace, tables: &mut [Option<arch_abi::page_supply::OwnedPage>; 3]) {
        arch_ring0::with_budget(tables, |pages| {
            crate::memory::with_input(pages, || {
                calls::arch_user_fork(child)
            })
        });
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
        pages: &mut [Option<arch_abi::page_supply::OwnedPage>; 4],
    ) -> Result<&mut [u8; arch_abi::PAGE_SIZE], arch_abi::MappingError> {
        let res = arch_ring0::with_budget(pages, |input| {
            crate::memory::with_input(input, || calls::arch_resolve_user_page(page, true))
        });
        res.map(|ptr| unsafe { &mut *(ptr as *mut [u8; arch_abi::PAGE_SIZE]) })
    }
}

impl Core for Metal {
    fn interrupt_processor(&mut self, processor: u32) {
        crate::irq::interrupt_processor(processor);
    }

    #[allow(clippy::deref_addrof)]
    fn execute(&mut self, regs: &mut Regs, fx: &mut FxState, io: &arch_abi::IoPolicy, max_time: core::time::Duration) -> (KernelEvent, arch_abi::page_supply::SupplyStatus) {
        let max_ns = max_time.as_nanos().min(u64::MAX as u128) as u64;
        if arch_x86::traps::has_pending_irqs() || !crate::irq::prepare_execute(max_ns) {
            return (KernelEvent::Irq, crate::memory::supply_status());
        }
        let mut guest_fx = if arch_ring0::fx_is_initialized(fx) {
            crate::x86::FxState(*arch_ring0::fx_bytes(fx))
        } else {
            crate::x86::clean_fx_template()
        };
        crate::descriptors::install_io_policy(io);
        crate::exec_profile::time(ExecutionProfileStage::PolicyInstall);
        crate::exec_profile::time(ExecutionProfileStage::BridgeIn);
        calls::arch_switch_fx(&mut guest_fx);
        let (event, irq_vec) = calls::do_arch_execute_raw(regs);
        calls::arch_switch_fx(&mut guest_fx);
        *arch_ring0::fx_bytes_mut(fx) = guest_fx.0;
        arch_ring0::fx_set_initialized(fx);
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
