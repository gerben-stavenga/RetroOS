//! `Metal` — the bare-metal `arch_abi::Core` implementor.
//!
//! Mirror of `arch-interp`'s `Interp`: every method delegates to the existing
//! ring-0 surface (the `int 0x80` call wrappers in `calls.rs`, the `x86`
//! primitives, the timer/IRQ controllers in `irq.rs`, the descriptor/monitor helpers).
//! CPU execution state lives in arch-owned Rust TLS. The handle addresses the
//! current CPU; it does not own or synchronize the remaining shared devices.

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
    fn inb(&mut self, port: u16) -> u8 { super::platform::inb(port) }

    fn inw(&mut self, port: u16) -> u16 { super::platform::inw(port) }

    fn inl(&mut self, port: u16) -> u32 { super::platform::inl(port) }

    fn outb(&mut self, port: u16, val: u8) { super::platform::outb(port, val) }

    fn outw(&mut self, port: u16, val: u16) { super::platform::outw(port, val) }

    fn outl(&mut self, port: u16, val: u32) { super::platform::outl(port, val) }

    fn isa_dma_program(&mut self, chan: u8, phys: u32, len: u32, mode: u8, is16: bool) {
        super::platform::isa_dma_program(chan, phys, len, mode, is16)
    }

    fn isa_dma_mask(&mut self, chan: u8) {
        super::platform::isa_dma_mask(chan)
    }

    fn isa_dma_count(&mut self, chan: u8) -> u16 {
        super::platform::isa_dma_count(chan)
    }

    fn pci_read32(&mut self, bus: u8, dev: u8, func: u8, off: u8) -> u32 {
        super::platform::pci_read32(bus, dev, func, off)
    }

    fn pci_update_command(&mut self, bus: u8, dev: u8, func: u8, set: u16, clear: u16) {
        super::platform::pci_update_command(bus, dev, func, set, clear)
    }

    fn pci_enable_bus_master(&mut self, bus: u8, dev: u8, func: u8) {
        super::platform::pci_enable_bus_master(bus, dev, func)
    }

    fn pci_write_ext32(&mut self, bus: u8, dev: u8, func: u8, off: u8, val: u32) {
        super::platform::pci_write_ext32(bus, dev, func, off, val)
    }

    fn pci_power_cycle_d3(&mut self, bus: u8, dev: u8, func: u8) -> bool {
        super::platform::pci_power_cycle_d3(bus, dev, func)
    }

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
}

impl Core for Metal {
    fn interrupt_processor(&mut self, processor: u32) {
        crate::irq::interrupt_processor(processor);
    }

    #[allow(clippy::deref_addrof)]
    fn execute(&mut self, regs: &mut Regs, fx: &mut FxState, trap: Option<arch_abi::UserTrap<'_>>, io: &arch_abi::IoPolicy, max_time: core::time::Duration) -> (KernelEvent, arch_abi::page_supply::SupplyStatus) {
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
        let (event, irq_vec) = calls::do_arch_execute_raw(regs, &mut guest_fx, trap);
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
