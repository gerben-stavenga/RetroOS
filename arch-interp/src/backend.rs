//! Hosted implementation of the shared arch-abi traits.

#[cfg(feature = "tcg")]
use crate::space::AddressSpace;
use crate::vcpu::{self};
#[cfg(feature = "tcg")]
use arch_abi::{X86, Memory};
use arch_abi::{Core, Diagnostics, KernelEvent, Regs};

/// Handle to the hosted CPU state on the current host thread.
pub struct Interp {
    _local: core::marker::PhantomData<*mut ()>,
}

impl Interp {
    pub(crate) const fn local() -> Self {
        Self { _local: core::marker::PhantomData }
    }
}

#[cfg(feature = "tcg")]
impl X86 for Interp {
    fn inb(&mut self, port: u16) -> u8 { crate::machine::inb(port) }

    fn inw(&mut self, port: u16) -> u16 { crate::machine::inw(port) }

    fn inl(&mut self, port: u16) -> u32 { crate::machine::inl(port) }

    fn outb(&mut self, port: u16, val: u8) { crate::machine::outb(port, val) }

    fn outw(&mut self, port: u16, val: u16) { crate::machine::outw(port, val) }

    fn outl(&mut self, port: u16, val: u32) { crate::machine::outl(port, val) }

    fn user_64_supported(&self) -> bool {
        // The KVM engine runs Mode64 slices in real long mode (4-level twin
        // CR3 + 64-bit shim). The TCG engine still executes Mode64 flat-32
        // ("smoke paths only") — it flips when the Unicorn core goes MODE_64.
        cfg!(feature = "kvm")
    }

    fn swap_user_trap_config(&mut self, cfg: arch_abi::UserTrapConfig) -> arch_abi::UserTrapConfig {
        crate::cpu::swap_user_trap_config(cfg)
    }

    fn load_ldt(&mut self, ldt: &[u64]) { crate::calls::arch_load_ldt(ldt) }

    fn set_tls_entry(&mut self, index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
        crate::calls::arch_set_tls_entry(index, base, limit, limit_in_pages)
    }
}

#[cfg(feature = "tcg")]
impl Memory for Interp {
    fn edit_mappings(
        &mut self,
        start: arch_abi::UserPage,
        count: usize,
        operation: arch_abi::mapping::Edit,
        tables: &mut [Option<arch_abi::page_supply::OwnedPage>; 3],
    ) -> Result<(), arch_abi::MappingError> {
        if !start.within_pt_window(count) {
            return Err(arch_abi::MappingError::InvalidAddress);
        }
        arch_ring0::with_budget(tables, |pages| {
            crate::phys::with_input(pages, || crate::paging::edit_mappings(start, count, operation).map_err(|f| f.error))
        })
    }

    fn map_pages(
        &mut self,
        start: arch_abi::UserPage,
        mappings: &[arch_abi::mapping::PageMapping<'_>],
        tables: &mut [Option<arch_abi::page_supply::OwnedPage>; 3],
    ) -> Result<(), arch_abi::MappingError> {
        if !start.within_pt_window(mappings.len()) {
            return Err(arch_abi::MappingError::InvalidAddress);
        }
        arch_ring0::with_budget(tables, |pages| {
            crate::phys::with_input(pages, || {
                crate::paging::mapping_batch(start, mappings.len(), |page, index| {
                    crate::paging::replace_user_mapping(page, arch_ring0::to_page_entry(mappings[index]))
                }).map_err(|f| f.error)
            })
        })
    }

    type AddressSpace = AddressSpace;

    fn activate(&mut self, incoming: AddressSpace) -> AddressSpace {
        let old = crate::paging::activate(incoming);
        crate::engine::flush();
        crate::desc::mark_ldt_dirty();
        old
    }

    fn supply_pages(&mut self, pages: arch_abi::page_supply::PageInput) -> (usize, arch_abi::page_supply::PageInput) {
        crate::phys::supply_pages(pages)
    }
    fn user_fork(&mut self, child: &mut AddressSpace, tables: &mut [Option<arch_abi::page_supply::OwnedPage>; 3]) {
        arch_ring0::with_budget(tables, |pages| {
            crate::phys::with_input(pages, || crate::calls::arch_user_fork(child))
        });
    }

    fn free_user_pages(&mut self) { crate::calls::arch_free_user_pages() }

    fn destroy_space(&mut self, root: &mut Self::AddressSpace) {
        crate::paging::destroy(root);
        crate::engine::flush();
    }

    fn user_page(&mut self, page: arch_abi::UserPage) -> Result<&[u8; arch_abi::PAGE_SIZE], arch_abi::MappingError> {
        use arch_ring0::page_entry::PageEntry;
        match crate::paging::read_mapping(page)? {
            PageEntry::ReadOnly(m) | PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => {
                Ok(unsafe { &*(crate::phys::frame_ptr(m.backing.frame().number()) as *const [u8; arch_abi::PAGE_SIZE]) })
            }
            _ => Err(arch_abi::MappingError::InvalidAddress),
        }
    }

    fn user_page_mut(
        &mut self,
        page: arch_abi::UserPage,
        pages: &mut [Option<arch_abi::page_supply::OwnedPage>; 4],
    ) -> Result<&mut [u8; arch_abi::PAGE_SIZE], arch_abi::MappingError> {
        use arch_ring0::page_entry::{Backing, Mapping, PageEntry, PhysicalFrame};
        let res = arch_ring0::with_budget(pages, |input| {
            crate::phys::with_input(input, || {
                let existing = crate::paging::read_mapping(page)?;
                let mapping = match existing {
                    PageEntry::Writable(m) => {
                        if let Backing::Owned(f) = m.backing {
                            if !crate::phys::shared(f.number()) {
                                return Ok(crate::phys::frame_ptr(f.number()) as *mut [u8; arch_abi::PAGE_SIZE]);
                            }
                        }
                        m
                    }
                    PageEntry::CopyOnWrite(m) => m,
                    _ => return Err(arch_abi::MappingError::InvalidAddress),
                };
                let frame = crate::phys::take_input().ok_or(arch_abi::MappingError::NeedPages)?;
                let dst = crate::phys::frame_ptr(frame);
                unsafe {
                    core::ptr::copy_nonoverlapping(crate::phys::frame_ptr(mapping.backing.frame().number()), dst, arch_abi::PAGE_SIZE);
                }
                let updated = Mapping {
                    backing: Backing::Owned(PhysicalFrame::new(frame).expect("user_page_mut frame")),
                    attributes: mapping.attributes,
                };
                let install = crate::paging::replace_mapping_from(page, PageEntry::Writable(updated), false);
                crate::phys::release(frame);
                install?;
                Ok(dst as *mut [u8; arch_abi::PAGE_SIZE])
            })
        });
        res.map(|ptr| unsafe { &mut *ptr })
    }
}

impl Core for Interp {
    #[allow(clippy::deref_addrof)]
    fn execute(&mut self, regs: &mut Regs, fx: &mut arch_abi::FxState, _io: &arch_abi::IoPolicy, max_time: core::time::Duration) -> (KernelEvent, arch_abi::page_supply::SupplyStatus) {
        crate::suite_control::gate();
        let mut guest_fx = if arch_ring0::fx_is_initialized(fx) {
            crate::machine::FxState(*arch_ring0::fx_bytes(fx))
        } else {
            crate::machine::clean_fx_template()
        };
        let live = unsafe { &mut *(&raw mut vcpu::REGS) };
        core::mem::swap(&mut live.regs, regs);
        crate::engine::fx_switch(&mut guest_fx);
        let ev = crate::engine::execute(max_time);
        crate::engine::fx_switch(&mut guest_fx);
        *arch_ring0::fx_bytes_mut(fx) = guest_fx.0;
        arch_ring0::fx_set_initialized(fx);
        core::mem::swap(&mut live.regs, regs);
        (ev, crate::phys::supply_status())
    }

    fn now(&self) -> u64 { crate::machine::now() }

    fn tsc_clock(&self) -> Option<(u64, u64)> {
        #[cfg(feature = "kvm")]
        { crate::kvm::setup::user_tsc_clock() }
        #[cfg(not(feature = "kvm"))]
        { None }
    }

    fn idle(&mut self, max_time: core::time::Duration) -> KernelEvent { crate::machine::idle(max_time); KernelEvent::Irq }

    fn shutdown(&mut self) -> ! { crate::machine::shutdown() }

    fn halt_forever(&mut self) -> ! { crate::machine::halt_forever() }
}

impl Diagnostics for Interp {}

/// Run inside each engine's existing single-CPU proof, not a parallel test.
/// Ring 0 routes a VM86 `#GP` from registers only: with no personality
/// handler installed in `TABLE_VA`, a sensitive instruction reflects to
/// `GP_HANDLER_VA` → `UNHANDLED_VA` (`SoftInt(3)`) with the unadvanced client
/// `eip` in `GpRecord`; a `#GP` with the virtual IF and VIP both set asks for
/// the pending interrupt.
#[cfg(test)]
pub(crate) fn check_virtual_irq_frame(machine: &mut Interp) {
    use arch_abi::eflags;
    const CODE: usize = 0x7f00;
    let io = arch_abi::IoPolicy::deny_all();
    let limit = core::time::Duration::from_millis(100);
    let vm86 = |flags: u32| {
        let mut regs = Regs::empty();
        regs.set_cs32(0);
        regs.set_ss32(0);
        regs.set_sp32(0x7000);
        regs.set_ip32(CODE as u32);
        regs.set_flags32(eflags::VM_FLAG | (1 << eflags::IOPL_SHIFT) | 2 | flags);
        regs
    };
    // STI, POPF, IRET with an interrupt pending and the virtual IF off: VME
    // (and plain IOPL 1) raise #GP before they change anything.
    for opcode in [0xfb, 0x9d, 0xcf] {
        machine.copy_to(CODE as u64, &[opcode, 0xcd, 0x31], crate::test_memory::input(5));
        #[cfg(feature = "kvm")]
        crate::mmu_tests::executable(CODE as u64);
        // POPF/IRET images with IF = 1: under VME only setting IF #GPs.
        if opcode == 0xcf {
            machine.write::<u16>(0x7000, (CODE + 1) as u16);
            machine.write::<u16>(0x7002, 0);
            machine.write::<u16>(0x7004, 0x202);
        } else {
            machine.write::<u16>(0x7000, 0x202);
        }
        let mut pending = vm86(eflags::VIP_FLAG);
        let mut fx = arch_abi::FxState::default();
        let (event, _) = machine.execute(&mut pending, &mut fx, &io, limit);
        assert!(matches!(event, KernelEvent::Exception(13)), "opcode {opcode:x}: {event:?}");
        assert_eq!(pending.ip32(), CODE as u32, "opcode {opcode:x}: ring 0 never decodes the instruction");
    }
}
