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
    fn isa_unmask_irq(&mut self, line: u8) { crate::calls::arch_isa_unmask_irq(line) }

    type Fx = crate::machine::FxState;

    fn fx_state_bytes(fx: &Self::Fx) -> Option<&[u8; 512]> { Some(&fx.0) }

    fn fx_state_bytes_mut(fx: &mut Self::Fx) -> Option<&mut [u8; 512]> { Some(&mut fx.0) }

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

    fn switch_fx(&mut self, fx: &mut Self::Fx) {
        crate::engine::fx_switch(fx);
    }

    fn on_ldt_changed(&mut self) {
        crate::desc::mark_ldt_dirty();
    }

    fn set_user_pf_handler(&mut self, cfg: Option<(u32, u32, u32, u32, u32, u32)>) {
        crate::cpu::set_user_pf_handler(cfg);
    }
    fn set_user_trap_config(&mut self, cfg: arch_abi::UserTrapConfig) {
        crate::cpu::set_user_trap_config(cfg);
    }

    fn load_ldt(&mut self, ldt: &[u64]) { crate::calls::arch_load_ldt(ldt) }

    fn set_tls_entry(&mut self, index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
        crate::calls::arch_set_tls_entry(index, base, limit, limit_in_pages)
    }

    fn clean_fx_template(&self) -> Self::Fx { crate::machine::clean_fx_template() }

    fn fpu_st0(&self) -> [u8; 10] { crate::engine::fpu_st0() }

    fn fpu_pop(&mut self) { crate::engine::fpu_pop() }

    fn seg_base(sel: u16) -> u32 { crate::desc::seg_base(sel) }

    fn seg_is_32(sel: u16) -> bool { crate::desc::seg_is_32(sel) }

}

#[cfg(feature = "tcg")]
impl Memory for Interp {
    fn alias_mappings(&mut self, a: arch_abi::UserPage, b: arch_abi::UserPage, count: usize,
        pages: arch_abi::page_supply::PageInput) -> (Result<(), arch_abi::MappingError>, arch_abi::page_supply::PageInput) {
        arch_abi::landing::assert_not_fixed(a, count);
        arch_abi::landing::assert_not_fixed(b, count);
        crate::phys::with_input(pages, || crate::paging::rearrange_mappings(a, b, count, false))
    }

    fn swap_mappings(&mut self, a: arch_abi::UserPage, b: arch_abi::UserPage, count: usize,
        pages: arch_abi::page_supply::PageInput) -> (Result<(), arch_abi::MappingError>, arch_abi::page_supply::PageInput) {
        arch_abi::landing::assert_not_fixed(a, count);
        arch_abi::landing::assert_not_fixed(b, count);
        crate::phys::with_input(pages, || crate::paging::rearrange_mappings(a, b, count, true))
    }

    fn edit_mappings(&mut self, start: arch_abi::UserPage, count: usize, operation: arch_abi::mapping::Edit,
        pages: arch_abi::page_supply::PageInput) -> (Result<(), arch_abi::MappingFailure>, arch_abi::page_supply::PageInput) {
        arch_abi::landing::assert_not_fixed(start, count);
        crate::phys::with_input(pages, || crate::paging::edit_mappings(start, count, operation))
    }

    fn replace_mappings(&mut self, start: arch_abi::UserPage, entries: &[arch_abi::mapping::Install<'_>], pages: arch_abi::page_supply::PageInput) -> (Result<(), arch_abi::MappingFailure>, arch_abi::page_supply::PageInput) {
        arch_abi::landing::assert_not_fixed(start, entries.len());
        crate::phys::with_input(pages, || {
            crate::paging::mapping_batch(start, entries.len(), |page, index| crate::paging::replace_user_mapping(page, entries[index].entry()))
        })
    }

    fn fill_mappings(&mut self, start: arch_abi::UserPage, count: usize, entry: arch_abi::mapping::Install<'_>, pages: arch_abi::page_supply::PageInput) -> (Result<(), arch_abi::MappingFailure>, arch_abi::page_supply::PageInput) {
        arch_abi::landing::assert_not_fixed(start, count);
        crate::phys::with_input(pages, || {
            crate::paging::mapping_batch(start, count, |page, _| crate::paging::replace_user_mapping(page, entry.entry()))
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
    fn user_fork(&mut self, child: &mut AddressSpace, pages: arch_abi::page_supply::PageInput) -> ((), arch_abi::page_supply::PageInput) {
        crate::phys::with_input(pages, || {
            crate::calls::arch_user_fork(child)
        })
    }

    fn free_user_pages(&mut self) { crate::calls::arch_free_user_pages() }

    fn destroy_space(&mut self, root: &mut Self::AddressSpace) {
        crate::paging::destroy(root);
        crate::engine::flush();
    }

    fn user_page(&mut self, page: arch_abi::UserPage) -> Result<&[u8; arch_abi::PAGE_SIZE], arch_abi::MappingError> {
        use arch_abi::page_entry::PageEntry;
        if page.address() == arch_abi::landing::SCRATCH_VA {
            return Ok(unsafe { &*crate::fixed_pages::scratch_ptr() });
        }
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
        pages: arch_abi::page_supply::PageInput,
    ) -> (Result<&mut [u8; arch_abi::PAGE_SIZE], arch_abi::MappingError>, arch_abi::page_supply::PageInput) {
        use arch_abi::page_entry::{Backing, Mapping, PageEntry, PhysicalFrame};
        let (res, unused) = crate::phys::with_input(pages, || {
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
        });
        (res.map(|ptr| unsafe { &mut *ptr }), unused)
    }
}

#[cfg(all(feature = "tcg", test))]
impl arch_abi::mapping::InspectMappings for Interp {
    fn read_mappings(&mut self, start: arch_abi::UserPage, entries: &mut [arch_abi::page_entry::PageEntry]) -> Result<(), arch_abi::MappingFailure> {
        crate::paging::mapping_batch(start, entries.len(), |page, index| {
            entries[index] = crate::paging::read_mapping(page)?;
            Ok(())
        })
    }

    fn read_mapping_run(&mut self, start: arch_abi::UserPage, maximum: usize) -> Result<(arch_abi::page_entry::PageEntry, usize), arch_abi::MappingError> {
        crate::paging::read_mapping_run(start, maximum)
    }
}

impl Core for Interp {
    #[allow(clippy::deref_addrof)]
    fn execute(&mut self, regs: &mut Regs, _io: &arch_abi::IoPolicy, max_time: core::time::Duration) -> (KernelEvent, arch_abi::page_supply::SupplyStatus) {
        crate::suite_control::gate();
        // Bridge the loop-owned registers to the backend's live frame for the
        // run, then read them
        // back. Swap, not copy — `Regs` is Copy but swap keeps a single source.
        let live = unsafe { &mut *(&raw mut vcpu::REGS) };
        core::mem::swap(&mut live.regs, regs);
        let ev = crate::engine::execute(max_time);
        core::mem::swap(&mut live.regs, regs);
        (ev, crate::phys::supply_status())
    }

    fn now(&self) -> u64 { crate::machine::now() }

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
    use arch_abi::{eflags, landing};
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
    let read_gp_record = |m: &Interp| {
        let mut raw = [0u8; core::mem::size_of::<landing::GpRecord>()];
        assert!(m.copy_from(u64::from(landing::GP_RECORD_VA), &mut raw, arch_abi::page_supply::PageInput::new()).0.is_some());
        landing::GpRecord::from_bytes(&raw)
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
        let (event, _) = machine.execute(&mut pending, &io, limit);
        assert!(matches!(event, KernelEvent::Syscall), "opcode {opcode:x}: {event:?}");
        assert_eq!(u64::from(pending.ip32()), landing::UNHANDLED_VA + 1, "opcode {opcode:x}: lands at UNHANDLED_VA");
        assert_eq!(read_gp_record(machine).eip, CODE as u32, "opcode {opcode:x}: ring 0 never decodes the instruction");
    }
    // `INT 31h` traps (redirection bitmap): a delivery request when the
    // virtual IF and VIP are both set, else reflected to the unhandled trap.
    machine.copy_to(CODE as u64, &[0xcd, 0x31], crate::test_memory::input(5));
    let mut deliverable = vm86(eflags::VIF_FLAG | eflags::VIP_FLAG);
    assert!(matches!(machine.execute(&mut deliverable, &io, limit).0, KernelEvent::Irq));
    assert_eq!(deliverable.ip32(), CODE as u32);
    let mut quiet = vm86(eflags::VIF_FLAG);
    assert!(matches!(machine.execute(&mut quiet, &io, limit).0, KernelEvent::Syscall));
    assert_eq!(u64::from(quiet.ip32()), landing::UNHANDLED_VA + 1);
    assert_eq!(read_gp_record(machine).eip, CODE as u32);
}
