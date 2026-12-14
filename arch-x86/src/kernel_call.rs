//! Ring-1 operations over typed, borrowed requests.
#![forbid(unsafe_code)]

use crate::core_state::CoreState;
use crate::call::{CallOutcome, KernelCall};
use crate::live_paging as paging;
use crate::hardware::Hardware;
use crate::trap::is_allowed_ring1_msr;
use crate::traps::{Request, arch_call, decode};
use crate::x86;
use arch_abi::KernelEvent as KE;

// Architecture calls include operations with page-sized scratch storage.
// They are a distinct phase of trap handling: do not let fat LTO reserve that
// scratch in the common ISR frame used by every hardware interrupt.
#[inline(never)]
pub(crate) fn arch_dispatch<E: paging::Entry>(
    hw: &mut impl Hardware,
    core: &mut CoreState,
    entries: &mut [E; paging::NUM_PAGES],
    regs: &mut KernelCall,
) -> CallOutcome {
    match decode(regs) {
        Request::Rearrange(req) => crate::mapping::rearrange_mappings(core, entries, req),
        Request::Edit(req) => crate::mapping::edit_mappings(core, entries, req),
        Request::Read(req) => crate::mapping::read_mappings(core, entries, req),
        Request::Replace(req) => crate::mapping::replace_mappings(core, entries, req),
        Request::Fill(req) => crate::mapping::fill_mappings(core, entries, req),
        Request::ReadRun(req) => crate::mapping::read_mapping_run(core, entries, req),
        Request::Resolve(req) => crate::mapping::resolve_user_page(core, entries, req),
        Request::Frame(req) => crate::frames::handle(core, entries, req),
        Request::Supply(req) => {
            let (needed, unused) =
                crate::memory::supply_pages_in(&mut core.supply, entries, core::mem::take(&mut req.0));
            req.0 = unused;
            req.1 = needed;
        }
        Request::Transfer(request) => {
            request.result = crate::high_paging::request(core, entries, request);
        }
        Request::Activate(root) => root.swap_and_activate(core, entries),
        Request::Fork(root) => paging::fork_current(core, entries, root),
        Request::SwitchFx(fx) => {
            let mut tmp = x86::FxState::zeroed();
            tmp.save_for(&core.paging);
            fx.restore_for(&core.paging);
            *fx = tmp;
        }
        Request::PfHandler(handler) => core.user_pf_handler = handler,
        Request::TrapConfig(cfg) => {
            core.user_trap_config = cfg;
            crate::segments::set_landing_cs(cfg.softint_base);
        }
        Request::Registers(regs) => match regs.rax {
            arch_call::REFRESH_KERNEL => {
                paging::refresh_kernel_mappings_for(&mut core.paging, entries);
                x86::flush_tlb();
            }
            arch_call::EXECUTE => {
                if hw.has_pending_irqs() {
                    let (tag, extra) = KE::Irq.encode();
                    regs.rax = tag as u64;
                    regs.rdx = extra as u32 as u64;
                    regs.rcx = (extra >> 32) as u32 as u64;
                    return CallOutcome::Complete;
                }
                return CallOutcome::Execute;
            }
            arch_call::CLEAN => paging::free_user_pages(core, entries),
            arch_call::RELEASE_HEAP => {
                paging::release_heap_pages(core, entries, regs.rdx as usize, regs.rcx as usize)
            }
            arch_call::UNMAP_KERNEL_IMAGE => {
                paging::unmap_kernel_image_pages_for(core, entries, regs.rdx as usize, regs.rcx as usize);
            }
            arch_call::LOAD_LDT => {
                crate::segments::load_ldt(regs.rdx as u32, regs.rcx as u32);
            }
            arch_call::MAP_KERNEL_PHYSICAL => {
                let vpage_start = regs.rdx as usize;
                let num_pages = regs.rcx as usize;
                // 64-bit physical page: low 32 in EBX, high 32 in ESI (firmware can
                // place an NVMe BAR above 4 GB on a wide-MAXPHYADDR CPU).
                let ppage_start = (regs.rbx as u32 as u64) | ((regs.rsi as u32 as u64) << 32);
                let mode = arch_abi::KernelMapMode::from_u32(regs.rdi as u32)
                    .expect("MAP_KERNEL_PHYSICAL invalid KernelMapMode");
                // Ring 1 may only remap its physical windows, never the image,
                // heap, APIC pages or page tables (proved disjoint in
                // RetroosPaging/KernelHalf.lean).
                assert!(
                    crate::paging::ring1_window(vpage_start, num_pages),
                    "MAP_KERNEL_PHYSICAL outside the ring-1 physical windows"
                );
                paging::map_kernel_physical(core, entries, vpage_start, num_pages, ppage_start, mode);
            }
            // HALT: the ring-1 kernel cannot `hlt` (CPL-0-only, #GPs); panic and
            // shutdown funnel here to die quietly at ring 0.
            arch_call::HALT_UNTIL_IRQ => {
                if !hw.has_pending_irqs() {
                    hw.wait_for_irq();
                }
                regs.rax = 0;
            }
            arch_call::HALT => x86::halt_forever(),
            arch_call::RDMSR => {
                let msr = regs.rdx as u32;
                assert!(is_allowed_ring1_msr(msr), "RDMSR outside x2APIC/TSC-deadline: {msr:#x}");
                let val = hw.read_msr(msr);
                regs.rax = val as u32 as u64;
                regs.rdx = val >> 32;
            }
            arch_call::WRMSR => {
                let msr = regs.rdx as u32;
                assert!(is_allowed_ring1_msr(msr), "WRMSR outside x2APIC/TSC-deadline: {msr:#x}");
                let val = (regs.rcx as u32 as u64) | ((regs.rbx as u32 as u64) << 32);
                hw.write_msr(msr, val);
            }
            arch_call::SET_TLS_ENTRY => {
                let index = regs.rdx as i32;
                let base = regs.rcx as u32;
                let limit = regs.rbx as u32;
                let limit_in_pages = regs.rdi != 0;
                regs.rax = crate::segments::set_tls_entry(index, base, limit, limit_in_pages) as u64;
                // Also write FS_BASE MSR so 32-bit compat mode picks up the
                // correct hidden base (the 32-bit iret path doesn't touch the MSR).
                // CPUs without long mode have no FS_BASE MSR; the GDT suffices.
                if crate::x86::cpu_capabilities().long_mode() {
                    hw.write_msr(0xC000_0100, base as u64);
                }
            }
            _ => lib::compact_panic!("Unknown arch call: {:#x}", regs.rax),
        },
    }
    CallOutcome::Complete
}
