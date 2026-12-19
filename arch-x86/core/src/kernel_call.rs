//! Ring-1 operations over typed, borrowed requests.
#![forbid(unsafe_code)]

use crate::call::{CallOutcome, KernelCall};
use crate::call::{Request, arch_call};
use crate::core_state::Core;
use crate::hardware::Hardware;
use crate::live_paging as paging;
use crate::trap::is_allowed_ring1_msr;
use arch_abi::KernelEvent as KE;

// Architecture calls include operations with page-sized scratch storage.
// They are a distinct phase of trap handling: do not let fat LTO reserve that
// scratch in the common ISR frame used by every hardware interrupt.
#[inline(never)]
pub(crate) fn arch_dispatch<H: Hardware<Slot = E>, E: paging::Entry>(
    ctx: &mut Core<H>,
    regs: &mut KernelCall,
    request: Request<'_, E, crate::x86_defs::FxState>,
) -> CallOutcome {
    match request {
        Request::Rearrange(req) => crate::mapping::rearrange_mappings(ctx, req),
        Request::Edit(req) => crate::mapping::edit_mappings(ctx, req),
        Request::Replace { page, entries: incoming, result } => {
            *result = crate::mapping::replace_mappings(ctx, page, incoming);
        }
        Request::Fill(req) => crate::mapping::fill_mappings(ctx, req),
        Request::Resolve(req) => crate::mapping::resolve_user_page(ctx, req),
        Request::Frame(req) => crate::frames::handle(ctx, req),
        Request::Supply(req) => {
            let (needed, unused) =
                crate::memory::supply_pages_in(ctx, core::mem::take(&mut req.0));
            req.0 = unused;
            req.1 = needed;
        }
        Request::Transfer(request) => {
            request.result = crate::high_paging::request(ctx, request);
        }
        Request::Activate(root) => paging::swap_and_activate(ctx, root),
        Request::Fork(root) => paging::fork_current(ctx, root),
        Request::SwitchFx(fx) => {
            crate::cpu::switch_fx(ctx, fx);
        }
        Request::PfHandler(handler) => ctx.state.user_pf_handler = handler,
        Request::TrapConfig(cfg) => {
            core::mem::swap(&mut ctx.state.user_trap_config, cfg);
            let base = ctx.state.user_trap_config.softint_base;
            crate::segments::set_landing_cs(ctx, base);
        }
        Request::Registers => match regs.rax {
            arch_call::REFRESH_KERNEL => {
                paging::refresh_kernel_mappings_for(ctx);
                crate::live_paging::reload_cr3(&mut ctx.hw);
            }
            arch_call::EXECUTE => {
                if ctx.hw.has_pending_irqs() {
                    let (tag, extra) = KE::Irq.encode();
                    regs.rax = tag as u64;
                    regs.rdx = extra as u32 as u64;
                    regs.rcx = (extra >> 32) as u32 as u64;
                    return CallOutcome::Complete;
                }
                return CallOutcome::Execute;
            }
            arch_call::CLEAN => paging::free_user_pages(ctx),
            arch_call::RELEASE_HEAP => {
                paging::release_heap_pages(ctx, regs.rdx as usize, regs.rcx as usize)
            }
            arch_call::UNMAP_KERNEL_IMAGE => {
                paging::unmap_kernel_image_pages_for(ctx, regs.rdx as usize, regs.rcx as usize);
            }
            arch_call::LOAD_LDT => {
                crate::segments::load_ldt(ctx, regs.rdx as u32, regs.rcx as u32);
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
                paging::map_kernel_physical(ctx, vpage_start, num_pages, ppage_start, mode);
            }
            // HALT: the ring-1 kernel cannot `hlt` (CPL-0-only, #GPs); panic and
            // shutdown funnel here to die quietly at ring 0.
            arch_call::HALT_UNTIL_IRQ => {
                if !ctx.hw.has_pending_irqs() {
                    ctx.hw.wait_for_irq();
                }
                regs.rax = 0;
            }
            arch_call::HALT => ctx.hw.halt_forever(),
            arch_call::RDMSR => {
                let msr = regs.rdx as u32;
                assert!(is_allowed_ring1_msr(msr), "RDMSR outside x2APIC/TSC-deadline");
                let val = ctx.hw.rdmsr(msr);
                regs.rax = val as u32 as u64;
                regs.rdx = val >> 32;
            }
            arch_call::WRMSR => {
                let msr = regs.rdx as u32;
                assert!(is_allowed_ring1_msr(msr), "WRMSR outside x2APIC/TSC-deadline");
                let val = (regs.rcx as u32 as u64) | ((regs.rbx as u32 as u64) << 32);
                ctx.hw.wrmsr(msr, val);
            }
            arch_call::SET_TLS_ENTRY => {
                let index = regs.rdx as i32;
                let base = regs.rcx as u32;
                let limit = regs.rbx as u32;
                let limit_in_pages = regs.rdi != 0;
                regs.rax = crate::segments::set_tls_entry(ctx, index, base, limit, limit_in_pages) as u64;
                // Also write FS_BASE MSR so 32-bit compat mode picks up the
                // correct hidden base (the 32-bit iret path doesn't touch the MSR).
                // CPUs without long mode have no FS_BASE MSR; the GDT suffices.
                if ctx.hw.machine().caps.long_mode() {
                    ctx.hw.wrmsr(0xC000_0100, base as u64);
                }
            }
            _ => panic!("Unknown arch call"),
        },
    }
    CallOutcome::Complete
}
