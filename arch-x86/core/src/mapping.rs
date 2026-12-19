//! Typed user mapping operations over the active tables.
//!
//! Adapts the mapping algorithms in `mapping_core` to live tables and the ABI.
#![forbid(unsafe_code)]
use crate::core_state::Core;
use crate::hardware::Hardware;
use crate::live_paging::{self as paging, Entry};
use crate::mapping_core::{
    self, decode_pte_raw, encode_pte_raw, read_low_page_core,
};
use arch_abi::page_entry::{PageEntry, PhysicalFrame};
use arch_abi::{MappingError, MappingFailure, UserPage};

use arch_abi::backend::{EditMappings, Rearrange as RearrangeOps};

// Each arch call borrows its own typed arguments until the trap returns.
pub struct Replace<'a> {
    pub page: UserPage,
    pub entries: &'a [arch_abi::mapping::Install<'a>],
    pub result: Result<(), MappingFailure>,
}
pub struct Fill {
    pub page: UserPage,
    pub entry: PageEntry,
    pub count: usize,
    pub result: Result<(), MappingFailure>,
}
pub struct Edit {
    pub page: UserPage,
    pub count: usize,
    pub operation: arch_abi::mapping::Edit,
    pub result: Result<(), MappingFailure>,
}

pub struct Rearrange {
    pub a: UserPage,
    pub b: UserPage,
    pub count: usize,
    pub swap: bool,
    pub result: Result<(), MappingError>,
}

pub struct ResolveUserPage {
    pub page: UserPage,
    pub write: bool,
    pub result: Result<usize, MappingError>,
}

use crate::mapping_core::zero_frame;

pub(crate) fn decode<E: Entry>(
    zero: PhysicalFrame,
    entry: E,
    inherited_cow: bool,
) -> Result<PageEntry, MappingError> {
    decode_pte_raw(entry.raw(), E::is_pae(), inherited_cow, zero)
}

pub(crate) fn encode<H: Hardware, E: Entry>(
    ctx: &Core<H>,
    page: UserPage,
    entry: PageEntry,
) -> Result<E, MappingError> {
    let raw = encode_pte_raw(
        page,
        entry,
        ctx.state.paging.is_pae(),
        ctx.state.paging.nx_enabled(),
        crate::memory::physical_page_limit_for(ctx),
    )?;
    let mut e = E::default();
    e.set_raw(raw);
    Ok(e)
}

pub(crate) fn replace_mappings<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    base_page: UserPage,
    incoming: &[arch_abi::mapping::Install<'_>],
) -> Result<(), MappingFailure> {
    let _paging = ctx.hw.lock();
    arch_abi::backend::assert_user_range(base_page, incoming.len());
    let mut result = Ok(());
    for (completed, install) in incoming.iter().enumerate() {
        let Ok(page) = base_page.offset(completed) else { unreachable!() };
        if let Err(error) = ctx.replace(page, install.entry()) {
            result = Err(MappingFailure { completed, error });
            break;
        }
    }
    // Invalidate successful prefixes even when a later replacement failed.
    paging::flush_tlb_for(ctx);
    result
}

pub(crate) fn fill_mappings<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    arguments: &mut Fill,
) {
    let _paging = ctx.hw.lock();
    arguments.result = ctx.fill(arguments.page, arguments.count, arguments.entry);
    paging::flush_tlb_for(ctx);
}

pub(crate) fn edit_mappings<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    arguments: &mut Edit,
) {
    let _paging = ctx.hw.lock();
    let zero = mapping_core::zero_mapping_with(zero_frame(&ctx.hw)).backing.frame();
    arguments.result = arch_abi::backend::edit_range(ctx, arguments.page, arguments.count, arguments.operation, zero);
    paging::flush_tlb_for(ctx);
}

pub(crate) fn rearrange_mappings<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    args: &mut Rearrange,
) {
    let _paging = ctx.hw.lock();
    args.result = arch_abi::backend::rearrange(ctx, args.a, args.b, args.count, args.swap);
    paging::flush_tlb_for(ctx);
}

/// The lock-free path only covers actual low user addresses. Check the
/// full address before narrowing to a 32-bit index into the recursive map.
fn direct_page<E: Entry>(hw: &impl crate::hardware::Hardware<Slot = E>, page: UserPage, write: bool) -> bool {
    if page.address() >= paging::KERNEL_BASE as u64 {
        return false;
    }
    let idx = page.address() as usize / paging::PAGE_SIZE;
    match paging::leaf_entry_fast(hw, idx, write) {
        Some(leaf) => leaf.present() && leaf.raw() & paging::flags::USER != 0 && (!write || leaf.hw_writable()),
        None => false,
    }
}

/// A volatile VCPU word must be aligned and wholly inside one low page.
pub(crate) fn load_user_vcpu_in<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    va: u32,
) -> u32 {
    if va & 3 != 0 {
        return 0;
    }
    let Ok(page) = UserPage::new(u64::from(va & !4095)) else {
        return 0;
    };
    if direct_page(&mut ctx.hw, page, false) {
        return ctx.hw.load::<u32>(va as usize);
    }
    let _guard = ctx.hw.lock();
    let Ok(base) = resolve_user_page_in(ctx, page, false) else {
        return 0;
    };
    ctx.hw.load::<u32>(base + (va as usize & 4095))
}

pub(crate) fn store_user_vcpu_in<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    va: u32,
    value: u32,
) {
    if va & 3 != 0 {
        return;
    }
    let Ok(page) = UserPage::new(u64::from(va & !4095)) else {
        return;
    };
    if direct_page(&mut ctx.hw, page, true) {
        ctx.hw.store::<u32>(va as usize, value);
        return;
    }
    let _guard = ctx.hw.lock();
    let _ = as_guest_fault(ctx, |ctx| {
        let base = resolve_user_page_in(ctx, page, true)?;
        ctx.hw.store::<u32>(base + (va as usize & 4095), value);
        Ok(())
    });
}

/// Run a ring-0 write made on the guest's behalf (a trap frame, the vCPU
/// word) as one guest `#PF`: the pages it privatizes are charged to the
/// guest's fault reserve (at least `FAULT_PAGES`, which covers a write
/// across two pages), never to the kernel's input batch.
fn as_guest_fault<H: Hardware<Slot = E>, E: Entry, T>(
    ctx: &mut Core<H>,
    write: impl FnOnce(&mut Core<H>) -> Result<T, MappingError>,
) -> Result<T, MappingError> {
    if !ctx.state.supply.core.can_fault() {
        return Err(MappingError::NeedPages);
    }
    ctx.state.supply.core.fault_enter();
    let result = write(ctx);
    ctx.state.supply.core.fault_exit();
    result
}

/// Avoid flushing the TLB when a low context page is already writable.
pub(crate) fn write_fault_context<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    address: u64,
    bytes: &[u8],
) -> bool {
    if address < paging::KERNEL_BASE as u64 && bytes.len() <= 4096 - (address as usize & 4095) {
        let Ok(page) = UserPage::new(address & !4095) else {
            return false;
        };
        // Same check as every other direct user access: the store goes through
        // the live hardware entry, so that entry must be present, USER and writable.
        if direct_page(&mut ctx.hw, page, true) {
            ctx.hw.write_bytes(address as usize, bytes);
            return true;
        }
    }
    ctx.state.supply.core.fault_enter();
    let buf = crate::hardware::slice_address(bytes);
    let ok = crate::high_paging::request(ctx,
        &crate::high_paging::Request {
            address,
            length: bytes.len() as u64,
            to_user: true,
            buffer: buf,
            result: 0,
        },
    ) == 0;
    ctx.state.supply.core.fault_exit();
    ok
}

/// Trap delivery may cross pages. Keep the lock across the whole slow path
/// and retire each temporary high alias before resolving the next page.
pub(crate) fn write_user_bytes<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    mut va: u64,
    mut bytes: &[u8],
) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let Ok(first) = UserPage::new(va & !4095) else {
        return false;
    };
    if bytes.len() <= 4096 - (va as usize & 4095) && direct_page(&mut ctx.hw, first, true) {
        ctx.hw.write_bytes(va as usize, bytes);
        return true;
    }
    let _guard = ctx.hw.lock();
    as_guest_fault(ctx, |ctx| {
        while !bytes.is_empty() {
            let page = UserPage::new(va & !4095)?;
            let base = resolve_user_page_in(ctx, page, true)?;
            let offset = va as usize & 4095;
            let count = (4096 - offset).min(bytes.len());
            ctx.hw.write_bytes(base + offset, &bytes[..count]);
            if va >= crate::high_paging::START {
                paging::clear_high_user_alias_in(&mut ctx.hw);
            }
            bytes = &bytes[count..];
            va += count as u64;
        }
        Ok(())
    })
    .is_ok()
}

/// Make low `page` privately writable with the page-fault resolver
/// (`pf::resolve_low_pf_core`, a user write), taking any new pages from the
/// caller's input batch exactly as before (`NeedPages` when they run out).
fn low_write<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    page: UserPage,
) -> Result<(), MappingError> {
    let index = page.address() as usize / 4096;
    let zero = paging::physical_page_in(&mut ctx.hw, H::zero_page());
    // `legacy`: an empty slot's zero page is installed without NX, as
    // `decode_pte_raw` reports it executable.
    if !crate::pf::resolve_low_pf_core(ctx, index, 6, true, zero) {
        return Err(if ctx.state.supply.page_available(&ctx.state.input) {
            MappingError::InvalidAddress
        } else {
            MappingError::NeedPages
        });
    }
    Ok(())
}

/// Resolve a user page in the active address space (low `< 3 GiB` direct VA or
/// high `>= 512 GiB` transient per-core alias), privatizing COW tables/frames
/// when `write == true`. Caller must hold [`paging::PagingGuard`].
pub(crate) fn resolve_user_page_in<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    page: UserPage,
    write: bool,
) -> Result<usize, MappingError> {
    let zero = zero_frame(&mut ctx.hw);

    if page.address() >= crate::high_paging::START {
        let (entry, _) = crate::high_paging::read_run(ctx, zero, page, 1)?;
        let frame = match entry {
            PageEntry::ReadOnly(m) if !write => m.backing.frame().number(),
            PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => {
                if !write {
                    m.backing.frame().number()
                } else {
                    if !ctx.state.supply.core.can_fault() {
                        return Err(MappingError::NeedPages);
                    }
                    ctx.state.supply.core.fault_enter();
                    let resolved = crate::high_paging::resolve(ctx, page.address(), true, false);
                    ctx.state.supply.core.fault_exit();
                    match resolved {
                        Some(f) => {
                            paging::flush_tlb_for(ctx);
                            f
                        }
                        None => return Err(MappingError::InvalidAddress),
                    }
                }
            }
            _ => return Err(MappingError::InvalidAddress),
        };
        return Ok(paging::sync_high_user_alias_in(&mut ctx.hw, frame));
    }

    if direct_page(&mut ctx.hw, page, write) {
        return Ok(page.address() as usize);
    }

    let entry = read_low_page_core(&ctx.hw, zero, page)?;
    let mapping = match entry {
        PageEntry::ReadOnly(m) if !write => m,
        PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => m,
        _ => return Err(MappingError::InvalidAddress),
    };
    if !write {
        if mapping.backing.frame() == zero {
            return Ok(H::zero_page());
        } else {
            return Ok(page.address() as usize);
        }
    }

    low_write(ctx, page)?;
    // The caller stores through `page` directly, so hand it out only once the
    // live entry passes the same USER/writable check as the lock-free path.
    if !direct_page(&mut ctx.hw, page, true) {
        return Err(MappingError::InvalidAddress);
    }
    Ok(page.address() as usize)
}

pub(crate) fn resolve_user_page<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    req: &mut ResolveUserPage,
) {
    let _paging = ctx.hw.lock();
    req.result = resolve_user_page_in(ctx, req.page, req.write);
}

/// Resolve a user buffer without touching its virtual address. Reads need no
/// materialized tables; writes explicitly privatize tables and COW backing.
pub(crate) fn resolve<H: Hardware<Slot = E>, E: Entry>(
    ctx: &mut Core<H>,
    address: u64,
    write: bool,
) -> Option<u64> {
    let Ok(page) = UserPage::new(address & !4095) else {
        return None;
    };
    let zero = zero_frame(&mut ctx.hw);
    let Ok(entry) = read_low_page_core(&ctx.hw, zero, page) else {
        return None;
    };
    let mapping = match entry {
        PageEntry::ReadOnly(m) if !write => m,
        PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) => m,
        _ => return None,
    };
    if !write {
        return Some(mapping.backing.frame().number());
    }
    low_write(ctx, page).ok()?;
    Some(crate::live_paging::load_entry(&ctx.hw, page.address() as usize / 4096).page())
}
