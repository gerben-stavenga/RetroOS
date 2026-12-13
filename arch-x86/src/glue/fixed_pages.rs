//! Installs the arch-owned fixed user pages (`arch_abi::landing`) into the
//! active address space and aliases the active space's `SCRATCH_VA` and
//! `VCPU_VA` frames into the current core's private kernel alias window.
//!
//! Nothing per process is switched in userspace: the pages are ordinary entries
//! in the process's own tables, so they change with CR3 like any other mapping.
//! `ensure` runs on every kernel `EXECUTE`:
//!
//! * the two landing pages: one global frame each, borrowed, user read/execute;
//! * the scratch page (`SCRATCH_VA`): a per-address-space private owned frame,
//!   user read-only, aliased writable into the current core's Ring-0 kernel slot;
//! * the virtual-IF page (`VCPU_VA`): a per-address-space private owned frame,
//!   user read/write, aliased writable into the current core's Ring-0 kernel slot;
//! * the handler table (`TABLE_VA`): a private frame filled with `DEFAULT_TABLE`,
//!   user read/write (a fork shares it copy-on-write like any private page);
//! * the arch stack (`ARCH_STACK_VA`): a private zeroed frame, user read/write.
//!
//! Kernel mapping operations may never name these pages (`landing::assert_not_fixed`);
//! only this module and `free_user_pages` change them. Ring 0 never reads or
//! writes `< 0xC000_0000` user addresses here: `write_scratch`, `load_vcpu`
//! and `store_vcpu` access the current core's Ring-0-only alias pages inside
//! `arch_abi::PER_CORE_ALIAS_BASE..PER_CORE_ALIAS_END` directly.

use arch_abi::landing::{self, ARCH_STACK_VA, IPC_VA, LANDING_PAGES, LANDING_VA, SCRATCH_VA, TABLE_VA, VCPU_VA};
use arch_abi::page_entry::{Attributes, Backing, Mapping, PageEntry, PhysicalFrame};
use arch_abi::UserPage;
use crate::glue::paging::{self, Entry, PAGE_SIZE};

#[repr(C, align(4096))]
struct LandingPages(core::cell::UnsafeCell<[u8; landing::LANDING_BYTES]>);
unsafe impl Sync for LandingPages {}

/// The global landing frames. Part of the kernel image, so they live forever
/// and every mapping of them is `Borrowed`.
static LANDING: LandingPages = LandingPages(core::cell::UnsafeCell::new(landing::landing_image()));

/// Populate the universal read-only [`landing::TimeData`] block at
/// [`landing::TIME_VA`]. Must be called once during single-core Ring-0 boot
/// before releasing APs or running user code.
pub fn init_time_data(tsc_epoch: u64, tsc_ns_mult: u64) {
    let base = LANDING.0.get().cast::<u8>();
    unsafe {
        let dst = base.add(landing::TIME_OFFSET);
        core::ptr::copy_nonoverlapping(tsc_epoch.to_le_bytes().as_ptr(), dst, 8);
        core::ptr::copy_nonoverlapping(tsc_ns_mult.to_le_bytes().as_ptr(), dst.add(8), 8);
    }
}

const _: () = assert!(
    arch_abi::PER_CORE_ALIAS_BASE
        + crate::MAX_CORES * arch_abi::PER_CORE_ALIAS_PAGES_PER_CORE * PAGE_SIZE
        <= arch_abi::PER_CORE_ALIAS_END
);

pub use crate::ring1::{ipc_alias_va, scratch_alias_va};

#[inline]
fn vcpu_alias_va() -> usize {
    scratch_alias_va() + PAGE_SIZE
}

fn static_frame<E: Entry>(entries: &[E; paging::NUM_PAGES], va: usize) -> PhysicalFrame {
    PhysicalFrame::new(paging::physical_page_in(entries, va)).expect("arch static frame")
}

fn landing_entry<E: Entry>(entries: &[E; paging::NUM_PAGES], page: usize) -> PageEntry {
    let frame = static_frame(entries, (&raw const LANDING) as usize + page * PAGE_SIZE);
    PageEntry::ReadOnly(Mapping { backing: Backing::Borrowed(frame), attributes: Attributes::EXECUTABLE })
}

/// Ensure the active address space has a private owned 4 KiB IPC page at
/// `IPC_VA` (funded from the caller's supplied `PageInput`, never `FaultGuard`)
/// and alias it into the current core's `ipc_alias_va()` slot.
pub(crate) fn ensure_ipc<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES]) {
    let _paging = paging::PagingGuard::lock();
    if ensure_ipc_in(core, entries) { paging::flush_tlb_for(&mut core.paging, entries); }
}

fn ensure_ipc_in<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES]) -> bool {
    let mut user_changed = false;
    let i = index(IPC_VA);
    if !is_private_owned(&core.supply, entries, IPC_VA) {
        let mut contents = [0u8; PAGE_SIZE];
        if entries_present(entries, i) {
            let old_frame = entries[i].page();
            let saved = paging::temp_swap_in(entries, old_frame);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    paging::TEMP_PAGE.get().cast::<u8>(),
                    contents.as_mut_ptr(),
                    PAGE_SIZE,
                );
            }
            let _ = paging::temp_swap_in(entries, saved);
        }
        let ipc = fresh_frame(core, entries, &contents);
        let ipc_entry = PageEntry::Writable(Mapping {
            backing: Backing::Owned(ipc),
            attributes: Attributes::default(),
        });
        let encoded = crate::mapping::encode::<E>(&core.paging, page(IPC_VA), ipc_entry).expect("ipc entry");
        install(core, entries, IPC_VA, encoded);
        user_changed = true;
    } else if !entries_hw_writable(&core.paging, entries, i) {
        // After a fork whose child has already exited, the frame's refcount is
        // back to 1, but the leaf PTE and/or ancestor user tables may still be
        // marked read-only (COW). Privatize the tables and restore R/W so both
        // ring-3 writes and KVM's fast_resolve see a writable mapping.
        crate::mapping::prepare_tables(core, entries, i).expect("ensure_ipc table allocation");
        if !entries[i].hw_writable() {
            entries[i].set_hw_writable(true);
        }
        user_changed = true;
    }
    let ipc_frame = entries[index(IPC_VA)].page();
    sync_kernel_alias(entries, ipc_alias_va(), ipc_frame);
    user_changed
}
/// Make sure the active address space has the fixed pages (with private owned
/// `SCRATCH_VA` and `VCPU_VA` frames) and sync the current core's kernel alias
/// slots to them.
pub(crate) fn ensure<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES]) {
    let _paging = paging::PagingGuard::lock();
    if ensure_in(core, entries) { paging::flush_tlb_for(&mut core.paging, entries); }
}

fn index(va: u64) -> usize { va as usize / PAGE_SIZE }

fn page(va: u64) -> UserPage { UserPage::new(va).expect("fixed page is a user page") }

fn is_private_owned<E: Entry>(supply: &arch_abi::backend::PageSupply, entries: &[E], va: u64) -> bool {
    let i = index(va);
    entries_present(entries, i)
        && entries[i].raw() as u64 & paging::flags::FOREIGN == 0
        && crate::memory::get_ref_count(supply, entries[i].page()) == 1
}

fn clear_kernel_alias<E: Entry>(entries: &mut [E], alias_va: usize) {
    let vpage = alias_va / PAGE_SIZE;
    if !entries[vpage].present() {
        return;
    }
    let _ = paging::write_kernel(entries, paging::kernel_leaf::<E>(vpage, 0));
    crate::x86::invlpg(alias_va);
}

/// Clear this core's IPC alias slot (e.g. after `fork`, when `IPC_VA` becomes
/// shared COW until the next `ensure_ipc`).
pub(crate) fn clear_ipc_alias_in<E: Entry>(entries: &mut [E]) {
    clear_kernel_alias(entries, ipc_alias_va());
}

/// Clear all three per-core kernel alias slots (`SCRATCH`, `VCPU`, `IPC`) on
/// address-space teardown or switch so stale aliases never survive.
pub(crate) fn clear_all_aliases_in<E: Entry>(entries: &mut [E]) {
    clear_kernel_alias(entries, scratch_alias_va());
    clear_kernel_alias(entries, vcpu_alias_va());
    clear_kernel_alias(entries, ipc_alias_va());
}

fn sync_kernel_alias<E: Entry>(entries: &mut [E], alias_va: usize, phys_frame: u64) {
    let vpage = alias_va / PAGE_SIZE;
    if entries[vpage].present() && entries[vpage].page() == phys_frame {
        return;
    }
    let raw = E::new(phys_frame, true, false).raw() as u64 | paging::flags::FOREIGN;
    let _ = paging::write_kernel(entries, paging::kernel_leaf::<E>(vpage, raw));
    crate::x86::invlpg(alias_va);
}

pub(crate) fn ensure_in<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES]) -> bool {
    let first = crate::mapping::encode::<E>(&core.paging, page(LANDING_VA), landing_entry(entries, 0)).expect("landing entry");
    // The CPU sets Accessed (and could set Dirty) in the entry once ring 3
    // runs the landing code, so compare everything else.
    const CPU_SET: u64 = crate::paging::flags::ACCESSED | crate::paging::flags::DIRTY;
    let has_landing = entries_present(entries, index(LANDING_VA))
        && (entries[index(LANDING_VA)].raw() as u64 ^ first.raw() as u64) & !CPU_SET == 0;

    let mut user_changed = false;
    if !has_landing {
        // Pages come from the per-core fault reserve (worst-case 2 user tables
        // + TABLE + ARCH_STACK + SCRATCH + VCPU = 6 = FAULT_PAGES).
        core.supply.core.fault_enter();
        for p in 0..LANDING_PAGES {
            let va = LANDING_VA + (p * PAGE_SIZE) as u64;
            let entry = crate::mapping::encode::<E>(&core.paging, page(va), landing_entry(entries, p)).expect("landing entry");
            install(core, entries, va, entry);
        }
        let table = fresh_frame(core, entries, &landing::DEFAULT_TABLE);
        let table_entry = PageEntry::Writable(Mapping { backing: Backing::Owned(table), attributes: Attributes::default() });
        let encoded = crate::mapping::encode::<E>(&core.paging, page(TABLE_VA), table_entry).expect("table entry");
        install(core, entries, TABLE_VA, encoded);

        let scratch = fresh_frame(core, entries, &[0; PAGE_SIZE]);
        let scratch_entry = PageEntry::ReadOnly(Mapping { backing: Backing::Owned(scratch), attributes: Attributes::default() });
        let encoded = crate::mapping::encode::<E>(&core.paging, page(SCRATCH_VA), scratch_entry).expect("scratch entry");
        install(core, entries, SCRATCH_VA, encoded);

        let vcpu = fresh_frame(core, entries, &[0; PAGE_SIZE]);
        let vcpu_entry = PageEntry::Writable(Mapping { backing: Backing::Owned(vcpu), attributes: Attributes::default() });
        let encoded = crate::mapping::encode::<E>(&core.paging, page(VCPU_VA), vcpu_entry).expect("vcpu entry");
        install(core, entries, VCPU_VA, encoded);

        let stack = fresh_frame(core, entries, &[0; PAGE_SIZE]);
        let stack_entry = PageEntry::Writable(Mapping { backing: Backing::Owned(stack), attributes: Attributes::default() });
        let encoded = crate::mapping::encode::<E>(&core.paging, page(ARCH_STACK_VA), stack_entry).expect("arch stack entry");
        install(core, entries, ARCH_STACK_VA, encoded);
        core.supply.core.fault_exit();
        user_changed = true;
    } else {
        // After `fork`, `SCRATCH_VA` and `VCPU_VA` are shared (refcount > 1).
        // Privatize them before Ring 0 writes through the per-core kernel alias.
        if !is_private_owned(&core.supply, entries, SCRATCH_VA) {
            core.supply.core.fault_enter();
            let scratch = fresh_frame(core, entries, &[0; PAGE_SIZE]);
            let scratch_entry = PageEntry::ReadOnly(Mapping { backing: Backing::Owned(scratch), attributes: Attributes::default() });
            let encoded = crate::mapping::encode::<E>(&core.paging, page(SCRATCH_VA), scratch_entry).expect("scratch entry");
            install(core, entries, SCRATCH_VA, encoded);
            core.supply.core.fault_exit();
            user_changed = true;
        }
        if !is_private_owned(&core.supply, entries, VCPU_VA) {
            core.supply.core.fault_enter();
            let vcpu = fresh_frame(core, entries, &[0; PAGE_SIZE]);
            let vcpu_entry = PageEntry::Writable(Mapping { backing: Backing::Owned(vcpu), attributes: Attributes::default() });
            let encoded = crate::mapping::encode::<E>(&core.paging, page(VCPU_VA), vcpu_entry).expect("vcpu entry");
            install(core, entries, VCPU_VA, encoded);
            core.supply.core.fault_exit();
            user_changed = true;
        }
    }

    let scratch_frame = entries[index(SCRATCH_VA)].page();
    let vcpu_frame = entries[index(VCPU_VA)].page();
    sync_kernel_alias(entries, scratch_alias_va(), scratch_frame);
    sync_kernel_alias(entries, vcpu_alias_va(), vcpu_frame);
    if is_private_owned(&core.supply, entries, IPC_VA) {
        let ipc_frame = entries[index(IPC_VA)].page();
        sync_kernel_alias(entries, ipc_alias_va(), ipc_frame);
    } else {
        clear_kernel_alias(entries, ipc_alias_va());
    }
    user_changed
}

/// Whether `entries[index]` and every table above it is present, checked from
/// the root down so no absent table is ever read through the recursive view.
fn entries_present<E: Entry>(entries: &[E], index: usize) -> bool {
    let parent = crate::paging::parent_index_for_epp(index, E::epp());
    (parent == index || entries_present(entries, parent)) && entries[index].present()
}

/// Whether `entries[index]` and every user table above it is present and
/// hardware-writable (`READ_WRITE = 1`), checked from the root down.
fn entries_hw_writable<E: Entry>(cpu: &paging::CpuPaging, entries: &[E], index: usize) -> bool {
    let parent = crate::paging::parent_index_for_epp(index, E::epp());
    let parent_ok = if parent == index || parent >= cpu.recursive_idx() {
        true
    } else {
        entries_hw_writable(cpu, entries, parent)
    };
    parent_ok && entries[index].present() && entries[index].hw_writable()
}

fn install<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E; paging::NUM_PAGES], va: u64, entry: E) {
    let i = index(va);
    crate::mapping::prepare_tables(core, entries, i).expect("fault reserve covers the fixed pages");
    crate::mapping::replace_mapping_in(core, entries, i, entry.raw());
}

/// A reserve page holding `contents`, written through the temporary window.
fn fresh_frame<E: Entry>(core: &mut crate::core_state::CoreState, entries: &mut [E], contents: &[u8; PAGE_SIZE]) -> PhysicalFrame {
    let frame = crate::memory::take_page_in(&mut core.supply, &mut core.input, entries).expect("fault reserve covers the fixed pages");
    let saved = paging::temp_swap_in(entries, frame);
    unsafe { core::ptr::copy_nonoverlapping(contents.as_ptr(), paging::TEMP_PAGE.get().cast::<u8>(), PAGE_SIZE); }
    let _ = paging::temp_swap_in(entries, saved);
    PhysicalFrame::new(frame).expect("reserve frame")
}

/// Record `record` at the start of the scratch page, for the ring-3 stub
/// ring 0 resumes at. Writes directly through this core's kernel alias.
pub(crate) fn write_scratch(record: &[u8]) {
    write_scratch_at(0, record);
}

pub(crate) fn write_scratch_at(offset: usize, record: &[u8]) {
    let n = record.len().min(PAGE_SIZE.saturating_sub(offset));
    unsafe {
        core::ptr::copy_nonoverlapping(record.as_ptr(), (scratch_alias_va() as *mut u8).add(offset), n);
    }
}

/// The running guest's virtual VIF/VIP, read directly from this core's kernel alias.
pub(crate) fn load_vcpu() -> u32 {
    unsafe { core::ptr::read_volatile(vcpu_alias_va() as *const u32) & landing::VCPU_BITS }
}

/// Store the virtual VIF/VIP directly to this core's kernel alias before resuming.
pub(crate) fn store_vcpu(bits: u32) {
    let bits = bits & landing::VCPU_BITS;
    unsafe { core::ptr::write_volatile(vcpu_alias_va() as *mut u32, bits) };
}

const _: () = assert!(landing::FIXED_FIRST % PAGE_SIZE as u64 == 0 && landing::FIXED_END % PAGE_SIZE as u64 == 0);
