//! Installs the arch-owned fixed user pages (`arch_abi::landing`) into the
//! active address space.
//!
//! Nothing per process is switched: the pages are ordinary entries in the
//! process's own tables, so they change with CR3 like any other mapping.
//! `ensure` runs on every kernel `EXECUTE`. A space that already has them pays
//! one entry read. A fresh, cleaned or forked space gets them on its first run:
//!
//! * the two landing pages: one global frame each, borrowed, user read/execute;
//! * the handler table: a private frame filled with `DEFAULT_TABLE`, user
//!   read/write (a fork shares it copy-on-write like any private page);
//! * the scratch page: a private zeroed frame, user read-only.
//!
//! Kernel mapping operations may never name these pages (`landing::assert_not_fixed`);
//! only this module and `free_user_pages` change them.

use arch_abi::landing::{self, LANDING_PAGES, LANDING_VA, SCRATCH_VA, TABLE_VA};
use arch_abi::page_entry::{Attributes, Backing, Mapping, PageEntry, PhysicalFrame};
use arch_abi::UserPage;
use crate::paging2::{self, Entries, Entry, PAGE_SIZE};

#[repr(C, align(4096))]
struct LandingPages([u8; landing::LANDING_BYTES]);

/// The global landing frames. Part of the kernel image, so they live forever
/// and every mapping of them is `Borrowed`.
static LANDING: LandingPages = LandingPages(landing::landing_image());

fn landing_frame(page: usize) -> PhysicalFrame {
    let va = (&raw const LANDING) as usize + page * PAGE_SIZE;
    PhysicalFrame::new(paging2::physical_page(va)).expect("landing page frame")
}

fn landing_entry(page: usize) -> PageEntry {
    PageEntry::ReadOnly(Mapping { backing: Backing::Borrowed(landing_frame(page)), attributes: Attributes::EXECUTABLE })
}

/// Make sure the active address space has the fixed pages.
pub(crate) fn ensure() {
    let _paging = paging2::PagingGuard::lock();
    let installed = match paging2::entries() {
        Entries::E32(e) => ensure_in(e),
        Entries::E64(e) => ensure_in(e),
    };
    if installed { paging2::flush_tlb(); }
}

fn index(va: u64) -> usize { va as usize / PAGE_SIZE }

fn page(va: u64) -> UserPage { UserPage::new(va).expect("fixed page is a user page") }

pub(crate) fn ensure_in<E: Entry>(entries: &mut [E]) -> bool {
    let first = crate::mapping::encode::<E>(page(LANDING_VA), landing_entry(0)).expect("landing entry");
    if entries_present(entries, index(LANDING_VA)) && entries[index(LANDING_VA)].raw() == first.raw() {
        return false;
    }
    // Pages come from the per-core fault reserve. The exit path refuses to
    // resume user code until the kernel has refilled it.
    let _reserve = crate::memory::FaultGuard::enter();
    for p in 0..LANDING_PAGES {
        let va = LANDING_VA + (p * PAGE_SIZE) as u64;
        let entry = crate::mapping::encode::<E>(page(va), landing_entry(p)).expect("landing entry");
        install(entries, va, entry);
    }
    let table = fresh_frame(&landing::DEFAULT_TABLE);
    let writable = PageEntry::Writable(Mapping { backing: Backing::Owned(table), attributes: Attributes::default() });
    install(entries, TABLE_VA, crate::mapping::encode::<E>(page(TABLE_VA), writable).expect("table entry"));
    let scratch = fresh_frame(&[0; PAGE_SIZE]);
    let read_only = PageEntry::ReadOnly(Mapping { backing: Backing::Owned(scratch), attributes: Attributes::default() });
    install(entries, SCRATCH_VA, crate::mapping::encode::<E>(page(SCRATCH_VA), read_only).expect("scratch entry"));
    true
}

/// Whether `entries[index]` and every table above it is present, checked from
/// the root down so no absent table is ever read through the recursive view.
fn entries_present<E: Entry>(entries: &[E], index: usize) -> bool {
    let parent = paging2::parent_index::<E>(index);
    (parent == index || entries_present(entries, parent)) && entries[index].present()
}

fn install<E: Entry>(entries: &mut [E], va: u64, entry: E) {
    let i = index(va);
    crate::mapping::prepare_tables(entries, i).expect("fault reserve covers the fixed pages");
    paging2::replace_mapping(&mut entries[i], entry);
}

/// A reserve page holding `contents`, written through the temporary window.
fn fresh_frame(contents: &[u8; PAGE_SIZE]) -> PhysicalFrame {
    let frame = crate::memory::take_page().expect("fault reserve covers the fixed pages");
    let saved = paging2::temp_swap(frame);
    unsafe { core::ptr::copy_nonoverlapping(contents.as_ptr(), (&raw mut paging2::TEMP_PAGE).cast::<u8>(), PAGE_SIZE); }
    let _ = paging2::temp_swap(saved);
    PhysicalFrame::new(frame).expect("reserve frame")
}

/// Record `record` at the start of the active space's scratch page, for the
/// ring-3 stub ring 0 resumes at. User code only reads the page; a fork may
/// still share its frame, so a shared frame is first replaced by a private
/// one (the old contents are a previous trap's record, never needed again).
pub(crate) fn write_scratch(record: &[u8]) {
    let _paging = paging2::PagingGuard::lock();
    let replaced = match paging2::entries() {
        Entries::E32(e) => write_scratch_in(e, record),
        Entries::E64(e) => write_scratch_in(e, record),
    };
    if replaced { paging2::flush_tlb(); }
}

fn write_scratch_in<E: Entry>(entries: &mut [E], record: &[u8]) -> bool {
    let i = index(SCRATCH_VA);
    assert!(entries_present(entries, i), "scratch page missing in a running space");
    let mut frame = entries[i].page();
    let shared = crate::memory::get_ref_count(frame) != 1;
    if shared {
        let _reserve = crate::memory::FaultGuard::enter();
        let fresh = fresh_frame(&[0; PAGE_SIZE]);
        frame = fresh.number();
        let read_only = PageEntry::ReadOnly(Mapping { backing: Backing::Owned(fresh), attributes: Attributes::default() });
        install(entries, SCRATCH_VA, crate::mapping::encode::<E>(page(SCRATCH_VA), read_only).expect("scratch entry"));
    }
    let saved = paging2::temp_swap(frame);
    unsafe { core::ptr::copy_nonoverlapping(record.as_ptr(), (&raw mut paging2::TEMP_PAGE).cast::<u8>(), record.len().min(PAGE_SIZE)); }
    let _ = paging2::temp_swap(saved);
    shared
}

/// The running guest's virtual VIF/VIP (`landing::VCPU_VA`). Ring 0 reads it
/// at its fixed user address: the page is present in every running space.
pub(crate) fn load_vcpu() -> u32 {
    unsafe { core::ptr::read_volatile(landing::VCPU_VA as usize as *const u32) & landing::VCPU_BITS }
}

/// Store the virtual VIF/VIP before resuming the guest. Unchanged values are
/// not written; a page still shared copy-on-write after a fork is made
/// private first through the ordinary write-fault path (the exit path holds a
/// full fault reserve).
pub(crate) fn store_vcpu(bits: u32) {
    let bits = bits & landing::VCPU_BITS;
    if load_vcpu() == bits { return; }
    {
        let _paging = paging2::PagingGuard::lock();
        let i = index(landing::VCPU_VA);
        // A ring-0 write needs R/W at every level, and a fork leaves the
        // parent's directory entries read-only over shared tables, so check
        // the same levels the fault path privatizes, not only the leaf.
        let writable = match paging2::entries() {
            Entries::E32(e) => path_writable(e, i, 2),
            Entries::E64(e) => path_writable(e, i, 3),
        };
        if !writable {
            let _reserve = crate::memory::FaultGuard::enter();
            // Present + write + user: a ring-3 write to a copy-on-write page.
            assert!(paging2::handle_low_pf(landing::VCPU_VA as usize, 7, true),
                "virtual-IF word not writable after a write fault");
        }
    }
    unsafe { core::ptr::write_volatile(landing::VCPU_VA as usize as *mut u32, bits); }
}

/// Whether the leaf at `index` and its `levels - 1` parents are hardware writable.
fn path_writable<E: Entry>(entries: &[E], index: usize, levels: usize) -> bool {
    let mut index = index;
    for _ in 0..levels {
        if !entries[index].hw_writable() { return false; }
        index = paging2::parent_index::<E>(index);
    }
    true
}

const _: () = assert!(landing::FIXED_FIRST % PAGE_SIZE as u64 == 0 && landing::FIXED_END % PAGE_SIZE as u64 == 0);
