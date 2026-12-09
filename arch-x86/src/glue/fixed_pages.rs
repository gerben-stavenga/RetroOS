//! Installs the arch-owned fixed user pages (`arch_abi::landing`) into the
//! active address space.
//!
//! Nothing per process is switched: the pages are ordinary entries in the
//! process's own tables, so they change with CR3 like any other mapping.
//! `ensure` runs on every kernel `EXECUTE`. A space that already has them pays
//! one entry read. A fresh, cleaned or forked space gets them on its first run:
//!
//! * the two landing pages: one global frame each, borrowed, user read/execute;
//! * the scratch page: a kernel static frame, borrowed, user read-only (ring 0
//!   writes it through its kernel address);
//! * the virtual-IF page (`VCPU_VA`): a kernel static frame, borrowed, user
//!   read/write (ring 0 reads and writes it through its kernel address);
//! * the handler table: a private frame filled with `DEFAULT_TABLE`, user
//!   read/write (a fork shares it copy-on-write like any private page);
//! * the arch stack: a private zeroed frame, user read/write.
//!
//! Kernel mapping operations may never name these pages (`landing::assert_not_fixed`);
//! only this module and `free_user_pages` change them. Ring 0 never reads or
//! writes `< 0xC000_0000` user addresses here: `write_scratch`, `load_vcpu`
//! and `store_vcpu` access their own kernel-image static frames directly.

use core::cell::SyncUnsafeCell;
use arch_abi::landing::{self, ARCH_STACK_VA, LANDING_PAGES, LANDING_VA, SCRATCH_VA, TABLE_VA, VCPU_VA};
use arch_abi::page_entry::{Attributes, Backing, Mapping, PageEntry, PhysicalFrame};
use arch_abi::UserPage;
use crate::glue::paging::{self, Entries, Entry, PAGE_SIZE, RawPage};

#[repr(C, align(4096))]
struct LandingPages([u8; landing::LANDING_BYTES]);

/// The global landing frames. Part of the kernel image, so they live forever
/// and every mapping of them is `Borrowed`.
static LANDING: LandingPages = LandingPages(landing::landing_image());

/// Kernel-owned reflection scratch frame, mapped read-only to ring 3 at
/// `SCRATCH_VA`. Ring 0 writes it directly through this kernel static.
static SCRATCH: SyncUnsafeCell<RawPage> = SyncUnsafeCell::new(RawPage([0; PAGE_SIZE]));

/// Kernel-owned virtual-IF frame, mapped read/write to ring 3 at `VCPU_VA`.
/// Ring 0 reads and writes it directly through this kernel static.
static VCPU: SyncUnsafeCell<RawPage> = SyncUnsafeCell::new(RawPage([0; PAGE_SIZE]));

fn static_frame(va: usize) -> PhysicalFrame {
    PhysicalFrame::new(paging::physical_page(va)).expect("arch static frame")
}

fn landing_entry(page: usize) -> PageEntry {
    let frame = static_frame((&raw const LANDING) as usize + page * PAGE_SIZE);
    PageEntry::ReadOnly(Mapping { backing: Backing::Borrowed(frame), attributes: Attributes::EXECUTABLE })
}

fn scratch_entry() -> PageEntry {
    let frame = static_frame(SCRATCH.get() as usize);
    PageEntry::ReadOnly(Mapping { backing: Backing::Borrowed(frame), attributes: Attributes::default() })
}

fn vcpu_entry() -> PageEntry {
    let frame = static_frame(VCPU.get() as usize);
    PageEntry::Writable(Mapping { backing: Backing::Borrowed(frame), attributes: Attributes::default() })
}

/// Make sure the active address space has the fixed pages.
pub(crate) fn ensure() {
    let _paging = paging::PagingGuard::lock();
    let installed = match paging::entries() {
        Entries::E32(e) => ensure_in(e),
        Entries::E64(e) => ensure_in(e),
    };
    if installed { paging::flush_tlb(); }
}

fn index(va: u64) -> usize { va as usize / PAGE_SIZE }

fn page(va: u64) -> UserPage { UserPage::new(va).expect("fixed page is a user page") }

pub(crate) fn ensure_in<E: Entry>(entries: &mut [E]) -> bool {
    let first = crate::mapping::encode::<E>(page(LANDING_VA), landing_entry(0)).expect("landing entry");
    // The CPU sets Accessed (and could set Dirty) in the entry once ring 3
    // runs the landing code, so compare everything else.
    const CPU_SET: u64 = crate::paging::flags::ACCESSED | crate::paging::flags::DIRTY;
    if entries_present(entries, index(LANDING_VA))
        && (entries[index(LANDING_VA)].raw() as u64 ^ first.raw() as u64) & !CPU_SET == 0
    {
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
    install(entries, SCRATCH_VA, crate::mapping::encode::<E>(page(SCRATCH_VA), scratch_entry()).expect("scratch entry"));
    install(entries, VCPU_VA, crate::mapping::encode::<E>(page(VCPU_VA), vcpu_entry()).expect("vcpu entry"));
    let stack = fresh_frame(&[0; PAGE_SIZE]);
    let writable = PageEntry::Writable(Mapping { backing: Backing::Owned(stack), attributes: Attributes::default() });
    install(entries, ARCH_STACK_VA, crate::mapping::encode::<E>(page(ARCH_STACK_VA), writable).expect("arch stack entry"));
    true
}

/// Whether `entries[index]` and every table above it is present, checked from
/// the root down so no absent table is ever read through the recursive view.
fn entries_present<E: Entry>(entries: &[E], index: usize) -> bool {
    let parent = paging::parent_index::<E>(index);
    (parent == index || entries_present(entries, parent)) && entries[index].present()
}

fn install<E: Entry>(entries: &mut [E], va: u64, entry: E) {
    let i = index(va);
    crate::mapping::prepare_tables(entries, i).expect("fault reserve covers the fixed pages");
    paging::replace_mapping(&mut entries[i], entry);
}

/// A reserve page holding `contents`, written through the temporary window.
fn fresh_frame(contents: &[u8; PAGE_SIZE]) -> PhysicalFrame {
    let frame = crate::memory::take_page().expect("fault reserve covers the fixed pages");
    let saved = paging::temp_swap(frame);
    unsafe { core::ptr::copy_nonoverlapping(contents.as_ptr(), paging::TEMP_PAGE.get().cast::<u8>(), PAGE_SIZE); }
    let _ = paging::temp_swap(saved);
    PhysicalFrame::new(frame).expect("reserve frame")
}

/// Record `record` at the start of the scratch page, for the ring-3 stub
/// ring 0 resumes at. Writes directly through the kernel static frame.
pub(crate) fn write_scratch(record: &[u8]) {
    write_scratch_at(0, record);
}

pub(crate) fn write_scratch_at(offset: usize, record: &[u8]) {
    let n = record.len().min(PAGE_SIZE.saturating_sub(offset));
    unsafe {
        core::ptr::copy_nonoverlapping(record.as_ptr(), SCRATCH.get().cast::<u8>().add(offset), n);
    }
}

/// The running guest's virtual VIF/VIP, read directly from the kernel static.
pub(crate) fn load_vcpu() -> u32 {
    unsafe { core::ptr::read_volatile(VCPU.get().cast::<u32>()) & landing::VCPU_BITS }
}

/// Store the virtual VIF/VIP directly to the kernel static before resuming.
pub(crate) fn store_vcpu(bits: u32) {
    let bits = bits & landing::VCPU_BITS;
    unsafe { core::ptr::write_volatile(VCPU.get().cast::<u32>(), bits) };
}

const _: () = assert!(landing::FIXED_FIRST % PAGE_SIZE as u64 == 0 && landing::FIXED_END % PAGE_SIZE as u64 == 0);
