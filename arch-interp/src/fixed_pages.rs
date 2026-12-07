//! Installs the arch-owned fixed user pages (`arch_abi::landing`) into the
//! active software address space: the TCG engine's twin of
//! `arch-metal/src/fixed_pages.rs`, so hosted processes see the same layout.
//!
//! * the two landing pages: global frames in the paging storage, borrowed,
//!   user read/execute;
//! * the handler table: a private frame filled with `DEFAULT_TABLE`, user
//!   read/write;
//! * the scratch page: a private zeroed frame, user read-only.

use arch_abi::landing::{self, LANDING_PAGES, LANDING_VA, SCRATCH_VA, TABLE_VA};
use arch_abi::page_entry::{Attributes, Backing, Mapping, PageEntry, PhysicalFrame};
use arch_abi::UserPage;

thread_local! { static LANDING: core::cell::Cell<u64> = const { core::cell::Cell::new(u64::MAX) }; }

/// Fill the global landing frames (`LANDING_PAGES` contiguous frames).
pub(crate) fn initialize(first_frame: u64) {
    LANDING.with(|f| f.set(first_frame));
    for p in 0..LANDING_PAGES {
        let src = &landing::LANDING_IMAGE[p * 4096..(p + 1) * 4096];
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), crate::phys::frame_ptr(first_frame + p as u64), 4096); }
    }
}

fn landing_entry(page: usize) -> PageEntry {
    let frame = LANDING.with(|f| { assert_ne!(f.get(), u64::MAX, "landing frames not initialized"); f.get() });
    PageEntry::ReadOnly(Mapping {
        backing: Backing::Borrowed(PhysicalFrame::new(frame + page as u64).expect("landing frame")),
        attributes: Attributes::EXECUTABLE,
    })
}

fn page(va: u64) -> UserPage { UserPage::new(va).expect("fixed page is a user page") }

/// Make sure the active space has the fixed pages. `false`: the fault reserve
/// cannot cover the install yet; the caller returns to the kernel, which
/// refills it before the next run.
pub(crate) fn ensure() -> bool {
    if crate::paging::read_mapping(page(LANDING_VA)) == Ok(landing_entry(0)) {
        return true;
    }
    // Needs at most one page table plus the table and scratch frames, which a
    // full reserve (`FAULT_PAGES`) covers.
    if !crate::phys::can_fault() {
        return false;
    }
    let install = |va: u64, entry: PageEntry| {
        crate::paging::replace_mapping_from(page(va), entry, true).expect("fault reserve covers the fixed pages");
    };
    for p in 0..LANDING_PAGES {
        install(LANDING_VA + (p * 4096) as u64, landing_entry(p));
    }
    let owned = |contents: &[u8]| {
        let frame = crate::phys::take_fault().expect("fault reserve covers the fixed pages");
        unsafe { core::ptr::copy_nonoverlapping(contents.as_ptr(), crate::phys::frame_ptr(frame), 4096); }
        Mapping { backing: Backing::Owned(PhysicalFrame::new(frame).expect("reserve frame")), attributes: Attributes::default() }
    };
    let table = owned(&landing::DEFAULT_TABLE);
    install(TABLE_VA, PageEntry::Writable(table));
    let scratch = owned(&[0; 4096]);
    install(SCRATCH_VA, PageEntry::ReadOnly(scratch));
    // The mapping holds its own reference now; drop the one `take_fault` gave.
    if let Backing::Owned(f) = table.backing { crate::phys::release(f.number()); }
    if let Backing::Owned(f) = scratch.backing { crate::phys::release(f.number()); }
    true
}
