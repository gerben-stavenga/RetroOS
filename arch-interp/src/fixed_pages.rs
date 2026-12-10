//! Installs the arch-owned fixed user pages (`arch_abi::landing`) into the
//! active software address space: the TCG engine's twin of
//! `arch-metal/src/fixed_pages.rs`, so hosted processes see the same layout.
//!
//! * the two landing pages: global frames in the paging storage, borrowed,
//!   user read/execute;
//! * the handler table: a private frame filled with `DEFAULT_TABLE`, user
//!   read/write;
//! * the scratch page: a private zeroed frame, user read/write;
//! * the arch stack: a private zeroed frame, user read/write.

use arch_abi::landing::{self, ARCH_STACK_VA, IPC_VA, LANDING_PAGES, LANDING_VA, SCRATCH_VA, TABLE_VA, VCPU_VA};
use arch_abi::page_entry::{Attributes, Backing, Mapping, PageEntry, PhysicalFrame};
use arch_abi::UserPage;

thread_local! { static LANDING: core::cell::Cell<u64> = const { core::cell::Cell::new(u64::MAX) }; }

/// Fill the global landing frames (`LANDING_PAGES` contiguous frames) followed
/// by the zeroed `SCRATCH` and `VCPU` static frames.
pub(crate) fn initialize(first_frame: u64) {
    LANDING.with(|f| f.set(first_frame));
    for p in 0..LANDING_PAGES {
        let src = &landing::LANDING_IMAGE[p * 4096..(p + 1) * 4096];
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), crate::phys::frame_ptr(first_frame + p as u64), 4096); }
    }
    for p in 0..2 {
        unsafe { core::ptr::write_bytes(crate::phys::frame_ptr(first_frame + (LANDING_PAGES + p) as u64), 0, 4096); }
    }
}

fn base_frame() -> u64 {
    LANDING.with(|f| { assert_ne!(f.get(), u64::MAX, "landing frames not initialized"); f.get() })
}

fn landing_entry(page: usize) -> PageEntry {
    PageEntry::ReadOnly(Mapping {
        backing: Backing::Borrowed(PhysicalFrame::new(base_frame() + page as u64).expect("landing frame")),
        attributes: Attributes::EXECUTABLE,
    })
}

fn scratch_entry() -> PageEntry {
    PageEntry::ReadOnly(Mapping {
        backing: Backing::Borrowed(PhysicalFrame::new(base_frame() + LANDING_PAGES as u64).expect("scratch frame")),
        attributes: Attributes::default(),
    })
}

fn vcpu_entry() -> PageEntry {
    PageEntry::Writable(Mapping {
        backing: Backing::Borrowed(PhysicalFrame::new(base_frame() + LANDING_PAGES as u64 + 1).expect("vcpu frame")),
        attributes: Attributes::default(),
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
    // Needs at most one page table plus the table, scratch and stack frames, which a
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
    install(SCRATCH_VA, scratch_entry());
    install(VCPU_VA, vcpu_entry());
    let stack = owned(&[0; 4096]);
    install(ARCH_STACK_VA, PageEntry::Writable(stack));
    // The mapping holds its own reference now; drop the one `take_fault` gave.
    if let Backing::Owned(f) = table.backing { crate::phys::release(f.number()); }
    if let Backing::Owned(f) = stack.backing { crate::phys::release(f.number()); }
    true
}

/// Write the head of the scratch page directly through its static frame.
pub(crate) fn write_scratch(bytes: &[u8]) {
    write_scratch_at(0, bytes);
}

pub(crate) fn write_scratch_at(offset: usize, bytes: &[u8]) {
    assert!(offset + bytes.len() <= 4096);
    let frame = base_frame() + LANDING_PAGES as u64;
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), crate::phys::frame_ptr(frame).add(offset), bytes.len()); }
}

/// The guest's virtual VIF/VIP word, read directly from its static frame.
pub(crate) fn load_vcpu() -> u32 {
    let frame = base_frame() + LANDING_PAGES as u64 + 1;
    unsafe { core::ptr::read_volatile(crate::phys::frame_ptr(frame).cast::<u32>()) & landing::VCPU_BITS }
}

/// Store the virtual VIF/VIP directly into its static frame before running.
pub(crate) fn store_vcpu(bits: u32) {
    let bits = bits & landing::VCPU_BITS;
    let frame = base_frame() + LANDING_PAGES as u64 + 1;
    unsafe { core::ptr::write_volatile(crate::phys::frame_ptr(frame).cast::<u32>(), bits) };
}

/// Ensure the active space has a private owned 4 KiB IPC page at `IPC_VA`
/// (funded from supplied `PageInput`).
pub(crate) fn ensure_ipc() {
    let existing = crate::paging::read_mapping(page(IPC_VA)).ok();
    if let Some(PageEntry::Writable(m)) = existing {
        if let Backing::Owned(f) = m.backing {
            if !crate::phys::shared(f.number()) {
                return;
            }
        }
    }
    let frame = crate::phys::take_input().expect("ensure_ipc requires supplied backing pages");
    let dst = crate::phys::frame_ptr(frame);
    if let Some(PageEntry::Writable(m) | PageEntry::CopyOnWrite(m) | PageEntry::ReadOnly(m)) = existing {
        unsafe {
            core::ptr::copy_nonoverlapping(crate::phys::frame_ptr(m.backing.frame().number()), dst, 4096);
        }
    } else {
        unsafe { core::ptr::write_bytes(dst, 0, 4096); }
    }
    let mapping = Mapping {
        backing: Backing::Owned(PhysicalFrame::new(frame).expect("ipc frame")),
        attributes: Attributes::default(),
    };
    crate::paging::replace_mapping_from(page(IPC_VA), PageEntry::Writable(mapping), false)
        .expect("ensure_ipc table allocation");
    crate::phys::release(frame);
}

/// Host pointer to the active space's 4 KiB IPC page (`IPC_VA`).
pub(crate) fn ipc_ptr() -> *mut [u8; 4096] {
    match crate::paging::read_mapping(page(IPC_VA)) {
        Ok(PageEntry::Writable(m)) => crate::phys::frame_ptr(m.backing.frame().number()) as *mut [u8; 4096],
        _ => panic!("Memory::ipc called before ensure_ipc on active space"),
    }
}

/// Host pointer to the active space's 4 KiB landing scratch page (`SCRATCH_VA`).
pub(crate) fn scratch_ptr() -> *const [u8; 4096] {
    crate::phys::frame_ptr(base_frame() + LANDING_PAGES as u64) as *const [u8; 4096]
}
