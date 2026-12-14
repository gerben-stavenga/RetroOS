//! Access to the active PML4 and this CPU's temporary physical page.
use crate::glue::paging::{self, AddressSpace, Entry, Entry64};

impl AddressSpace {
    pub(crate) fn high_slots(&mut self) -> &mut [Entry64] {
        // Both union layouts store plain integer words. In PAE mode the
        // first four slots hold the low PDPT and saved CR3.
        unsafe { &mut self.e64[4..259] }
    }
}

pub(crate) fn rodata() -> core::ops::Range<usize> {
    unsafe extern "C" {
        static _etext: u8;
        static _erodata: u8;
    }
    (&raw const _etext as usize)..(&raw const _erodata as usize)
}

pub(crate) fn root(index: usize) -> Entry64 {
    assert!(index < 512);
    unsafe { paging::PML4.get().cast::<Entry64>().add(index).read_volatile() }
}
pub(crate) fn set_root(index: usize, entry: Entry64) {
    assert!(index < 512);
    unsafe {
        paging::PML4.get().cast::<Entry64>().add(index).write_volatile(entry);
    }
}

fn with_frame<E: Entry, T>(entries: &mut [E], page: u64, f: impl FnOnce(*mut u8) -> T) -> T {
    let saved = paging::temp_swap_in(entries, page);
    let result = f(paging::TEMP_PAGE.get().cast::<u8>());
    let _ = paging::temp_swap_in(entries, saved);
    result
}
pub(crate) fn read<E: Entry>(entries: &mut [E], page: u64, index: usize) -> Entry64 {
    assert!(index < 512);
    with_frame(entries, page, |p| unsafe { p.cast::<Entry64>().add(index).read_volatile() })
}
pub(crate) fn write<E: Entry>(entries: &mut [E], page: u64, index: usize, entry: Entry64) {
    assert!(index < 512);
    with_frame(entries, page, |p| unsafe {
        p.cast::<Entry64>().add(index).write_volatile(entry);
    });
}

pub(crate) fn valid_buffer(start: usize, end: usize) -> bool {
    let temp = paging::TEMP_PAGE.get() as usize;
    start >= paging::KERNEL_BASE && (start >= temp + paging::PAGE_SIZE || end <= temp)
}

/// Copy one chunk of a trusted Ring-1 buffer. Check for overlap before
/// replacing the temporary mapping, and restore it before returning.
pub(crate) fn transfer<E: Entry>(
    entries: &mut [E],
    page: u64,
    offset: usize,
    buffer: usize,
    len: usize,
    write: bool,
) -> bool {
    let Some(end) = buffer.checked_add(len) else {
        return false;
    };
    if !valid_buffer(buffer, end) || offset >= paging::PAGE_SIZE || len > paging::PAGE_SIZE - offset {
        return false;
    }
    with_frame(entries, page, |ptr| unsafe {
        let temp = ptr.add(offset);
        let buffer = buffer as *mut u8;
        if write {
            core::ptr::copy_nonoverlapping(buffer, temp, len);
        } else {
            core::ptr::copy_nonoverlapping(temp, buffer, len);
        }
    });
    true
}
