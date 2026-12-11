//! Direct hosted implementations of the shared architecture operations.

use crate::space::AddressSpace;

/// Share the current user page tables into the caller-owned child root.
pub(crate) fn arch_user_fork(child_root: &mut AddressSpace) {
    crate::paging::space_fork(child_root);
}

/// Free all user pages in the current address space.
pub fn arch_user_clean() {
    crate::paging::space_clean();
    crate::engine::flush();
}

/// Free user pages in the current address space (arch CLEAN).
pub fn arch_free_user_pages() {
    arch_user_clean();
}

/// Load the LDT base+limit (the active descriptor table for PM selector
/// resolution). Stored for `monitor::seg_base`; only consulted once a guest
/// enters protected mode (DPMI). Real-mode DOS never reads it.
pub fn arch_load_ldt(ldt: &[u64]) {
    crate::desc::load_ldt(ldt);
}

/// Set a per-thread TLS GDT entry; returns the GDT index. Stored for PM segment
/// resolution; `index < 0` auto-allocates the first free TLS slot.
pub fn arch_set_tls_entry(index: i32, base: u32, limit: u32, _limit_in_pages: bool) -> i32 {
    crate::desc::set_tls_entry(index, base, limit)
}

/// Re-arm a deferred-ack IRQ line. (M2 virtual device layer)
pub fn arch_isa_unmask_irq(_line: u8) {
    unimplemented!("M2: virtual IRQ rearm")
}
