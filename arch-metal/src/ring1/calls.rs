//! Ring-1 → ring-0 `int 0x80` call stubs (untrusted client side).
//!
//! Every `int 0x80` instruction in `arch-metal` lives right here so the Ring-0
//! supervisor (`x86.rs`, `traps.rs`, `paging2.rs`, …) has zero `int 0x80` code.

use core::arch::asm;

/// Ring-1 → ring-0 `int 0x80` trap that never returns (e.g. `HALT`).
#[inline(always)]
pub(crate) unsafe fn int80_noreturn(call: u32) -> ! {
    unsafe { asm!("int 0x80", in("eax") call, options(noreturn)); }
}

/// Ring-1 → ring-0 `int 0x80` trap passing `(eax, edx, ecx, ebx, edi)` and
/// returning `(eax, edx, ecx)`.
#[inline(always)]
pub(crate) unsafe fn int80(call: u32, edx: u32, ecx: u32, ebx: u32, edi: u32) -> (u32, u32, u32) {
    let eax: u32;
    let out_edx: u32;
    let out_ecx: u32;
    unsafe {
        asm!(
            "int 0x80",
            inout("eax") call => eax,
            inout("edx") edx => out_edx,
            inout("ecx") ecx => out_ecx,
            inout("ebx") ebx => _,
            inout("edi") edi => _,
        );
    }
    (eax, out_edx, out_ecx)
}

/// Ring-1 → ring-0 `int 0x80` trap with 5 arguments (`edx`, `ecx`, `ebx`, `esi`, `edi`).
#[inline(always)]
pub(crate) unsafe fn int80_5(call: u32, edx: u32, ecx: u32, ebx: u32, esi: u32, edi: u32) {
    unsafe {
        asm!(
            "push esi",
            "mov esi, {hi:e}",
            "int 0x80",
            "pop esi",
            hi = in(reg) esi,
            in("eax") call,
            in("edx") edx,
            in("ecx") ecx,
            in("ebx") ebx,
            in("edi") edi,
        );
    }
}

/// Resume user code via arch `EXECUTE` (INT 0x80) and return the raw event words.
#[inline(never)]
pub fn do_arch_execute_raw(max_ns: u64) -> (u32, u64) {
    let (event, extra, extra_high) = unsafe {
        int80(
            crate::arch_call::EXECUTE as u32,
            max_ns as u32,
            (max_ns >> 32) as u32,
            0,
            0,
        )
    };
    (event, u64::from(extra) | (u64::from(extra_high) << 32))
}

/// Exchange the active address space with `space`.
pub(crate) fn arch_activate(space: &mut crate::AddressSpace) {
    unsafe {
        int80(
            crate::arch_call::ACTIVATE as u32,
            space as *mut crate::AddressSpace as u32,
            0,
            0,
            0,
        );
    }
}

/// Record the current page-table hash and optionally compare it to a snapshot.
pub fn arch_check_address_space(mut expected: u64) -> u64 {
    unsafe {
        int80(
            crate::arch_call::CHECK_ADDRESS_SPACE as u32,
            &mut expected as *mut u64 as u32,
            0,
            0,
            0,
        );
    }
    expected
}

pub fn arch_switch_fx(fx: &mut crate::FxState) {
    unsafe {
        int80(
            crate::arch_call::SWITCH_FX as u32,
            fx as *mut _ as u32,
            0,
            0,
            0,
        );
    }
}

/// COW fork the current address space. Fills child root.
pub(crate) fn arch_user_fork(child_root: &mut crate::AddressSpace) {
    unsafe {
        int80(
            crate::arch_call::FORK as u32,
            child_root as *mut _ as u32,
            0,
            0,
            0,
        );
    }
}

pub fn arch_user_clean() {
    unsafe {
        int80(crate::arch_call::CLEAN as u32, 0, 0, 0, 0);
    }
}

/// Heap release hook from ring-1 kernel execution.
pub fn release_heap_pages(addr: usize, bytes: usize) {
    unsafe {
        int80(
            crate::arch_call::RELEASE_HEAP as u32,
            addr as u32,
            bytes as u32,
            0,
            0,
        );
    }
}

/// Remove cached aliases of permanent kernel storage from ring 1.
pub fn arch_unmap_kernel_image_pages(addr: usize, pages: usize) {
    unsafe {
        int80(
            crate::arch_call::UNMAP_KERNEL_IMAGE as u32,
            addr as u32,
            pages as u32,
            0,
            0,
        );
    }
}

/// Load the LDT: write base+limit into GDT[12] and execute LLDT.
pub fn arch_load_ldt(ldt: &[u64]) {
    let base = ldt.as_ptr();
    let limit = (core::mem::size_of_val(ldt) - 1) as u32;
    unsafe {
        int80(
            crate::arch_call::LOAD_LDT as u32,
            base as usize as u32,
            limit,
            0,
            0,
        );
    }
}

/// Map a range of physical pages into kernel virtual space.
pub fn arch_map_kernel_physical(vpage_start: usize, num_pages: usize, ppage_start: u64, flags: u64) {
    unsafe {
        int80_5(
            crate::arch_call::MAP_KERNEL_PHYSICAL as u32,
            vpage_start as u32,
            num_pages as u32,
            ppage_start as u32,
            (ppage_start >> 32) as u32,
            flags as u32,
        );
    }
}

/// Re-arm (re-unmask) an IRQ line that `handle_irq` left masked.
pub fn arch_isa_unmask_irq(line: u8) {
    unsafe {
        int80(crate::arch_call::ISA_UNMASK_IRQ as u32, line as u32, 0, 0, 0);
    }
}

/// Set a per-thread TLS GDT entry. Returns the GDT index or -1 on error.
pub fn arch_set_tls_entry(index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
    let (result, _, _) = unsafe {
        int80(
            crate::arch_call::SET_TLS_ENTRY as u32,
            index as u32,
            base,
            limit,
            limit_in_pages as u32,
        )
    };
    result as i32
}

/// Free user pages in current address space (arch CLEAN call).
pub fn arch_free_user_pages() {
    unsafe {
        int80(crate::arch_call::CLEAN as u32, 0, 0, 0, 0);
    }
}

/// Arm hardware write-watchpoints at up to two addresses.
pub fn arch_set_debug_watch(addrs: Option<(u32, u32)>) {
    let (count, addr0, addr1) = match addrs {
        Some((a0, a1)) if a1 != 0 => (2u32, a0, a1),
        Some((a0, _)) => (1u32, a0, 0),
        None => (0u32, 0, 0),
    };
    unsafe {
        int80(
            crate::arch_call::SET_DEBUG_WATCH as u32,
            addr0,
            addr1,
            count,
            0,
        );
    }
}

/// Wait for an interruption, bounded by this call's duration.
pub fn arch_idle(max_ns: u64) {
    unsafe {
        int80(
            crate::arch_call::IDLE as u32,
            max_ns as u32,
            (max_ns >> 32) as u32,
            0,
            0,
        );
    }
}

/// Synchronize this core's privileged mappings with platform updates.
pub fn arch_refresh_kernel_mappings() {
    unsafe {
        int80(crate::arch_call::REFRESH_KERNEL as u32, 0, 0, 0, 0);
    }
}
