//! Ring-1 → ring-0 `int3` call stubs (untrusted client side).
//!
//! Every Ring-1 → Ring-0 `int3` trap in `arch-metal` lives right here so the Ring-0
//! supervisor (`x86.rs`, `traps.rs`, `paging.rs`, …) has zero client trap stubs.

use core::arch::asm;

/// Ring-1 → ring-0 `int3` trap that never returns (e.g. `HALT`).
#[inline(always)]
pub unsafe fn trap_noreturn(call: u32) -> ! {
    unsafe { asm!("int3", in("eax") call, options(noreturn)); }
}

/// Ring-1 → ring-0 `int3` trap passing `(eax, edx, ecx, ebx, edi)` and
/// returning `(eax, edx, ecx)`.
#[inline(always)]
pub unsafe fn trap(call: u32, edx: u32, ecx: u32, ebx: u32, edi: u32) -> (u32, u32, u32) {
    let eax: u32;
    let out_edx: u32;
    let out_ecx: u32;
    unsafe {
        asm!(
            "int3",
            inout("eax") call => eax,
            inout("edx") edx => out_edx,
            inout("ecx") ecx => out_ecx,
            inout("ebx") ebx => _,
            inout("edi") edi => _,
        );
    }
    (eax, out_edx, out_ecx)
}

/// Ring-1 → ring-0 `int3` trap with 5 arguments (`edx`, `ecx`, `ebx`, `esi`, `edi`).
#[inline(always)]
pub unsafe fn trap5(call: u32, edx: u32, ecx: u32, ebx: u32, esi: u32, edi: u32) {
    unsafe {
        asm!(
            "push esi",
            "mov esi, {hi:e}",
            "int3",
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

/// Resume user code via arch `EXECUTE` and return `(event_tag, irq_vector)`.
#[inline(never)]
pub fn do_arch_execute_raw() -> (u32, u64) {
    let (event, extra, extra_high) = unsafe {
        trap(crate::arch_call::EXECUTE as u32, 0, 0, 0, 0)
    };
    (event, u64::from(extra) | (u64::from(extra_high) << 32))
}

/// Exchange the active address space with `space`.
pub fn arch_activate(space: &mut crate::glue::paging::AddressSpace) {
    unsafe {
        trap(
            crate::arch_call::ACTIVATE as u32,
            space as *mut crate::glue::paging::AddressSpace as u32,
            0,
            0,
            0,
        );
    }
}

/// Record the current page-table hash and optionally compare it to a snapshot.
pub fn arch_check_address_space(mut expected: u64) -> u64 {
    unsafe {
        trap(
            crate::arch_call::CHECK_ADDRESS_SPACE as u32,
            &mut expected as *mut u64 as u32,
            0,
            0,
            0,
        );
    }
    expected
}

pub fn arch_switch_fx(fx: &mut crate::x86::FxState) {
    unsafe {
        trap(
            crate::arch_call::SWITCH_FX as u32,
            fx as *mut _ as u32,
            0,
            0,
            0,
        );
    }
}

/// COW fork the current address space. Fills child root.
pub fn arch_user_fork(child_root: &mut crate::glue::paging::AddressSpace) {
    unsafe {
        trap(
            crate::arch_call::FORK as u32,
            child_root as *mut _ as u32,
            0,
            0,
            0,
        );
    }
}

/// Remove cached aliases of permanent kernel storage from ring 1.
pub fn arch_unmap_kernel_image_pages(addr: usize, pages: usize) {
    unsafe {
        trap(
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
        trap(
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
        trap5(
            crate::arch_call::MAP_KERNEL_PHYSICAL as u32,
            vpage_start as u32,
            num_pages as u32,
            ppage_start as u32,
            (ppage_start >> 32) as u32,
            flags as u32,
        );
    }
}

/// Read an x2APIC / TSC-deadline MSR from Ring 1.
pub fn arch_rdmsr(msr: u32) -> u64 {
    let (lo, hi, _) = unsafe { trap(crate::arch_call::RDMSR as u32, msr, 0, 0, 0) };
    u64::from(lo) | (u64::from(hi) << 32)
}

/// Write an x2APIC / TSC-deadline MSR from Ring 1.
pub fn arch_wrmsr(msr: u32, val: u64) {
    unsafe {
        trap(
            crate::arch_call::WRMSR as u32,
            msr,
            val as u32,
            (val >> 32) as u32,
            0,
        );
    }
}

/// Set a per-thread TLS GDT entry. Returns the GDT index or -1 on error.
pub fn arch_set_tls_entry(index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
    let (result, _, _) = unsafe {
        trap(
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
        trap(crate::arch_call::CLEAN as u32, 0, 0, 0, 0);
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
        trap(
            crate::arch_call::SET_DEBUG_WATCH as u32,
            addr0,
            addr1,
            count,
            0,
        );
    }
}

/// Halt at Ring 0 until the next hardware IRQ and return its vector (0 if none).
pub fn arch_halt_until_irq() -> u32 {
    let (vec, _, _) = unsafe { trap(crate::arch_call::HALT_UNTIL_IRQ as u32, 0, 0, 0, 0) };
    vec
}

/// Synchronize this core's privileged mappings with platform updates.
pub fn arch_refresh_kernel_mappings() {
    unsafe {
        trap(crate::arch_call::REFRESH_KERNEL as u32, 0, 0, 0, 0);
    }
}
