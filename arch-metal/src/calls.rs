//! Ring-1 → ring-0 arch interface: the calls the kernel makes *into* the arch
//! layer. On hardware each traps to ring 0 via `int 0x80` (serviced by the
//! handlers in `traps.rs`); a software-interpreter backend would implement the
//! same set of functions as direct calls. Either way this is the kernel-facing
//! arch API surface — the kernel layer never issues `int 0x80` itself.

/// Resume user code via arch `EXECUTE` (INT 0x80) and return the raw event
/// words. Decoding stays outside this wrapper so its cost can be measured
/// independently from the privilege transition and guest run.
#[inline(never)]
pub fn do_arch_execute_raw(max_ns: u64) -> (u32, u64) {
    let (event, extra, extra_high) = unsafe {
        crate::x86::int80_execute(
            crate::arch_call::EXECUTE as u32,
            max_ns as u32,
            (max_ns >> 32) as u32,
        )
    };
    (event, u64::from(extra) | (u64::from(extra_high) << 32))
}

/// Exchange the active address space with `space`.
pub(crate) fn arch_activate(space: &mut super::AddressSpace) {
    unsafe {
        crate::x86::int80_1(
            crate::arch_call::ACTIVATE as u32,
            space as *mut super::AddressSpace as u32,
        );
    }
}

/// Record the current page-table hash and optionally compare it to a snapshot.
pub fn arch_check_address_space(mut expected: u64) -> u64 {
    unsafe {
        crate::x86::int80_1(
            crate::arch_call::CHECK_ADDRESS_SPACE as u32,
            &mut expected as *mut u64 as u32,
        );
    }
    expected
}

pub fn arch_switch_fx(fx: &mut crate::FxState) {
    unsafe {
        crate::x86::int80_1(
            crate::arch_call::SWITCH_FX as u32,
            fx as *mut _ as u32,
        );
    }
}

/// COW fork the current address space. Fills child root.
/// Caller must save parent root after (fork modifies entries for COW).
pub(crate) fn arch_user_fork(child_root: &mut super::AddressSpace) {
    unsafe {
        crate::x86::int80_1(
            crate::arch_call::FORK as u32,
            child_root as *mut _ as u32,
        );
    }
}

pub fn arch_user_clean() {
    unsafe {
        crate::x86::int80_0(crate::arch_call::CLEAN as u32);
    }
}

/// Heap release hook, usable during ring-0 boot and ring-1 kernel execution.
/// Does not allocate or call back into the heap.
pub fn release_heap_pages(addr: usize, bytes: usize) {
    if crate::x86::in_ring0() {
        crate::paging2::release_heap_pages(addr, bytes);
    } else {
        unsafe {
            crate::x86::int80_2(
                crate::arch_call::RELEASE_HEAP as u32,
                addr as u32,
                bytes as u32,
            );
        }
    }
}

/// Remove cached aliases of permanent kernel storage from ring 1.
pub fn arch_unmap_kernel_image_pages(addr: usize, pages: usize) {
    unsafe {
        crate::x86::int80_2(
            crate::arch_call::UNMAP_KERNEL_IMAGE as u32,
            addr as u32,
            pages as u32,
        );
    }
}

/// Load the LDT: write base+limit into GDT[12] and execute LLDT. Takes the LDT
/// as a slice so base and limit travel together; the metal backend splits it
/// into the `edx`/`ecx` register pair for the trap (the kernel address fits
/// `edx` losslessly), while a hosted backend keeps the full fat pointer.
pub fn arch_load_ldt(ldt: &[u64]) {
    let base = ldt.as_ptr();
    let limit = (core::mem::size_of_val(ldt) - 1) as u32;
    unsafe {
        crate::x86::int80_2(
            crate::arch_call::LOAD_LDT as u32,
            base as usize as u32,
            limit,
        );
    }
}

/// Map a range of physical pages into user virtual space.
pub fn arch_map_kernel_physical(vpage_start: usize, num_pages: usize, ppage_start: u64, flags: u64) {
    unsafe {
        // EBX holds only the low 32 bits of the physical page; pages above 4 GB
        // (an NVMe BAR placed >4 GB by firmware on a wide-MAXPHYADDR CPU) need
        // the high half in ESI (arg3, otherwise unused here).
        crate::x86::int80_5(
            crate::arch_call::MAP_KERNEL_PHYSICAL as u32,
            vpage_start as u32,
            num_pages as u32,
            ppage_start as u32,
            (ppage_start >> 32) as u32,
            flags as u32,
        );
    }
}

/// Re-arm (re-unmask) an IRQ line that `handle_irq` left masked because
/// its ack is deferred to the guest. Call once the guest's device-ack
/// has passed through, so the next interrupt on that line can fire.
pub fn arch_isa_unmask_irq(line: u8) {
    unsafe {
        crate::x86::int80_1(
            crate::arch_call::ISA_UNMASK_IRQ as u32,
            line as u32,
        );
    }
}

/// Set a per-thread TLS GDT entry. Returns the GDT index or -1 on error.
pub fn arch_set_tls_entry(index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
    let result = unsafe {
        crate::x86::int80_4_ret(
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
        crate::x86::int80_0(crate::arch_call::CLEAN as u32);
    }
}

/// Arm hardware write-watchpoints at up to two addresses (`addr1==0`/`None`
/// disables the second/both). The ring-0 handler programs the debug registers
/// so a guest write to a watched address raises `#DB`.
pub fn arch_set_debug_watch(addrs: Option<(u32, u32)>) {
    let (count, addr0, addr1) = match addrs {
        Some((a0, a1)) if a1 != 0 => (2u32, a0, a1),
        Some((a0, _)) => (1u32, a0, 0),
        None => (0u32, 0, 0),
    };
    unsafe {
        crate::x86::int80_3(
            crate::arch_call::SET_DEBUG_WATCH as u32,
            addr0,
            addr1,
            count,
        );
    }
}

/// Wait for an interruption, bounded by this call's duration.
pub fn arch_idle(max_ns: u64) {
    unsafe {
        crate::x86::int80_2(
            crate::arch_call::IDLE as u32,
            max_ns as u32,
            (max_ns >> 32) as u32,
        );
    }
}

/// Synchronize this core's privileged mappings with platform updates.
pub fn arch_refresh_kernel_mappings() {
    unsafe {
        crate::x86::int80_0(crate::arch_call::REFRESH_KERNEL as u32);
    }
}
