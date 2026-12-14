//! Combined Linux vDSO + Ring-3 Linux syscall runtime (`linux-vdso.so` / `linux-vdso32.so`).
//!
//! - 64-bit Linux processes map `linux-vdso.so` (`AT_SYSINFO_EHDR`), exporting
//!   `__vdso_clock_gettime` and `linux_syscall64_entry`.
//! - 32-bit Linux processes map `linux-vdso32.so` and point `USER_INT_SEL`
//!   directly at `LINUX32_VEC_TABLE`, so `INT 0x80` enters Ring-3 directly
//!   with no kernel trampoline.
const IMAGE64: &[u8] = include_bytes!(env!("RETROOS_VDSO64"));
const IMAGE32: &[u8] = include_bytes!(env!("RETROOS_VDSO32"));
const PAGE: usize = 4096;

include!(env!("RETROOS_VDSO64_SYMS"));
include!(env!("RETROOS_VDSO32_SYMS"));

pub(super) const IMAGE64_END: usize = LINUX_IMAGE_END;
pub(super) const IMAGE32_SIZE: usize = if IMAGE32.len() > LINUX32_IMAGE_END {
    IMAGE32.len().next_multiple_of(PAGE)
} else {
    LINUX32_IMAGE_END
};

/// Install the combined 64-bit `linux-vdso.so` image (RX text + RW data/stack)
/// into the current 64-bit Linux address space and return its base address.
pub(super) fn install64<A: crate::Core>(
    machine: &mut A,
    floor: usize,
    occupied: &mut alloc::vec::Vec<(usize, usize)>,
) -> Option<usize> {
    let total_pages = LINUX_IMAGE_END / PAGE;
    let rx_pages = LINUX_RW_START / PAGE;
    let rw_pages = total_pages - rx_pages;
    let base = super::file_mapping::allocate_below(
        super::elf::USER_STACK_TOP - 0x0100_0000,
        floor,
        LINUX_IMAGE_END,
        occupied,
    )?;
    let copy_len = IMAGE64.len().min(LINUX_IMAGE_END);
    let tsc = crate::kernel::platform::user_tsc_clock();
    crate::kernel::memory::install_private_pages(machine, base / PAGE, rx_pages, false, true, |i, page_buf| {
        let off = i * PAGE;
        if off < copy_len {
            let n = (copy_len - off).min(PAGE);
            page_buf[..n].copy_from_slice(&IMAGE64[off..off + n]);
        }
        if let Some((epoch, multiplier)) = tsc {
            if LINUX_CLOCK_DATA >= off && LINUX_CLOCK_DATA + 16 <= off + PAGE {
                let rel = LINUX_CLOCK_DATA - off;
                page_buf[rel..rel + 8].copy_from_slice(&epoch.to_le_bytes());
                page_buf[rel + 8..rel + 16].copy_from_slice(&multiplier.to_le_bytes());
            }
        }
    });
    crate::kernel::memory::install_private_pages(machine, (base + LINUX_RW_START) / PAGE, rw_pages, true, false, |i, page_buf| {
        let off = LINUX_RW_START + i * PAGE;
        if off < copy_len {
            let n = (copy_len - off).min(PAGE);
            page_buf[..n].copy_from_slice(&IMAGE64[off..off + n]);
        }
        if let Some((epoch, multiplier)) = tsc {
            if LINUX_CLOCK_DATA >= off && LINUX_CLOCK_DATA + 16 <= off + PAGE {
                let rel = LINUX_CLOCK_DATA - off;
                page_buf[rel..rel + 8].copy_from_slice(&epoch.to_le_bytes());
                page_buf[rel + 8..rel + 16].copy_from_slice(&multiplier.to_le_bytes());
            }
        }
    });
    occupied.push((base, base + LINUX_IMAGE_END));
    Some(base)
}

/// Write `execve`-inherited signal state (`SIG_IGN` bitmask and signal mask)
/// into the new process's writable `linux_rt_data` page.
pub(super) fn write_exec_sig_carry<A: crate::Core>(
    machine: &mut A,
    vdso_base: usize,
    exec_ign: u64,
    exec_mask: u64,
) {
    if vdso_base != 0 {
        let page_off = LINUX_RT_DATA & !(PAGE - 1);
        let rel = LINUX_RT_DATA - page_off;
        let copy_len = IMAGE64.len().min(LINUX_IMAGE_END);
        crate::kernel::memory::install_private_pages(
            machine,
            (vdso_base + page_off) / PAGE,
            1,
            true,
            false,
            |_, page_buf| {
                if page_off < copy_len {
                    let n = (copy_len - page_off).min(PAGE);
                    page_buf[..n].copy_from_slice(&IMAGE64[page_off..page_off + n]);
                }
                page_buf[rel..rel + 8].copy_from_slice(&exec_ign.to_le_bytes());
                page_buf[rel + 8..rel + 16].copy_from_slice(&exec_mask.to_le_bytes());
            },
        );
    }
}

/// Install the 32-bit `linux-vdso32.so` image into the current 32-bit Linux
/// address space, patch its `INT 0x80` far-jump target, and install its
/// `USER_INT_SEL` LDT descriptor pointing directly to `LINUX32_VEC_TABLE`.
pub(super) fn install32<A: crate::Core>(
    machine: &mut A,
    floor: usize,
    occupied: &mut alloc::vec::Vec<(usize, usize)>,
    ldt: &mut [u64; arch_abi::USER_INT_LDT_IDX + 1],
) -> Option<usize> {
    let total_pages = IMAGE32_SIZE / PAGE;
    let rx_pages = LINUX32_RW_START / PAGE;
    let rw_pages = total_pages - rx_pages;
    let base = super::file_mapping::allocate_below(
        super::elf::USER_STACK_TOP - 0x0100_0000,
        floor,
        IMAGE32_SIZE,
        occupied,
    )?;
    let far_off = (base + LINUX32_INT80_ENTRY) as u32;
    let far_cs = arch_abi::USER_CS;
    let tsc = crate::kernel::platform::user_tsc_clock();
    crate::kernel::memory::install_private_pages(machine, base / PAGE, rx_pages, false, true, |i, page_buf| {
        let off = i * PAGE;
        if off < IMAGE32.len() {
            let n = (IMAGE32.len() - off).min(PAGE);
            page_buf[..n].copy_from_slice(&IMAGE32[off..off + n]);
        }
        if LINUX32_ENTRY_FAR >= off && LINUX32_ENTRY_FAR + 6 <= off + PAGE {
            let rel = LINUX32_ENTRY_FAR - off;
            page_buf[rel..rel + 4].copy_from_slice(&far_off.to_le_bytes());
            page_buf[rel + 4..rel + 6].copy_from_slice(&far_cs.to_le_bytes());
        }
        if let Some((epoch, multiplier)) = tsc {
            if LINUX32_CLOCK_DATA >= off && LINUX32_CLOCK_DATA + 16 <= off + PAGE {
                let rel = LINUX32_CLOCK_DATA - off;
                page_buf[rel..rel + 8].copy_from_slice(&epoch.to_le_bytes());
                page_buf[rel + 8..rel + 16].copy_from_slice(&multiplier.to_le_bytes());
            }
        }
    });
    crate::kernel::memory::install_private_pages(
        machine,
        (base + LINUX32_RW_START) / PAGE,
        rw_pages,
        true,
        false,
        |i, page_buf| {
            let off = LINUX32_RW_START + i * PAGE;
            if off < IMAGE32.len() {
                let n = (IMAGE32.len() - off).min(PAGE);
                page_buf[..n].copy_from_slice(&IMAGE32[off..off + n]);
            }
        },
    );
    ldt[arch_abi::USER_INT_LDT_IDX] =
        crate::kernel::user_int::code32_desc((base + LINUX32_VEC_TABLE) as u32, 0x0FFF);
    occupied.push((base, base + IMAGE32_SIZE));
    Some(base)
}

/// Returns true if 64-bit Linux syscall `nr` is handled in Ring-3 `linux-vdso.so`.
/// Returns true if 64-bit Linux syscall `nr` is handled in Ring-3 `linux-vdso.so`.
/// Only fork/vfork and non-`CLONE_VM` `clone` enter the kernel directly with
/// the caller's untouched user stack.
#[inline]
pub(super) fn handles_syscall64(nr: u64, a0: u64) -> bool {
    match nr {
        57 | 58 => false,
        56 => a0 & 0x100 != 0 && a0 != 0x4111,
        _ => true,
    }
}

#[inline]
pub(super) fn vsyscall_rip(vdso_base: usize, number: u32) -> u64 {
    let off = match number {
        0 => LINUX_VSYSCALL_GTOD,
        1 => LINUX_VSYSCALL_TIME,
        _ => LINUX_VSYSCALL_GETCPU,
    };
    (vdso_base + off) as u64
}

/// Redirect a 64-bit Linux hardware fault or preemptive async event into Ring-3
/// `linux_sigtrap_entry`, passing the 192-byte `TrapContext` in `IPC_VA[0..192]`.
#[allow(clippy::too_many_arguments)]
pub(super) fn enter_sigtrap<A: crate::Core>(
    machine: &mut A,
    vdso_base: usize,
    pid: i32,
    tid: i32,
    regs: &mut crate::Regs,
    sig: u32,
    si_code: i32,
    trapno: u64,
    addr: u64,
) {
    let ipc = crate::kernel::memory::ipc(machine);
    let cs_ss = regs.frame.cs | (regs.frame.ss << 48);
    let words: [u64; 22] = [
        regs.r8,
        regs.r9,
        regs.r10,
        regs.r11,
        regs.r12,
        regs.r13,
        regs.r14,
        regs.r15,
        regs.rdi,
        regs.rsi,
        regs.rbp,
        regs.rbx,
        regs.rdx,
        regs.rax,
        regs.rcx,
        regs.frame.rsp,
        regs.frame.rip,
        regs.frame.rflags,
        cs_ss,
        regs.err_code,
        trapno,
        addr,
    ];
    for (i, w) in words.into_iter().enumerate() {
        ipc[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    ipc[176..180].copy_from_slice(&sig.to_le_bytes());
    ipc[180..184].copy_from_slice(&si_code.to_le_bytes());
    ipc[184..188].copy_from_slice(&tid.to_le_bytes());
    ipc[188..192].copy_from_slice(&pid.to_le_bytes());
    regs.frame.rip = (vdso_base + LINUX_SIGTRAP_ENTRY) as u64;
    regs.frame.rsp = (vdso_base + LINUX_RT_STACK_TOP) as u64;
}

/// Redirect a 64-bit Linux `SYSCALL` into Ring-3 `linux_syscall64_entry`.
/// Writes the 88-byte `SyscallFrame` into `IPC_VA` (zero `GuestBytes`).
pub(super) fn enter_syscall64<A: crate::Core>(
    machine: &mut A,
    vdso_base: usize,
    pid: i32,
    tid: i32,
    regs: &mut crate::Regs,
) {
    let ipc = crate::kernel::memory::ipc(machine);
    let tid_pid = ((pid as u32 as u64) << 32) | (tid as u32 as u64);
    let words: [u64; 11] = [
        regs.rax,
        regs.rdi,
        regs.rsi,
        regs.rdx,
        regs.r10,
        regs.r8,
        regs.r9,
        regs.frame.rip,
        regs.frame.rflags,
        regs.frame.rsp,
        tid_pid,
    ];
    for (i, w) in words.into_iter().enumerate() {
        ipc[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    regs.frame.rip = (vdso_base + LINUX_SYSCALL64_ENTRY) as u64;
    // Use the private vDSO runtime stack for non-blocking memory-mapping and exit
    // syscalls (e.g. musl's `__unmapself` calls `munmap` on its own thread stack
    // followed by `exit(0)` with an unmapped `user_rsp`). All other 64-bit syscalls
    // run on the calling thread's own user stack below the 128-byte SysV red zone
    // so they are re-entrant across async_io threads, signals, and fork.
    regs.frame.rsp = if matches!(regs.rax, 9 | 10 | 11 | 25 | 28 | 60 | 231) {
        (vdso_base + LINUX_RT_STACK_TOP) as u64
    } else {
        regs.frame.rsp.wrapping_sub(128) & !15
    };
}

/// Recover from a Ring-3 `#PF` inside `linux-vdso.so` / `linux-vdso32.so`'s
/// `uaccess` copy/zero/cstr helpers by redirecting RIP to the `-1` (`-EFAULT`)
/// landing pad. Returns true if the fault was recovered.
pub(super) fn try_uaccess_fault(vdso_base: usize, mode64: bool, regs: &mut crate::Regs) -> bool {
    if vdso_base == 0 {
        return false;
    }
    let (start, end, fault) = if mode64 {
        (LINUX_UACCESS_START, LINUX_UACCESS_END, LINUX_UACCESS_FAULT)
    } else {
        (LINUX32_UACCESS_START, LINUX32_UACCESS_END, LINUX32_UACCESS_FAULT)
    };
    let rip = regs.frame.rip;
    let lo = (vdso_base + start) as u64;
    let hi = (vdso_base + end) as u64;
    if rip >= lo && rip < hi {
        regs.frame.rip = (vdso_base + fault) as u64;
        return true;
    }
    false
}
