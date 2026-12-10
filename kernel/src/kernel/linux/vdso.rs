//! Combined Linux vDSO + Ring-3 Linux syscall runtime (`linux-vdso.so.1`).
//!
//! Mapped into every 64-bit Linux process (`AT_SYSINFO_EHDR`). Exports
//! `__vdso_clock_gettime` (fast RDTSC when calibrated, syscall fallback
//! otherwise) and `linux_syscall64_entry` for Ring-3 Linux syscall handling.
const IMAGE: &[u8] = include_bytes!(env!("RETROOS_VDSO64"));
const PAGE: usize = 4096;

include!(env!("RETROOS_VDSO64_SYMS"));

pub(super) const IMAGE_END: usize = LINUX_IMAGE_END;

/// Install the combined `linux-vdso.so` image (RX text + RW data/stack) into
/// the current 64-bit Linux address space and return its base address.
pub(super) fn install<A: crate::Core>(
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
    crate::kernel::memory::fresh(machine, base / PAGE, total_pages);
    let copy_len = IMAGE.len().min(LINUX_IMAGE_END);
    machine.copy_to(base as u64, &IMAGE[..copy_len]);
    if let Some((epoch, multiplier)) = crate::kernel::platform::user_tsc_clock() {
        machine.write::<u64>((base + LINUX_CLOCK_DATA) as u64, epoch);
        machine.write::<u64>((base + LINUX_CLOCK_DATA + 8) as u64, multiplier);
    }
    crate::kernel::memory::protect(machine, base / PAGE, rx_pages, false, true);
    crate::kernel::memory::protect(machine, (base + LINUX_RW_START) / PAGE, rw_pages, true, false);
    occupied.push((base, base + LINUX_IMAGE_END));
    Some(base)
}

/// Returns true if 64-bit Linux syscall `nr` is handled in Ring-3 `linux-vdso.so`.
#[inline]
pub(super) fn handles_syscall64(nr: u64) -> bool {
    matches!(nr, 63 | 97 | 99 | 137 | 138 | 302)
}

/// Redirect a 64-bit Linux `SYSCALL` into Ring-3 `linux_syscall64_entry`.
/// Writes the 88-byte `SyscallFrame` into `IPC_VA` (zero `GuestBytes`).
pub(super) fn enter_syscall64<A: crate::Core>(
    machine: &mut A,
    vdso_base: usize,
    tid: i32,
    regs: &mut crate::Regs,
) {
    let ipc = machine.ipc();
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
        tid as u64,
    ];
    for (i, w) in words.into_iter().enumerate() {
        ipc[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    regs.frame.rip = (vdso_base + LINUX_SYSCALL64_ENTRY) as u64;
    regs.frame.rsp = (vdso_base + LINUX_RT_STACK_TOP) as u64;
}
