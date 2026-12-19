//! DOS.DLL DPMI fallback frame helpers.
//!
//! A protected-mode `INT n` is `#GP(n * 8 + 2)` reflected to the
//! personality's ring-3 trap handler (DOS.DLL for DOS/Win16,
//! `linux-vdso32.so` for 32-bit Linux). There is no kernel fallback
//! trampoline.

use arch_abi::eflags;
use crate::Regs;

/// Pop the 4-byte vector number + 12-byte 32-bit IRET frame left on `[SS:SP]`
/// by `dpmi_host`'s `dpmi_vec_fallback` (`0x0800`), restore the caller's exact
/// `CS:EIP/ESP/EFLAGS`, and return the vector number.
pub fn pop_dpmi_vec_fallback<A: crate::Core>(
    machine: &mut A,
    ldt: &[u64],
    regs: &mut Regs,
) -> u8 {
    let ss = regs.stack_seg();
    let ss_big = if ss & 4 != 0 {
        let idx = (ss >> 3) as usize;
        let desc = ldt.get(idx).copied().unwrap_or(0);
        (desc & (1u64 << 54)) != 0
    } else {
        true
    };
    let raw_esp = regs.sp32();
    let sp = if ss_big { raw_esp } else { raw_esp & 0xFFFF };
    let ipc = crate::kernel::memory::ipc(machine);
    let vec = (u32::from_le_bytes(ipc[4048..4052].try_into().unwrap()) & 0xFF) as u8;
    let caller_eip = u32::from_le_bytes(ipc[4052..4056].try_into().unwrap());
    let caller_cs = u32::from_le_bytes(ipc[4056..4060].try_into().unwrap());
    let caller_eflags = u32::from_le_bytes(ipc[4060..4064].try_into().unwrap());
    regs.set_ip32(caller_eip);
    regs.set_cs32(caller_cs & 0xFFFF);
    let host_bits = eflags::VM_FLAG | eflags::VIF_FLAG | eflags::VIP_FLAG | eflags::IOPL_MASK | eflags::IF_FLAG;
    let merged_flags = (regs.flags32() & host_bits) | (caller_eflags & !host_bits);
    regs.set_flags32(merged_flags);
    if ss_big {
        regs.set_sp32(sp.wrapping_add(16));
    } else {
        regs.set_sp32((raw_esp & !0xFFFF) | (sp.wrapping_add(16) & 0xFFFF));
    }
    vec
}

/// Pop only the 4-byte vector number left on `[SS:SP]` by `dpmi_host`'s
/// `dpmi_chain_fallback` (`0x0804`), leaving the caller's `client_use32`-sized
/// IRET frame on top of the stack for `reflect_chained_default_int`.
pub fn pop_dpmi_chain_fallback<A: crate::Core>(
    machine: &mut A,
    ldt: &[u64],
    regs: &mut Regs,
) -> u8 {
    let ss = regs.stack_seg();
    let ss_big = if ss & 4 != 0 {
        let idx = (ss >> 3) as usize;
        let desc = ldt.get(idx).copied().unwrap_or(0);
        (desc & (1u64 << 54)) != 0
    } else {
        true
    };
    let raw_esp = regs.sp32();
    let sp = if ss_big { raw_esp } else { raw_esp & 0xFFFF };
    let ipc = crate::kernel::memory::ipc(machine);
    let vec = (u32::from_le_bytes(ipc[4048..4052].try_into().unwrap()) & 0xFF) as u8;
    if ss_big {
        regs.set_sp32(sp.wrapping_add(4));
    } else {
        regs.set_sp32((raw_esp & !0xFFFF) | (sp.wrapping_add(4) & 0xFFFF));
    }
    vec
}
