//! Ring-3 interrupt LDT descriptor builder and DOS.DLL DPMI fallback frame helpers.
//!
//! All 32-bit personalities own their own Ring-3 `USER_INT_SEL` vector tables
//! (`DOS.DLL` for DOS/Win16, `linux-vdso32.so` for 32-bit Linux). There is no
//! generic `int3; iretd` kernel fallback trampoline.

use arch_abi::eflags;
use crate::Regs;

/// Build a 32-bit Ring-3 RO+X code segment descriptor (base, byte-granularity limit).
pub const fn code32_desc(base: u32, limit: u32) -> u64 {
    let lim_lo = (limit & 0xFFFF) as u64;
    let lim_hi = ((limit >> 16) & 0x0F) as u64;
    let base_lo = (base & 0xFFFF) as u64;
    let base_mid = ((base >> 16) & 0xFF) as u64;
    let base_hi = ((base >> 24) & 0xFF) as u64;
    // Access = 0xFA (P=1, DPL=3, S=1, Code, Readable), Flags = 0x4 (D=1, G=0).
    lim_lo
        | (base_lo << 16)
        | (base_mid << 32)
        | (0xFAu64 << 40)
        | (lim_hi << 48)
        | (0x4u64 << 52)
        | (base_hi << 56)
}

/// Pop the 4-byte vector number + 12-byte 32-bit IRET frame left on `[SS:SP]`
/// by `dpmi_host`'s `dpmi_vec_fallback` (`0x0800`), restore the caller's exact
/// `CS:EIP/ESP/EFLAGS`, and return the vector number.
pub fn pop_dpmi_vec_fallback<A: crate::Core>(
    machine: &mut A,
    ldt: &[u64],
    regs: &mut Regs,
) -> u8 {
    let ss = regs.stack_seg();
    let (ss_base, ss_big) = if ss & 4 != 0 {
        let idx = (ss >> 3) as usize;
        let desc = ldt.get(idx).copied().unwrap_or(0);
        let base = (((desc >> 16) & 0xFFFF)
            | (((desc >> 32) & 0xFF) << 16)
            | (((desc >> 56) & 0xFF) << 24)) as u32;
        (base, (desc & (1u64 << 54)) != 0)
    } else {
        (0, true)
    };
    let raw_esp = regs.sp32();
    let sp = if ss_big { raw_esp } else { raw_esp & 0xFFFF };
    let frame_addr = ss_base.wrapping_add(sp) as u64;
    let vec = (machine.read::<u32>(frame_addr) & 0xFF) as u8;
    let caller_eip = machine.read::<u32>(frame_addr + 4);
    let caller_cs = machine.read::<u32>(frame_addr + 8);
    let caller_eflags = machine.read::<u32>(frame_addr + 12);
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
    let (ss_base, ss_big) = if ss & 4 != 0 {
        let idx = (ss >> 3) as usize;
        let desc = ldt.get(idx).copied().unwrap_or(0);
        let base = (((desc >> 16) & 0xFFFF)
            | (((desc >> 32) & 0xFF) << 16)
            | (((desc >> 56) & 0xFF) << 24)) as u32;
        (base, (desc & (1u64 << 54)) != 0)
    } else {
        (0, true)
    };
    let raw_esp = regs.sp32();
    let sp = if ss_big { raw_esp } else { raw_esp & 0xFFFF };
    let frame_addr = ss_base.wrapping_add(sp) as u64;
    let vec = (machine.read::<u32>(frame_addr) & 0xFF) as u8;
    if ss_big {
        regs.set_sp32(sp.wrapping_add(4));
    } else {
        regs.set_sp32((raw_esp & !0xFFFF) | (sp.wrapping_add(4) & 0xFFFF));
    }
    vec
}
