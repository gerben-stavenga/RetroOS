//! Shared 1-page Ring-3 `int3; iretd` backfill trampoline for `USER_INT_SEL`.
//!
//! When the global 32-bit IDT vectors `0x14..=0xDF` are Ring-3 trap gates
//! targeting `LDT[USER_INT_LDT_IDX] : (v * 8)`, any 32-bit personality that
//! does not yet have a full userspace handler (Linux32, OS/2, Windows/Win16)
//! installs this shared read-only page in `LDT[USER_INT_LDT_IDX]`.
//!
//! Each 8-byte slot `v * 8` holds `int3; iretd; nop*6`. When `int3` traps to
//! the kernel with `CS == USER_INT_SEL`, `translate_trampoline_int3` pops the
//! 12-byte 32-bit IRET frame from the caller's stack, restores the caller's
//! exact `CS:EIP/SS:ESP/EFLAGS`, and returns `Some(v)` so the personality
//! receives an unmodified `KernelEvent::SoftInt(v)`.

use alloc::vec::Vec;
use arch_abi::eflags;
use arch_abi::{USER_INT_LDT_IDX, USER_INT_SEL};
use crate::Regs;

/// Virtual address where personalities map the shared 4 KiB trampoline page:
/// the top page just below the 3 GiB kernel split (`0xC000_0000`), above
/// `elf::USER_STACK_TOP` (`0xBFFF_0000`).
pub const TRAMPOLINE_VA: u32 = 0xBFFF_F000;
const _: () = assert!(
    arch_abi::landing::FIXED_END <= TRAMPOLINE_VA as u64
        && (TRAMPOLINE_VA as u64) + 4096 <= arch_abi::landing::RESERVED_END
);

#[repr(C, align(4096))]
struct TrampolinePage([u8; 4096]);

const fn build_trampoline() -> TrampolinePage {
    let mut page = [0x90u8; 4096];
    let mut v = 0usize;
    while v < 256 {
        page[v * 8] = 0xCC;     // int3
        page[v * 8 + 1] = 0xCF; // iretd
        v += 1;
    }
    TrampolinePage(page)
}

static TRAMPOLINE_IMAGE: TrampolinePage = build_trampoline();

fn shared_trampoline_ptr() -> core::ptr::NonNull<u8> {
    #[cfg(target_arch = "x86")]
    {
        core::ptr::NonNull::new(TRAMPOLINE_IMAGE.0.as_ptr() as *mut u8).unwrap()
    }
    #[cfg(not(target_arch = "x86"))]
    {
        use core::sync::atomic::{AtomicPtr, Ordering};
        static BACKING: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
        let ptr = BACKING.load(Ordering::Acquire);
        if !ptr.is_null() {
            return core::ptr::NonNull::new(ptr).unwrap();
        }
        let alloc = crate::kernel::phys_mm::alloc_shared_pages(1);
        unsafe {
            core::ptr::copy_nonoverlapping(TRAMPOLINE_IMAGE.0.as_ptr(), alloc.as_ptr(), 4096);
        }
        match BACKING.compare_exchange(
            core::ptr::null_mut(),
            alloc.as_ptr(),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => alloc,
            Err(existing) => core::ptr::NonNull::new(existing).unwrap(),
        }
    }
}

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

fn map_trampoline<A: crate::Core>(machine: &mut A) {
    unsafe {
        crate::kernel::platform::map_shared_ro_pages(
            machine,
            (TRAMPOLINE_VA as usize) / 4096,
            shared_trampoline_ptr(),
            1,
        );
    }
}

/// Map the shared trampoline page at `TRAMPOLINE_VA` (RO+X) and install its
/// descriptor into `ldt[USER_INT_LDT_IDX]`.
pub fn install<A: crate::Core>(machine: &mut A, ldt: &mut Vec<u64>) {
    if ldt.len() <= USER_INT_LDT_IDX {
        ldt.resize(USER_INT_LDT_IDX + 1, 0);
    }
    ldt[USER_INT_LDT_IDX] = code32_desc(TRAMPOLINE_VA, 0x0FFF);
    map_trampoline(machine);
}

/// Map the shared trampoline page and return a minimal 8-entry LDT for
/// personalities (like 32-bit Linux) that don't otherwise maintain an LDT.
pub fn install_minimal<A: crate::Core>(machine: &mut A) -> [u64; USER_INT_LDT_IDX + 1] {
    let mut ldt = [0u64; USER_INT_LDT_IDX + 1];
    ldt[USER_INT_LDT_IDX] = code32_desc(TRAMPOLINE_VA, 0x0FFF);
    map_trampoline(machine);
    ldt
}

/// If `regs` trapped on an `int3` (`0xCC`) inside a `USER_INT_SEL` 8-byte
/// vector slot (`EIP == v * 8 + 1`, `v < 256`), pop the 12-byte 32-bit IRET
/// frame pushed by the Ring-3 trap gate, restore the caller's exact
/// `CS:EIP/ESP/EFLAGS`, and return `Some(v)`.
pub fn translate_trampoline_int3<A: crate::Core>(
    machine: &mut A,
    ldt: &[u64],
    regs: &mut Regs,
) -> Option<u8> {
    if regs.mode() == crate::UserMode::VM86 || regs.code_seg() != USER_INT_SEL {
        return None;
    }
    let ip = regs.ip32();
    if ip == 0 || ip > 256 * 8 || (ip & 7) != 1 {
        return None;
    }
    let vec = ((ip - 1) / 8) as u8;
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
    let caller_eip = machine.read::<u32>(frame_addr);
    let caller_cs = machine.read::<u32>(frame_addr + 4);
    let caller_eflags = machine.read::<u32>(frame_addr + 8);
    regs.set_ip32(caller_eip);
    regs.set_cs32(caller_cs & 0xFFFF);
    // Preserve host-managed VIF/VIP/IOPL/VM bits while restoring user status flags.
    let host_bits = eflags::VM_FLAG | eflags::VIF_FLAG | eflags::VIP_FLAG | eflags::IOPL_MASK | eflags::IF_FLAG;
    let merged_flags = (regs.flags32() & host_bits) | (caller_eflags & !host_bits);
    regs.set_flags32(merged_flags);
    if ss_big {
        regs.set_sp32(sp.wrapping_add(12));
    } else {
        regs.set_sp32((raw_esp & !0xFFFF) | (sp.wrapping_add(12) & 0xFFFF));
    }
    Some(vec)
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
