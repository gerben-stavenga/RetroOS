//! Optional Ring-3 trap reflection configuration, owned and mapped by libOS.
//!
//! All addresses are ordinary user-space virtual addresses mapped by the kernel /
//! libOS via [`crate::Memory`]. `arch` reserves no fixed user addresses.

use crate::{PAGE_SIZE, Regs};

/// Optional Ring-3 trap reflection configuration for the active address space.
///
/// When a field is `None` (or its page is not mapped user-writable), `arch`
/// does not reflect and instead returns [`crate::KernelEvent::Exception`] to
/// the kernel.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserTrapConfig {
    /// 32-bit / VM86 Ring-3 exception handler: `(entry_eip, stack_page)`.
    ///
    /// `stack_page` is a page-aligned 4 KiB user stack. On a 32-bit/VM86
    /// exception when `SS:ESP` is not already inside `[stack_page, stack_page + 4096]`
    /// (with flat `SS == USER_DS`), `arch` writes a [`TrapFrame32`] at the top
    /// of `stack_page` (`stack_page + 4096 - TRAP_FRAME32_STACK_SIZE`) and jumps
    /// to `USER_CS : entry_eip` with flat `USER_DS` segments, `ESP` pointing at
    /// the `TrapFrame32`, and `EAX = vector`.
    pub handler32: Option<(u32, u32)>,

    /// 64-bit Ring-3 exception handler: `(entry_rip, stack_page)`.
    ///
    /// `stack_page` is a page-aligned 4 KiB user stack. On a 64-bit exception
    /// when `RSP` is not already inside `[stack_page, stack_page + 4096]`,
    /// `arch` writes [`Regs`] at the top of `stack_page` (16-byte aligned) and
    /// jumps to `USER_CS64 : entry_rip` with `RSP = RDI = frame_va` and
    /// `RSI = vector`.
    pub handler64: Option<(u64, u64)>,

    /// Base linear address of the 32-bit `INT v` landing segment (256 × 8-byte
    /// slots at `softint_base + v * 8`).
    ///
    /// - Legacy 32-bit mode: installed as GDT descriptor [`crate::LANDING_CS`]
    ///   (`DPL = 3`, 32-bit Execute/Read, base = `softint_base`, limit = `0xFFFF`).
    ///   Hardware IDT32 gates jump directly to `LANDING_CS : (v * 8)`.
    /// - Long Mode (32-bit compat): `INT v` traps to Ring 0, which pushes the
    ///   32-bit `EFLAGS, CS, EIP` frame on the guest stack and resumes at
    ///   `LANDING_CS : (v * 8)`.
    /// - `None`: `LANDING_CS` is not-present (`P = 0`).
    pub softint_base: Option<u32>,

    /// Optional 32-bit user VA of a 4-byte `VIF`/`VIP` word synced with
    /// hardware `RFLAGS.{VIF,VIP}` across Ring-3 execution (VM86/DPMI).
    pub vcpu_va: Option<u32>,
}

/// Stride in bytes between consecutive 32-bit `INT v` slots in `LANDING_CS`.
pub const SOFTINT_SLOT_STRIDE: u32 = 8;

/// Whether `INT v` from 32-bit protected-mode code gets a direct Ring-3 gate
/// in IDT32 (`LANDING_CS : (v * 8)`). Vectors `0x09`, `0x0F`, `0x11`, `0x12`
/// are BIOS interrupts to DOS whose CPU exceptions cannot occur.
pub const fn is_user_softint_gate(v: u8) -> bool {
    (v >= crate::USER_INT_VEC_START && v < crate::USER_INT_VEC_END)
        || matches!(v, 0x09 | 0x0F | 0x11 | 0x12)
}

/// Hardware `VIF` / `VIP` bits carried in [`UserTrapConfig::vcpu_va`].
pub const VCPU_BITS: u32 = crate::eflags::VIF_FLAG | crate::eflags::VIP_FLAG;

/// Interrupted 32-bit / VM86 guest state pushed at the top of `handler32`'s
/// `stack_page` before entering Ring-3 exception handling.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TrapFrame32 {
    pub eip: u32,
    pub cs: u32,
    pub eflags: u32,
    pub esp: u32,
    pub ss: u32,
    pub ds: u32,
    pub es: u32,
    pub fs: u32,
    pub gs: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub esi: u32,
    pub edi: u32,
    pub ebp: u32,
    pub vector: u32,
    pub error_code: u32,
    pub cr2: u32,
}

/// Exact byte size of [`TrapFrame32`] (19 × `u32`).
pub const TRAP_FRAME32_BYTES: usize = 76;

/// 16-byte-aligned stack reservation for [`TrapFrame32`] at the top of `stack_page`.
pub const TRAP_FRAME32_STACK_SIZE: u32 = ((TRAP_FRAME32_BYTES as u32) + 15) & !15;

/// 16-byte-aligned stack reservation for [`Regs`] (27 × `u64` = 216 bytes) at the top of `handler64`'s `stack_page`.
pub const TRAP_FRAME64_STACK_SIZE: u64 = (216 + 15) & !15;

#[cfg(not(charon_extract))]
const _: () = {
    assert!(core::mem::size_of::<TrapFrame32>() == TRAP_FRAME32_BYTES);
    assert!(core::mem::size_of::<Regs>() == 216);
};

impl TrapFrame32 {
    pub fn from_regs(regs: &Regs, vector: u8, error_code: u32, cr2: u32) -> Self {
        Self {
            eip: regs.frame.rip as u32,
            cs: regs.frame.cs as u32,
            eflags: regs.frame.rflags as u32,
            esp: regs.frame.rsp as u32,
            ss: regs.frame.ss as u32,
            ds: regs.ds as u32,
            es: regs.es as u32,
            fs: regs.fs as u32,
            gs: regs.gs as u32,
            eax: regs.rax as u32,
            ebx: regs.rbx as u32,
            ecx: regs.rcx as u32,
            edx: regs.rdx as u32,
            esi: regs.rsi as u32,
            edi: regs.rdi as u32,
            ebp: regs.rbp as u32,
            vector: u32::from(vector),
            error_code,
            cr2,
        }
    }

    pub fn to_bytes(&self) -> [u8; TRAP_FRAME32_BYTES] {
        let words = [
            self.eip, self.cs, self.eflags, self.esp, self.ss,
            self.ds, self.es, self.fs, self.gs,
            self.eax, self.ebx, self.ecx, self.edx, self.esi, self.edi, self.ebp,
            self.vector, self.error_code, self.cr2,
        ];
        let mut out = [0u8; TRAP_FRAME32_BYTES];
        let mut i = 0usize;
        while i < 19 {
            let b = words[i].to_le_bytes();
            let base = i * 4;
            out[base] = b[0];
            out[base + 1] = b[1];
            out[base + 2] = b[2];
            out[base + 3] = b[3];
            i += 1;
        }
        out
    }

    pub fn from_bytes(raw: &[u8; TRAP_FRAME32_BYTES]) -> Self {
        let w = |i: usize| u32::from_le_bytes(raw[i * 4..(i + 1) * 4].try_into().unwrap());
        Self {
            eip: w(0), cs: w(1), eflags: w(2), esp: w(3), ss: w(4),
            ds: w(5), es: w(6), fs: w(7), gs: w(8),
            eax: w(9), ebx: w(10), ecx: w(11), edx: w(12), esi: w(13), edi: w(14), ebp: w(15),
            vector: w(16), error_code: w(17), cr2: w(18),
        }
    }
}

/// True iff `rsp` lies on the 4 KiB handler stack page `[stack_page, stack_page + 4096]`.
///
/// Used as the re-entrancy guard: if a trap occurs while `RSP` is already on
/// the handler's own stack page, `arch` does not reflect again and instead
/// returns [`crate::KernelEvent::Exception`] to the kernel.
#[inline]
pub const fn in_stack_page(rsp: u64, stack_page: u64) -> bool {
    rsp >= stack_page && rsp <= stack_page.saturating_add(PAGE_SIZE as u64)
}
