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
    /// `stack_page` is a page-aligned 4 KiB user page (normally the libOS's
    /// linked `//arch-abi:regs_page`; arch asserts the alignment, so the dump
    /// is always within one page). On a 32-bit/VM86
    /// exception when `SS:ESP` is not already inside `[stack_page, stack_page + 4096]`
    /// (with flat `SS == USER_DS`), `arch` writes the interrupted [`Regs`]
    /// (`int_num`, `err_code`, `cr2` filled in) at the top of `stack_page`
    /// (`stack_page + 4096 - REGS_FRAME_STACK_SIZE`) and jumps to
    /// `USER_CS : entry_eip` with flat `USER_DS` segments, `ESP` pointing at
    /// the dump, and `EAX = vector`.
    pub handler32: Option<(u32, u32)>,

    /// 64-bit Ring-3 exception handler: `(entry_rip, stack_page)`.
    ///
    /// `stack_page` is a page-aligned 4 KiB user page (asserted). On a 64-bit exception
    /// when `RSP` is not already inside `[stack_page, stack_page + 4096]`,
    /// `arch` writes [`Regs`] at the top of `stack_page` (16-byte aligned) and
    /// jumps to `USER_CS64 : entry_rip` with `RSP = RDI = frame_va` and
    /// `RSI = vector`.
    pub handler64: Option<(u64, u64)>,

    /// Optional 32-bit user VA of a 4-byte `VIF`/`VIP` word synced with
    /// hardware `RFLAGS.{VIF,VIP}` across Ring-3 execution (VM86/DPMI).
    pub vcpu_va: Option<u32>,
}

impl UserTrapConfig {
    /// Arch's install-time check of the kernel's request: handler pages are
    /// page-aligned, so a reflection dump never spans two pages.
    pub fn assert_well_formed(&self) {
        if let Some((_, page)) = self.handler32 {
            assert!(u64::from(page) % PAGE_SIZE as u64 == 0, "handler32 stack page {page:#x} not page-aligned");
        }
        if let Some((_, page)) = self.handler64 {
            assert!(page % PAGE_SIZE as u64 == 0, "handler64 stack page {page:#x} not page-aligned");
        }
    }
}


/// Hardware `VIF` / `VIP` bits carried in [`UserTrapConfig::vcpu_va`].
pub const VCPU_BITS: u32 = crate::eflags::VIF_FLAG | crate::eflags::VIP_FLAG;

/// Bytes reserved at the top of a handler's `stack_page` for the [`Regs`]
/// dump (27 × `u64` = 216, rounded to 16).
pub const REGS_FRAME_STACK_SIZE: u64 = (216 + 15) & !15;

#[cfg(not(charon_extract))]
const _: () = assert!(core::mem::size_of::<Regs>() == 216);

/// True iff `rsp` lies on the 4 KiB handler stack page `[stack_page, stack_page + 4096]`.
///
/// Used as the re-entrancy guard: if a trap occurs while `RSP` is already on
/// the handler's own stack page, `arch` does not reflect again and instead
/// returns [`crate::KernelEvent::Exception`] to the kernel.
#[inline]
pub const fn in_stack_page(rsp: u64, stack_page: u64) -> bool {
    rsp >= stack_page && rsp <= stack_page.saturating_add(PAGE_SIZE as u64)
}
