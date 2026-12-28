//! Trap vector constants, IRQ controller enum, and Ring-0 entry classification.
#![forbid(unsafe_code)]

pub const VEC_DEBUG: u64 = 1;
pub const VEC_BREAKPOINT: u64 = 3;
pub const VEC_NP: u64 = 11;
pub const VEC_PF: u64 = 14;
pub const LAST_EXCEPTION: u64 = 0x13;
pub const SYSCALL: u64 = 256;
pub const IDT_ENTRIES: usize = 64;
const LAST_IDT_VECTOR: u64 = IDT_ENTRIES as u64 - 1;

pub const HW_IRQ_FIRST: u64 = 0x20;
pub const HW_IRQ_LAST: u64 = 0x3E;
pub const SPURIOUS_IRQ: u64 = 0x3F;

pub const fn is_hw_irq(vector: u64) -> bool {
    vector >= HW_IRQ_FIRST && vector <= HW_IRQ_LAST
}

pub fn normalize_vector_core(raw: u64) -> u64 {
    if raw == SYSCALL { SYSCALL } else { raw & LAST_IDT_VECTOR }
}

/// Active interrupt controller mode for Ring-0 ACK/mask.
#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum IrqController {
    None = 0,
    Pic = 1,
    Apic = 2,
    ApicX2 = 3,
}

/// Execution privilege domain derived from CPU frame state.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Privilege {
    Arch,
    Kernel,
    Guest,
}

pub const fn privilege_from_raw(vm86: bool, cs: u64) -> Privilege {
    if vm86 || (cs & 3) == 3 {
        Privilege::Guest
    } else if (cs & 3) == 0 {
        Privilege::Arch
    } else {
        Privilege::Kernel
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EntryPath {
    Resume,
    Fixup,
    Nested { vector: u64, dump_stack: bool },
    Dispatch(Privilege),
}

pub fn entry_path(raw: u64, cs: u64, vm86: bool, wide: bool) -> EntryPath {
    let vector = normalize_vector_core(raw);
    let from = privilege_from_raw(vm86, cs);
    match (from, vector) {
        (Privilege::Arch, SPURIOUS_IRQ) => EntryPath::Resume,
        (_, SPURIOUS_IRQ) => EntryPath::Fixup,
        (Privilege::Arch, _) => EntryPath::Nested {
            vector,
            dump_stack: !wide && vector != VEC_PF && !is_hw_irq(vector),
        },
        _ => EntryPath::Dispatch(from),
    }
}
