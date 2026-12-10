//! Linux x86-64 fixed-address calls, redirected on instruction-fetch faults
//! into Ring-3 `linux-vdso.so` trampolines (zero `GuestBytes`).
//! Keep these addresses unmapped: data accesses and non-entry instruction
//! addresses must still fault.
use super::vdso;
use crate::{Regs, UserMode};

const USER_END: u64 = 0xc0000000;

fn output_ok(pointer: u64, bytes: u64) -> bool {
    pointer == 0
        || pointer
            .checked_add(bytes)
            .is_some_and(|end| end <= USER_END)
}

fn entry(regs: &Regs, address: u64) -> Option<u32> {
    // User instruction fetch, not a data access, write or kernel fault.
    if regs.mode() != UserMode::Mode64
        || regs.err_code & 0x16 != 0x14
        || regs.frame.rip != address
    {
        return None;
    }
    match regs.frame.rip {
        0xffff_ffff_ff60_0000 => Some(0),
        0xffff_ffff_ff60_0400 => Some(1),
        0xffff_ffff_ff60_0800 => Some(2),
        _ => None,
    }
}

pub(super) fn emulate(vdso_base: usize, regs: &mut Regs, address: u64) -> bool {
    if vdso_base == 0 {
        return false;
    }
    let Some(number) = entry(regs, address) else {
        return false;
    };
    let stack = regs.frame.rsp;
    if stack == 0 || !output_ok(stack, 8) {
        return false;
    }
    let (first_size, second_size) = match number {
        0 => (16, 8),
        1 => (8, 0),
        _ => (4, 4),
    };
    if !output_ok(regs.rdi, first_size) || (second_size != 0 && !output_ok(regs.rsi, second_size)) {
        return false;
    }
    regs.frame.rip = vdso::vsyscall_rip(vdso_base, number);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_user_instruction_entries_are_emulated() {
        let mut regs = Regs::empty();
        regs.frame.cs = 0x33;
        regs.frame.rip = 0xffff_ffff_ff60_0800;
        regs.err_code = 0x14;
        assert_eq!(entry(&regs, 0xffff_ffff_ff60_0800), Some(2));
        for error in [0, 4, 0x10, 0x16] {
            regs.err_code = error;
            assert_eq!(entry(&regs, 0xffff_ffff_ff60_0800), None);
        }
        regs.err_code = 0x14;
        for rip in [0xffff_ffff_ff60_0801, 0xffff_ffff_ff60_0c00, 0xff60_0800] {
            regs.frame.rip = rip;
            assert_eq!(entry(&regs, rip), None);
        }
        assert!(output_ok(0, 16));
        assert!(output_ok(USER_END - 4, 4));
        assert!(!output_ok(USER_END - 3, 4));
        assert!(!output_ok(u64::MAX, 8));
    }
}
