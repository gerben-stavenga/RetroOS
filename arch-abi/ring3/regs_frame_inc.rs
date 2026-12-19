//! Emit `regs_frame.inc`: the `Regs` dump layout for ring-3 asm, from the
//! one Rust definition so the two cannot drift.
use arch_abi::{Frame64, Regs};
use core::mem::offset_of;

fn main() {
    let frame = offset_of!(Regs, frame);
    let fields = [
        ("GS", offset_of!(Regs, gs)),
        ("FS", offset_of!(Regs, fs)),
        ("ES", offset_of!(Regs, es)),
        ("DS", offset_of!(Regs, ds)),
        ("RDI", offset_of!(Regs, rdi)),
        ("RSI", offset_of!(Regs, rsi)),
        ("RBP", offset_of!(Regs, rbp)),
        ("CR2", offset_of!(Regs, cr2)),
        ("RBX", offset_of!(Regs, rbx)),
        ("RDX", offset_of!(Regs, rdx)),
        ("RCX", offset_of!(Regs, rcx)),
        ("RAX", offset_of!(Regs, rax)),
        ("INT_NUM", offset_of!(Regs, int_num)),
        ("ERR_CODE", offset_of!(Regs, err_code)),
        ("RIP", frame + offset_of!(Frame64, rip)),
        ("CS", frame + offset_of!(Frame64, cs)),
        ("RFLAGS", frame + offset_of!(Frame64, rflags)),
        ("RSP", frame + offset_of!(Frame64, rsp)),
        ("SS", frame + offset_of!(Frame64, ss)),
    ];
    println!("; Generated from arch_abi::Regs by //arch-abi:regs_frame_inc. Do not edit.");
    println!("%define REGS_SIZE {}", core::mem::size_of::<Regs>());
    println!("%define REGS_FRAME_STACK_SIZE {}", arch_abi::trap_config::REGS_FRAME_STACK_SIZE);
    for (name, offset) in fields {
        println!("%define REGS_{name} {offset}");
    }
}
