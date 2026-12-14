//! Narrow interrupt frames share their register prefix with Regs. Convert
//! only the overlapping tail and normalize unsaved high words in place.
#![forbid(unsafe_code)]
use arch_abi::{Frame64, Regs, eflags};

/// Hybrid 32-bit entry layout. Assembly saves the segments and general
/// registers in the low halves of their canonical `Regs` slots, then leaves a
/// 28-byte expansion gap before the native dword interrupt/IRET tail. Rust
/// widens only that tail for cross-privilege entries. Same-ring ring-0 entries
/// return before widening: their ESP/SS slots do not describe saved registers.
///
/// VM86 segs (es, ds, fs, gs) the CPU pushes above the IRET frame for VM86
/// entries are *not* part of `Raw32` — they form the second component of the
/// 32-bit `StackFrame` arm `Frame32`, meaningful only when EFLAGS.VM is
/// set on entry/exit.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Raw32 {
    pub gs: u64,
    pub fs: u64,
    pub es: u64,
    pub ds: u64,
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub edi: u64,
    pub esi: u64,
    pub ebp: u64,
    pub esp_dummy: u64,
    pub ebx: u64,
    pub edx: u64,
    pub ecx: u64,
    pub eax: u64,
    pub _expand: [u8; 28],
    pub int_num: u32,
    pub err_code: u32,
    pub eip: u32,
    pub cs: u32,
    pub eflags: u32,
    pub esp: u32,
    pub ss: u32,
}

/// 4 VM86 segment selectors the CPU pushes above the IRET frame on a VM86
/// trap. Values describe registers only when EFLAGS.VM is set; otherwise
/// kernel-stack residue.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Vm86Segs {
    pub es: u32,
    pub ds: u32,
    pub fs: u32,
    pub gs: u32,
}

/// Explicit C layout: the reserved VM86 words immediately follow Raw32.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Frame32 {
    pub raw: Raw32,
    pub vm86: Vm86Segs,
}

const _: () = {
    assert!(core::mem::offset_of!(Frame32, vm86) == 216);
    assert!(core::mem::size_of::<Raw32>() == core::mem::size_of::<Regs>());
    assert!(core::mem::offset_of!(Raw32, int_num) == 188);
    assert!(core::mem::offset_of!(Raw32, cs) == 200);
    assert!(core::mem::offset_of!(Raw32, gs) == core::mem::offset_of!(Regs, gs));
    assert!(core::mem::offset_of!(Raw32, edi) == core::mem::offset_of!(Regs, rdi));
    assert!(core::mem::offset_of!(Raw32, eax) == core::mem::offset_of!(Regs, rax));
};

pub(crate) struct Tail {
    vector: u32,
    error: u32,
    frame: Frame64,
    vm: Option<Vm86Segs>,
}

impl Frame32 {
    pub(crate) fn expand(&mut self) -> Tail {
        let raw = &mut self.raw;
        for selector in [&mut raw.gs, &mut raw.fs, &mut raw.es, &mut raw.ds] {
            *selector &= 0xffff;
        }
        for reg in [
            &mut raw.r15,
            &mut raw.r14,
            &mut raw.r13,
            &mut raw.r12,
            &mut raw.r11,
            &mut raw.r10,
            &mut raw.r9,
            &mut raw.r8,
            &mut raw.esp_dummy,
        ] {
            *reg = 0;
        }
        for reg in
            [&mut raw.edi, &mut raw.esi, &mut raw.ebp, &mut raw.ebx, &mut raw.edx, &mut raw.ecx, &mut raw.eax]
        {
            *reg &= 0xffff_ffff;
        }
        let (vector, error, ip, cs, flags, sp, ss) =
            (raw.int_num, raw.err_code, raw.eip, raw.cs, raw.eflags, raw.esp, raw.ss);
        Tail {
            vector,
            error,
            frame: Frame64 { rip: ip as u64, cs: cs as u64, rflags: flags as u64, rsp: sp as u64, ss: ss as u64 },
            vm: (flags & eflags::VM_FLAG != 0).then(|| self.vm86),
        }
    }

    pub(crate) fn pack(&mut self, regs: &Regs) {
        let raw = &mut self.raw;
        let vm = regs.frame.rflags & u64::from(eflags::VM_FLAG) != 0;
        if vm {
            raw.gs = 0;
            raw.fs = 0;
            raw.es = 0;
            raw.ds = 0;
        }
        raw.int_num = regs.int_num as u32;
        raw.err_code = regs.err_code as u32;
        raw.eip = regs.frame.rip as u32;
        raw.cs = regs.frame.cs as u32;
        raw.eflags = regs.frame.rflags as u32;
        raw.esp = regs.frame.rsp as u32;
        raw.ss = regs.frame.ss as u32;
        if vm {
            self.vm86 = Vm86Segs { es: regs.es as u32, ds: regs.ds as u32, fs: regs.fs as u32, gs: regs.gs as u32 };
        }
    }
}

impl Tail {
    pub(crate) fn apply(self, regs: &mut Regs) {
        regs.int_num = self.vector as u64;
        regs.err_code = self.error as u64;
        regs.frame = self.frame;
        if let Some(vm) = self.vm {
            regs.es = vm.es as u64;
            regs.ds = vm.ds as u64;
            regs.fs = vm.fs as u64;
            regs.gs = vm.gs as u64;
        }
    }
}
