//! The kernel's sensitive-instruction decoder, for personalities without a
//! ring-3 `#GP` handler.
//!
//! Ring 0 never decodes a `#GP`: it routes it from registers
//! (`trap_core::gp_route`) and, when the process installed no exception-13
//! handler (or the code is flat), returns `KernelEvent::Fault` with EIP on
//! the instruction. DOS decodes in DOS.DLL (`lib/dos/gp.rs`); the native
//! BIOS bridge (`core_bios`), OS/2 and Win16 run here instead: [`resolve`]
//! turns such a fault into the event the instruction stands for (`In`,
//! `Out`, `Hlt`, `SoftInt`, string I/O), or completes it (`CLI`/`STI`,
//! VM86 `PUSHF`/`POPF`/`IRET`/`INT n`) and asks to resume.
//!
//! VM86 code traps `PUSHF`/`POPF`/`INT n`/`IRET` at IOPL < 3 (and, without
//! VME, `CLI`/`STI`); protected-mode code traps only `CLI`/`STI`, port I/O
//! and `HLT`. The guest's virtual IF is VIF; the flags image it sees carries
//! it in the IF slot.

use arch_abi::eflags::{self, IF_FLAG, IOPL_MASK, OF_FLAG, RF_FLAG, VIF_FLAG, VIP_FLAG, VM_FLAG};
use arch_abi::{Regs, UserMode, X86};
use instruction::IoSize;
use crate::KernelEvent;

use super::memory::SharedPages;

/// Byte-level access to a real-mode BIOS workspace's low 1 MiB memory.
pub(crate) trait BiosMem {
    fn read_u8(&self, addr: u32) -> u8;
    fn write_u8(&mut self, addr: u32, val: u8);
    fn read_u16(&self, addr: u32) -> u16 {
        u16::from_le_bytes([self.read_u8(addr), self.read_u8(addr.wrapping_add(1))])
    }
    fn read_u32(&self, addr: u32) -> u32 {
        u32::from_le_bytes([
            self.read_u8(addr),
            self.read_u8(addr.wrapping_add(1)),
            self.read_u8(addr.wrapping_add(2)),
            self.read_u8(addr.wrapping_add(3)),
        ])
    }
    fn write_u16(&mut self, addr: u32, val: u16) {
        let b = val.to_le_bytes();
        self.write_u8(addr, b[0]);
        self.write_u8(addr.wrapping_add(1), b[1]);
    }
    fn write_u32(&mut self, addr: u32, val: u32) {
        let b = val.to_le_bytes();
        for (i, &byte) in b.iter().enumerate() {
            self.write_u8(addr.wrapping_add(i as u32), byte);
        }
    }
}

/// Real-mode memory view over `NativeBiosWorkspace` (physical page 0 + scratch
/// `SharedPages` + physical EBDA/ROM).
pub(crate) struct NativeBiosMem<'a> {
    pub scratch_base: usize,
    pub scratch_bytes: usize,
    pub scratch: &'a SharedPages,
}

impl BiosMem for NativeBiosMem<'_> {
    fn read_u8(&self, addr: u32) -> u8 {
        let a = addr as usize;
        let mut b = [0u8; 1];
        if a >= self.scratch_base && a < self.scratch_base + self.scratch_bytes {
            self.scratch.copy_from(a - self.scratch_base, &mut b);
        } else if a < 0x10_0000 {
            super::platform::read_physical_frame((a >> 12) as u64, a & 0xFFF, &mut b);
        }
        b[0]
    }
    fn write_u8(&mut self, addr: u32, val: u8) {
        let a = addr as usize;
        let b = [val];
        if a >= self.scratch_base && a < self.scratch_base + self.scratch_bytes {
            self.scratch.copy_to(a - self.scratch_base, &b);
        } else if a < 0x10_0000 {
            super::platform::write_physical_frame((a >> 12) as u64, a & 0xFFF, &b);
        }
    }
}

/// What VM86 code reads from CR0 (`mov r32, cr0`): PE, ET, PG.
const VM86_CR0: u32 = 0x8000_0011;

/// Turn an unhandled reflected exception (`landing::UNHANDLED_VA`) back into
/// the client's original registers and `KernelEvent`, and turn a handler-less
/// `#GP` fault into the event its instruction stands for (native BIOS only).
pub(crate) fn resolve_bios<A: crate::Core, M: BiosMem>(
    machine: &mut A,
    regs: &mut Regs,
    event: arch_abi::KernelEvent,
    mem: &mut M,
) -> KernelEvent {
    let event = KernelEvent::from_arch(event, regs);
    let event = restore_unhandled(machine, regs, event);
    if !matches!(event, KernelEvent::Fault) || regs.int_num != 13 || regs.err_code != 0
        || regs.mode() == UserMode::Mode64
    {
        return event;
    }
    super::memory::service(machine);
    let pending = regs.flags32() & (VIF_FLAG | VIP_FLAG) == VIF_FLAG | VIP_FLAG;
    match decode::<A, M>(mem, regs) {
        Some(KernelEvent::Fault) | None if pending => KernelEvent::Irq,
        Some(event) => event,
        None => KernelEvent::Irq,
    }
}

/// If `event` is the default `UNHANDLED_VA` stub (`int3`) reached after ring 0
/// reflected a client exception to arch-ring3, restore the client's registers
/// from `GP_RECORD_VA` and return the original `Fault` or `Exception(vector)`.
pub(crate) fn restore_unhandled<A: crate::Core>(machine: &mut A, regs: &mut Regs, event: KernelEvent) -> KernelEvent {
    if !matches!(event, KernelEvent::SoftInt(3))
        || arch_abi::landing::stub_trap(regs.frame.rip)
            != Some(arch_abi::landing::StubTrap::Unhandled)
    {
        return event;
    }
    let vector = regs.rax as u8;
    if regs.mode() == UserMode::Mode64 && regs.code_seg() == arch_abi::USER_CS64 {
        let mut saved = Regs::empty();
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                (&mut saved as *mut Regs).cast::<u8>(),
                core::mem::size_of::<Regs>(),
            )
        };
        let off = (arch_abi::landing::FAULT64_RECORD_VA - arch_abi::landing::SCRATCH_VA) as usize;
        let scratch = machine.user_page(arch_abi::UserPage::new(arch_abi::landing::SCRATCH_VA).unwrap()).unwrap();
        bytes.copy_from_slice(&scratch[off..off + bytes.len()]);
        *regs = saved;
        return if vector == 14 {
            KernelEvent::PageFault { addr: regs.cr2 }
        } else {
            KernelEvent::Exception(vector)
        };
    }
    if regs.mode() != UserMode::Mode32 || regs.code_seg() != arch_abi::USER_CS {
        return event;
    }
    let off = (arch_abi::landing::GP_RECORD_VA - arch_abi::landing::SCRATCH_VA) as usize;
    let mut bytes = [0u8; arch_abi::landing::GP_RECORD_BYTES];
    let scratch = machine.user_page(arch_abi::UserPage::new(arch_abi::landing::SCRATCH_VA).unwrap()).unwrap();
    bytes.copy_from_slice(&scratch[off..off + arch_abi::landing::GP_RECORD_BYTES]);
    let g = arch_abi::landing::GpRecord::from_bytes(&bytes);
    regs.frame.rip = u64::from(g.eip);
    regs.frame.cs = u64::from(g.cs);
    regs.frame.rflags = u64::from(g.eflags);
    regs.frame.rsp = u64::from(g.esp);
    regs.frame.ss = u64::from(g.ss);
    regs.ds = u64::from(g.ds);
    regs.es = u64::from(g.es);
    regs.fs = u64::from(g.fs);
    regs.gs = u64::from(g.gs);
    regs.rax = u64::from(g.eax);
    regs.rbx = u64::from(g.ebx);
    regs.rcx = u64::from(g.ecx);
    regs.rdx = u64::from(g.edx);
    regs.rsi = u64::from(g.esi);
    regs.rdi = u64::from(g.edi);
    regs.rbp = u64::from(g.ebp);
    regs.int_num = u64::from(vector);
    regs.err_code = u64::from(g.err);
    regs.cr2 = u64::from(g.cr2);
    if vector == 14 {
        KernelEvent::PageFault { addr: regs.cr2 }
    } else if vector == 13 && g.err == 0 {
        KernelEvent::Fault
    } else {
        KernelEvent::Exception(vector)
    }
}

/// The flags image the guest sees: the virtual IF in the IF slot.
fn guest_flags(regs: &Regs) -> u32 {
    let f = regs.flags32();
    (f & !(IF_FLAG | VIF_FLAG | VIP_FLAG)) | if f & VIF_FLAG != 0 { IF_FLAG } else { 0 }
}

/// Load a popped flags image: IOPL, VM, the real IF and VIP stay ours; IF
/// becomes the virtual IF.
fn apply_guest_flags(regs: &mut Regs, popped: u32, op32: bool, iret: bool) {
    const PRESERVED: u32 = IOPL_MASK | VM_FLAG | IF_FLAG | VIF_FLAG | VIP_FLAG;
    let old = regs.flags32();
    let popped = if op32 { popped } else { (old & 0xFFFF_0000) | (popped & 0xFFFF) };
    let mut nf = (popped & !PRESERVED) | (old & PRESERVED);
    if !op32 || !iret {
        nf &= !RF_FLAG;
    }
    if popped & IF_FLAG != 0 { nf |= VIF_FLAG } else { nf &= !VIF_FLAG }
    regs.set_flags32((nf & eflags::DEFINED_MASK) | eflags::FIXED_ONE);
}

/// A segment as `(base, 32-bit)`.
fn view<A: X86>(regs: &Regs, sel: u16) -> (u32, bool) {
    if regs.mode() == UserMode::VM86 {
        (u32::from(sel) << 4, false)
    } else {
        (A::seg_base(sel), A::seg_is_32(sel))
    }
}

struct Stack {
    base: u32,
    wide_sp: bool,
}

impl Stack {
    fn sp(&self, regs: &Regs) -> u32 {
        if self.wide_sp { regs.sp32() } else { regs.sp32() & 0xFFFF }
    }

    fn set_sp(&self, regs: &mut Regs, sp: u32) {
        if self.wide_sp {
            regs.set_sp32(sp);
        } else {
            regs.set_sp32((regs.sp32() & !0xFFFF) | (sp & 0xFFFF));
        }
    }

    fn push<M: BiosMem>(&self, mem: &mut M, regs: &mut Regs, wide: bool, val: u32) {
        let sp = self.sp(regs).wrapping_sub(if wide { 4 } else { 2 });
        self.set_sp(regs, sp);
        let at = self.base.wrapping_add(self.sp(regs));
        if wide { mem.write_u32(at, val) } else { mem.write_u16(at, val as u16) }
    }

    fn pop<M: BiosMem>(&self, mem: &M, regs: &mut Regs, wide: bool) -> u32 {
        let sp = self.sp(regs);
        let at = self.base.wrapping_add(sp);
        let val = if wide { mem.read_u32(at) } else { u32::from(mem.read_u16(at)) };
        self.set_sp(regs, sp.wrapping_add(if wide { 4 } else { 2 }));
        val
    }
}

/// Real-mode `INT vector` through the IVT.
fn vm86_int<M: BiosMem>(mem: &mut M, regs: &mut Regs, stack: &Stack, vector: u8) {
    let ivt = u32::from(vector) * 4;
    let ip = mem.read_u16(ivt);
    let cs = mem.read_u16(ivt + 2);
    let flags = guest_flags(regs);
    stack.push(mem, regs, false, flags);
    stack.push(mem, regs, false, u32::from(regs.code_seg()));
    stack.push(mem, regs, false, regs.ip32() & 0xFFFF);
    regs.clear_flag32(VIF_FLAG | eflags::TF_FLAG);
    regs.set_cs32(u32::from(cs));
    regs.set_ip32(u32::from(ip));
}

fn vm86_cr0(regs: &mut Regs, opcode: u8, modrm: u8) -> bool {
    if regs.mode() != UserMode::VM86 || !matches!(opcode, 0x20 | 0x22) || !(0xC0..=0xC7).contains(&modrm) {
        return false;
    }
    let register = match modrm & 7 {
        0 => &mut regs.rax,
        1 => &mut regs.rcx,
        2 => &mut regs.rdx,
        3 => &mut regs.rbx,
        4 => &mut regs.frame.rsp,
        5 => &mut regs.rbp,
        6 => &mut regs.rsi,
        _ => &mut regs.rdi,
    };
    if opcode == 0x20 {
        *register = (*register & !0xFFFF_FFFF) | u64::from(VM86_CR0);
        true
    } else {
        *register as u32 == VM86_CR0
    }
}

/// Decode and complete the instruction. `None`: completed, resume.
fn decode<A: X86, M: BiosMem>(mem: &mut M, regs: &mut Regs) -> Option<KernelEvent> {
    use KernelEvent as E;
    let vm86 = regs.mode() == UserMode::VM86;
    let (cs_base, cs32) = view::<A>(regs, regs.code_seg());
    let (ss_base, ss32) = view::<A>(regs, regs.stack_seg());
    let stack = Stack { base: ss_base, wide_sp: ss32 };
    let ip = regs.ip32();
    let byte = |mem: &M, i: u32| -> u8 {
        let off = ip.wrapping_add(i);
        mem.read_u8(cs_base.wrapping_add(if cs32 { off } else { off & 0xFFFF }))
    };
    let advance = |regs: &mut Regs, n: u32| {
        let next = ip.wrapping_add(n);
        regs.set_ip32(if cs32 { next } else { next & 0xFFFF });
    };

    let mut len = 0u32;
    let mut op_size = false;
    let mut addr_size = false;
    let mut rep = false;
    let opcode = loop {
        let b = byte(mem, len);
        len += 1;
        match b {
            0x66 => op_size = true,
            0x67 => addr_size = true,
            0xF2 | 0xF3 => rep = true,
            _ => break b,
        }
        if len >= 15 {
            return Some(E::Fault);
        }
    };
    let op32 = cs32 ^ op_size;
    let addr32 = cs32 ^ addr_size;
    let wide = if op32 { IoSize::Dword } else { IoSize::Word };
    let string_io = |regs: &mut Regs, event: E| {
        let count = if addr32 { regs.rcx & 0xFFFF_FFFF } else { regs.rcx & 0xFFFF };
        if !rep {
            advance(regs, len);
            Some(event)
        } else if count == 0 {
            advance(regs, len);
            None
        } else {
            // One element per event; the instruction stays put until done.
            Some(event)
        }
    };

    match opcode {
        0x0F => {
            let (op, modrm) = (byte(mem, len), byte(mem, len + 1));
            if !vm86_cr0(regs, op, modrm) {
                return Some(E::Fault);
            }
            advance(regs, len + 2);
            None
        }
        0xFA | 0xFB => {
            advance(regs, len);
            if opcode == 0xFB { regs.set_flag32(VIF_FLAG) } else { regs.clear_flag32(VIF_FLAG) }
            None
        }
        0x9C if vm86 => {
            advance(regs, len);
            let flags = guest_flags(regs);
            stack.push(mem, regs, op32, flags);
            None
        }
        0x9D if vm86 => {
            advance(regs, len);
            let flags = stack.pop(mem, regs, op32);
            apply_guest_flags(regs, flags, op32, false);
            None
        }
        0xCF if vm86 => {
            let new_ip = stack.pop(mem, regs, op32);
            let new_cs = stack.pop(mem, regs, op32) as u16;
            let flags = stack.pop(mem, regs, op32);
            if op32 && new_cs == 0 {
                return Some(E::Fault);
            }
            regs.set_ip32(if op32 { new_ip } else { new_ip & 0xFFFF });
            regs.set_cs32(u32::from(new_cs));
            apply_guest_flags(regs, flags, op32, true);
            None
        }
        0xCD if vm86 => {
            let vector = byte(mem, len);
            advance(regs, len + 1);
            if matches!(vector, 0x31 | arch_abi::TOGGLE_VM86_VECTOR) {
                Some(E::SoftInt(vector))
            } else {
                vm86_int(mem, regs, &stack, vector);
                None
            }
        }
        0xCC => {
            advance(regs, len);
            Some(E::SoftInt(3))
        }
        0xCE => {
            advance(regs, len);
            (regs.flags32() & OF_FLAG != 0).then_some(E::SoftInt(4))
        }
        0xF1 => {
            advance(regs, len);
            Some(E::SoftInt(1))
        }
        0xF4 => {
            advance(regs, len);
            Some(E::Hlt)
        }
        0xE4..=0xE7 => {
            let port = u16::from(byte(mem, len));
            advance(regs, len + 1);
            let size = if opcode & 1 == 0 { IoSize::Byte } else { wide };
            Some(if opcode <= 0xE5 { E::In { port, size } } else { E::Out { port, size } })
        }
        0xEC..=0xEF => {
            advance(regs, len);
            let port = regs.rdx as u16;
            let size = if opcode & 1 == 0 { IoSize::Byte } else { wide };
            Some(if opcode <= 0xED { E::In { port, size } } else { E::Out { port, size } })
        }
        0x6C..=0x6F => {
            let size = if opcode & 1 == 0 { IoSize::Byte } else { wide };
            let event = if opcode <= 0x6D { E::Ins { size, rep, addr32 } } else { E::Outs { size, rep, addr32 } };
            string_io(regs, event)
        }
        _ => Some(E::Fault),
    }
}
