//! Ring-3 bounded x86 burst interpreter for DOS VGA/GUS port-output and planar
//! VGA write loops. Runs natively in the guest address space (`DOS.DLL`),
//! buffering device operations into `DLL_BURST_BUF_ADDR` and committing them
//! atomically to the kernel via `SYS_SIGRETURN(1)`.

use arch_abi::eflags::VM_FLAG;
use arch_abi::interpreter::{self, Access, SegmentView, Segments, Stop};
use arch_abi::vm::UserPfContext;
use arch_abi::{IoSize, Regs};
use dos_abi::{
    BURST_MODE_IO, BURST_MODE_PLANAR, BurstCtx, BurstOp, DLL_BURST_BUF_ADDR, DLL_BURST_CTX_ADDR,
    DLL_BURST_MAX_OPS, DLL_USER_PF_CTX_ADDR, FAST_FILE_MAP_BASE, USER_CS, USER_DS,
    VGA_USER_REGS_BASE, VGA_USER_VRAM_BASE,
};

use crate::{SYS_SIGRETURN, ldt_read_sel, os_syscall3};

const LOOKAHEAD: usize = 32;
const MAX_WORK: usize = 4096;

fn is_batchable_port(port: u16, gus_base: u16) -> bool {
    if matches!(port, 0x3C8 | 0x3C9) {
        return true;
    }
    if gus_base != 0 {
        let off = port.wrapping_sub(gus_base);
        if matches!(off, 0x103 | 0x104 | 0x107) {
            return true;
        }
    }
    false
}

fn build_segments(regs: &Regs) -> Segments {
    if regs.flags32() & VM_FLAG != 0 {
        return Segments::vm86(regs);
    }
    Segments::from_regs(regs, |sel| {
        if sel & 4 != 0 {
            return ldt_read_sel(sel).and_then(SegmentView::from_descriptor);
        }
        match sel | 3 {
            USER_CS => Some(SegmentView::user_segment(0, u32::MAX, true)),
            USER_DS => Some(SegmentView::user_segment(0, u32::MAX, false)),
            _ if sel & !3 == 0x40 => Some(SegmentView::user_segment(0x400, 0xFFFF, false)),
            _ => None,
        }
    })
}

#[unsafe(no_mangle)]
pub(crate) extern "C" fn dos_burst_run() -> ! {
    let ctx_ptr = DLL_BURST_CTX_ADDR as *mut BurstCtx;
    let buf_ptr = DLL_BURST_BUF_ADDR as *mut BurstOp;
    let mut ctx = unsafe { core::ptr::read_volatile(ctx_ptr) };

    let mut regs = Regs::empty();
    regs.rax = ctx.eax as u64;
    regs.rbx = ctx.ebx as u64;
    regs.rcx = ctx.ecx as u64;
    regs.rdx = ctx.edx as u64;
    regs.rsi = ctx.esi as u64;
    regs.rdi = ctx.edi as u64;
    regs.rbp = ctx.ebp as u64;
    regs.frame.rsp = ctx.esp as u64;
    regs.frame.rip = ctx.eip as u64;
    regs.frame.rflags = ctx.eflags as u64;
    regs.frame.cs = ctx.cs as u64;
    regs.frame.ss = ctx.ss as u64;
    regs.ds = ctx.ds as u64;
    regs.es = ctx.es as u64;
    regs.fs = ctx.fs as u64;
    regs.gs = ctx.gs as u64;

    let segments = build_segments(&regs);
    let mode = ctx.mode;
    let gus_base = ctx.gus_base;
    let ap_start = ctx.aperture_start as u64;
    let ap_end = ctx.aperture_end as u64;
    let count = core::cell::Cell::new(0usize);

    let _stop = interpreter::run_segmented_io(
        &mut regs,
        &segments,
        LOOKAHEAD,
        MAX_WORK,
        |access, address, bytes| {
            let len = bytes.len() as u64;
            let Some(end) = address.checked_add(len) else {
                return Err(Stop::Unsupported);
            };
            // Never allow guest bursts to touch DOS.DLL, fast-file maps, or high memory.
            if end > FAST_FILE_MAP_BASE as u64 {
                return Err(Stop::Unsupported);
            }
            if ap_end > ap_start && end > ap_start && address < ap_end {
                if mode != BURST_MODE_PLANAR
                    || access != Access::Write
                    || address < ap_start
                    || end > ap_end
                {
                    return Err(Stop::Unsupported);
                }
                let cur = count.get();
                if cur + bytes.len() > DLL_BURST_MAX_OPS {
                    return Err(Stop::Budget);
                }
                let base_off = (address - ap_start) as u16;
                for (i, &b) in bytes.iter().enumerate() {
                    unsafe {
                        core::ptr::write(
                            buf_ptr.add(cur + i),
                            BurstOp {
                                target: base_off.wrapping_add(i as u16),
                                value: b,
                                _pad: 0,
                            },
                        );
                    }
                }
                count.set(cur + bytes.len());
                return Ok(true);
            }
            match access {
                Access::Fetch | Access::Read { .. } => unsafe {
                    core::ptr::copy_nonoverlapping(
                        address as u32 as *const u8,
                        bytes.as_mut_ptr(),
                        bytes.len(),
                    );
                },
                Access::Write => unsafe {
                    core::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        address as u32 as *mut u8,
                        bytes.len(),
                    );
                },
            }
            Ok(false)
        },
        |port, size: IoSize, value| {
            if mode != BURST_MODE_IO || !is_batchable_port(port, gus_base) {
                return Err(Stop::Unsupported);
            }
            let n = size.bytes() as usize;
            let cur = count.get();
            if cur + n > DLL_BURST_MAX_OPS {
                return Err(Stop::Budget);
            }
            for i in 0..n {
                unsafe {
                    core::ptr::write(
                        buf_ptr.add(cur + i),
                        BurstOp {
                            target: port.wrapping_add(i as u16),
                            value: ((value >> (i * 8)) & 0xFF) as u8,
                            _pad: 0,
                        },
                    );
                }
            }
            count.set(cur + n);
            Ok(true)
        },
    );

    ctx.eax = regs.rax as u32;
    ctx.ebx = regs.rbx as u32;
    ctx.ecx = regs.rcx as u32;
    ctx.edx = regs.rdx as u32;
    ctx.esi = regs.rsi as u32;
    ctx.edi = regs.rdi as u32;
    ctx.ebp = regs.rbp as u32;
    ctx.esp = regs.frame.rsp as u32;
    ctx.eip = regs.frame.rip as u32;
    ctx.eflags = regs.frame.rflags as u32;
    ctx.count = count.get() as u32;
    unsafe { core::ptr::write_volatile(ctx_ptr, ctx) };

    let _ = os_syscall3(SYS_SIGRETURN, 1, 0, 0);
    loop {
        unsafe { core::arch::asm!("ud2", options(noreturn)) };
    }
}

/// Direct Ring-0 → Ring-3 `#PF` handler for trapped planar VGA accesses
/// (`0xA0000..0xB0000`). Runs `arch_abi::interpreter::run_segmented` directly
/// against `VGA_USER_VRAM_BASE` and `VGA_USER_REGS_BASE` in Ring 3, returning
/// to the guest via `INT 0xDE` (`RESUME_USER_FRAME_VECTOR`, 0 KVM exits).
#[unsafe(no_mangle)]
pub(crate) extern "C" fn dos_user_pf_run() -> ! {
    let ctx_ptr = DLL_USER_PF_CTX_ADDR as *mut UserPfContext;
    let mut ctx = unsafe { core::ptr::read_volatile(ctx_ptr) };
    let vga_regs = unsafe { &*(VGA_USER_REGS_BASE as *const planar::Registers) };

    // Fast Ring-3 OUT reflection (`fault_addr = 0xFFFF_0000 | port`, `err_code = size`).
    if ctx.fault_addr >= 0xFFFF_0000 {
        let port = (ctx.fault_addr & 0xFFFF) as u16;
        let ok = match ctx.err_code {
            1 => vga_regs.mask_out(port, ctx.eax as u16, false),
            2 => vga_regs.mask_out(port, ctx.eax as u16, true),
            _ => false,
        };
        let declined: u32 = if ok { 0 } else { 1 };
        unsafe {
            core::arch::asm!("int 0xDE", in("eax") declined, options(noreturn));
        }
    }

    let mut regs = Regs::empty();
    regs.rax = ctx.eax as u64;
    regs.rbx = ctx.ebx as u64;
    regs.rcx = ctx.ecx as u64;
    regs.rdx = ctx.edx as u64;
    regs.rsi = ctx.esi as u64;
    regs.rdi = ctx.edi as u64;
    regs.rbp = ctx.ebp as u64;
    regs.frame.rsp = ctx.esp as u64;
    regs.frame.rip = ctx.eip as u64;
    regs.frame.rflags = ctx.eflags as u64;
    regs.frame.cs = ctx.cs as u64;
    regs.frame.ss = ctx.ss as u64;
    regs.ds = ctx.ds as u64;
    regs.es = ctx.es as u64;
    regs.fs = ctx.fs as u64;
    regs.gs = ctx.gs as u64;

    let orig_ip = ctx.eip;
    let segments = build_segments(&regs);
    let planes = planar::Memory::from_bytes(unsafe {
        core::slice::from_raw_parts(
            VGA_USER_VRAM_BASE as *const core::sync::atomic::AtomicU8,
            4 * 65536,
        )
    });
    struct PfBus<'a> {
        vga_regs: &'a planar::Registers,
        planes: planar::Memory<'a>,
        sequential: Option<planar::SequentialWrite>,
    }
    impl<'a> interpreter::Bus for PfBus<'a> {
        #[inline(always)]
        fn transfer(&mut self, access: Access, address: u64, bytes: &mut [u8]) -> Result<bool, Stop> {
            const AP_START: u64 = 0xA0000;
            const AP_END: u64 = 0xB0000;
            let len = bytes.len() as u64;
            let Some(end) = address.checked_add(len) else {
                return Err(Stop::Unsupported);
            };
            if end > FAST_FILE_MAP_BASE as u64 {
                return Err(Stop::Unsupported);
            }
            if end > AP_START && address < AP_END {
                if access == Access::Fetch || address < AP_START || end > AP_END {
                    return Err(Stop::Unsupported);
                }
                if let Access::Read { destination: Some(target) } = access
                    && (target < AP_START || target + len > AP_END)
                {
                    return Err(Stop::Unsupported);
                }
                let offset = (address - AP_START) as usize;
                if access == Access::Write
                    && let Some(write) = self.sequential
                {
                    write.write(self.planes, offset, bytes.len(), |i| bytes[i]);
                    return Ok(true);
                }
                for (i, byte) in bytes.iter_mut().enumerate() {
                    if access == Access::Write {
                        self.vga_regs.write(self.planes, offset + i, *byte);
                    } else {
                        *byte = self.vga_regs.read(self.planes, offset + i);
                    }
                }
                return Ok(true);
            }
            match access {
                Access::Fetch | Access::Read { .. } => unsafe {
                    core::ptr::copy_nonoverlapping(
                        address as u32 as *const u8,
                        bytes.as_mut_ptr(),
                        bytes.len(),
                    );
                },
                Access::Write => unsafe {
                    core::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        address as u32 as *mut u8,
                        bytes.len(),
                    );
                },
            }
            Ok(false)
        }

        #[inline(always)]
        fn port_out(&mut self, port: u16, size: IoSize, value: u32) -> Result<bool, Stop> {
            let word = match size {
                IoSize::Byte => false,
                IoSize::Word => true,
                IoSize::Dword => return Err(Stop::Unsupported),
            };
            if self.vga_regs.mask_out(port, value as u16, word) {
                self.sequential = self.vga_regs.sequential_write();
                Ok(true)
            } else {
                Err(Stop::Unsupported)
            }
        }
    }

    let mut bus = PfBus {
        vga_regs,
        planes,
        sequential: vga_regs.sequential_write(),
    };
    const PF_MAX_WORK: usize = 2048;

    let _stop = interpreter::run_bus(&mut regs, &segments, LOOKAHEAD, PF_MAX_WORK, &mut bus);

    let unchanged = regs.frame.rip as u32 == orig_ip
        && regs.rcx as u32 == ctx.ecx
        && regs.rdi as u32 == ctx.edi
        && regs.rsi as u32 == ctx.esi;
    let declined: u32 = if unchanged {
        1
    } else {
        ctx.eax = regs.rax as u32;
        ctx.ebx = regs.rbx as u32;
        ctx.ecx = regs.rcx as u32;
        ctx.edx = regs.rdx as u32;
        ctx.esi = regs.rsi as u32;
        ctx.edi = regs.rdi as u32;
        ctx.ebp = regs.rbp as u32;
        ctx.esp = regs.frame.rsp as u32;
        ctx.eip = regs.frame.rip as u32;
        ctx.eflags = regs.frame.rflags as u32;
        unsafe { core::ptr::write_volatile(ctx_ptr, ctx) };
        0
    };
    unsafe {
        core::arch::asm!(
            "int 0xDE",
            in("eax") declined,
            options(noreturn),
        );
    }
}
