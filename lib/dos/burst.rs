//! Ring-3 planar VGA `#PF`, port I/O, and VIF-learning x86 interpreter for `DOS.DLL`.

use arch_abi::eflags::{ID_FLAG, IF_FLAG, TF_FLAG, VIF_FLAG, VIP_FLAG, VM_FLAG};
use arch_abi::{Regs, landing};
use instruction::IoSize;
use x86_interp::{self as interpreter, Access, SegmentView, Segments, Stop};
use dos_abi::{
    FAST_FILE_MAP_BASE,
    LOWMEM_VM86_RESUME_ADDR, ROM_SEL, ROM_VM86_RESUME_OFF, USER_CS, USER_DS,
    VGA_USER_REGS_BASE, VGA_USER_VRAM_BASE,
};
const _: () = assert!((VGA_USER_REGS_BASE as u64) + 4096 <= landing::RESERVED_BASE);

use crate::irq::{USER_PF_CTX_DATA, dos_runtime, fallback_now_ns};

use crate::{SYS_MPROTECT, SYS_MREMAP, SYS_MUNMAP, SYS_SIGRETURN, ldt_read_sel, os_syscall3, os_syscall5};

const LOOKAHEAD: usize = 32;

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

#[inline(always)]
fn aperture_range(ap: planar::CpuAperture) -> Option<planar::ApertureRange> {
    match ap {
        planar::CpuAperture::Direct { range, .. }
        | planar::CpuAperture::Trapped { range } => Some(range),
        planar::CpuAperture::None => None,
    }
}

pub(crate) fn install_vga_aperture(ap: planar::CpuAperture) {
    match ap {
        planar::CpuAperture::None => {}
        planar::CpuAperture::Direct { range, pages } => {
            let count = usize::from(pages.min(range.end_page - range.start_page));
            if count > 0 {
                let _ = os_syscall5(
                    SYS_MREMAP,
                    VGA_USER_VRAM_BASE,
                    (count * 4096) as u32,
                    u32::from(range.start_page) * 4096,
                    1,
                    0,
                );
            }
        }
        planar::CpuAperture::Trapped { range } => {
            let count = usize::from(range.end_page - range.start_page);
            if count > 0 {
                let _ = os_syscall3(
                    SYS_MPROTECT,
                    u32::from(range.start_page) * 4096,
                    (count * 4096) as u32,
                    0,
                );
            }
        }
    }
}

pub(crate) fn apply_vga_aperture(old_ap: planar::CpuAperture, new_ap: planar::CpuAperture) {
    if old_ap == new_ap {
        return;
    }
    if aperture_range(old_ap) == aperture_range(new_ap) {
        if let (
            planar::CpuAperture::Direct { range, pages: old_pages },
            planar::CpuAperture::Direct { pages: new_pages, .. },
        ) = (old_ap, new_ap)
            && old_pages > new_pages
        {
            let _ = os_syscall3(
                SYS_MPROTECT,
                u32::from(range.start_page + new_pages) * 4096,
                u32::from(old_pages - new_pages) * 4096,
                0,
            );
        }
        install_vga_aperture(new_ap);
        return;
    }
    if let Some(old) = aperture_range(old_ap) {
        let _ = os_syscall3(
            SYS_MUNMAP,
            u32::from(old.start_page) * 4096,
            u32::from(old.end_page - old.start_page) * 4096,
            0,
        );
    }
    install_vga_aperture(new_ap);
}

fn single_plane(vga_regs: &planar::Registers, seq: Option<planar::SequentialWrite>) -> Option<usize> {
    seq?;
    match vga_regs.seq.get(2) & 0x0F {
        1 => Some(0),
        2 => Some(1),
        4 => Some(2),
        8 => Some(3),
        _ => None,
    }
}

/// Unified Ring-3 guest bus for `DOS.DLL`: flat RAM, trapped planar VGA
/// (`0xA0000..0xB0000`), and Ring-3 VGA `port_out`. Shared by planar `#PF`
/// and VIF learning.
pub(crate) struct DosBus<'a> {
    vga_regs: &'a planar::Registers,
    planes: planar::Memory<'a>,
    sequential: Option<planar::SequentialWrite>,
    single_plane: Option<usize>,
    vga_direct_start: u64,
    vga_direct_end: u64,
    vga_trapped_start: u64,
    vga_trapped_end: u64,
    mpu_base: u16,
}

impl<'a> DosBus<'a> {
    pub(crate) fn new() -> Self {
        let vga_regs = unsafe { &*(VGA_USER_REGS_BASE as *const planar::Registers) };
        let planes = planar::Memory::from_bytes(unsafe {
            core::slice::from_raw_parts(
                VGA_USER_VRAM_BASE as *const core::sync::atomic::AtomicU8,
                4 * 65536,
            )
        });
        let (vga_direct_start, vga_direct_end, vga_trapped_start, vga_trapped_end) =
            if unsafe { core::ptr::read_volatile(&dos_runtime().native_vga) != 0 } {
                // Native VGA passthrough: all of 0xA0000..0xC0000 is mapped to the card.
                (0xA0000u64, 0xC0000u64, 0u64, 0u64)
            } else if vga_regs.display() != planar::Display::Vga {
                (0xA0000u64, 0xB0000u64, 0u64, 0u64)
            } else {
                match vga_regs.cpu_aperture() {
                    planar::CpuAperture::Direct { range, pages } => {
                        let start = u64::from(range.start_page) << 12;
                        let len = u64::from(pages.min(range.end_page - range.start_page)) << 12;
                        (start, start + len, 0, 0)
                    }
                    planar::CpuAperture::Trapped { range } => {
                        (0, 0, u64::from(range.start_page) << 12, u64::from(range.end_page) << 12)
                    }
                    planar::CpuAperture::None => (0, 0, 0, 0),
                }
            };
        let sequential = vga_regs.sequential_write();
        Self {
            vga_regs,
            planes,
            sequential,
            single_plane: single_plane(vga_regs, sequential),
            vga_direct_start,
            vga_direct_end,
            vga_trapped_start,
            vga_trapped_end,
            mpu_base: 0,
        }
    }

    pub(crate) fn with_mpu(mut self, mpu_base: u16) -> Self {
        self.mpu_base = mpu_base;
        self
    }
}

impl<'a> interpreter::CpuBus for DosBus<'a> {
    #[inline(always)]
    fn irq_pending(&self) -> bool {
        unsafe { core::ptr::read_volatile(&dos_runtime().irq_deferred) != 0 }
    }

    #[inline(always)]
    fn code_ptr(&self, address: u32, min_len: usize) -> Option<*const u8> {
        let page_off = (address as usize) & 0xfff;
        if page_off + min_len > 4096 {
            return None;
        }
        let end = u64::from(address) + min_len as u64;
        if end > FAST_FILE_MAP_BASE as u64
            || (end > 0xA0000 && u64::from(address) < 0xC0000
                && (u64::from(address) < self.vga_direct_start || end > self.vga_direct_end))
        {
            return None;
        }
        Some(address as *const u8)
    }

    #[inline(always)]
    fn read_u8(&mut self, access: Access, address: u64) -> Result<(u8, bool), Stop> {
        if address < FAST_FILE_MAP_BASE as u64 && (address < 0xA0000 || address >= 0xC0000) {
            return Ok((unsafe { *(address as u32 as *const u8) }, false));
        }
        let mut b = [0u8; 1];
        let r = self.transfer(access, address, &mut b)?;
        Ok((b[0], r))
    }

    #[inline(always)]
    fn read_u16(&mut self, access: Access, address: u64) -> Result<(u16, bool), Stop> {
        if address + 2 <= FAST_FILE_MAP_BASE as u64 && (address + 2 <= 0xA0000 || address >= 0xC0000) {
            return Ok((unsafe { core::ptr::read_unaligned(address as u32 as *const u16) }, false));
        }
        let mut b = [0u8; 2];
        let r = self.transfer(access, address, &mut b)?;
        Ok((u16::from_le_bytes(b), r))
    }

    #[inline(always)]
    fn read_u32(&mut self, access: Access, address: u64) -> Result<(u32, bool), Stop> {
        if address + 4 <= FAST_FILE_MAP_BASE as u64 && (address + 4 <= 0xA0000 || address >= 0xC0000) {
            return Ok((unsafe { core::ptr::read_unaligned(address as u32 as *const u32) }, false));
        }
        let mut b = [0u8; 4];
        let r = self.transfer(access, address, &mut b)?;
        Ok((u32::from_le_bytes(b), r))
    }

    #[inline(always)]
    fn write_u8(&mut self, address: u64, value: u8) -> Result<bool, Stop> {
        if address < 0xA0000 || (address >= 0xC0000 && address < FAST_FILE_MAP_BASE as u64) {
            unsafe { *(address as u32 as *mut u8) = value; }
            return Ok(false);
        }
        if address >= self.vga_trapped_start && address < self.vga_trapped_end {
            let offset = ((address - self.vga_trapped_start) as usize) & 0xFFFF;
            if let Some(plane) = self.single_plane {
                self.planes.put((offset << 2) | plane, value);
                return Ok(true);
            }
            if let Some(write) = self.sequential {
                write.write(self.planes, offset, 1, |_| value);
                return Ok(true);
            }
            self.vga_regs.write(self.planes, offset, value);
            return Ok(true);
        }
        if address >= self.vga_direct_start && address < self.vga_direct_end {
            unsafe { *(address as u32 as *mut u8) = value; }
            return Ok(false);
        }
        if (0xA0000..0xC0000).contains(&address) {
            // Unmapped VGA hole (e.g. 0xB0000..0xB7FFF in color mode, or 0xA0000 in text mode):
            // real VGA hardware silently ignores writes outside the active GC[6] window.
            return Ok(true);
        }
        Err(Stop::Unsupported)
    }

    #[inline(always)]
    fn write_u16(&mut self, address: u64, value: u16) -> Result<bool, Stop> {
        if address + 2 <= FAST_FILE_MAP_BASE as u64 && (address + 2 <= 0xA0000 || address >= 0xC0000) {
            unsafe { core::ptr::write_unaligned(address as u32 as *mut u16, value); }
            return Ok(false);
        }
        let mut b = value.to_le_bytes();
        self.transfer(Access::Write, address, &mut b)
    }

    #[inline(always)]
    fn write_u32(&mut self, address: u64, value: u32) -> Result<bool, Stop> {
        if address + 4 <= FAST_FILE_MAP_BASE as u64 && (address + 4 <= 0xA0000 || address >= 0xC0000) {
            unsafe { core::ptr::write_unaligned(address as u32 as *mut u32, value); }
            return Ok(false);
        }
        let mut b = value.to_le_bytes();
        self.transfer(Access::Write, address, &mut b)
    }

    #[inline(never)]
    fn transfer(&mut self, access: Access, address: u64, bytes: &mut [u8]) -> Result<bool, Stop> {
        const VGA_START: u64 = 0xA0000;
        const VGA_END: u64 = 0xC0000;
        let len = bytes.len() as u64;
        let Some(end) = address.checked_add(len) else {
            return Err(Stop::Unsupported);
        };
        if end > FAST_FILE_MAP_BASE as u64 {
            return Err(Stop::Unsupported);
        }
        if end > VGA_START && address < VGA_END {
            if address >= self.vga_trapped_start && end <= self.vga_trapped_end {
                if access == Access::Fetch {
                    return Err(Stop::Unsupported);
                }
                let offset = ((address - self.vga_trapped_start) as usize) & 0xFFFF;
                if access == Access::Write {
                    if let Some(plane) = self.single_plane {
                        for (i, &b) in bytes.iter().enumerate() {
                            self.planes.put((((offset + i) & 0xFFFF) << 2) | plane, b);
                        }
                        return Ok(true);
                    }
                    if let Some(write) = self.sequential {
                        write.write(self.planes, offset, bytes.len(), |i| bytes[i]);
                        return Ok(true);
                    }
                }
                for (i, byte) in bytes.iter_mut().enumerate() {
                    if access == Access::Write {
                        self.vga_regs.write(self.planes, (offset + i) & 0xFFFF, *byte);
                    } else {
                        *byte = self.vga_regs.read(self.planes, (offset + i) & 0xFFFF);
                    }
                }
                return Ok(true);
            }
            if !(address >= self.vga_direct_start && end <= self.vga_direct_end) {
                if access == Access::Fetch {
                    return Err(Stop::Unsupported);
                }
                if address >= VGA_START && end <= VGA_END {
                    // Inactive VGA aperture hole: reads float high (0xFF), writes ignored.
                    if access != Access::Write {
                        bytes.fill(0xFF);
                    }
                    return Ok(true);
                }
                return Err(Stop::Unsupported);
            }
        }
        let ptr = address as u32;
        match access {
            Access::Fetch | Access::Read { .. } => unsafe {
                match bytes.len() {
                    1 => bytes[0] = *(ptr as *const u8),
                    2 => bytes.copy_from_slice(&core::ptr::read_unaligned(ptr as *const [u8; 2])),
                    4 => bytes.copy_from_slice(&core::ptr::read_unaligned(ptr as *const [u8; 4])),
                    n => core::ptr::copy_nonoverlapping(ptr as *const u8, bytes.as_mut_ptr(), n),
                }
            },
            Access::Write => unsafe {
                match bytes.len() {
                    1 => *(ptr as *mut u8) = bytes[0],
                    2 => core::ptr::write_unaligned(ptr as *mut [u8; 2], [bytes[0], bytes[1]]),
                    4 => core::ptr::write_unaligned(
                        ptr as *mut [u8; 4],
                        [bytes[0], bytes[1], bytes[2], bytes[3]],
                    ),
                    n => core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, n),
                }
            },
        }
        Ok(false)
    }

    #[inline(always)]
    fn port_out(&mut self, port: u16, size: IoSize, value: u32) -> Result<bool, Stop> {
        if self.mpu_base != 0 && port == self.mpu_base && size == IoSize::Byte {
            crate::audio::mpu_uart_write(value as u8);
            return Ok(true);
        }
        let word = match size {
            IoSize::Byte => false,
            IoSize::Word => true,
            IoSize::Dword => return Err(Stop::Unsupported),
        };
        if self.vga_regs.vga_out(port, value as u16, word) {
            self.sequential = self.vga_regs.sequential_write();
            self.single_plane = single_plane(self.vga_regs, self.sequential);
            Ok(true)
        } else {
            Err(Stop::Unsupported)
        }
    }

    #[inline(always)]
    fn port_in(&mut self, port: u16, size: IoSize) -> Result<(u32, bool), Stop> {
        if self.mpu_base != 0 && port == self.mpu_base.wrapping_add(1) && size == IoSize::Byte {
            return Ok((0x80, true));
        }
        Err(Stop::Unsupported)
    }
}

#[inline(always)]
pub(crate) fn run_dos_interp(
    regs: &mut Regs,
    segments: &Segments,
    budget: usize,
    max_work: usize,
    bus: &mut DosBus<'_>,
) -> Stop {
    interpreter::run_bus(regs, segments, budget, max_work, bus)
}

#[repr(C)]
struct PmResumeBlock {
    eip: u32,    // +0x00
    cs: u16,     // +0x04
    _pad0: u16,  // +0x06
    esp: u32,    // +0x08
    ss: u16,     // +0x0C
    _pad1: u16,  // +0x0E
    eflags: u32, // +0x10
    es: u16,     // +0x14
    fs: u16,     // +0x16
    gs: u16,     // +0x18
    ds: u16,     // +0x1A
    eax: u32,    // +0x1C
    ebx: u32,    // +0x20
    ecx: u32,    // +0x24
    edx: u32,    // +0x28
    esi: u32,    // +0x2C
    edi: u32,    // +0x30
    ebp: u32,    // +0x34
}

#[unsafe(no_mangle)]
static mut PM_RESUME_BLK: PmResumeBlock = PmResumeBlock {
    eip: 0, cs: 0, _pad0: 0, esp: 0, ss: 0, _pad1: 0, eflags: 0,
    es: 0, fs: 0, gs: 0, ds: 0,
    eax: 0, ebx: 0, ecx: 0, edx: 0, esi: 0, edi: 0, ebp: 0,
};

#[repr(C)]
struct Vm86ResumeBlock {
    eax: u32,       // +0x00
    ebx: u32,       // +0x04
    ecx: u32,       // +0x08
    edx: u32,       // +0x0C
    esi: u32,       // +0x10
    edi: u32,       // +0x14
    ebp: u32,       // +0x18
    sp: u16,        // +0x1C
    ss: u16,        // +0x1E
    flags: u16,     // +0x20
    ds: u16,        // +0x22
    es: u16,        // +0x24
    fs: u16,        // +0x26
    gs: u16,        // +0x28
    jmp_far: [u8; 5], // +0x2A: `EA ip_lo ip_hi cs_lo cs_hi`
    _pad: u8,       // +0x2F
}

/// Resume the client directly from Ring 3, continuing whatever stepping
/// DOS.DLL owns (VIF learning, the SB probe delay, the client's own TF):
/// - PM32/PM16: pure Ring-3 `popfd` + segment restore + `lss` + `jmp far cs:[...]` (0 Ring-0 transitions).
/// - VM86: jumps to `BIOS.ROM` `rm_resume_vm86` which toggles via `INT 0xDF` (`TOGGLE_VM86_VECTOR`)
///   and restores `FLAGS`, `SS:SP`, and `CS:IP` without touching guest stack memory.
/// - Stepped: [`step_user_frame`] via `SYS_SIGRETURN(6)`.
pub(crate) fn sync_vpic_irq(regs: &Regs) -> ! {
    let now_ns = dos_chipset_now_ns();
    let chipset = crate::irq::chipset_mut(now_ns);
    let dl = chipset.next_deadline_ns().min(crate::audio::next_deadline_ns(now_ns));
    chipset.set_armed_deadline_ns(dl);
    let status = (u32::from(chipset.vpic.peek().is_some()) << 16)
        | u32::from(chipset.vpic.irr_mask());
    unsafe { core::ptr::write(&raw mut USER_PF_CTX_DATA, *regs) };
    let _ = os_syscall5(
        SYS_SIGRETURN,
        5,
        0, // SyncIrq
        dl as u32,
        (dl >> 32) as u32,
        status,
    );
    loop {
        unsafe { core::arch::asm!("ud2", options(noreturn)) };
    }
}

pub(crate) fn resume_user_frame(regs: &Regs) -> ! {
    let mut regs = *regs;
    let vm86 = regs.flags32() & VM_FLAG != 0;
    if !vm86 && crate::vif::is_learning() && crate::vif::on_step(&mut regs) {
        step_user_frame(&regs);
    }
    let can_deliver = (regs.flags32() & VIF_FLAG) != 0 || (regs.flags32() & VIP_FLAG) == 0;
    let timer_due = can_deliver
        && dos_now_ns().is_some_and(|now| now >= crate::irq::chipset_mut(now).armed_deadline_ns());
    if unsafe { core::ptr::read_volatile(&dos_runtime().irq_deferred) } != 0
        || timer_due
        || regs.flags32() & (VIF_FLAG | VIP_FLAG) == (VIF_FLAG | VIP_FLAG)
    {
        // The kernel delivers the interrupt; DOS.DLL's own stepping cannot
        // follow the client there, so the probe delay ends here.
        crate::exc::finish_probe_delay();
        unsafe {
            core::ptr::write_volatile(&mut dos_runtime().irq_deferred, 0);
            core::ptr::write(&raw mut USER_PF_CTX_DATA, regs);
        }
        let _ = os_syscall5(SYS_SIGRETURN, 5, 4 << 24, 0, 0, 0);
        loop {
            unsafe { core::arch::asm!("ud2", options(noreturn)) };
        }
    }
    if crate::exc::probe_delay_active() {
        step_user_frame(&regs);
    }
    if regs.flags32() & TF_FLAG != 0 {
        unsafe { core::ptr::write(&raw mut USER_PF_CTX_DATA, regs) };
        let _ = os_syscall3(SYS_SIGRETURN, 6, 0, 0);
        loop {
            unsafe { core::arch::asm!("ud2", options(noreturn)) };
        }
    }
    if vm86 {
        sync_vcpu(&regs);
        let mut flags = (regs.flags32() as u16) & 0xFEFF; // strip TF
        if regs.flags32() & VIF_FLAG != 0 {
            flags |= IF_FLAG as u16;
        } else {
            flags &= !(IF_FLAG as u16);
        }
        let ip = (regs.ip32() as u16).to_le_bytes();
        let cs = regs.code_seg().to_le_bytes();
        let vm = Vm86ResumeBlock {
            eax: regs.rax as u32,
            ebx: regs.rbx as u32,
            ecx: regs.rcx as u32,
            edx: regs.rdx as u32,
            esi: regs.rsi as u32,
            edi: regs.rdi as u32,
            ebp: regs.rbp as u32,
            sp: regs.sp32() as u16,
            ss: regs.stack_seg(),
            flags,
            ds: regs.ds as u16,
            es: regs.es as u16,
            fs: regs.fs as u16,
            gs: regs.gs as u16,
            jmp_far: [0xEA, ip[0], ip[1], cs[0], cs[1]],
            _pad: 0,
        };
        unsafe {
            core::ptr::write_volatile(LOWMEM_VM86_RESUME_ADDR as *mut Vm86ResumeBlock, vm);
            let blk = &raw mut PM_RESUME_BLK;
            core::ptr::write_volatile(blk.cast::<u32>(), u32::from(ROM_VM86_RESUME_OFF));
            core::ptr::write_volatile(blk.cast::<u8>().add(4).cast::<u16>(), ROM_SEL);
            core::arch::asm!(
                "jmp fword ptr [{addr}]",
                addr = in(reg) blk,
                options(noreturn),
            );
        }
    }
    sync_vcpu(&regs);
    pm_jump(&regs, regs.ip32(), regs.code_seg());
}

/// Publish the client's virtual IF to the VCPU word ring 0 and the arch
/// `#GP` handler read (VIP stays theirs).
fn sync_vcpu(regs: &Regs) {
    let vcpu = landing::VCPU_VA as usize as *mut u32;
    let old = unsafe { core::ptr::read_volatile(vcpu) };
    let new = (old & !VIF_FLAG) | (regs.flags32() & VIF_FLAG);
    if new != old {
        unsafe { core::ptr::write_volatile(vcpu, new) };
    }
}

/// Resume the client for exactly one instruction with TF set, via Ring 1
/// (`SYS_SIGRETURN(6)`). The client stack is never touched. The `#DB` after
/// the instruction comes back to DOS.DLL's exception-1 entry.
pub(crate) fn step_user_frame(regs: &Regs) -> ! {
    crate::exc::arm_step(regs);
    let mut regs = *regs;
    regs.set_flag32(crate::exc::STEP_MARK);
    unsafe { core::ptr::write(&raw mut USER_PF_CTX_DATA, regs) };
    let _ = os_syscall3(SYS_SIGRETURN, 6, 0, 0);
    loop {
        unsafe { core::arch::asm!("ud2", options(noreturn)) };
    }
}

/// Load the client's protected-mode state and continue at `cs:eip`. TF never
/// travels in the flags image: only the arch step resume sets it. ID does
/// (DOS.DLL's step mark, else the client's own).
pub(crate) fn pm_jump(regs: &Regs, eip: u32, cs: u16) -> ! {
    let blk = PmResumeBlock {
        eip,
        cs,
        _pad0: 0,
        esp: regs.sp32(),
        ss: regs.stack_seg(),
        _pad1: 0,
        eflags: regs.flags32() & (0x0000_0CD5 | ID_FLAG) | 0x202,
        es: regs.es as u16,
        fs: regs.fs as u16,
        gs: regs.gs as u16,
        ds: regs.ds as u16,
        eax: regs.rax as u32,
        ebx: regs.rbx as u32,
        ecx: regs.rcx as u32,
        edx: regs.rdx as u32,
        esi: regs.rsi as u32,
        edi: regs.rdi as u32,
        ebp: regs.rbp as u32,
    };
    unsafe {
        let blk_ptr = &raw mut PM_RESUME_BLK;
        core::ptr::write_volatile(blk_ptr, blk);
        core::arch::asm!(
            "push dword ptr [eax + 0x10]",
            "popfd",
            "mov es, word ptr [eax + 0x14]",
            "mov fs, word ptr [eax + 0x16]",
            "mov gs, word ptr [eax + 0x18]",
            "mov ebx, dword ptr [eax + 0x20]",
            "mov ecx, dword ptr [eax + 0x24]",
            "mov edx, dword ptr [eax + 0x28]",
            "mov esi, dword ptr [eax + 0x2C]",
            "mov edi, dword ptr [eax + 0x30]",
            "mov ebp, dword ptr [eax + 0x34]",
            "mov ds, word ptr [eax + 0x1A]",
            "mov eax, dword ptr cs:[{blk} + 0x1C]",
            "lss esp, fword ptr cs:[{blk} + 0x08]",
            "jmp fword ptr cs:[{blk}]",
            in("eax") blk_ptr,
            blk = sym PM_RESUME_BLK,
            options(noreturn),
        );
    }
}

fn decline_user_frame() -> ! {
    let _ = os_syscall3(SYS_SIGRETURN, 2, 0, 0);
    loop {
        unsafe { core::arch::asm!("ud2", options(noreturn)) };
    }
}

#[inline(always)]
fn rdtsc_u64() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack, nomem, preserves_flags));
    }
    u64::from(lo) | (u64::from(hi) << 32)
}

#[inline(always)]
fn mul_u64_u64_shr32(a: u64, b: u64) -> u64 {
    let a_lo = a as u32 as u64;
    let a_hi = a >> 32;
    let b_lo = b as u32 as u64;
    let b_hi = b >> 32;
    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;
    (p0 >> 32)
        .wrapping_add(p1)
        .wrapping_add(p2)
        .wrapping_add(p3 << 32)
}

#[inline(always)]
fn dos_now_ns() -> Option<u64> {
    let clk = unsafe { core::ptr::read_volatile(landing::TIME_VA as usize as *const landing::TimeData) };
    if clk.tsc_ns_mult == 0 {
        return None;
    }
    let tsc = rdtsc_u64();
    if tsc < clk.tsc_epoch {
        return None;
    }
    Some(mul_u64_u64_shr32(tsc - clk.tsc_epoch, clk.tsc_ns_mult))
}

#[inline(always)]
pub(crate) fn dos_chipset_now_ns() -> u64 {
    dos_now_ns().unwrap_or_else(|| {
        let mut now = 0u64;
        if crate::os_syscall3(crate::SYS_CLOCK_GETTIME, 1, &mut now as *mut u64 as u32, 0) == 0 {
            now
        } else {
            fallback_now_ns()
        }
    })
}

/// Emulate `INSB/INSW/INSD` and `OUTSB/OUTSW/OUTSD` (with optional `REP`)
/// directly in Ring 3 against `DOS.DLL`'s emulated devices and flat guest memory.
pub(crate) fn handle_string_io(
    mut regs: Regs,
    is_out: bool,
    size: u32,
    rep: bool,
    addr32: bool,
    cs32: bool,
    inst_len: u32,
) -> ! {
    let port = regs.rdx as u16;
    let segments = build_segments(&regs);
    let (bases, _) = segments.raw_bases_and_def32();
    let base = if is_out { bases[3] } else { bases[0] }; // DS vs ES
    let df = regs.flags32() & arch_abi::eflags::DF_FLAG != 0;
    let step = if df { size.wrapping_neg() } else { size };
    let count = if rep {
        if addr32 { regs.rcx as u32 } else { regs.rcx as u16 as u32 }
    } else {
        1
    };

    let vga_regs = unsafe { &*(VGA_USER_REGS_BASE as *const planar::Registers) };
    let now_ns = dos_chipset_now_ns();
    let chipset = crate::irq::chipset_mut(now_ns);

    let mut idx = if is_out {
        if addr32 { regs.rsi as u32 } else { regs.rsi as u16 as u32 }
    } else if addr32 {
        regs.rdi as u32
    } else {
        regs.rdi as u16 as u32
    };

    for _ in 0..count {
        if is_out {
            for i in 0..size {
                let b = unsafe { core::ptr::read_volatile(base.wrapping_add(idx.wrapping_add(i)) as usize as *const u8) };
                let p = port.wrapping_add(i as u16);
                if (0x3F8..=0x3FF).contains(&p) {
                    crate::uart::write(p - 0x3F8, b);
                } else if crate::audio::port_out(p, b, now_ns, &mut chipset.vpic).is_some() {
                } else if !vga_regs.vga_out(p, u16::from(b), false) {
                    let _ = chipset.port_out_full(p, b, now_ns);
                }
            }
        } else {
            for i in 0..size {
                let p = port.wrapping_add(i as u16);
                let b = if (0x3F8..=0x3FF).contains(&p) {
                    crate::uart::read(p - 0x3F8)
                } else if let Some(v) = crate::audio::port_in(p, now_ns) {
                    v
                } else if let Some(v) = vga_regs.vga_in(p) {
                    v
                } else if let Some(v) = chipset.port_in(p, now_ns) {
                    v
                } else {
                    0xFF
                };
                unsafe { core::ptr::write_volatile(base.wrapping_add(idx.wrapping_add(i)) as usize as *mut u8, b) };
            }
        }
        idx = if addr32 {
            idx.wrapping_add(step)
        } else {
            (idx.wrapping_add(step)) & 0xFFFF
        };
    }

    if is_out {
        if addr32 {
            regs.rsi = (regs.rsi & !0xFFFF_FFFF) | u64::from(idx);
        } else {
            regs.rsi = (regs.rsi & !0xFFFF) | u64::from(idx & 0xFFFF);
        }
    } else if addr32 {
        regs.rdi = (regs.rdi & !0xFFFF_FFFF) | u64::from(idx);
    } else {
        regs.rdi = (regs.rdi & !0xFFFF) | u64::from(idx & 0xFFFF);
    }
    if rep {
        if addr32 {
            regs.rcx &= !0xFFFF_FFFF;
        } else {
            regs.rcx &= !0xFFFF;
        }
    }
    let ip = regs.ip32().wrapping_add(inst_len);
    regs.set_ip32(if cs32 { ip } else { ip & 0xFFFF });
    resume_user_frame(&regs);
}

/// Direct Ring-0 → Ring-3 `#PF` / `IN` / `OUT` handler for trapped planar VGA accesses
/// (`0xA0000..0xB0000`) and VGA port I/O (`0x3C0..=0x3DF`).
/// Runs `arch_abi::interpreter::run_bus` directly against `VGA_USER_VRAM_BASE`
/// and `VGA_USER_REGS_BASE` in Ring 3, and returns directly to the client from
/// Ring 3 (PM32/PM16) or via `INT 0xDF` (VM86).
#[unsafe(no_mangle)]
pub(crate) extern "C" fn dos_user_pf_run() -> ! {
    let ctx_ptr = &raw mut USER_PF_CTX_DATA;
    let mut regs = unsafe { core::ptr::read(ctx_ptr) };
    // Declines hand the stored context to the kernel: keep it carrier-free.
    if crate::exc::finish_carrier(&mut regs) {
        unsafe { core::ptr::write(ctx_ptr, regs) };
    }

    // Fast Ring-3 IN reflection (`regs.cr2 = 0xFFFE_0000 | port`, `regs.err_code = size`).
    if regs.cr2 >= 0xFFFE_0000 && regs.cr2 < 0xFFFF_0000 {
        let port = (regs.cr2 & 0xFFFF) as u16;
        if let Some(val) = crate::voodoo::pci_in(port, regs.err_code as u32) {
            let mask: u64 = if regs.err_code >= 4 { 0xFFFF_FFFF } else { (1u64 << (regs.err_code * 8)) - 1 };
            regs.rax = (regs.rax & !mask) | (u64::from(val) & mask);
            resume_user_frame(&regs);
        }
        if (0x3F8..=0x3FF).contains(&port) {
            let val = match regs.err_code {
                1 => u64::from(crate::uart::read(port - 0x3F8)),
                2 => {
                    let lo = u64::from(crate::uart::read(port - 0x3F8));
                    let hi = u64::from(crate::uart::read(port.wrapping_add(1).wrapping_sub(0x3F8)));
                    lo | (hi << 8)
                }
                _ => decline_user_frame(),
            };
            let mask = if regs.err_code == 2 { 0xFFFFu64 } else { 0xFFu64 };
            regs.rax = (regs.rax & !mask) | val;
            if crate::uart::poll_irq() {
                let now_ns = dos_chipset_now_ns();
                let chipset = crate::irq::chipset_mut(now_ns);
                chipset.vpic.raise(4);
                let dl = chipset.next_deadline_ns();
                chipset.set_armed_deadline_ns(dl);
                let status = (u32::from(chipset.vpic.peek().is_some()) << 16)
                    | u32::from(chipset.vpic.irr_mask());
                unsafe { core::ptr::write(ctx_ptr, regs) };
                let _ = os_syscall5(
                    SYS_SIGRETURN,
                    5,
                    0, // SyncIrq
                    dl as u32,
                    (dl >> 32) as u32,
                    status,
                );
                loop {
                    unsafe { core::arch::asm!("ud2", options(noreturn)) };
                }
            }
            resume_user_frame(&regs);
        }
        if !(0x3C0..=0x3DF).contains(&port) {
            let now_ns = dos_chipset_now_ns();
            match regs.err_code {
                1 => {
                    if let Some(val) = crate::audio::port_in(port, now_ns) {
                        regs.rax = (regs.rax & !0xFF) | u64::from(val);
                        if let Some(mpu_base) = crate::audio::mpu_uart_base()
                            && port == mpu_base.wrapping_add(1)
                        {
                            let segments = build_segments(&regs);
                            let mut bus = DosBus::new().with_mpu(mpu_base);
                            let _ = run_dos_interp(&mut regs, &segments, LOOKAHEAD, PF_MAX_WORK, &mut bus);
                        }
                        resume_user_frame(&regs);
                    }
                }
                2 => {
                    if let Some(lo) = crate::audio::port_in(port, now_ns)
                        && let Some(hi) = crate::audio::port_in(port.wrapping_add(1), now_ns)
                    {
                        regs.rax = (regs.rax & !0xFFFF) | u64::from(lo) | (u64::from(hi) << 8);
                        resume_user_frame(&regs);
                    }
                }
                _ => {}
            }
            let chipset = crate::irq::chipset_mut(now_ns);
            match regs.err_code {
                1 => {
                    let Some(val) = chipset.port_in(port, now_ns) else {
                        decline_user_frame();
                    };
                    regs.rax = (regs.rax & !0xFF) | u64::from(val);
                }
                2 => {
                    let Some(lo) = chipset.port_in(port, now_ns) else {
                        decline_user_frame();
                    };
                    let Some(hi) = chipset.port_in(port.wrapping_add(1), now_ns) else {
                        decline_user_frame();
                    };
                    regs.rax = (regs.rax & !0xFFFF) | u64::from(lo) | (u64::from(hi) << 8);
                }
                _ => decline_user_frame(),
            }
            if matches!(port, 0x60 | 0x64) {
                let next_dl = chipset.next_deadline_ns();
                if next_dl < chipset.armed_deadline_ns() || chipset.vpic.peek().is_some() {
                    chipset.set_armed_deadline_ns(next_dl);
                    let status = (u32::from(chipset.vpic.peek().is_some()) << 16)
                        | u32::from(chipset.vpic.irr_mask());
                    unsafe { core::ptr::write(ctx_ptr, regs) };
                    let _ = os_syscall5(
                        SYS_SIGRETURN,
                        5,
                        0, // SyncIrq
                        next_dl as u32,
                        (next_dl >> 32) as u32,
                        status,
                    );
                    loop {
                        unsafe { core::arch::asm!("ud2", options(noreturn)) };
                    }
                }
            }
            resume_user_frame(&regs);
        }
        let vga_regs = unsafe { &*(VGA_USER_REGS_BASE as *const planar::Registers) };
        if port == 0x3DA && regs.err_code == 1 {
            let now_ns = dos_chipset_now_ns();
            let Some(status) = vga_regs.read_input_status_1(now_ns) else {
                decline_user_frame();
            };
            regs.rax = (regs.rax & !0xFF) | u64::from(status);
            resume_user_frame(&regs);
        }
        match regs.err_code {
            1 => {
                let Some(val) = vga_regs.vga_in(port) else {
                    decline_user_frame();
                };
                regs.rax = (regs.rax & !0xFF) | u64::from(val);
                resume_user_frame(&regs);
            }
            2 => {
                let Some(lo) = vga_regs.vga_in(port) else {
                    decline_user_frame();
                };
                let Some(hi) = vga_regs.vga_in(port.wrapping_add(1)) else {
                    decline_user_frame();
                };
                regs.rax = (regs.rax & !0xFFFF) | u64::from(lo) | (u64::from(hi) << 8);
                resume_user_frame(&regs);
            }
            _ => decline_user_frame(),
        }
    }

    // Fast Ring-3 OUT reflection (`regs.cr2 = 0xFFFF_0000 | port`, `regs.err_code = size`).
    // If `vga_out` handles it, fall straight through into `run_bus` so a plane
    // switch / palette loop / CRTC write followed by more VGA traffic finishes
    // in one trap instead of many.
    let mut handled_out = false;
    if regs.cr2 >= 0xFFFF_0000 {
        let port = (regs.cr2 & 0xFFFF) as u16;
        if crate::voodoo::pci_out(port, regs.err_code as u32, regs.rax as u32) {
            resume_user_frame(&regs);
        }
        if (0x3F8..=0x3FF).contains(&port) {
            match regs.err_code {
                1 => crate::uart::write(port - 0x3F8, regs.rax as u8),
                2 => {
                    crate::uart::write(port - 0x3F8, regs.rax as u8);
                    crate::uart::write(port.wrapping_add(1).wrapping_sub(0x3F8), (regs.rax >> 8) as u8);
                }
                _ => decline_user_frame(),
            }
            if crate::uart::poll_irq() {
                let now_ns = dos_chipset_now_ns();
                let chipset = crate::irq::chipset_mut(now_ns);
                chipset.vpic.raise(4);
                let dl = chipset.next_deadline_ns();
                chipset.set_armed_deadline_ns(dl);
                let status = (u32::from(chipset.vpic.peek().is_some()) << 16)
                    | u32::from(chipset.vpic.irr_mask());
                unsafe { core::ptr::write(ctx_ptr, regs) };
                let _ = os_syscall5(
                    SYS_SIGRETURN,
                    5,
                    0, // SyncIrq
                    dl as u32,
                    (dl >> 32) as u32,
                    status,
                );
                loop {
                    unsafe { core::arch::asm!("ud2", options(noreturn)) };
                }
            }
            resume_user_frame(&regs);
        }
        if !(0x3C0..=0x3DF).contains(&port) {
            let now_ns = dos_chipset_now_ns();
            let chipset = crate::irq::chipset_mut(now_ns);
            let audio_res = match regs.err_code {
                1 => crate::audio::port_out(port, regs.rax as u8, now_ns, &mut chipset.vpic),
                2 => {
                    if let Some(r0) = crate::audio::port_out(port, regs.rax as u8, now_ns, &mut chipset.vpic) {
                        let r1 = crate::audio::port_out(
                            port.wrapping_add(1),
                            (regs.rax >> 8) as u8,
                            now_ns,
                            &mut chipset.vpic,
                        ).unwrap_or(false);
                        Some(r0 || r1)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(raised) = audio_res {
                let dl = chipset.next_deadline_ns().min(crate::audio::next_deadline_ns(now_ns));
                if raised || dl < chipset.armed_deadline_ns() {
                    chipset.set_armed_deadline_ns(dl);
                    let status = (u32::from(chipset.vpic.peek().is_some()) << 16)
                        | u32::from(chipset.vpic.irr_mask());
                    unsafe { core::ptr::write(ctx_ptr, regs) };
                    let _ = os_syscall5(
                        SYS_SIGRETURN,
                        5,
                        0, // SyncIrq
                        dl as u32,
                        (dl >> 32) as u32,
                        status,
                    );
                    loop {
                        unsafe { core::arch::asm!("ud2", options(noreturn)) };
                    }
                }
                if regs.err_code == 1
                    && let Some(mpu_base) = crate::audio::mpu_uart_base()
                    && port == mpu_base
                {
                    let segments = build_segments(&regs);
                    let mut bus = DosBus::new().with_mpu(mpu_base);
                    let _ = run_dos_interp(&mut regs, &segments, LOOKAHEAD, PF_MAX_WORK, &mut bus);
                }
                resume_user_frame(&regs);
            }
            if regs.err_code != 1 {
                decline_user_frame();
            }
            let prev_armed = chipset.armed_deadline_ns();
            let res = chipset.port_out_full(port, regs.rax as u8, now_ns);
            match res {
                pc_chipset::PortOutResult::Handled => resume_user_frame(&regs),
                pc_chipset::PortOutResult::Declined => decline_user_frame(),
                pc_chipset::PortOutResult::SpkDivisor(d) => {
                    crate::audio::set_speaker_divisor(d, now_ns);
                    resume_user_frame(&regs);
                }
                pc_chipset::PortOutResult::SpkGate(v) => {
                    crate::audio::set_speaker_port61(v, now_ns);
                    resume_user_frame(&regs);
                }
                pc_chipset::PortOutResult::SyncIrq
                | pc_chipset::PortOutResult::SbEoi(_) => {
                    let dl = chipset.next_deadline_ns();
                    let masked_and_latched = (regs.flags32() & VIF_FLAG) == 0
                        && (regs.flags32() & VIP_FLAG) != 0;
                    if matches!(res, pc_chipset::PortOutResult::SyncIrq)
                        && masked_and_latched
                        && dl >= prev_armed
                    {
                        resume_user_frame(&regs);
                    }
                    let (kind, arg) = match res {
                        pc_chipset::PortOutResult::SyncIrq => (0u32, 0u32),
                        pc_chipset::PortOutResult::SbEoi(irq) => (3u32, u32::from(irq)),
                        _ => unreachable!(),
                    };
                    chipset.set_armed_deadline_ns(dl);
                    let status = (u32::from(chipset.vpic.peek().is_some()) << 16)
                        | u32::from(chipset.vpic.irr_mask());
                    unsafe { core::ptr::write(ctx_ptr, regs) };
                    let _ = os_syscall5(
                        SYS_SIGRETURN,
                        5,
                        (kind << 24) | (arg & 0x00FF_FFFF),
                        dl as u32,
                        (dl >> 32) as u32,
                        status,
                    );
                    loop {
                        unsafe { core::arch::asm!("ud2", options(noreturn)) };
                    }
                }
            }
        }
        let word = match regs.err_code {
            1 => false,
            2 => true,
            _ => decline_user_frame(),
        };
        let vga_regs = unsafe { &*(VGA_USER_REGS_BASE as *const planar::Registers) };
        if !vga_regs.vga_out(port, regs.rax as u16, word) {
            let may_transition = matches!(port, 0x3C4 | 0x3C5);
            let seq = if may_transition {
                let s = vga_regs.vram_seq.get().wrapping_add(1);
                vga_regs.vram_seq.set(s);
                core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
                s
            } else {
                0
            };
            let Some((old_ap, new_ap, trans)) =
                vga_regs.port_write_full(port, regs.rax as u16, word)
            else {
                if may_transition {
                    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
                    vga_regs.vram_seq.set(seq.wrapping_add(1));
                }
                decline_user_frame();
            };
            if let Some((from, to)) = trans {
                let planes = unsafe {
                    planar::Memory::mapped(VGA_USER_VRAM_BASE as *mut u8, 4 * 65536)
                };
                transition_vram_fast(planes, from, to);
            }
            if may_transition {
                core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
                vga_regs.vram_seq.set(seq.wrapping_add(1));
            }
            if old_ap != new_ap {
                apply_vga_aperture(old_ap, new_ap);
            }
            vga_regs.refresh_trap_mode();
            resume_user_frame(&regs);
        }
        if regs.flags32() & TF_FLAG != 0 {
            resume_user_frame(&regs);
        }
        handled_out = true;
    }

    if !handled_out {
        if let Some(off) = crate::voodoo::aperture_offset(regs.cr2 as u32) {
            let segments = build_segments(&regs);
            let (bases, def32) = segments.raw_bases_and_def32();
            if crate::voodoo::handle_fault(&mut regs, &bases, def32, off) {
                resume_user_frame(&regs);
            }
            decline_user_frame();
        }
    }

    let orig_ip = regs.ip32();
    let orig_ecx = regs.rcx as u32;
    let orig_edi = regs.rdi as u32;
    let orig_esi = regs.rsi as u32;

    let segments = build_segments(&regs);
    let mut bus = DosBus::new();
    const PF_MAX_WORK: usize = 16384;

    // If a single-step (VIF learning, SB probe, or client TF) landed on a
    // trapped planar VGA instruction, strip TF for this one emulated
    // instruction so `run_dos_interp` doesn't immediately stop with
    // `Stop::DebugOrInterrupt` before executing it.
    let had_tf = !handled_out && regs.flags32() & TF_FLAG != 0;
    if had_tf {
        regs.clear_flag32(TF_FLAG);
    }
    let (lookahead, max_work) = if had_tf { (0, 1) } else { (LOOKAHEAD, PF_MAX_WORK) };
    let stop = run_dos_interp(&mut regs, &segments, lookahead, max_work, &mut bus);
    if had_tf && !crate::vif::is_learning() {
        regs.set_flag32(TF_FLAG);
    }

    let unchanged = !handled_out
        && regs.ip32() == orig_ip
        && regs.rcx as u32 == orig_ecx
        && regs.rdi as u32 == orig_edi
        && regs.rsi as u32 == orig_esi;
    if unchanged && stop != Stop::DebugOrInterrupt {
        decline_user_frame();
    } else {
        resume_user_frame(&regs);
    }
}

static mut VRAM_TRANSITION_SCRATCH: [u8; 4 * 65536] = [0u8; 4 * 65536];

pub(crate) fn transition_vram_fast(
    planes: planar::Memory<'_>,
    from: planar::VramLayout,
    to: planar::VramLayout,
) {
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VRAM_TRANSITION_SCRATCH) };
    planar::VramLayout::transition_memory_with_scratch(planes, scratch, from, to);
}
