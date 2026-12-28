//! Bounded execution of basic 16-bit and 32-bit x86 instructions against guest memory.

#![no_std]

use arch_abi::eflags::{
    AF_FLAG, CF_FLAG, DF_FLAG, OF_FLAG, PF_FLAG, RF_FLAG, SF_FLAG, TF_FLAG, VIF_FLAG, VIP_FLAG,
    ZF_FLAG,
};
use instruction::{self, Address, Alu, IoSize, Operation, PortOperand, Segment, Shift, StoreSource};
use arch_abi::{PAGE_SIZE, Regs, UserMode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Budget,
    Unsupported,
    DebugOrInterrupt,
    SegmentLimit,
    Memory { address: u64, write: bool },
}

/// Memory operations issued by the interpreter. A string read with a
/// destination lets a device bus decline a move before a side-effecting read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Fetch,
    Read { destination: Option<u64> },
    Write,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentView {
    base: u32,
    first: u32,
    last: u32,
    default32: bool,
    executable: bool,
    readable: bool,
    writable: bool,
    flat_rw: bool,
}

impl SegmentView {
    /// Decode a present ring-3 code or data descriptor used by a DOS client.
    pub fn from_descriptor(raw: u64) -> Option<Self> {
        let access = (raw >> 40) as u8;
        if access & 0xf0 != 0xf0 || raw & (1 << 53) != 0 {
            return None;
        }
        let base = ((raw >> 16) as u32 & 0x00ff_ffff) | ((raw >> 32) as u32 & 0xff00_0000);
        let limit = (raw as u32 & 0xffff) | ((raw >> 32) as u32 & 0x000f_0000);
        let limit = if raw & (1 << 55) != 0 {
            (limit << 12) | 0xfff
        } else {
            limit
        };
        let default32 = raw & (1 << 54) != 0;
        let executable = access & 8 != 0;
        let (first, last) = if !executable && access & 4 != 0 {
            (
                limit.checked_add(1)?,
                if default32 { u32::MAX } else { 0xffff },
            )
        } else {
            (0, limit)
        };
        let readable = !executable || access & 2 != 0;
        let writable = !executable && access & 2 != 0;
        Some(Self {
            base,
            first,
            last,
            default32,
            executable,
            readable,
            writable,
            flat_rw: base == 0 && first == 0 && last == u32::MAX && readable && writable,
        })
    }

    /// A real-mode (VM86) segment: base `seg << 4`, 64 KiB, 16-bit,
    /// readable and writable (VM86 has no segment protection).
    pub fn real_mode(seg: u16) -> Self {
        Self {
            base: u32::from(seg) << 4,
            first: 0,
            last: 0xFFFF,
            default32: false,
            executable: true,
            readable: true,
            writable: true,
            flat_rw: false,
        }
    }

    pub fn user_segment(base: u32, limit: u32, executable: bool) -> Self {
        let writable = !executable;
        Self {
            base,
            first: 0,
            last: limit,
            default32: true,
            executable,
            readable: true,
            writable,
            flat_rw: base == 0 && limit == u32::MAX && writable,
        }
    }

    #[inline(always)]
    pub fn base(self) -> u32 {
        self.base
    }

    #[inline(always)]
    pub fn default32(self) -> bool {
        self.default32
    }

    #[inline(always)]
    pub fn executable(self) -> bool {
        self.executable
    }

    #[inline(always)]
    pub fn readable(self) -> bool {
        self.readable
    }

    #[inline(always)]
    pub fn writable(self) -> bool {
        self.writable
    }

    #[inline(always)]
    pub fn bytes_remaining(self, offset: u32) -> Option<u64> {
        if offset < self.first {
            return None;
        }
        Some(u64::from(self.last.checked_sub(offset)?) + 1)
    }
}

pub struct Segments {
    entries: [Option<SegmentView>; 6],
}

impl Segments {
    pub fn raw_bases_and_def32(&self) -> ([u32; 6], bool) {
        let mut bases = [0u32; 6];
        for (i, slot) in self.entries.iter().enumerate() {
            if let Some(seg) = slot {
                bases[i] = seg.base;
            }
        }
        let def32 = self.entries[1].is_some_and(|cs| cs.default32);
        (bases, def32)
    }

    pub fn vm86(regs: &Regs) -> Self {
        Self::from_regs(regs, |selector| {
            Some(SegmentView {
                base: u32::from(selector) << 4,
                first: 0,
                last: 0xffff,
                default32: false,
                executable: true,
                readable: true,
                writable: true,
                flat_rw: false,
            })
        })
    }

    pub fn from_regs(regs: &Regs, lookup: impl FnMut(u16) -> Option<SegmentView>) -> Self {
        Self {
            entries: [
                regs.es as u16,
                regs.code_seg(),
                regs.stack_seg(),
                regs.ds as u16,
                regs.fs as u16,
                regs.gs as u16,
            ]
            .map(lookup),
        }
    }

    #[inline(always)]
    fn get(&self, segment: Segment) -> Result<SegmentView, Stop> {
        self.entries[segment as usize].ok_or(Stop::SegmentLimit)
    }

    #[inline(always)]
    fn linear(
        &self,
        segment: Segment,
        offset: u32,
        size: IoSize,
        write: bool,
    ) -> Result<u64, Stop> {
        let view = self.get(segment)?;
        if view.flat_rw && offset <= u32::MAX - 3 {
            return Ok(u64::from(offset));
        }
        if (if write {
            !view.writable
        } else {
            !view.readable
        }) || view
            .bytes_remaining(offset)
            .is_none_or(|left| left < u64::from(size.bytes()))
        {
            return Err(Stop::SegmentLimit);
        }
        let address = view.base.wrapping_add(offset);
        if address.checked_add(size.bytes() - 1).is_none() {
            return Err(Stop::Unsupported);
        }
        Ok(u64::from(address))
    }
}

/// Run at most `budget` instructions, charging one unit per REP iteration.
/// Run against a memory bus. Returning true from a transfer refreshes the
/// budget after the instruction or REP element completes. `max_work` caps
/// the total number of executed elements even when the budget keeps refreshing.
pub fn run_with_memory(
    regs: &mut Regs,
    budget: usize,
    max_work: usize,
    transfer: impl FnMut(Access, u64, &mut [u8]) -> Result<bool, Stop>,
) -> Stop {
    if regs.mode() != UserMode::VM86 {
        return Stop::Unsupported;
    }
    run_segmented(regs, &Segments::vm86(regs), budget, max_work, transfer)
}

/// Run with the active x86 segment views. Supported instructions keep these
/// views fixed for the duration of the burst.
pub fn run_segmented(
    regs: &mut Regs,
    segments: &Segments,
    budget: usize,
    max_work: usize,
    transfer: impl FnMut(Access, u64, &mut [u8]) -> Result<bool, Stop>,
) -> Stop {
    run_segmented_io(
        regs,
        segments,
        budget,
        max_work,
        transfer,
        |_, _, _| Err(Stop::Unsupported),
        |_, _| Err(Stop::Unsupported),
    )
}

/// Memory and port-output bus for `run_bus`. Returning `Ok(true)` refreshes the
/// lookahead budget after the instruction or REP element completes.
pub trait CpuBus {
    fn transfer(&mut self, access: Access, address: u64, bytes: &mut [u8]) -> Result<bool, Stop>;
    fn port_out(&mut self, port: u16, size: IoSize, value: u32) -> Result<bool, Stop>;
    #[inline(always)]
    fn port_in(&mut self, _port: u16, _size: IoSize) -> Result<(u32, bool), Stop> {
        Err(Stop::Unsupported)
    }

    /// Direct pointer to at least `min_len` readable code bytes at `address`
    /// when the bus backs guest memory directly (e.g. Ring-3 `PfBus`).
    #[inline(always)]
    fn code_ptr(&self, _address: u32, _min_len: usize) -> Option<*const u8> {
        None
    }

    /// True when an asynchronous interrupt is waiting to be delivered at the
    /// next interruptible (`VIF == 1`) guest instruction boundary.
    #[inline(always)]
    fn irq_pending(&self) -> bool {
        false
    }
    #[inline(always)]
    fn read_u8(&mut self, access: Access, address: u64) -> Result<(u8, bool), Stop> {
        let mut b = [0u8; 1];
        let r = self.transfer(access, address, &mut b)?;
        Ok((b[0], r))
    }
    #[inline(always)]
    fn read_u16(&mut self, access: Access, address: u64) -> Result<(u16, bool), Stop> {
        let mut b = [0u8; 2];
        let r = self.transfer(access, address, &mut b)?;
        Ok((u16::from_le_bytes(b), r))
    }
    #[inline(always)]
    fn read_u32(&mut self, access: Access, address: u64) -> Result<(u32, bool), Stop> {
        let mut b = [0u8; 4];
        let r = self.transfer(access, address, &mut b)?;
        Ok((u32::from_le_bytes(b), r))
    }
    #[inline(always)]
    fn write_u8(&mut self, address: u64, value: u8) -> Result<bool, Stop> {
        let mut b = [value];
        self.transfer(Access::Write, address, &mut b)
    }
    #[inline(always)]
    fn write_u16(&mut self, address: u64, value: u16) -> Result<bool, Stop> {
        let mut b = value.to_le_bytes();
        self.transfer(Access::Write, address, &mut b)
    }
    #[inline(always)]
    fn write_u32(&mut self, address: u64, value: u32) -> Result<bool, Stop> {
        let mut b = value.to_le_bytes();
        self.transfer(Access::Write, address, &mut b)
    }
}

struct ClosureBus<T, P, I> {
    transfer: T,
    port_out: P,
    port_in: I,
}

impl<T, P, I> CpuBus for ClosureBus<T, P, I>
where
    T: FnMut(Access, u64, &mut [u8]) -> Result<bool, Stop>,
    P: FnMut(u16, IoSize, u32) -> Result<bool, Stop>,
    I: FnMut(u16, IoSize) -> Result<(u32, bool), Stop>,
{
    #[inline(always)]
    fn transfer(&mut self, access: Access, address: u64, bytes: &mut [u8]) -> Result<bool, Stop> {
        (self.transfer)(access, address, bytes)
    }
    #[inline(always)]
    fn port_out(&mut self, port: u16, size: IoSize, value: u32) -> Result<bool, Stop> {
        (self.port_out)(port, size, value)
    }
    #[inline(always)]
    fn port_in(&mut self, port: u16, size: IoSize) -> Result<(u32, bool), Stop> {
        (self.port_in)(port, size)
    }
}

/// Run with the active x86 segment views plus port-output (`OUT`/`OUTS`) and
/// port-input (`IN`) callbacks. Returning `Ok(true)` refreshes the lookahead
/// budget after the instruction or REP element completes.
pub fn run_segmented_io(
    regs: &mut Regs,
    segments: &Segments,
    budget: usize,
    max_work: usize,
    transfer: impl FnMut(Access, u64, &mut [u8]) -> Result<bool, Stop>,
    port_out: impl FnMut(u16, IoSize, u32) -> Result<bool, Stop>,
    port_in: impl FnMut(u16, IoSize) -> Result<(u32, bool), Stop>,
) -> Stop {
    let mut bus = ClosureBus { transfer, port_out, port_in };
    run_bus(regs, segments, budget, max_work, &mut bus)
}

struct CpuState {
    gpr: [u32; 8],
    eflags: u32,
    eip: u32,
}

impl CpuState {
    #[inline(always)]
    fn load(regs: &Regs) -> Self {
        Self {
            gpr: [
                regs.rax as u32,
                regs.rcx as u32,
                regs.rdx as u32,
                regs.rbx as u32,
                regs.frame.rsp as u32,
                regs.rbp as u32,
                regs.rsi as u32,
                regs.rdi as u32,
            ],
            eflags: regs.flags32(),
            eip: regs.ip32(),
        }
    }

    #[inline(always)]
    fn store(&self, regs: &mut Regs) {
        regs.rax = (regs.rax & !0xffff_ffff) | u64::from(self.gpr[0]);
        regs.rcx = (regs.rcx & !0xffff_ffff) | u64::from(self.gpr[1]);
        regs.rdx = (regs.rdx & !0xffff_ffff) | u64::from(self.gpr[2]);
        regs.rbx = (regs.rbx & !0xffff_ffff) | u64::from(self.gpr[3]);
        regs.frame.rsp = (regs.frame.rsp & !0xffff_ffff) | u64::from(self.gpr[4]);
        regs.rbp = (regs.rbp & !0xffff_ffff) | u64::from(self.gpr[5]);
        regs.rsi = (regs.rsi & !0xffff_ffff) | u64::from(self.gpr[6]);
        regs.rdi = (regs.rdi & !0xffff_ffff) | u64::from(self.gpr[7]);
        regs.set_flags32(self.eflags);
        regs.set_ip32(self.eip);
    }

    #[inline(always)]
    fn flags32(&self) -> u32 {
        self.eflags
    }

    #[inline(always)]
    fn set_flags32(&mut self, value: u32) {
        self.eflags = value;
    }
}

#[inline(always)]
fn reg8(gpr: &[u32; 8], r: usize) -> u8 {
    (gpr[r & 3] >> ((r & 4) << 1)) as u8
}

#[inline(always)]
fn set_reg8(gpr: &mut [u32; 8], r: usize, v: u8) {
    let shift = (r & 4) << 1;
    let mask = 0xffu32 << shift;
    gpr[r & 3] = (gpr[r & 3] & !mask) | (u32::from(v) << shift);
}

#[inline(always)]
fn reg16(gpr: &[u32; 8], r: usize) -> u32 {
    gpr[r] & 0xffff
}

#[inline(always)]
fn set_reg16(gpr: &mut [u32; 8], r: usize, v: u32) {
    gpr[r] = (gpr[r] & !0xffff) | (v & 0xffff);
}

#[inline(always)]
fn read_wide<const IS16: bool>(gpr: &[u32; 8], r: usize) -> u32 {
    if IS16 { reg16(gpr, r) } else { gpr[r] }
}

#[inline(always)]
fn write_wide<const IS16: bool>(gpr: &mut [u32; 8], r: usize, v: u32) {
    if IS16 {
        set_reg16(gpr, r, v);
    } else {
        gpr[r] = v;
    }
}

/// Decode 16-bit ModRM effective address (`mod != 3`) directly from `p` (byte after ModRM).
/// Returns `(offset_16, extra_bytes_after_modrm, default_segment)`.
#[inline]
unsafe fn ea16(p: *const u8, modrm: u8, gpr: &[u32; 8]) -> (u32, usize, Segment) {
    let md = modrm >> 6;
    let rm = modrm & 7;
    if md == 0 && rm == 6 {
        let disp = u32::from(unsafe { core::ptr::read_unaligned(p.cast::<u16>()) });
        return (disp, 2, Segment::Ds);
    }
    let (base, seg) = match rm {
        0 => (gpr[3].wrapping_add(gpr[6]), Segment::Ds),
        1 => (gpr[3].wrapping_add(gpr[7]), Segment::Ds),
        2 => (gpr[5].wrapping_add(gpr[6]), Segment::Ss),
        3 => (gpr[5].wrapping_add(gpr[7]), Segment::Ss),
        4 => (gpr[6], Segment::Ds),
        5 => (gpr[7], Segment::Ds),
        6 => (gpr[5], Segment::Ss),
        _ => (gpr[3], Segment::Ds),
    };
    let (disp, extra) = match md {
        0 => (0u32, 0usize),
        1 => ((unsafe { *p } as i8) as i32 as u32, 1),
        _ => (
            u32::from(unsafe { core::ptr::read_unaligned(p.cast::<u16>()) }),
            2,
        ),
    };
    (base.wrapping_add(disp) & 0xffff, extra, seg)
}

#[inline]
unsafe fn ea_linear<const IS16: bool>(
    p: *const u8,
    modrm: u8,
    gpr: &[u32; 8],
    segments: &Segments,
    seg_override: Option<Segment>,
    size: IoSize,
    write: bool,
) -> Result<(u64, usize), Stop> {
    let (offset, extra, default_seg) = if IS16 {
        unsafe { ea16(p, modrm, gpr) }
    } else {
        unsafe { ea32(p, modrm, gpr) }
    };
    let address = segments.linear(seg_override.unwrap_or(default_seg), offset, size, write)?;
    Ok((address, extra))
}

#[inline(always)]
fn bus_read_wide<const IS16: bool>(bus: &mut impl CpuBus, address: u64) -> Result<(u32, bool), Stop> {
    if IS16 {
        let (v, r) = bus.read_u16(Access::Read { destination: None }, address)?;
        Ok((u32::from(v), r))
    } else {
        bus.read_u32(Access::Read { destination: None }, address)
    }
}

#[inline(always)]
fn bus_write_wide<const IS16: bool>(
    bus: &mut impl CpuBus,
    address: u64,
    value: u32,
) -> Result<bool, Stop> {
    if IS16 {
        bus.write_u16(address, value as u16)
    } else {
        bus.write_u32(address, value)
    }
}

/// Decode 32-bit ModRM effective address (`mod != 3`) directly from `p` (byte after ModRM).
/// Returns `(offset, extra_bytes_after_modrm, default_segment)`.
#[inline]
unsafe fn ea32(p: *const u8, modrm: u8, gpr: &[u32; 8]) -> (u32, usize, Segment) {
    let md = modrm >> 6;
    let rm = (modrm & 7) as usize;
    let (base, index, extra, base_reg) = if rm == 4 {
        let sib = unsafe { *p };
        let idx = ((sib >> 3) & 7) as usize;
        let base_reg = (sib & 7) as usize;
        let index = if idx == 4 { 0 } else { gpr[idx] << (sib >> 6) };
        (gpr[base_reg], index, 1, base_reg)
    } else {
        (gpr[rm], 0, 0, rm)
    };
    let disp_ptr = unsafe { p.add(extra) };
    if md == 0 && base_reg == 5 {
        let disp = unsafe { core::ptr::read_unaligned(disp_ptr.cast::<u32>()) };
        return (index.wrapping_add(disp), extra + 4, Segment::Ds);
    }
    let segment = if matches!(base_reg, 4 | 5) { Segment::Ss } else { Segment::Ds };
    let (disp, disp_len) = match md {
        0 => (0, 0),
        1 => ((unsafe { *disp_ptr } as i8) as i32 as u32, 1),
        _ => (unsafe { core::ptr::read_unaligned(disp_ptr.cast::<u32>()) }, 4),
    };
    (base.wrapping_add(index).wrapping_add(disp), extra + disp_len, segment)
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn step_slow(
    st: &mut CpuState,
    segments: &Segments,
    code: SegmentView,
    vm86: bool,
    budget: usize,
    work: &mut usize,
    remaining: &mut usize,
    bus: &mut impl CpuBus,
) -> Result<(), Stop> {
    let ip = if vm86 { st.eip & 0xffff } else { st.eip };
    let available = code.bytes_remaining(ip).ok_or(Stop::SegmentLimit)?;
    let linear = code.base.wrapping_add(ip);
    let mut missing = None;
    let mut code_bytes = [0; instruction::MAX_LEN];
    let available = available.min(instruction::MAX_LEN as u64) as usize;
    let page_left = PAGE_SIZE - (linear as usize % PAGE_SIZE);
    let decoded = if available <= page_left && linear.checked_add(available as u32).is_some() {
        bus.transfer(Access::Fetch, u64::from(linear), &mut code_bytes[..available])?;
        instruction::decode_addressed_slice(&code_bytes[..available], code.default32)
    } else {
        let mut fetched = 0;
        instruction::decode_addressed(
            |offset| {
                if offset >= fetched {
                    let Some(address) = linear.checked_add(offset as u32) else {
                        missing = Some(Stop::Unsupported);
                        return None;
                    };
                    let count =
                        (available - offset).min(PAGE_SIZE - (address as usize % PAGE_SIZE));
                    let end = offset + count;
                    if let Err(s) = bus.transfer(
                        Access::Fetch,
                        u64::from(address),
                        &mut code_bytes[offset..end],
                    ) {
                        missing = Some(s);
                        return None;
                    }
                    fetched = end;
                }
                Some(code_bytes[offset])
            },
            available,
            code.default32,
        )
    };
    let Some((decoded, operand)) = decoded else {
        return Err(missing.unwrap_or(Stop::Unsupported));
    };
    let mut next = ip.wrapping_add(decoded.length);
    if !vm86 && !code.default32 && (ip > 0xffff || next > 0xffff) {
        return Err(Stop::Unsupported);
    }
    let mut branch_disp: Option<i32> = None;
    let mut loop_update: Option<(IoSize, u32)> = None;
    match decoded.operation {
        Operation::ShortBranch {
            condition,
            displacement,
        } if branch_taken(condition, st.flags32()) => {
            branch_disp = Some(i32::from(displacement));
        }
        Operation::NearBranch {
            condition,
            displacement,
        } if branch_taken(condition, st.flags32()) => {
            branch_disp = Some(displacement);
        }
        Operation::JumpShort { displacement } => {
            branch_disp = Some(i32::from(displacement));
        }
        Operation::JumpNear { displacement } => {
            branch_disp = Some(displacement);
        }
        Operation::CallNear { displacement } => {
            if decoded.operand32 != code.default32 {
                return Err(Stop::Unsupported);
            }
            let target = next.checked_add_signed(displacement).ok_or(Stop::Unsupported)?;
            if !code.default32 && target > 0xffff {
                return Err(Stop::Unsupported);
            }
            if code.bytes_remaining(target).is_none() {
                return Err(Stop::SegmentLimit);
            }
            let op_size = if decoded.operand32 { IoSize::Dword } else { IoSize::Word };
            let sp_size = if segments.get(Segment::Ss)?.default32 { IoSize::Dword } else { IoSize::Word };
            let new_sp = register(st, 4, sp_size).wrapping_sub(op_size.bytes());
            let lin = segments.linear(Segment::Ss, new_sp, op_size, true)?;
            let mut refresh = false;
            write(bus, &mut refresh, lin, op_size, next)?;
            set_register(st, 4, sp_size, new_sp);
            *work -= 1;
            *remaining = if refresh { budget } else { *remaining - 1 };
            st.eip = if vm86 { target & 0xffff } else { target };
            st.eflags &= !RF_FLAG;
            return Ok(());
        }
        Operation::RetNear { pop_bytes } => {
            if decoded.operand32 != code.default32 {
                return Err(Stop::Unsupported);
            }
            let op_size = if decoded.operand32 { IoSize::Dword } else { IoSize::Word };
            let sp_size = if segments.get(Segment::Ss)?.default32 { IoSize::Dword } else { IoSize::Word };
            let old_sp = register(st, 4, sp_size);
            let lin = segments.linear(Segment::Ss, old_sp, op_size, false)?;
            let mut refresh = false;
            let target = read(bus, &mut refresh, Access::Read { destination: None }, lin, op_size)?;
            if !code.default32 && target > 0xffff {
                return Err(Stop::Unsupported);
            }
            if code.bytes_remaining(target).is_none() {
                return Err(Stop::SegmentLimit);
            }
            set_register(st, 4, sp_size, old_sp.wrapping_add(op_size.bytes()).wrapping_add(u32::from(pop_bytes)));
            *work -= 1;
            *remaining = if refresh { budget } else { *remaining - 1 };
            st.eip = if vm86 { target & 0xffff } else { target };
            st.eflags &= !RF_FLAG;
            return Ok(());
        }
        Operation::Loop { kind, displacement } => {
            let count_size = if decoded.address32 {
                IoSize::Dword
            } else {
                IoSize::Word
            };
            if kind == 3 {
                if register(st, 1, count_size) == 0 {
                    branch_disp = Some(i32::from(displacement));
                }
            } else {
                let next_count = register(st, 1, count_size).wrapping_sub(1);
                loop_update = Some((count_size, next_count));
                let zf = st.flags32() & ZF_FLAG != 0;
                let cond = match kind {
                    0 => !zf,
                    1 => zf,
                    _ => true,
                };
                if next_count != 0 && cond {
                    branch_disp = Some(i32::from(displacement));
                }
            }
        }
        _ => {}
    }
    if let Some(displacement) = branch_disp {
        if decoded.operand32 != code.default32 {
            return Err(Stop::Unsupported);
        }
        let target = next.checked_add_signed(displacement).ok_or(Stop::Unsupported)?;
        if !code.default32 && target > 0xffff {
            return Err(Stop::Unsupported);
        }
        if code.bytes_remaining(target).is_none() {
            return Err(Stop::SegmentLimit);
        }
        next = target;
    }
    if let Some((count_size, next_count)) = loop_update {
        set_register(st, 1, count_size, next_count);
    }
    loop {
        let mut refresh = false;
        let result = execute(st, segments, decoded, operand, bus, &mut refresh);
        *work -= 1;
        *remaining = if refresh { budget } else { *remaining - 1 };
        match result {
            Err(s) => return Err(s),
            Ok(true) => {
                st.eip = if vm86 { next & 0xffff } else { next };
                st.eflags &= !RF_FLAG;
                return Ok(());
            }
            Ok(false) if *remaining == 0 || *work == 0 => return Err(Stop::Budget),
            Ok(false) => {}
        }
    }
}

/// Run with the active x86 segment views against a trait `CpuBus`.
///
/// Both flat and relocated protected-mode segments use the direct decoder;
/// uncommon instructions fall back to `step_slow` irrespective of segment base.
pub fn run_bus<B: CpuBus>(
    regs: &mut Regs,
    segments: &Segments,
    budget: usize,
    max_work: usize,
    bus: &mut B,
) -> Stop {
    if regs.mode() == UserMode::Mode64 {
        return Stop::Unsupported;
    }
    let Ok(code) = segments.get(Segment::Cs) else {
        return Stop::SegmentLimit;
    };
    if !code.executable {
        return Stop::SegmentLimit;
    }
    let vm86 = regs.mode() == UserMode::VM86;
    if !code.default32 {
        run_fast::<true>(regs, segments, code, vm86, budget, max_work, bus)
    } else {
        run_fast::<false>(regs, segments, code, vm86, budget, max_work, bus)
    }
}

#[inline]
fn run_fast<const IS16: bool>(
    regs: &mut Regs,
    segments: &Segments,
    code: SegmentView,
    vm86: bool,
    budget: usize,
    max_work: usize,
    bus: &mut impl CpuBus,
) -> Stop {
    let wide: IoSize = if IS16 { IoSize::Word } else { IoSize::Dword };
    let wide_bytes: usize = if IS16 { 2 } else { 4 };
    let wide_bits: u32 = if IS16 { 16 } else { 32 };
    let wide_sign: u32 = 1 << (wide_bits - 1);

    let mut st = CpuState::load(regs);
    let mut work = max_work;
    let mut remaining = budget;
    let mut stop = Stop::Budget;

    while remaining != 0 && work != 0 {
        let flags = st.eflags;
        if flags & TF_FLAG != 0
            || (flags & VIF_FLAG != 0 && (flags & VIP_FLAG != 0 || bus.irq_pending()))
        {
            stop = Stop::DebugOrInterrupt;
            break;
        }

        let ip = if IS16 && vm86 { st.eip & 0xffff } else { st.eip };
        if IS16 && !vm86 && ip > 0xffff {
            stop = Stop::Unsupported;
            break;
        }
        let Some(avail) = code.bytes_remaining(ip) else {
            stop = Stop::SegmentLimit;
            break;
        };
        let linear = code.base.wrapping_add(ip);
        if avail < instruction::MAX_LEN as u64
            || linear.checked_add(instruction::MAX_LEN as u32 - 1).is_none()
        {
            if let Err(s) = step_slow(
                &mut st, segments, code, vm86, budget, &mut work, &mut remaining, bus,
            ) {
                stop = s;
                break;
            }
            continue;
        }

        let Some(p0) = bus.code_ptr(linear, instruction::MAX_LEN) else {
            if let Err(s) = step_slow(
                &mut st,
                segments,
                code,
                vm86,
                budget,
                &mut work,
                &mut remaining,
                bus,
            ) {
                stop = s;
                break;
            }
            continue;
        };

        let mut refresh = false;
        // A single segment override selects the same descriptor array as default addressing.
        // Multiple/other prefixes continue through the generic decoder.
        let seg_override = match unsafe { *p0 } {
            0x26 => Some(Segment::Es),
            0x2e => Some(Segment::Cs),
            0x36 => Some(Segment::Ss),
            0x3e => Some(Segment::Ds),
            0x64 => Some(Segment::Fs),
            0x65 => Some(Segment::Gs),
            _ => None,
        };
        let pfx_len = u32::from(seg_override.is_some());
        let p = unsafe { p0.add(pfx_len as usize) };
        let op = unsafe { *p };
        let res: Result<Option<u32>, Stop> = (|| {
            let next_ip = match op {
                // MOV r/m8, r8 (hot VGA pixel store!)
                0x88 => {
                    let modrm = unsafe { *p.add(1) };
                    let reg = ((modrm >> 3) & 7) as usize;
                    let val = reg8(&st.gpr, reg);
                    if modrm >> 6 == 3 {
                        set_reg8(&mut st.gpr, (modrm & 7) as usize, val);
                        ip.wrapping_add(pfx_len + 2)
                    } else {
                        let (addr, extra) = unsafe {
                            ea_linear::<IS16>(
                                p.add(2),
                                modrm,
                                &st.gpr,
                                segments,
                                seg_override,
                                IoSize::Byte,
                                true,
                            )?
                        };
                        refresh |= bus.write_u8(addr, val)?;
                        ip.wrapping_add(pfx_len + (2 + extra) as u32)
                    }
                }
                // MOV r/m16|32, r16|32
                0x89 => {
                    let modrm = unsafe { *p.add(1) };
                    let reg = ((modrm >> 3) & 7) as usize;
                    let val = read_wide::<IS16>(&st.gpr, reg);
                    if modrm >> 6 == 3 {
                        write_wide::<IS16>(&mut st.gpr, (modrm & 7) as usize, val);
                        ip.wrapping_add(pfx_len + 2)
                    } else {
                        let (addr, extra) = unsafe {
                            ea_linear::<IS16>(
                                p.add(2),
                                modrm,
                                &st.gpr,
                                segments,
                                seg_override,
                                wide,
                                true,
                            )?
                        };
                        refresh |= bus_write_wide::<IS16>(bus, addr, val)?;
                        ip.wrapping_add(pfx_len + (2 + extra) as u32)
                    }
                }
                // MOV r8, r/m8 (hot texture/colormap lookup!)
                0x8a => {
                    let modrm = unsafe { *p.add(1) };
                    let reg = ((modrm >> 3) & 7) as usize;
                    if modrm >> 6 == 3 {
                        let val = reg8(&st.gpr, (modrm & 7) as usize);
                        set_reg8(&mut st.gpr, reg, val);
                        ip.wrapping_add(pfx_len + 2)
                    } else {
                        let (addr, extra) = unsafe {
                            ea_linear::<IS16>(
                                p.add(2),
                                modrm,
                                &st.gpr,
                                segments,
                                seg_override,
                                IoSize::Byte,
                                false,
                            )?
                        };
                        let (val, r) = bus.read_u8(Access::Read { destination: None }, addr)?;
                        refresh |= r;
                        set_reg8(&mut st.gpr, reg, val);
                        ip.wrapping_add(pfx_len + (2 + extra) as u32)
                    }
                }
                // MOV r16|32, r/m16|32
                0x8b => {
                    let modrm = unsafe { *p.add(1) };
                    let reg = ((modrm >> 3) & 7) as usize;
                    if modrm >> 6 == 3 {
                        let val = read_wide::<IS16>(&st.gpr, (modrm & 7) as usize);
                        write_wide::<IS16>(&mut st.gpr, reg, val);
                        ip.wrapping_add(pfx_len + 2)
                    } else {
                        let (addr, extra) = unsafe {
                            ea_linear::<IS16>(
                                p.add(2),
                                modrm,
                                &st.gpr,
                                segments,
                                seg_override,
                                wide,
                                false,
                            )?
                        };
                        let (val, r) = bus_read_wide::<IS16>(bus, addr)?;
                        refresh |= r;
                        write_wide::<IS16>(&mut st.gpr, reg, val);
                        ip.wrapping_add(pfx_len + (2 + extra) as u32)
                    }
                }
                // MOV r/m8, imm8
                0xc6 => {
                    let modrm = unsafe { *p.add(1) };
                    if (modrm >> 3) & 7 != 0 {
                        return Err(Stop::Unsupported);
                    }
                    if modrm >> 6 == 3 {
                        set_reg8(&mut st.gpr, (modrm & 7) as usize, unsafe { *p.add(2) });
                        ip.wrapping_add(pfx_len + 3)
                    } else {
                        let (addr, extra) = unsafe {
                            ea_linear::<IS16>(
                                p.add(2),
                                modrm,
                                &st.gpr,
                                segments,
                                seg_override,
                                IoSize::Byte,
                                true,
                            )?
                        };
                        let imm = unsafe { *p.add(2 + extra) };
                        refresh |= bus.write_u8(addr, imm)?;
                        ip.wrapping_add(pfx_len + (3 + extra) as u32)
                    }
                }
                // LEA r16|32, m
                0x8d => {
                    let modrm = unsafe { *p.add(1) };
                    if modrm >> 6 == 3 {
                        return Err(Stop::Unsupported);
                    }
                    let (ea, extra, _) = if IS16 {
                        unsafe { ea16(p.add(2), modrm, &st.gpr) }
                    } else {
                        unsafe { ea32(p.add(2), modrm, &st.gpr) }
                    };
                    write_wide::<IS16>(&mut st.gpr, ((modrm >> 3) & 7) as usize, ea);
                    ip.wrapping_add(pfx_len + (2 + extra) as u32)
                }
                // STOSB
                0xaa => {
                    let di = read_wide::<IS16>(&st.gpr, 7);
                    let addr = segments.linear(Segment::Es, di, IoSize::Byte, true)?;
                    refresh |= bus.write_u8(addr, st.gpr[0] as u8)?;
                    let delta = if st.eflags & DF_FLAG != 0 {
                        1u32.wrapping_neg()
                    } else {
                        1
                    };
                    write_wide::<IS16>(&mut st.gpr, 7, di.wrapping_add(delta));
                    ip.wrapping_add(pfx_len + 1)
                }
                // STOSW / STOSD
                0xab => {
                    let di = read_wide::<IS16>(&st.gpr, 7);
                    let addr = segments.linear(Segment::Es, di, wide, true)?;
                    refresh |= bus_write_wide::<IS16>(bus, addr, read_wide::<IS16>(&st.gpr, 0))?;
                    let step = wide_bytes as u32;
                    let delta = if st.eflags & DF_FLAG != 0 {
                        step.wrapping_neg()
                    } else {
                        step
                    };
                    write_wide::<IS16>(&mut st.gpr, 7, di.wrapping_add(delta));
                    ip.wrapping_add(pfx_len + 1)
                }
                // INC r16|32
                0x40..=0x47 => {
                    let r = (op & 7) as usize;
                    let (val, f) = inc_dec(st.eflags, read_wide::<IS16>(&st.gpr, r), wide, false);
                    write_wide::<IS16>(&mut st.gpr, r, val);
                    st.eflags = f;
                    ip.wrapping_add(pfx_len + 1)
                }
                // DEC r16|32
                0x48..=0x4f => {
                    let r = (op & 7) as usize;
                    let (val, f) = inc_dec(st.eflags, read_wide::<IS16>(&st.gpr, r), wide, true);
                    write_wide::<IS16>(&mut st.gpr, r, val);
                    st.eflags = f;
                    ip.wrapping_add(pfx_len + 1)
                }
                // Jcc rel8 (branch-free target computation!)
                0x70..=0x7f => {
                    let disp = (unsafe { *p.add(1) } as i8) as i32;
                    let taken = i32::from(branch_taken(op & 15, st.eflags));
                    let target = ip.wrapping_add(pfx_len + 2).wrapping_add_signed(taken * disp);
                    if !vm86 && ((IS16 && target > 0xffff) || code.bytes_remaining(target).is_none()) {
                        return Err(Stop::SegmentLimit);
                    }
                    target
                }
                // LOOP rel8
                0xe2 => {
                    let disp = (unsafe { *p.add(1) } as i8) as i32;
                    let next_cx = read_wide::<IS16>(&st.gpr, 1).wrapping_sub(1) & if IS16 { 0xffff } else { u32::MAX };
                    let taken = i32::from(next_cx != 0);
                    let target = ip.wrapping_add(pfx_len + 2).wrapping_add_signed(taken * disp);
                    if !vm86 && ((IS16 && target > 0xffff) || code.bytes_remaining(target).is_none()) {
                        return Err(Stop::SegmentLimit);
                    }
                    write_wide::<IS16>(&mut st.gpr, 1, next_cx);
                    target
                }
                // JMP rel8
                0xeb => {
                    let disp = (unsafe { *p.add(1) } as i8) as i32;
                    let target = ip.wrapping_add(pfx_len + 2).wrapping_add_signed(disp);
                    if !vm86 && ((IS16 && target > 0xffff) || code.bytes_remaining(target).is_none()) {
                        return Err(Stop::SegmentLimit);
                    }
                    target
                }
                // JMP rel16|32
                0xe9 => {
                    let disp = if IS16 {
                        i32::from(unsafe { core::ptr::read_unaligned(p.add(1).cast::<i16>()) })
                    } else {
                        unsafe { core::ptr::read_unaligned(p.add(1).cast::<i32>()) }
                    };
                    let target = ip
                        .wrapping_add(pfx_len + 1 + wide_bytes as u32)
                        .wrapping_add_signed(disp);
                    if !vm86 && ((IS16 && target > 0xffff) || code.bytes_remaining(target).is_none()) {
                        return Err(Stop::SegmentLimit);
                    }
                    target
                }
                // MOV r8, imm8
                0xb0..=0xb7 => {
                    set_reg8(&mut st.gpr, (op & 7) as usize, unsafe { *p.add(1) });
                    ip.wrapping_add(pfx_len + 2)
                }
                // MOV r16|32, imm16|32
                0xb8..=0xbf => {
                    let imm = if IS16 {
                        u32::from(unsafe { core::ptr::read_unaligned(p.add(1).cast::<u16>()) })
                    } else {
                        unsafe { core::ptr::read_unaligned(p.add(1).cast::<u32>()) }
                    };
                    write_wide::<IS16>(&mut st.gpr, (op & 7) as usize, imm);
                    ip.wrapping_add(pfx_len + 1 + wide_bytes as u32)
                }
                // NOP
                0x90 => ip.wrapping_add(pfx_len + 1),
                // ALU r/m16|32, r16|32
                0x01 | 0x09 | 0x11 | 0x19 | 0x21 | 0x29 | 0x31 | 0x39 => {
                    let alu = Alu::BY_ENCODING[usize::from(op >> 3)];
                    let modrm = unsafe { *p.add(1) };
                    let reg = ((modrm >> 3) & 7) as usize;
                    let right = read_wide::<IS16>(&st.gpr, reg);
                    if modrm >> 6 == 3 {
                        let dst = (modrm & 7) as usize;
                        let (val, f) =
                            alu_result(st.eflags, alu, read_wide::<IS16>(&st.gpr, dst), right, wide);
                        if alu != Alu::Cmp {
                            write_wide::<IS16>(&mut st.gpr, dst, val);
                        }
                        st.eflags = f;
                        ip.wrapping_add(pfx_len + 2)
                    } else {
                        let (addr, extra) = unsafe {
                            ea_linear::<IS16>(
                                p.add(2),
                                modrm,
                                &st.gpr,
                                segments,
                                seg_override,
                                wide,
                                alu != Alu::Cmp,
                            )?
                        };
                        let (left, r) = bus_read_wide::<IS16>(bus, addr)?;
                        refresh |= r;
                        let (val, f) = alu_result(st.eflags, alu, left, right, wide);
                        if alu != Alu::Cmp {
                            refresh |= bus_write_wide::<IS16>(bus, addr, val)?;
                        }
                        st.eflags = f;
                        ip.wrapping_add(pfx_len + (2 + extra) as u32)
                    }
                }
                // ALU r16|32, r/m16|32
                0x03 | 0x0b | 0x13 | 0x1b | 0x23 | 0x2b | 0x33 | 0x3b => {
                    let alu = Alu::BY_ENCODING[usize::from(op >> 3)];
                    let modrm = unsafe { *p.add(1) };
                    let reg = ((modrm >> 3) & 7) as usize;
                    let (right, len) = if modrm >> 6 == 3 {
                        (read_wide::<IS16>(&st.gpr, (modrm & 7) as usize), 2)
                    } else {
                        let (addr, extra) = unsafe {
                            ea_linear::<IS16>(
                                p.add(2),
                                modrm,
                                &st.gpr,
                                segments,
                                seg_override,
                                wide,
                                false,
                            )?
                        };
                        let (v, r) = bus_read_wide::<IS16>(bus, addr)?;
                        refresh |= r;
                        (v, 2 + extra)
                    };
                    let (val, f) =
                        alu_result(st.eflags, alu, read_wide::<IS16>(&st.gpr, reg), right, wide);
                    if alu != Alu::Cmp {
                        write_wide::<IS16>(&mut st.gpr, reg, val);
                    }
                    st.eflags = f;
                    ip.wrapping_add(pfx_len + len as u32)
                }
                // ALU r/m16|32, imm8 (sign-extended)
                0x83 => {
                    let modrm = unsafe { *p.add(1) };
                    let alu = Alu::BY_ENCODING[usize::from((modrm >> 3) & 7)];
                    if modrm >> 6 == 3 {
                        let dst = (modrm & 7) as usize;
                        let imm = (unsafe { *p.add(2) } as i8) as i32 as u32;
                        let (val, f) =
                            alu_result(st.eflags, alu, read_wide::<IS16>(&st.gpr, dst), imm, wide);
                        if alu != Alu::Cmp {
                            write_wide::<IS16>(&mut st.gpr, dst, val);
                        }
                        st.eflags = f;
                        ip.wrapping_add(pfx_len + 3)
                    } else {
                        let (addr, extra) = unsafe {
                            ea_linear::<IS16>(
                                p.add(2),
                                modrm,
                                &st.gpr,
                                segments,
                                seg_override,
                                wide,
                                alu != Alu::Cmp,
                            )?
                        };
                        let imm = (unsafe { *p.add(2 + extra) } as i8) as i32 as u32;
                        let (left, r) = bus_read_wide::<IS16>(bus, addr)?;
                        refresh |= r;
                        let (val, f) = alu_result(st.eflags, alu, left, imm, wide);
                        if alu != Alu::Cmp {
                            refresh |= bus_write_wide::<IS16>(bus, addr, val)?;
                        }
                        st.eflags = f;
                        ip.wrapping_add(pfx_len + (3 + extra) as u32)
                    }
                }
                // ALU r/m16|32, imm16|32
                0x81 => {
                    let modrm = unsafe { *p.add(1) };
                    let alu = Alu::BY_ENCODING[usize::from((modrm >> 3) & 7)];
                    if modrm >> 6 == 3 {
                        let dst = (modrm & 7) as usize;
                        let imm = if IS16 {
                            u32::from(unsafe { core::ptr::read_unaligned(p.add(2).cast::<u16>()) })
                        } else {
                            unsafe { core::ptr::read_unaligned(p.add(2).cast::<u32>()) }
                        };
                        let (val, f) =
                            alu_result(st.eflags, alu, read_wide::<IS16>(&st.gpr, dst), imm, wide);
                        if alu != Alu::Cmp {
                            write_wide::<IS16>(&mut st.gpr, dst, val);
                        }
                        st.eflags = f;
                        ip.wrapping_add(pfx_len + 2 + wide_bytes as u32)
                    } else {
                        let (addr, extra) = unsafe {
                            ea_linear::<IS16>(
                                p.add(2),
                                modrm,
                                &st.gpr,
                                segments,
                                seg_override,
                                wide,
                                alu != Alu::Cmp,
                            )?
                        };
                        let imm = if IS16 {
                            u32::from(unsafe {
                                core::ptr::read_unaligned(p.add(2 + extra).cast::<u16>())
                            })
                        } else {
                            unsafe { core::ptr::read_unaligned(p.add(2 + extra).cast::<u32>()) }
                        };
                        let (left, r) = bus_read_wide::<IS16>(bus, addr)?;
                        refresh |= r;
                        let (val, f) = alu_result(st.eflags, alu, left, imm, wide);
                        if alu != Alu::Cmp {
                            refresh |= bus_write_wide::<IS16>(bus, addr, val)?;
                        }
                        st.eflags = f;
                        ip.wrapping_add(pfx_len + (2 + extra + wide_bytes) as u32)
                    }
                }
                // TEST r/m16|32, r16|32
                0x85 => {
                    let modrm = unsafe { *p.add(1) };
                    let reg = ((modrm >> 3) & 7) as usize;
                    let (left, len) = if modrm >> 6 == 3 {
                        (read_wide::<IS16>(&st.gpr, (modrm & 7) as usize), 2)
                    } else {
                        let (addr, extra) = unsafe {
                            ea_linear::<IS16>(
                                p.add(2),
                                modrm,
                                &st.gpr,
                                segments,
                                seg_override,
                                wide,
                                false,
                            )?
                        };
                        let (v, r) = bus_read_wide::<IS16>(bus, addr)?;
                        refresh |= r;
                        (v, 2 + extra)
                    };
                    st.eflags =
                        alu_result(st.eflags, Alu::And, left, read_wide::<IS16>(&st.gpr, reg), wide)
                            .1;
                    ip.wrapping_add(pfx_len + len as u32)
                }
                // SHL / SHR r16|32, imm8
                0xc1 => {
                    let modrm = unsafe { *p.add(1) };
                    let ext = (modrm >> 3) & 7;
                    if modrm >> 6 != 3 || !matches!(ext, 4 | 5) {
                        return Err(Stop::Unsupported);
                    }
                    let count = u32::from(unsafe { *p.add(2) } & 31);
                    if count != 0 {
                        if count >= wide_bits {
                            return Err(Stop::Unsupported);
                        }
                        let dst = (modrm & 7) as usize;
                        let old = read_wide::<IS16>(&st.gpr, dst);
                        let (val, carry) = if ext == 4 {
                            (old << count, old & (1 << (wide_bits - count)) != 0)
                        } else {
                            (old >> count, old & (1 << (count - 1)) != 0)
                        };
                        let val = val & (wide_sign | (wide_sign - 1));
                        let mut f = status_flags(st.eflags, val, wide_sign);
                        f = (f & !CF_FLAG) | u32::from(carry) * CF_FLAG;
                        if count == 1 {
                            let ov = if ext == 5 {
                                old & wide_sign != 0
                            } else {
                                (val & wide_sign != 0) != carry
                            };
                            f = (f & !OF_FLAG) | u32::from(ov) * OF_FLAG;
                        }
                        st.eflags = f;
                        write_wide::<IS16>(&mut st.gpr, dst, val);
                    }
                    ip.wrapping_add(pfx_len + 3)
                }
                // 0F-prefixed hot ops: MOVZX r16|32, r/m8 (0F B6) and Jcc rel16|32 (0F 80..8F)
                0x0f => match unsafe { *p.add(1) } {
                    0xb6 => {
                        let modrm = unsafe { *p.add(2) };
                        let reg = ((modrm >> 3) & 7) as usize;
                        if modrm >> 6 == 3 {
                            let v = u32::from(reg8(&st.gpr, (modrm & 7) as usize));
                            write_wide::<IS16>(&mut st.gpr, reg, v);
                            ip.wrapping_add(pfx_len + 3)
                        } else {
                            let (addr, extra) = unsafe {
                                ea_linear::<IS16>(
                                    p.add(3),
                                    modrm,
                                    &st.gpr,
                                    segments,
                                    seg_override,
                                    IoSize::Byte,
                                    false,
                                )?
                            };
                            let (v, r) = bus.read_u8(Access::Read { destination: None }, addr)?;
                            refresh |= r;
                            write_wide::<IS16>(&mut st.gpr, reg, u32::from(v));
                            ip.wrapping_add(pfx_len + (3 + extra) as u32)
                        }
                    }
                    cc @ 0x80..=0x8f => {
                        let disp = if IS16 {
                            i32::from(unsafe { core::ptr::read_unaligned(p.add(2).cast::<i16>()) })
                        } else {
                            unsafe { core::ptr::read_unaligned(p.add(2).cast::<i32>()) }
                        };
                        let taken = i32::from(branch_taken(cc & 15, st.eflags));
                        let target = ip
                            .wrapping_add(pfx_len + 2 + wide_bytes as u32)
                            .wrapping_add_signed(taken * disp);
                        if !vm86 && ((IS16 && target > 0xffff) || code.bytes_remaining(target).is_none()) {
                            return Err(Stop::SegmentLimit);
                        }
                        target
                    }
                    _ => {
                        step_slow(
                            &mut st,
                            segments,
                            code,
                            vm86,
                            budget,
                            &mut work,
                            &mut remaining,
                            bus,
                        )?;
                        return Ok(None);
                    }
                },
                // Anything else (other prefixes, OUT, REP, rare opcodes): cold slow path
                _ => {
                    step_slow(
                        &mut st,
                        segments,
                        code,
                        vm86,
                        budget,
                        &mut work,
                        &mut remaining,
                        bus,
                    )?;
                    return Ok(None);
                }
            };
            Ok(Some(next_ip))
        })();

        match res {
            Ok(Some(next_ip)) => {
                if IS16 && !vm86 && next_ip > 0xffff {
                    stop = Stop::Unsupported;
                    break;
                }
                st.eip = if IS16 && vm86 { next_ip & 0xffff } else { next_ip };
                st.eflags &= !RF_FLAG;
                work -= 1;
                remaining = if refresh { budget } else { remaining - 1 };
            }
            Ok(None) => {}
            Err(s) => {
                stop = s;
                break;
            }
        }
    }
    st.store(regs);
    stop
}

/// Execute one instruction or one REP element. True means IP can advance.
#[inline(always)]
fn execute(
    regs: &mut CpuState,
    segments: &Segments,
    decoded: instruction::Instruction,
    operand: Option<Address>,
    bus: &mut impl CpuBus,
    refresh: &mut bool,
) -> Result<bool, Stop> {
    match decoded.operation {
        Operation::Nop
        | Operation::ShortBranch { .. }
        | Operation::NearBranch { .. }
        | Operation::JumpShort { .. }
        | Operation::JumpNear { .. }
        | Operation::Loop { .. } => {}
        Operation::PushReg { register: reg, size } => {
            let sp_size = if segments.get(Segment::Ss)?.default32 { IoSize::Dword } else { IoSize::Word };
            let val = register(regs, reg, size);
            let new_sp = register(regs, 4, sp_size).wrapping_sub(size.bytes());
            let lin = segments.linear(Segment::Ss, new_sp, size, true)?;
            write(bus, refresh, lin, size, val)?;
            set_register(regs, 4, sp_size, new_sp);
        }
        Operation::PopReg { register: reg, size } => {
            let sp_size = if segments.get(Segment::Ss)?.default32 { IoSize::Dword } else { IoSize::Word };
            let old_sp = register(regs, 4, sp_size);
            let lin = segments.linear(Segment::Ss, old_sp, size, false)?;
            let val = read(bus, refresh, Access::Read { destination: None }, lin, size)?;
            set_register(regs, 4, sp_size, old_sp.wrapping_add(size.bytes()));
            set_register(regs, reg, size, val);
        }
        Operation::Port {
            port,
            size,
            output: false,
        } => {
            let port_num = match port {
                PortOperand::Immediate(imm) => u16::from(imm),
                PortOperand::Dx => regs.gpr[2] as u16,
            };
            let (value, ref_flag) = bus.port_in(port_num, size)?;
            *refresh |= ref_flag;
            set_register(regs, 0, size, value);
        }
        Operation::Port {
            port,
            size,
            output: true,
        } => {
            let port_num = match port {
                PortOperand::Immediate(imm) => u16::from(imm),
                PortOperand::Dx => regs.gpr[2] as u16,
            };
            let value = register(regs, 0, size);
            *refresh |= bus.port_out(port_num, size, value)?;
        }
        Operation::StringPort { size, output: true } => {
            let index_size = if decoded.address32 {
                IoSize::Dword
            } else {
                IoSize::Word
            };
            let repeat = decoded.repeat.is_some();
            let count = register(regs, 1, index_size);
            if repeat && count == 0 {
                return Ok(true);
            }
            let si = register(regs, 6, index_size);
            let segment = decoded.segment.unwrap_or(Segment::Ds);
            let value = read(
                bus,
                refresh,
                Access::Read { destination: None },
                segments.linear(segment, si, size, false)?,
                size,
            )?;
            let port_num = regs.gpr[2] as u16;
            *refresh |= bus.port_out(port_num, size, value)?;
            let delta = if regs.flags32() & DF_FLAG != 0 {
                size.bytes().wrapping_neg()
            } else {
                size.bytes()
            };
            set_register(regs, 6, index_size, si.wrapping_add(delta));
            if repeat {
                set_register(regs, 1, index_size, count - 1);
                return Ok(count == 1);
            }
        }
        Operation::LoadAddress { register, size } => {
            let address = operand.ok_or(Stop::Unsupported)?;
            let offset = effective_offset(regs, address, decoded.address32);
            set_register(regs, register, size, offset);
        }
        Operation::IncDecRegister {
            register: destination,
            size,
            decrement,
        } => {
            let old = register(regs, destination, size);
            let (value, flags) = inc_dec(regs.flags32(), old, size, decrement);
            regs.set_flags32(flags);
            set_register(regs, destination, size, value);
        }
        Operation::IncDecByte { decrement } => {
            let address = memory_address(regs, segments, decoded, operand, IoSize::Byte, true)?;
            let old = read(bus, refresh, Access::Read { destination: None }, address, IoSize::Byte)?;
            let (value, flags) = inc_dec(regs.flags32(), old, IoSize::Byte, decrement);
            write(bus, refresh, address, IoSize::Byte, value)?;
            regs.set_flags32(flags);
        }
        Operation::IncDecMemory { size, decrement } => {
            let address = memory_address(regs, segments, decoded, operand, size, true)?;
            let old = read(bus, refresh, Access::Read { destination: None }, address, size)?;
            let (value, flags) = inc_dec(regs.flags32(), old, size, decrement);
            write(bus, refresh, address, size, value)?;
            regs.set_flags32(flags);
        }
        Operation::AluGpr {
            alu,
            destination,
            source,
            size,
        } => {
            let left = register(regs, destination, size);
            let right = store_value(regs, source, size);
            let (value, flags) = alu_result(regs.flags32(), alu, left, right, size);
            if alu != Alu::Cmp {
                set_register(regs, destination, size, value);
            }
            regs.set_flags32(flags);
        }
        Operation::AluRegister {
            alu,
            register: gpr,
            register_destination,
            size,
        } => {
            let writing = !register_destination && alu != Alu::Cmp;
            let address = memory_address(regs, segments, decoded, operand, size, writing)?;
            let mem = read(bus, refresh, Access::Read { destination: None }, address, size)?;
            let reg = register(regs, gpr, size);
            let (left, right) = if register_destination {
                (reg, mem)
            } else {
                (mem, reg)
            };
            let (value, flags) = alu_result(regs.flags32(), alu, left, right, size);
            if writing {
                write(bus, refresh, address, size, value)?;
            }
            if register_destination && alu != Alu::Cmp {
                set_register(regs, gpr, size, value);
            }
            regs.set_flags32(flags);
        }
        Operation::AluImmediate {
            alu,
            value: immediate,
            size,
        } => {
            let writing = alu != Alu::Cmp;
            let address = memory_address(regs, segments, decoded, operand, size, writing)?;
            let old = read(bus, refresh, Access::Read { destination: None }, address, size)?;
            let (value, flags) = alu_result(regs.flags32(), alu, old, immediate, size);
            if writing {
                write(bus, refresh, address, size, value)?;
            }
            regs.set_flags32(flags);
        }
        Operation::Test {
            register: reg,
            source,
            size,
        } => {
            let left = if let Some(source) = source {
                register(regs, source, size)
            } else {
                let address = memory_address(regs, segments, decoded, operand, size, false)?;
                read(bus, refresh, Access::Read { destination: None }, address, size)?
            };
            let right = register(regs, reg, size);
            regs.set_flags32(alu_result(regs.flags32(), Alu::And, left, right, size).1);
        }
        Operation::TestImmediate {
            source,
            value,
            size,
        } => {
            let left = if let Some(source) = source {
                register(regs, source, size)
            } else {
                let address = memory_address(regs, segments, decoded, operand, size, false)?;
                read(bus, refresh, Access::Read { destination: None }, address, size)?
            };
            regs.set_flags32(alu_result(regs.flags32(), Alu::And, left, value, size).1);
        }
        Operation::ShiftOperand {
            shift,
            destination,
            count,
            size,
        } => {
            let count = u32::from(count & 31);
            if count != 0 {
                let bits = size.bytes() * 8;
                let sign = 1u32 << (bits - 1);
                let mask = sign | (sign - 1);
                let is_rotate = matches!(shift, Shift::RotateLeft | Shift::RotateRight);
                if !is_rotate && count >= bits {
                    return Err(Stop::Unsupported);
                }
                let (old, mem_addr) = if let Some(reg) = destination {
                    (register(regs, reg, size), 0u64)
                } else {
                    let address = memory_address(regs, segments, decoded, operand, size, false)?;
                    let val = read(bus, refresh, Access::Read { destination: None }, address, size)?;
                    (val, address)
                };
                let (value, carry) = match shift {
                    Shift::Left => (old << count, old & (1 << (bits - count)) != 0),
                    Shift::DoubleLeft(source) => (
                        (old << count) | (register(regs, source, size) >> (bits - count)),
                        old & (1 << (bits - count)) != 0,
                    ),
                    Shift::Right => (old >> count, old & (1 << (count - 1)) != 0),
                    Shift::RotateLeft => {
                        let eff = count % bits;
                        let v = if eff == 0 {
                            old
                        } else {
                            ((old << eff) | (old >> (bits - eff))) & mask
                        };
                        (v, v & 1 != 0)
                    }
                    Shift::RotateRight => {
                        let eff = count % bits;
                        let v = if eff == 0 {
                            old
                        } else {
                            ((old >> eff) | (old << (bits - eff))) & mask
                        };
                        (v, v & sign != 0)
                    }
                };
                let value = value & mask;
                let mut flags = if is_rotate {
                    regs.flags32()
                } else {
                    status_flags(regs.flags32(), value, sign)
                };
                flags = (flags & !CF_FLAG) | u32::from(carry) * CF_FLAG;
                if count == 1 {
                    let overflow = match shift {
                        Shift::Right => old & sign != 0,
                        Shift::RotateRight => ((value & sign) != 0) != ((value & (sign >> 1)) != 0),
                        _ => (value & sign != 0) != carry,
                    };
                    flags = (flags & !OF_FLAG) | u32::from(overflow) * OF_FLAG;
                }
                regs.set_flags32(flags);
                if let Some(reg) = destination {
                    set_register(regs, reg, size, value);
                } else {
                    write(bus, refresh, mem_addr, size, value)?;
                }
            }
        }
        Operation::LoadZeroExtend {
            destination,
            size,
            source_size,
            source,
        } => {
            let value = if let Some(source) = source {
                register(regs, source, source_size)
            } else {
                let address = memory_address(regs, segments, decoded, operand, source_size, false)?;
                read(
                    bus,
                    refresh,
                    Access::Read { destination: None },
                    address,
                    source_size,
                )?
            };
            set_register(regs, destination, size, value);
        }
        Operation::RegisterMove {
            destination,
            source,
            size,
        } => {
            let value = store_value(regs, source, size);
            set_register(regs, destination, size, value);
        }
        Operation::Load { register, size } => {
            let address = memory_address(regs, segments, decoded, operand, size, false)?;
            let value = read(bus, refresh, Access::Read { destination: None }, address, size)?;
            set_register(regs, register, size, value);
        }
        Operation::Store { source, size } => {
            let address = memory_address(regs, segments, decoded, operand, size, true)?;
            let value = store_value(regs, source, size);
            write(bus, refresh, address, size, value)?;
        }
        Operation::Exchange { register: gpr, size } => {
            let address = memory_address(regs, segments, decoded, operand, size, true)?;
            let mem = read(bus, refresh, Access::Read { destination: None }, address, size)?;
            let reg = register(regs, gpr, size);
            write(bus, refresh, address, size, reg)?;
            set_register(regs, gpr, size, mem);
        }
        Operation::ScanString(size) | Operation::CompareString(size) => {
            let index_size = if decoded.address32 {
                IoSize::Dword
            } else {
                IoSize::Word
            };
            let count = register(regs, 1, index_size);
            if decoded.repeat.is_some() && count == 0 {
                return Ok(true);
            }
            let is_cmp = matches!(decoded.operation, Operation::CompareString(_));
            let si = register(regs, 6, index_size);
            let di = register(regs, 7, index_size);
            let left = if is_cmp {
                let segment = decoded.segment.unwrap_or(Segment::Ds);
                read(
                    bus,
                    refresh,
                    Access::Read { destination: None },
                    segments.linear(segment, si, size, false)?,
                    size,
                )?
            } else {
                register(regs, 0, size)
            };
            let right = read(
                bus,
                refresh,
                Access::Read { destination: None },
                segments.linear(Segment::Es, di, size, false)?,
                size,
            )?;
            let (_, flags) = alu_result(regs.flags32(), Alu::Cmp, left, right, size);
            regs.set_flags32(flags);
            let delta = if flags & DF_FLAG != 0 {
                size.bytes().wrapping_neg()
            } else {
                size.bytes()
            };
            if is_cmp {
                set_register(regs, 6, index_size, si.wrapping_add(delta));
            }
            set_register(regs, 7, index_size, di.wrapping_add(delta));
            if let Some(rep) = decoded.repeat {
                set_register(regs, 1, index_size, count - 1);
                let zf = flags & ZF_FLAG != 0;
                let stop = count == 1
                    || match rep {
                        instruction::Repeat::Equal => !zf,
                        instruction::Repeat::NotEqual => zf,
                    };
                return Ok(stop);
            }
        }
        Operation::MoveString(size)
        | Operation::StoreString(size)
        | Operation::LoadString(size) => {
            let index_size = if decoded.address32 {
                IoSize::Dword
            } else {
                IoSize::Word
            };
            let repeat = decoded.repeat.is_some();
            let count = register(regs, 1, index_size);
            if repeat && count == 0 {
                return Ok(true);
            }

            let source = !matches!(decoded.operation, Operation::StoreString(_));
            let destination = !matches!(decoded.operation, Operation::LoadString(_));
            let si = register(regs, 6, index_size);
            let di = register(regs, 7, index_size);
            let target = if destination {
                let address = segments.linear(Segment::Es, di, size, true)?;
                Some(address)
            } else {
                None
            };
            let value = if source {
                let segment = decoded.segment.unwrap_or(Segment::Ds);
                read(
                    bus,
                    refresh,
                    Access::Read {
                        destination: target,
                    },
                    segments.linear(segment, si, size, false)?,
                    size,
                )?
            } else {
                register(regs, 0, size)
            };
            if let Some(address) = target {
                write(bus, refresh, address, size, value)?;
            } else {
                set_register(regs, 0, size, value);
            }

            let delta = if regs.flags32() & DF_FLAG != 0 {
                size.bytes().wrapping_neg()
            } else {
                size.bytes()
            };
            if source {
                set_register(regs, 6, index_size, si.wrapping_add(delta));
            }
            if destination {
                set_register(regs, 7, index_size, di.wrapping_add(delta));
            }
            if repeat {
                set_register(regs, 1, index_size, count - 1);
                return Ok(count == 1);
            }
        }
        _ => return Err(Stop::Unsupported),
    }
    Ok(true)
}

#[inline(always)]
fn memory_address(
    regs: &CpuState,
    segments: &Segments,
    decoded: instruction::Instruction,
    operand: Option<Address>,
    size: IoSize,
    write: bool,
) -> Result<u64, Stop> {
    let address = operand.ok_or(Stop::Unsupported)?;
    let offset = effective_offset(regs, address, decoded.address32);
    segments.linear(
        decoded.segment.unwrap_or(address.segment),
        offset,
        size,
        write,
    )
}

#[inline(always)]
fn effective_offset(regs: &CpuState, address: Address, address32: bool) -> u32 {
    let base = if let Some(index) = address.base {
        regs.gpr[(index & 7) as usize]
    } else {
        0
    };
    let index = if let Some(index) = address.index {
        regs.gpr[(index & 7) as usize]
    } else {
        0
    };
    let offset = base
        .wrapping_add(index << address.scale)
        .wrapping_add(address.displacement);
    if address32 {
        offset
    } else {
        u32::from(offset as u16)
    }
}

#[inline(always)]
fn status_flags(flags: u32, result: u32, sign: u32) -> u32 {
    (flags & !(SF_FLAG | ZF_FLAG | PF_FLAG))
        | u32::from(result & sign != 0) * SF_FLAG
        | u32::from(result == 0) * ZF_FLAG
        | u32::from((result as u8).count_ones() % 2 == 0) * PF_FLAG
}

#[inline(always)]
fn inc_dec(flags: u32, value: u32, size: IoSize, decrement: bool) -> (u32, u32) {
    let alu = if decrement { Alu::Sub } else { Alu::Add };
    let (result, next) = alu_result(flags, alu, value, 1, size);
    (result, (next & !CF_FLAG) | (flags & CF_FLAG))
}

#[inline]
fn alu_result(flags: u32, alu: Alu, left: u32, right: u32, size: IoSize) -> (u32, u32) {
    let bits = size.bytes() * 8;
    let sign = 1 << (bits - 1);
    let mask = sign | (sign - 1);
    let (left, right) = (left & mask, right & mask);
    let (result, carry, overflow, auxiliary) = match alu {
        Alu::Add | Alu::Adc => {
            let carry_in = u64::from(alu == Alu::Adc && flags & CF_FLAG != 0);
            let full = u64::from(left) + u64::from(right) + carry_in;
            let result = full as u32 & mask;
            (
                result,
                full >> bits != 0,
                (left ^ result) & (right ^ result) & sign != 0,
                (left ^ right ^ result) & 16 != 0,
            )
        }
        Alu::Sub | Alu::Sbb | Alu::Cmp => {
            let carry_in = u64::from(alu == Alu::Sbb && flags & CF_FLAG != 0);
            let subtrahend = u64::from(right) + carry_in;
            let result = left.wrapping_sub(subtrahend as u32) & mask;
            (
                result,
                u64::from(left) < subtrahend,
                (left ^ right) & (left ^ result) & sign != 0,
                (left ^ right ^ result) & 16 != 0,
            )
        }
        Alu::And => (left & right, false, false, false),
        Alu::Or => (left | right, false, false, false),
        Alu::Xor => (left ^ right, false, false, false),
    };
    let flags = status_flags(flags & !(CF_FLAG | OF_FLAG | AF_FLAG), result, sign)
        | u32::from(carry) * CF_FLAG
        | u32::from(overflow) * OF_FLAG
        | u32::from(auxiliary) * AF_FLAG;
    (result, flags)
}

#[inline(always)]
fn branch_taken(condition: u8, flags: u32) -> bool {
    let sign_differs = (flags & SF_FLAG != 0) != (flags & OF_FLAG != 0);
    let test = match condition >> 1 {
        0 => flags & OF_FLAG != 0,
        1 => flags & CF_FLAG != 0,
        2 => flags & ZF_FLAG != 0,
        3 => flags & (CF_FLAG | ZF_FLAG) != 0,
        4 => flags & SF_FLAG != 0,
        5 => flags & PF_FLAG != 0,
        6 => sign_differs,
        _ => sign_differs || flags & ZF_FLAG != 0,
    };
    test ^ (condition & 1 != 0)
}

#[inline(always)]
fn read(
    bus: &mut impl CpuBus,
    refresh: &mut bool,
    access: Access,
    address: u64,
    size: IoSize,
) -> Result<u32, Stop> {
    match size {
        IoSize::Byte => {
            let (v, r) = bus.read_u8(access, address)?;
            *refresh |= r;
            Ok(u32::from(v))
        }
        IoSize::Word => {
            let (v, r) = bus.read_u16(access, address)?;
            *refresh |= r;
            Ok(u32::from(v))
        }
        IoSize::Dword => {
            let (v, r) = bus.read_u32(access, address)?;
            *refresh |= r;
            Ok(v)
        }
    }
}

#[inline(always)]
fn write(
    bus: &mut impl CpuBus,
    refresh: &mut bool,
    address: u64,
    size: IoSize,
    value: u32,
) -> Result<(), Stop> {
    match size {
        IoSize::Byte => {
            *refresh |= bus.write_u8(address, value as u8)?;
        }
        IoSize::Word => {
            *refresh |= bus.write_u16(address, value as u16)?;
        }
        IoSize::Dword => {
            *refresh |= bus.write_u32(address, value)?;
        }
    }
    Ok(())
}

#[inline(always)]
fn store_value(regs: &CpuState, source: StoreSource, size: IoSize) -> u32 {
    match source {
        StoreSource::Register(index) => register(regs, index, size),
        StoreSource::Immediate(value) => value,
    }
}

#[inline(always)]
fn register(regs: &CpuState, index: u8, size: IoSize) -> u32 {
    let (index, shift, mask) = register_view(index, size);
    (regs.gpr[(index & 7) as usize] >> shift) & mask
}

#[inline(always)]
fn set_register(regs: &mut CpuState, index: u8, size: IoSize, value: u32) {
    let (index, shift, mask) = register_view(index, size);
    let slot = &mut regs.gpr[(index & 7) as usize];
    *slot = (*slot & !(mask << shift)) | ((value & mask) << shift);
}

#[inline(always)]
fn register_view(index: u8, size: IoSize) -> (u8, u8, u32) {
    match size {
        IoSize::Byte => (index & 3, (index & 4) * 2, 0xff),
        IoSize::Word => (index, 0, 0xffff),
        IoSize::Dword => (index, 0, 0xffff_ffff),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arch_abi::eflags::VM_FLAG;

    struct Memory([u8; 3 * PAGE_SIZE]);

    impl Memory {
        fn transfer(&mut self, access: Access, address: u64, bytes: &mut [u8]) -> Result<bool, Stop> {
            let write = access == Access::Write;
            let at = address as usize;
            let data = self
                .0
                .get_mut(at..at + bytes.len())
                .ok_or(Stop::Memory { address, write })?;
            if write {
                data.copy_from_slice(bytes);
            } else {
                bytes.copy_from_slice(data);
            }
            Ok(false)
        }
    }

    fn run(regs: &mut Regs, memory: &mut Memory, budget: usize) -> Stop {
        run_with_memory(regs, budget, budget, |access, address, bytes| {
            memory.transfer(access, address, bytes)
        })
    }

    fn vm86(code: &[u8]) -> (Regs, Memory) {
        let mut regs = Regs::empty();
        regs.set_flags32(VM_FLAG);
        let mut memory = Memory([0; 3 * PAGE_SIZE]);
        memory.0[..code.len()].copy_from_slice(code);
        (regs, memory)
    }

    #[test]
    fn runs_a_budget_and_stops_at_the_first_unsupported_instruction() {
        let (mut regs, mut memory) = vm86(&[
            0xb4, 0x34, // mov ah, 34h
            0x8a, 0xc4, // mov al, ah
            0xa3, 0x02, 0x01, // mov [0102h], ax
            0xcd, 0x10, // int 10h
        ]);
        regs.ds = 0x10;
        assert_eq!(run(&mut regs, &mut memory, 2), Stop::Budget);
        assert_eq!(regs.ip32(), 4);
        assert_eq!(regs.rax, 0x3434);
        assert_eq!(
            run(&mut regs, &mut memory, 2),
            Stop::Unsupported
        );
        assert_eq!(regs.ip32(), 7);
        assert_eq!(&memory.0[0x202..0x204], &[0x34, 0x34]);
    }

    #[test]
    fn resolves_legacy_and_sib_addresses_with_the_right_segment() {
        let (mut regs, mut memory) = vm86(&[
            0x8a, 0x42, 0xfd, // mov al, [bp + si - 3]
            0x64, 0x67, 0x8a, 0x44, 0x8d, 0xff, // mov al, fs:[ebp + ecx*4 - 1]
        ]);
        regs.frame.ss = 0x10;
        regs.fs = 0x20;
        regs.rbp = 8;
        regs.rsi = 9;
        regs.rcx = 2;
        memory.0[0x100 + 14] = 0x52;
        memory.0[0x200 + 15] = 0xa7;
        assert_eq!(run(&mut regs, &mut memory, 1), Stop::Budget);
        assert_eq!(regs.rax, 0x52);
        assert_eq!(run(&mut regs, &mut memory, 1), Stop::Budget);
        assert_eq!(regs.rax, 0xa7);
    }

    #[test]
    fn rep_resumes_with_remaining_count_and_indices() {
        let (mut regs, mut memory) = vm86(&[0xf3, 0xa4, 0x90]);
        regs.rsi = 0x102;
        regs.rdi = 0x202;
        regs.rcx = 0x1234_0003;
        regs.set_flag32(DF_FLAG);
        memory.0[0x100..0x103].copy_from_slice(&[1, 2, 3]);

        assert_eq!(run(&mut regs, &mut memory, 2), Stop::Budget);
        assert_eq!(regs.ip32(), 0);
        assert_eq!((regs.rcx, regs.rsi, regs.rdi), (0x1234_0001, 0x100, 0x200));
        assert_eq!(&memory.0[0x200..0x203], &[0, 2, 3]);

        assert_eq!(run(&mut regs, &mut memory, 1), Stop::Budget);
        assert_eq!(regs.ip32(), 2);
        assert_eq!((regs.rcx, regs.rsi, regs.rdi), (0x1234_0000, 0xff, 0x1ff));
        assert_eq!(&memory.0[0x200..0x203], &[1, 2, 3]);
    }

    fn descriptor(base: u32, limit: u32, access: u8, default32: bool) -> u64 {
        u64::from(limit & 0xffff)
            | (u64::from(base & 0x00ff_ffff) << 16)
            | (u64::from(access) << 40)
            | (u64::from(limit & 0x000f_0000) << 32)
            | (u64::from(default32) << 54)
            | (u64::from(base & 0xff00_0000) << 32)
    }

    // Unlike the closure-backed tests, this bus exercises the direct decoder.
    struct DirectBus {
        memory: [u8; 3 * PAGE_SIZE],
        fetches: usize,
    }

    impl CpuBus for DirectBus {
        fn transfer(&mut self, access: Access, address: u64, bytes: &mut [u8]) -> Result<bool, Stop> {
            if access == Access::Fetch { self.fetches += 1; }
            let write = access == Access::Write;
            let at = address as usize;
            let data = self.memory.get_mut(at..at + bytes.len())
                .ok_or(Stop::Memory { address, write })?;
            if write { data.copy_from_slice(bytes); } else { bytes.copy_from_slice(data); }
            Ok(false)
        }
        fn port_out(&mut self, _: u16, _: IoSize, _: u32) -> Result<bool, Stop> {
            Err(Stop::Unsupported)
        }
        fn code_ptr(&self, address: u32, min_len: usize) -> Option<*const u8> {
            let at = address as usize;
            Some(self.memory.get(at..at + min_len)?.as_ptr())
        }
    }

    #[test]
    fn relocated_32bit_direct_decoder_uses_default_and_override_segments() {
        let mut regs = Regs::empty();
        regs.set_cs32(0x0f);
        regs.ds = 0x17;
        regs.frame.ss = 0x1f;
        regs.es = 0x27;
        regs.fs = 0x2f;
        regs.gs = 0x37;
        regs.rax = 0x5a;
        regs.rbp = 0x20;
        regs.frame.rsp = 0x30;
        regs.rdi = 0xffff_fc10; // DS base wraps to 0x10, as DJGPP near pointers do.
        regs.rcx = 2;
        let segments = Segments::from_regs(&regs, |sel| {
            let (base, code) = match sel {
                0x0f => (0x100, true),
                0x17 => (0x400, false),
                0x1f => (0x500, false),
                0x27 => (0x600, false),
                0x2f => (0x700, false),
                0x37 => (0x800, false),
                _ => return None,
            };
            Some(SegmentView::user_segment(base, u32::MAX, code))
        });
        let program = [
            0x88, 0x07, // mov [edi], al (DS, wrapping)
            0x88, 0x45, 0x00, // mov [ebp], al (SS)
            0x88, 0x04, 0x24, // mov [esp], al (SS via SIB)
            0x88, 0x04, 0x8d, 0x10, 0, 0, 0, // mov [ecx*4+0x10], al (DS, no base)
            0x88, 0x05, 0x24, 0, 0, 0, // mov [0x24], al (DS, disp32)
            0x26, 0x88, 0x45, 0, // mov es:[ebp], al
            0x64, 0x88, 0x45, 0, // mov fs:[ebp], al
            0x65, 0x88, 0x45, 0, // mov gs:[ebp], al
            0x8d, 0x55, 1, // lea edx, [ebp+1] (offset, not linear address)
            0x8a, 0x45, 0, // mov al, [ebp] (SS)
        ];
        let mut bus = DirectBus { memory: [0; 3 * PAGE_SIZE], fetches: 0 };
        bus.memory[0x100..0x100 + program.len()].copy_from_slice(&program);
        assert_eq!(run_bus(&mut regs, &segments, 10, 10, &mut bus), Stop::Budget);
        assert_eq!(regs.ip32(), program.len() as u32);
        assert_eq!(regs.rdx, 0x21);
        assert_eq!(bus.fetches, 0, "relocated code must use direct fetch");
        for addr in [0x10, 0x520, 0x530, 0x418, 0x424, 0x620, 0x720, 0x820] {
            assert_eq!(bus.memory[addr], 0x5a, "wrong segment for {addr:#x}");
        }
    }

    #[test]
    fn direct_decoder_preserves_segment_bounds() {
        let mut regs = Regs::empty();
        regs.set_cs32(0x0f);
        regs.ds = 0x17;
        regs.rax = 0x11223344;
        regs.rdi = 0x1e;
        let segments = Segments::from_regs(&regs, |sel| match sel {
            0x0f => Some(SegmentView::user_segment(0x100, 0x30, true)),
            0x17 => Some(SegmentView::user_segment(0x400, 0x1f, false)),
            _ => None,
        });
        let mut bus = DirectBus { memory: [0; 3 * PAGE_SIZE], fetches: 0 };
        bus.memory[0x100..0x102].copy_from_slice(&[0x89, 0x07]); // mov [edi], eax
        assert_eq!(run_bus(&mut regs, &segments, 1, 1, &mut bus), Stop::SegmentLimit);
        assert_eq!(regs.ip32(), 0);
        assert_eq!(bus.fetches, 0);
        assert_eq!(&bus.memory[0x41e..0x422], &[0; 4]);
        // Near the CS limit, the decoder may fetch only the available instruction bytes.
        regs.set_ip32(0x30);
        bus.memory[0x130] = 0x90;
        assert_eq!(run_bus(&mut regs, &segments, 1, 1, &mut bus), Stop::Budget);
        assert_eq!(regs.ip32(), 0x31);
        assert_eq!(bus.fetches, 1);
        assert_eq!(run_bus(&mut regs, &segments, 1, 1, &mut bus), Stop::SegmentLimit);
    }

    #[test]
    fn protected_code_defaults_and_data_limits_control_execution() {
        for default32 in [false, true] {
            let (mut regs, mut memory) = vm86(&[]);
            regs.clear_flag32(VM_FLAG);
            regs.set_cs32(0x0f);
            regs.ds = 0x17;
            regs.rax = 0x1122_3344;
            let program = if default32 {
                &[0xa3, 0x10, 0, 0, 0, 0xa2, 0x20, 0, 0, 0][..]
            } else {
                &[0xa3, 0x10, 0, 0xa2, 0x20, 0][..]
            };
            memory.0[0x100..0x100 + program.len()].copy_from_slice(program);
            let segments = Segments::from_regs(&regs, |selector| {
                SegmentView::from_descriptor(match selector {
                    0x0f => descriptor(0x100, 0x30, 0xfa, default32),
                    0x17 => descriptor(0x300, 0x1f, 0xf2, true),
                    _ => return None,
                })
            });
            let stop = run_segmented(&mut regs, &segments, 2, 2, |access, address, bytes| {
                memory.transfer(access, address, bytes)
            });
            assert_eq!(stop, Stop::SegmentLimit);
            assert_eq!(regs.ip32(), if default32 { 5 } else { 3 });
            assert_eq!(
                &memory.0[0x310..0x314],
                if default32 {
                    &[0x44, 0x33, 0x22, 0x11]
                } else {
                    &[0x44, 0x33, 0, 0]
                }
            );
            assert_eq!(memory.0[0x320], 0);
        }
    }

    #[test]
    fn protected_segments_enforce_write_permission_and_expand_down_bounds() {
        let regs = Regs::empty();
        let read_only = Segments::from_regs(&regs, |_| {
            SegmentView::from_descriptor(descriptor(0x100, 0xff, 0xf0, false))
        });
        assert_eq!(
            read_only.linear(Segment::Ds, 1, IoSize::Byte, false),
            Ok(0x101)
        );
        assert_eq!(
            read_only.linear(Segment::Ds, 1, IoSize::Byte, true),
            Err(Stop::SegmentLimit)
        );

        let expand_down = Segments::from_regs(&regs, |_| {
            SegmentView::from_descriptor(descriptor(0x100, 0xff, 0xf6, false))
        });
        assert_eq!(
            expand_down.linear(Segment::Ss, 0xff, IoSize::Byte, true),
            Err(Stop::SegmentLimit)
        );
        assert_eq!(
            expand_down.linear(Segment::Ss, 0x100, IoSize::Byte, true),
            Ok(0x200)
        );
        assert_eq!(
            expand_down.linear(Segment::Ss, 0xffff, IoSize::Word, true),
            Err(Stop::SegmentLimit)
        );
    }

    #[test]
    fn follows_a_planar_store_loop_with_lea_and_conditional_branch() {
        let (mut regs, mut memory) = vm86(&[
            0x88, 0x05, // mov [di], al
            0x49, // dec cx
            0x8d, 0x7d, 0x01, // lea di, [di+1]
            0x75, 0xf8, // jnz back to mov
            0xf4, // hand off to native execution
        ]);
        regs.rax = 0xa5;
        regs.rcx = 3;
        regs.rdi = 0x400;
        regs.set_flag32(CF_FLAG);
        assert_eq!(
            run(&mut regs, &mut memory, 24),
            Stop::Unsupported
        );
        assert_eq!((regs.ip32(), regs.rcx, regs.rdi), (8, 0, 0x403));
        assert_eq!(&memory.0[0x400..0x403], &[0xa5; 3]);
        assert_eq!(regs.flags32() & (CF_FLAG | ZF_FLAG), CF_FLAG | ZF_FLAG);
    }

    #[test]
    fn combines_shld_movzx_and_arithmetic_with_legacy_operand_overrides() {
        let (mut regs, mut memory) = vm86(&[
            0x66, 0x0f, 0xa4, 0xea, 0x01, // shld edx, ebp, 1
            0x66, 0x83, 0xc2, 0xff, // add edx, -1
            0x66, 0x0f, 0xb6, 0x3e, 0x20, 0x02, // movzx edi, byte [220h]
        ]);
        regs.rbp = 0x8000_0000;
        memory.0[0x220] = 0xff;
        assert_eq!(run(&mut regs, &mut memory, 3), Stop::Budget);
        assert_eq!((regs.rdx, regs.rdi), (0, 0xff));
        assert_eq!(regs.flags32() & (CF_FLAG | ZF_FLAG), CF_FLAG | ZF_FLAG);
    }

    #[test]
    fn memory_dec_preserves_carry_and_writes_before_committing_flags() {
        let (mut regs, mut memory) = vm86(&[0xff, 0x0e, 0x20, 0x02]);
        regs.set_flag32(CF_FLAG);
        memory.0[0x220..0x222].copy_from_slice(&[0x00, 0x80]);
        assert_eq!(
            run_with_memory(&mut regs, 1, 1, |access, address, bytes| {
                if access == Access::Write {
                    return Err(Stop::Memory { address, write: true });
                }
                memory.transfer(access, address, bytes)
            }),
            Stop::Memory { address: 0x220, write: true }
        );
        assert_eq!(
            (regs.ip32(), regs.flags32() & (CF_FLAG | OF_FLAG)),
            (0, CF_FLAG)
        );
        assert_eq!(run(&mut regs, &mut memory, 1), Stop::Budget);
        assert_eq!(&memory.0[0x220..0x222], &[0xff, 0x7f]);
        assert_eq!(regs.flags32() & (CF_FLAG | OF_FLAG), CF_FLAG | OF_FLAG);
    }

    #[test]
    fn fetch_batches_bytes_and_checks_a_second_page_only_when_needed() {
        let (mut regs, mut memory) = vm86(&[0xb0, 0x56]);
        memory.0[PAGE_SIZE - 1..PAGE_SIZE + 1].copy_from_slice(&[0xb0, 0x78]);
        let mut fetches = [(0, 0); 3];
        let mut count = 0;
        let mut transfer = |access, address, bytes: &mut [u8]| {
            if access == Access::Fetch {
                fetches[count] = (address, bytes.len());
                count += 1;
            }
            memory.transfer(access, address, bytes)
        };
        assert_eq!(
            run_with_memory(&mut regs, 1, 1, &mut transfer),
            Stop::Budget
        );
        regs.set_ip32(PAGE_SIZE as u32 - 1);
        assert_eq!(
            run_with_memory(&mut regs, 1, 1, &mut transfer),
            Stop::Budget
        );
        assert_eq!(regs.rax, 0x78);
        assert_eq!(fetches, [(0, 15), (4095, 1), (4096, 14)]);
    }

    #[test]
    fn device_access_refreshes_lookahead_but_total_work_is_bounded() {
        let (mut regs, mut memory) = vm86(&[0x90, 0xa2, 0x00, 0x01, 0x90, 0x90, 0x90]);
        let mut transfer = |access, address, bytes: &mut [u8]| {
            memory.transfer(access, address, bytes)?;
            Ok(access == Access::Write && address == 0x100)
        };

        assert_eq!(
            run_with_memory(&mut regs, 2, 8, &mut transfer),
            Stop::Budget
        );
        assert_eq!(regs.ip32(), 6); // VGA write bought two more instructions.

        regs.set_ip32(0);
        assert_eq!(
            run_with_memory(&mut regs, 2, 3, &mut transfer),
            Stop::Budget
        );
        assert_eq!(regs.ip32(), 5); // Total cap stopped after the first NOP.
    }

    #[test]
    fn leaves_write_and_rep_registers_unmodified_when_store_cannot_complete() {
        let (mut regs, mut memory) = vm86(&[0xf3, 0xab]);
        regs.rax = 0xbeef;
        regs.rdi = 0x40;
        regs.rcx = 2;
        let mut transfer = |access: Access, address: u64, bytes: &mut [u8]| {
            if access == Access::Write {
                return Err(Stop::Memory { address, write: true });
            }
            memory.transfer(access, address, bytes)
        };
        assert_eq!(
            run_with_memory(&mut regs, 1, 1, &mut transfer),
            Stop::Memory { address: 0x40, write: true }
        );
        assert_eq!(
            (regs.ip32(), regs.rcx, regs.rdi),
            (0, 2, 0x40)
        );
        assert_eq!(&memory.0[0x40..0x42], &[0, 0]);
    }
}
