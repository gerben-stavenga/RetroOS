//! Bounded execution of basic 16-bit and 32-bit x86 instructions against guest memory.

use crate::eflags::{
    AF_FLAG, CF_FLAG, DF_FLAG, OF_FLAG, PF_FLAG, RF_FLAG, SF_FLAG, TF_FLAG, VIF_FLAG, VIP_FLAG,
    ZF_FLAG,
};
use crate::instruction::{self, Address, Alu, Operation, PortOperand, Segment, Shift, StoreSource};
use crate::page_supply::{FAULT_PAGES, PageInput};
use crate::{GuestBytes, IoSize, PAGE_SIZE, Regs, UserMode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Budget,
    Unsupported,
    DebugOrInterrupt,
    SegmentLimit,
    Memory { address: u64, write: bool },
    NeedPages,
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
    fn bytes_remaining(self, offset: u32) -> Option<u64> {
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
/// On a stop, IP identifies the next instruction or a partially completed
/// REP, whose count and indices reflect its completed iterations.
///
/// The caller owns the backing supply and gets unused pages back through
/// `pages`. Cross-page stores are left to native execution because a
/// GuestBytes write can commit a prefix before reporting failure.
pub fn run(
    regs: &mut Regs,
    memory: &mut impl GuestBytes,
    budget: usize,
    pages: &mut PageInput,
) -> Stop {
    run_with_memory(regs, budget, budget, |access, address, bytes| {
        transfer_guest(memory, pages, access, address, bytes)?;
        Ok(false)
    })
}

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
    run_segmented_io(regs, segments, budget, max_work, transfer, |_, _, _| {
        Err(Stop::Unsupported)
    })
}

/// Memory and port-output bus for `run_bus`. Returning `Ok(true)` refreshes the
/// lookahead budget after the instruction or REP element completes.
pub trait Bus {
    fn transfer(&mut self, access: Access, address: u64, bytes: &mut [u8]) -> Result<bool, Stop>;
    fn port_out(&mut self, port: u16, size: IoSize, value: u32) -> Result<bool, Stop>;

    /// Fast 8-byte code fetch for byte-verified persistent decode cache hits.
    /// Returns `None` if direct 8-byte code verification is unavailable.
    #[inline(always)]
    fn fetch_u64(&mut self, _address: u32) -> Option<u64> {
        None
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

struct ClosureBus<T, P> {
    transfer: T,
    port_out: P,
}

impl<T, P> Bus for ClosureBus<T, P>
where
    T: FnMut(Access, u64, &mut [u8]) -> Result<bool, Stop>,
    P: FnMut(u16, IoSize, u32) -> Result<bool, Stop>,
{
    #[inline(always)]
    fn transfer(&mut self, access: Access, address: u64, bytes: &mut [u8]) -> Result<bool, Stop> {
        (self.transfer)(access, address, bytes)
    }
    #[inline(always)]
    fn port_out(&mut self, port: u16, size: IoSize, value: u32) -> Result<bool, Stop> {
        (self.port_out)(port, size, value)
    }
}

/// Run with the active x86 segment views plus a port-output sink (`OUT`/`OUTS`).
/// Returning `Ok(true)` from `transfer` or `port_out` refreshes the lookahead
/// budget after the instruction or REP element completes.
pub fn run_segmented_io(
    regs: &mut Regs,
    segments: &Segments,
    budget: usize,
    max_work: usize,
    transfer: impl FnMut(Access, u64, &mut [u8]) -> Result<bool, Stop>,
    port_out: impl FnMut(u16, IoSize, u32) -> Result<bool, Stop>,
) -> Stop {
    let mut bus = ClosureBus { transfer, port_out };
    run_bus(regs, segments, budget, max_work, &mut bus)
}

const PERSISTENT_CACHE_SIZE: usize = 256;
const PERSISTENT_CACHE_MASK: usize = PERSISTENT_CACHE_SIZE - 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct DecodeSlot {
    linear: u32,
    raw: u64,
    /// Zero means empty slot; otherwise bitmask of `decoded.length` low bytes.
    mask: u64,
    decoded: instruction::Instruction,
    operand: Option<Address>,
    default32: bool,
}

/// Byte-verified persistent decoded-instruction cache for `run_bus_cached`.
/// Zero-initialized memory is a valid empty cache (`mask == 0`).
#[repr(C)]
pub struct DecodeCache {
    slots: [DecodeSlot; PERSISTENT_CACHE_SIZE],
}

const _: () = assert!(core::mem::size_of::<DecodeCache>() <= 24 * 1024);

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

/// Run with the active x86 segment views against a trait `Bus` (avoids closure
/// call boundaries under `-Copt-level=z`).
pub fn run_bus(
    regs: &mut Regs,
    segments: &Segments,
    budget: usize,
    max_work: usize,
    bus: &mut impl Bus,
) -> Stop {
    let mut cache = LocalDecodeCache::new();
    run_bus_with_cache(regs, segments, budget, max_work, bus, &mut cache)
}

/// Run with a caller-supplied byte-verified persistent `DecodeCache`.
pub fn run_bus_cached(
    regs: &mut Regs,
    segments: &Segments,
    budget: usize,
    max_work: usize,
    bus: &mut impl Bus,
    cache: &mut DecodeCache,
) -> Stop {
    run_bus_with_cache(regs, segments, budget, max_work, bus, cache)
}

trait DecodeLookup {
    fn fetch_and_decode(
        &mut self,
        bus: &mut impl Bus,
        linear: u32,
        available: u64,
        default32: bool,
    ) -> Result<(instruction::Instruction, Option<Address>), Stop>;

    #[inline(always)]
    fn on_write(&mut self, _address: u64, _len: usize) {}
}

#[inline]
fn decode_uncached(
    bus: &mut impl Bus,
    linear: u32,
    available: u64,
    default32: bool,
) -> Result<(instruction::Instruction, Option<Address>), Stop> {
    let mut missing = None;
    let mut code_bytes = [0; instruction::MAX_LEN];
    let available = available.min(instruction::MAX_LEN as u64) as usize;
    let page_left = PAGE_SIZE - (linear as usize % PAGE_SIZE);
    let decoded = if available <= page_left && linear.checked_add(available as u32).is_some() {
        bus.transfer(Access::Fetch, u64::from(linear), &mut code_bytes[..available])?;
        instruction::decode_addressed_slice(&code_bytes[..available], default32)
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
            default32,
        )
    };
    decoded.ok_or_else(|| missing.unwrap_or(Stop::Unsupported))
}

impl DecodeLookup for DecodeCache {
    #[inline(always)]
    fn fetch_and_decode(
        &mut self,
        bus: &mut impl Bus,
        linear: u32,
        available: u64,
        default32: bool,
    ) -> Result<(instruction::Instruction, Option<Address>), Stop> {
        let slot_idx = (linear as usize) & PERSISTENT_CACHE_MASK;
        let page_off = (linear as usize) & (PAGE_SIZE - 1);
        let live_opt = if page_off <= PAGE_SIZE - 8 && available >= 8 {
            bus.fetch_u64(linear)
        } else {
            None
        };
        let entry = &self.slots[slot_idx];
        if let Some(live) = live_opt
            && entry.mask != 0
            && entry.linear == linear
            && entry.default32 == default32
            && (live & entry.mask) == entry.raw
        {
            return Ok((entry.decoded, entry.operand));
        }
        let (decoded, operand) = decode_uncached(bus, linear, available, default32)?;
        if let Some(live) = live_opt
            && decoded.length <= 8
        {
            let mask = if decoded.length == 8 {
                u64::MAX
            } else {
                (1u64 << (decoded.length * 8)) - 1
            };
            self.slots[slot_idx] = DecodeSlot {
                linear,
                raw: live & mask,
                mask,
                decoded,
                operand,
                default32,
            };
        }
        Ok((decoded, operand))
    }
}

const LOCAL_CACHE_SIZE: usize = 64;
const LOCAL_CACHE_MASK: usize = LOCAL_CACHE_SIZE - 1;

struct LocalDecodeCache {
    tags: [u32; LOCAL_CACHE_SIZE],
    entries: [core::mem::MaybeUninit<(instruction::Instruction, Option<Address>)>; LOCAL_CACHE_SIZE],
    code_min: u32,
    code_max: u32,
}

impl LocalDecodeCache {
    #[inline(always)]
    fn new() -> Self {
        Self {
            tags: [u32::MAX; LOCAL_CACHE_SIZE],
            entries: [core::mem::MaybeUninit::uninit(); LOCAL_CACHE_SIZE],
            code_min: u32::MAX,
            code_max: 0,
        }
    }
}

impl DecodeLookup for LocalDecodeCache {
    #[inline]
    fn fetch_and_decode(
        &mut self,
        bus: &mut impl Bus,
        linear: u32,
        available: u64,
        default32: bool,
    ) -> Result<(instruction::Instruction, Option<Address>), Stop> {
        let slot = (linear as usize) & LOCAL_CACHE_MASK;
        if linear != u32::MAX && self.tags[slot] == linear {
            return Ok(unsafe { self.entries[slot].assume_init() });
        }
        let (decoded, operand) = decode_uncached(bus, linear, available, default32)?;
        if linear != u32::MAX {
            self.entries[slot].write((decoded, operand));
            self.tags[slot] = linear;
            self.code_min = self.code_min.min(linear);
            self.code_max = self.code_max.max(linear.saturating_add(decoded.length));
        }
        Ok((decoded, operand))
    }

    #[inline(always)]
    fn on_write(&mut self, address: u64, len: usize) {
        if address < u64::from(self.code_max)
            && address.saturating_add(len as u64) > u64::from(self.code_min)
        {
            self.tags.fill(u32::MAX);
            self.code_min = u32::MAX;
            self.code_max = 0;
        }
    }
}

struct WriteNotifyBus<'a, B, C> {
    bus: &'a mut B,
    cache: &'a mut C,
}

impl<B: Bus, C: DecodeLookup> Bus for WriteNotifyBus<'_, B, C> {
    #[inline(always)]
    fn transfer(&mut self, access: Access, address: u64, bytes: &mut [u8]) -> Result<bool, Stop> {
        if access == Access::Write {
            self.cache.on_write(address, bytes.len());
        }
        self.bus.transfer(access, address, bytes)
    }
    #[inline(always)]
    fn port_out(&mut self, port: u16, size: IoSize, value: u32) -> Result<bool, Stop> {
        self.bus.port_out(port, size, value)
    }
    #[inline(always)]
    fn fetch_u64(&mut self, address: u32) -> Option<u64> {
        self.bus.fetch_u64(address)
    }
    #[inline(always)]
    fn read_u8(&mut self, access: Access, address: u64) -> Result<(u8, bool), Stop> {
        self.bus.read_u8(access, address)
    }
    #[inline(always)]
    fn read_u16(&mut self, access: Access, address: u64) -> Result<(u16, bool), Stop> {
        self.bus.read_u16(access, address)
    }
    #[inline(always)]
    fn read_u32(&mut self, access: Access, address: u64) -> Result<(u32, bool), Stop> {
        self.bus.read_u32(access, address)
    }
    #[inline(always)]
    fn write_u8(&mut self, address: u64, value: u8) -> Result<bool, Stop> {
        self.cache.on_write(address, 1);
        self.bus.write_u8(address, value)
    }
    #[inline(always)]
    fn write_u16(&mut self, address: u64, value: u16) -> Result<bool, Stop> {
        self.cache.on_write(address, 2);
        self.bus.write_u16(address, value)
    }
    #[inline(always)]
    fn write_u32(&mut self, address: u64, value: u32) -> Result<bool, Stop> {
        self.cache.on_write(address, 4);
        self.bus.write_u32(address, value)
    }
}

#[inline]
fn run_bus_with_cache(
    regs: &mut Regs,
    segments: &Segments,
    budget: usize,
    max_work: usize,
    bus: &mut impl Bus,
    cache: &mut impl DecodeLookup,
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
    let mut st = CpuState::load(regs);
    let mut work = max_work;
    let mut remaining = budget;

    let mut stop = Stop::Budget;
    while remaining != 0 && work != 0 {
        let flags = st.flags32();
        if flags & TF_FLAG != 0 || flags & (VIF_FLAG | VIP_FLAG) == VIF_FLAG | VIP_FLAG {
            stop = Stop::DebugOrInterrupt;
            break;
        }

        let ip = if vm86 { st.eip & 0xffff } else { st.eip };
        let Some(available) = code.bytes_remaining(ip) else {
            stop = Stop::SegmentLimit;
            break;
        };
        let linear = code.base.wrapping_add(ip);
        let (decoded, operand) = match cache.fetch_and_decode(bus, linear, available, code.default32) {
            Ok(pair) => pair,
            Err(s) => {
                stop = s;
                break;
            }
        };
        let mut next = ip.wrapping_add(decoded.length);
        if !vm86 && !code.default32 && (ip > 0xffff || next > 0xffff) {
            stop = Stop::Unsupported;
            break;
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
            Operation::Loop { kind, displacement } => {
                let count_size = if decoded.address32 {
                    IoSize::Dword
                } else {
                    IoSize::Word
                };
                if kind == 3 {
                    if register(&st, 1, count_size) == 0 {
                        branch_disp = Some(i32::from(displacement));
                    }
                } else {
                    let next_count = register(&st, 1, count_size).wrapping_sub(1);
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
                stop = Stop::Unsupported;
                break;
            }
            let Some(target) = next.checked_add_signed(displacement) else {
                stop = Stop::Unsupported;
                break;
            };
            if !code.default32 && target > 0xffff {
                stop = Stop::Unsupported;
                break;
            }
            if code.bytes_remaining(target).is_none() {
                stop = Stop::SegmentLimit;
                break;
            }
            next = target;
        }
        if let Some((count_size, next_count)) = loop_update {
            set_register(&mut st, 1, count_size, next_count);
        }
        let mut done = false;
        let mut notify_bus = WriteNotifyBus { bus, cache };
        loop {
            let mut refresh = false;
            let result = execute(
                &mut st,
                segments,
                decoded,
                operand,
                &mut notify_bus,
                &mut refresh,
            );
            work -= 1;
            remaining = if refresh { budget } else { remaining - 1 };
            match result {
                Err(s) => {
                    stop = s;
                    done = true;
                    break;
                }
                Ok(true) => {
                    st.eip = if vm86 { next & 0xffff } else { next };
                    st.eflags &= !RF_FLAG;
                    break;
                }
                Ok(false) if remaining == 0 || work == 0 => {
                    stop = Stop::Budget;
                    done = true;
                    break;
                }
                Ok(false) => {}
            }
        }
        if done {
            break;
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
    bus: &mut impl Bus,
    refresh: &mut bool,
) -> Result<bool, Stop> {
    match decoded.operation {
        Operation::Nop
        | Operation::ShortBranch { .. }
        | Operation::NearBranch { .. }
        | Operation::JumpShort { .. }
        | Operation::JumpNear { .. }
        | Operation::Loop { .. } => {}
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
        Operation::IncDecMemory { size, decrement } => {
            let address = memory_address(regs, segments, decoded, operand, size, true)?;
            if crosses_page(address, size.bytes() as usize) {
                return Err(Stop::Unsupported);
            }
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
            if writing && crosses_page(address, size.bytes() as usize) {
                return Err(Stop::Unsupported);
            }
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
            if writing && crosses_page(address, size.bytes() as usize) {
                return Err(Stop::Unsupported);
            }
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
        Operation::ShiftRegister {
            shift,
            register: destination,
            count,
            size,
        } => {
            let count = u32::from(count & 31);
            if count != 0 {
                let bits = size.bytes() * 8;
                if count >= bits {
                    return Err(Stop::Unsupported);
                }
                let old = register(regs, destination, size);
                let (value, carry) = match shift {
                    Shift::Left => (old << count, old & (1 << (bits - count)) != 0),
                    Shift::DoubleLeft(source) => (
                        (old << count) | (register(regs, source, size) >> (bits - count)),
                        old & (1 << (bits - count)) != 0,
                    ),
                    Shift::Right => (old >> count, old & (1 << (count - 1)) != 0),
                };
                let sign = 1 << (bits - 1);
                let value = value & (sign | (sign - 1));
                let mut flags = status_flags(regs.flags32(), value, sign);
                flags = (flags & !CF_FLAG) | u32::from(carry) * CF_FLAG;
                if count == 1 {
                    let overflow = match shift {
                        Shift::Right => old & sign != 0,
                        _ => (value & sign != 0) != carry,
                    };
                    flags = (flags & !OF_FLAG) | u32::from(overflow) * OF_FLAG;
                }
                regs.set_flags32(flags);
                set_register(regs, destination, size, value);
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
                if crosses_page(address, size.bytes() as usize) {
                    return Err(Stop::Unsupported);
                }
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

#[inline(always)]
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
    bus: &mut impl Bus,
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
    bus: &mut impl Bus,
    refresh: &mut bool,
    address: u64,
    size: IoSize,
    value: u32,
) -> Result<(), Stop> {
    let len = size.bytes() as usize;
    if crosses_page(address, len) {
        return Err(Stop::Unsupported);
    }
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
fn crosses_page(address: u64, len: usize) -> bool {
    address as usize % PAGE_SIZE + len > PAGE_SIZE
}

fn transfer_guest(
    memory: &mut impl GuestBytes,
    pages: &mut PageInput,
    access: Access,
    address: u64,
    bytes: &mut [u8],
) -> Result<(), Stop> {
    if access == Access::Fetch {
        let (result, _) = memory.copy_from(address, bytes, PageInput::new());
        return result.ok_or(Stop::Memory {
            address,
            write: false,
        });
    }
    let touched = 1 + usize::from(crosses_page(address, bytes.len()));
    if pages.len() < FAULT_PAGES * touched {
        return Err(Stop::NeedPages);
    }
    let write = access == Access::Write;
    let supplied = core::mem::take(pages);
    let (result, unused) = if write {
        memory.copy_to(address, bytes, supplied)
    } else {
        memory.copy_from(address, bytes, supplied)
    };
    *pages = unused;
    result.ok_or(Stop::Memory { address, write })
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
    use crate::eflags::VM_FLAG;

    struct Memory([u8; 3 * PAGE_SIZE]);

    impl GuestBytes for Memory {
        fn copy_from(
            &self,
            address: u64,
            dst: &mut [u8],
            pages: PageInput,
        ) -> (Option<()>, PageInput) {
            let at = address as usize;
            let value = self
                .0
                .get(at..at + dst.len())
                .map(|bytes| dst.copy_from_slice(bytes));
            (value, pages)
        }

        fn copy_to(
            &mut self,
            address: u64,
            src: &[u8],
            pages: PageInput,
        ) -> (Option<()>, PageInput) {
            let at = address as usize;
            let result = self
                .0
                .get_mut(at..at + src.len())
                .map(|bytes| bytes.copy_from_slice(src));
            (result, pages)
        }

        fn read<T: Copy>(&self, _: u64) -> T {
            unreachable!()
        }
        fn write<T: Copy>(&mut self, _: u64, _: T) {
            unreachable!()
        }
        fn copy_cstr(&self, _: u64, _: &mut [u8]) -> usize {
            unreachable!()
        }
        fn zero(&mut self, _: u64, _: usize) {
            unreachable!()
        }
        fn copy_within(&mut self, _: u64, _: u64, _: usize) {
            unreachable!()
        }
    }

    fn vm86(code: &[u8]) -> (Regs, Memory, PageInput) {
        let mut regs = Regs::empty();
        regs.set_flags32(VM_FLAG);
        let mut memory = Memory([0; 3 * PAGE_SIZE]);
        memory.0[..code.len()].copy_from_slice(code);
        let mut pages = PageInput::new();
        for page in 1..=FAULT_PAGES as u64 {
            pages.push(unsafe { crate::page_supply::OwnedPage::from_number(page) });
        }
        (regs, memory, pages)
    }

    #[test]
    fn runs_a_budget_and_stops_at_the_first_unsupported_instruction() {
        let (mut regs, mut memory, mut pages) = vm86(&[
            0xb4, 0x34, // mov ah, 34h
            0x8a, 0xc4, // mov al, ah
            0xa3, 0x02, 0x01, // mov [0102h], ax
            0xcd, 0x10, // int 10h
        ]);
        regs.ds = 0x10;
        assert_eq!(run(&mut regs, &mut memory, 2, &mut pages), Stop::Budget);
        assert_eq!(regs.ip32(), 4);
        assert_eq!(regs.rax, 0x3434);
        assert_eq!(
            run(&mut regs, &mut memory, 2, &mut pages),
            Stop::Unsupported
        );
        assert_eq!(regs.ip32(), 7);
        assert_eq!(&memory.0[0x202..0x204], &[0x34, 0x34]);
    }

    #[test]
    fn resolves_legacy_and_sib_addresses_with_the_right_segment() {
        let (mut regs, mut memory, mut pages) = vm86(&[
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
        assert_eq!(run(&mut regs, &mut memory, 1, &mut pages), Stop::Budget);
        assert_eq!(regs.rax, 0x52);
        assert_eq!(run(&mut regs, &mut memory, 1, &mut pages), Stop::Budget);
        assert_eq!(regs.rax, 0xa7);
    }

    #[test]
    fn rep_resumes_with_remaining_count_and_indices() {
        let (mut regs, mut memory, mut pages) = vm86(&[0xf3, 0xa4, 0x90]);
        regs.rsi = 0x102;
        regs.rdi = 0x202;
        regs.rcx = 0x1234_0003;
        regs.set_flag32(DF_FLAG);
        memory.0[0x100..0x103].copy_from_slice(&[1, 2, 3]);

        assert_eq!(run(&mut regs, &mut memory, 2, &mut pages), Stop::Budget);
        assert_eq!(regs.ip32(), 0);
        assert_eq!((regs.rcx, regs.rsi, regs.rdi), (0x1234_0001, 0x100, 0x200));
        assert_eq!(&memory.0[0x200..0x203], &[0, 2, 3]);

        assert_eq!(run(&mut regs, &mut memory, 1, &mut pages), Stop::Budget);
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

    #[test]
    fn protected_code_defaults_and_data_limits_control_execution() {
        for default32 in [false, true] {
            let (mut regs, mut memory, mut pages) = vm86(&[]);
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
                transfer_guest(&mut memory, &mut pages, access, address, bytes)?;
                Ok(false)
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
        let (mut regs, mut memory, mut pages) = vm86(&[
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
            run(&mut regs, &mut memory, 24, &mut pages),
            Stop::Unsupported
        );
        assert_eq!((regs.ip32(), regs.rcx, regs.rdi), (8, 0, 0x403));
        assert_eq!(&memory.0[0x400..0x403], &[0xa5; 3]);
        assert_eq!(regs.flags32() & (CF_FLAG | ZF_FLAG), CF_FLAG | ZF_FLAG);
    }

    #[test]
    fn combines_shld_movzx_and_arithmetic_with_legacy_operand_overrides() {
        let (mut regs, mut memory, mut pages) = vm86(&[
            0x66, 0x0f, 0xa4, 0xea, 0x01, // shld edx, ebp, 1
            0x66, 0x83, 0xc2, 0xff, // add edx, -1
            0x66, 0x0f, 0xb6, 0x3e, 0x20, 0x02, // movzx edi, byte [220h]
        ]);
        regs.rbp = 0x8000_0000;
        memory.0[0x220] = 0xff;
        assert_eq!(run(&mut regs, &mut memory, 3, &mut pages), Stop::Budget);
        assert_eq!((regs.rdx, regs.rdi), (0, 0xff));
        assert_eq!(regs.flags32() & (CF_FLAG | ZF_FLAG), CF_FLAG | ZF_FLAG);
    }

    #[test]
    fn memory_dec_preserves_carry_and_writes_before_committing_flags() {
        let (mut regs, mut memory, mut pages) = vm86(&[0xff, 0x0e, 0x20, 0x02]);
        regs.set_flag32(CF_FLAG);
        memory.0[0x220..0x222].copy_from_slice(&[0x00, 0x80]);
        assert_eq!(
            run(&mut regs, &mut memory, 1, &mut PageInput::new()),
            Stop::NeedPages
        );
        assert_eq!(
            (regs.ip32(), regs.flags32() & (CF_FLAG | OF_FLAG)),
            (0, CF_FLAG)
        );
        assert_eq!(run(&mut regs, &mut memory, 1, &mut pages), Stop::Budget);
        assert_eq!(&memory.0[0x220..0x222], &[0xff, 0x7f]);
        assert_eq!(regs.flags32() & (CF_FLAG | OF_FLAG), CF_FLAG | OF_FLAG);
    }

    #[test]
    fn fetch_batches_bytes_and_checks_a_second_page_only_when_needed() {
        let (mut regs, mut memory, mut pages) = vm86(&[0xb0, 0x56]);
        memory.0[PAGE_SIZE - 1..PAGE_SIZE + 1].copy_from_slice(&[0xb0, 0x78]);
        let mut fetches = [(0, 0); 3];
        let mut count = 0;
        let mut transfer = |access, address, bytes: &mut [u8]| {
            if access == Access::Fetch {
                fetches[count] = (address, bytes.len());
                count += 1;
            }
            transfer_guest(&mut memory, &mut pages, access, address, bytes)?;
            Ok(false)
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
        let (mut regs, mut memory, mut pages) = vm86(&[0x90, 0xa2, 0x00, 0x01, 0x90, 0x90, 0x90]);
        let mut transfer = |access, address, bytes: &mut [u8]| {
            transfer_guest(&mut memory, &mut pages, access, address, bytes)?;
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
        let (mut regs, mut memory, mut pages) = vm86(&[0xf3, 0xab]);
        regs.rax = 0xbeef;
        regs.rdi = PAGE_SIZE as u64 - 1;
        regs.rcx = 2;
        assert_eq!(
            run(&mut regs, &mut memory, 1, &mut pages),
            Stop::Unsupported
        );
        assert_eq!(
            (regs.ip32(), regs.rcx, regs.rdi),
            (0, 2, PAGE_SIZE as u64 - 1)
        );
        assert_eq!(&memory.0[PAGE_SIZE - 1..PAGE_SIZE + 1], &[0, 0]);
    }
}
