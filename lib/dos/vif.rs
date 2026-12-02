//! Ring-3 Virtual-IF (VIF) learner for protected-mode DPMI clients.
//!
//! Replaces kernel hardware single-stepping (`TF` + `#DB` per instruction) with
//! bounded Ring-3 x86 interpretation inside `DOS.DLL`. When a PM `CLI` opens an
//! interrupts-off window:
//!   * Learned sites (`Sti`, `Flags(d >= 0)`, `Reg(r)`) tag the saved-flags
//!     carrier (`TF | NT`) and return immediately — zero interpretation.
//!   * Unlearned / probe / reference (`vIOPL=3`) sites interpret the critical
//!     section in Ring 3 via `arch_abi::interpreter` until `STI`/`POPF`/`IRET`
//!     re-enables `VIF`, recording the site class in a single pass with zero
//!     `#DB` traps.
//!   * Any unsupported opcode (FPU, `IMUL`, port I/O, `INT`, etc.) returns with
//!     `learning = true` so the kernel lets that single instruction retire
//!     natively (under `TF_LEARNING`) and bounces `#DB`/`EmulatedStep` back
//!     into `on_step` to resume interpretation. `MOV Sreg` / `POP Sreg` (in
//!     particular `MOV SS` / `POP SS`) are emulated inline so they never trigger
//!     an x86 `#DB`-shadow skip.

use arch_abi::eflags::{
    self, AF_FLAG, CF_FLAG, DF_FLAG, IF_FLAG, NT_FLAG, OF_FLAG, PF_FLAG, SF_FLAG, TF_FLAG,
    VIF_FLAG, ZF_FLAG,
};
use arch_abi::instruction::{self, Address, Operation, Segment};
use arch_abi::interpreter::{self, Access, SegmentView, Segments, Stop};
use arch_abi::{IoSize, Regs};
use dos_abi::{FAST_FILE_MAP_BASE, USER_CS, USER_DS};

use crate::ldt_read_sel;

const CARRIER_FLAGS: u32 = TF_FLAG | NT_FLAG;
const USER_STATUS_FLAGS: u32 =
    CF_FLAG | PF_FLAG | AF_FLAG | ZF_FLAG | SF_FLAG | DF_FLAG | OF_FLAG;
const MAX_LEARN_STEPS: u32 = 4096;
const INTERP_CHUNK: usize = 128;

#[derive(Clone, Copy)]
enum Class {
    Sti,
    Flags(i32),
    RegProbe(u8),
    Reg(u8),
}

#[derive(Clone, Copy)]
struct Active {
    cli_linear: u32,
    cli_ip: u32,
    cli_sp: u32,
    learning: bool,
    steps: u32,
    probe: Option<u8>,
    snap: [u32; 8],
}

const SITE_SLOTS: usize = 64;

struct SiteTable {
    slots: [Option<(u32, Class)>; SITE_SLOTS],
}

impl SiteTable {
    const fn new() -> Self {
        Self {
            slots: [None; SITE_SLOTS],
        }
    }

    fn slot(ip: u32) -> usize {
        (ip.wrapping_mul(0x9E37_79B1) >> 26) as usize & (SITE_SLOTS - 1)
    }

    fn get(&self, ip: u32) -> Option<Class> {
        let first = Self::slot(ip);
        for probe in 0..SITE_SLOTS {
            if let Some((at, class)) = self.slots[(first + probe) & (SITE_SLOTS - 1)]
                && at == ip
            {
                return Some(class);
            }
        }
        None
    }

    fn insert(&mut self, ip: u32, c: Class) {
        let first = Self::slot(ip);
        let mut empty = None;
        for probe in 0..SITE_SLOTS {
            let slot = &mut self.slots[(first + probe) & (SITE_SLOTS - 1)];
            if slot.is_some_and(|(at, _)| at == ip) {
                *slot = Some((ip, c));
                return;
            }
            if slot.is_none() && empty.is_none() {
                empty = Some((first + probe) & (SITE_SLOTS - 1));
            }
        }
        if let Some(slot) = empty {
            self.slots[slot] = Some((ip, c));
            return;
        }
        self.slots[first] = Some((ip, c));
    }

    fn invalidate_written_range(&mut self, start: u32, len: u32) {
        if len == 0 {
            return;
        }
        let first = start >> 12;
        let last = ((u64::from(start) + u64::from(len) - 1).min(u64::from(u32::MAX)) >> 12) as u32;
        for site in &mut self.slots {
            if site.is_some_and(|(addr, _)| (first..=last).contains(&(addr >> 12))) {
                *site = None;
            }
        }
    }
}

struct VifState {
    sites: SiteTable,
    active: Option<Active>,
}

impl VifState {
    const fn new() -> Self {
        Self {
            sites: SiteTable::new(),
            active: None,
        }
    }
}

static mut VIF: VifState = VifState::new();

#[inline(always)]
fn vif_mut() -> &'static mut VifState {
    unsafe { &mut *core::ptr::addr_of_mut!(VIF) }
}

pub(crate) fn reset() {
    let v = vif_mut();
    v.sites = SiteTable::new();
    v.active = None;
}

#[inline(always)]
pub(crate) fn is_learning() -> bool {
    vif_mut().active.is_some_and(|a| a.learning)
}

pub(crate) fn invalidate_written_range(start: u32, len: u32) {
    vif_mut().sites.invalidate_written_range(start, len);
}

fn seg_view(sel: u16) -> Option<SegmentView> {
    if sel & 4 != 0 {
        return ldt_read_sel(sel).and_then(SegmentView::from_descriptor);
    }
    match sel | 3 {
        USER_CS => Some(SegmentView::user_segment(0, u32::MAX, true)),
        USER_DS => Some(SegmentView::user_segment(0, u32::MAX, false)),
        _ if sel & !3 == 0x40 => Some(SegmentView::user_segment(0x400, 0xFFFF, false)),
        _ => None,
    }
}

fn build_segments(regs: &Regs) -> Segments {
    Segments::from_regs(regs, seg_view)
}

#[inline(always)]
fn can_access_linear(addr: u32, len: u32) -> bool {
    addr.checked_add(len)
        .is_some_and(|end| end <= FAST_FILE_MAP_BASE)
}

fn read_u8_checked(view: SegmentView, off: u32) -> Option<u8> {
    if view.bytes_remaining(off)? < 1 {
        return None;
    }
    let addr = view.base().wrapping_add(off);
    if !can_access_linear(addr, 1) {
        return None;
    }
    Some(unsafe { core::ptr::read_unaligned(addr as *const u8) })
}

fn read_u16_checked(view: SegmentView, off: u32) -> Option<u16> {
    if view.bytes_remaining(off)? < 2 {
        return None;
    }
    let addr = view.base().wrapping_add(off);
    if !can_access_linear(addr, 2) {
        return None;
    }
    Some(unsafe { core::ptr::read_unaligned(addr as *const u16) })
}

fn read_u32_checked(view: SegmentView, off: u32) -> Option<u32> {
    if view.bytes_remaining(off)? < 4 {
        return None;
    }
    let addr = view.base().wrapping_add(off);
    if !can_access_linear(addr, 4) {
        return None;
    }
    Some(unsafe { core::ptr::read_unaligned(addr as *const u32) })
}

fn write_u16_checked(view: SegmentView, off: u32, val: u16) -> bool {
    if !view.writable() {
        return false;
    }
    if view.bytes_remaining(off).is_none_or(|r| r < 2) {
        return false;
    }
    let addr = view.base().wrapping_add(off);
    if !can_access_linear(addr, 2) {
        return false;
    }
    unsafe { core::ptr::write_unaligned(addr as *mut u16, val) };
    true
}

fn write_u32_checked(view: SegmentView, off: u32, val: u32) -> bool {
    if !view.writable() {
        return false;
    }
    if view.bytes_remaining(off).is_none_or(|r| r < 4) {
        return false;
    }
    let addr = view.base().wrapping_add(off);
    if !can_access_linear(addr, 4) {
        return false;
    }
    unsafe { core::ptr::write_unaligned(addr as *mut u32, val) };
    true
}

#[inline(always)]
fn looks_like_flags(w: u32) -> bool {
    w & IF_FLAG != 0 && w & 2 != 0 && w & CARRIER_FLAGS == 0
}

#[inline(always)]
fn reg32(regs: &Regs, idx: u8) -> u32 {
    (match idx {
        0 => regs.rax,
        1 => regs.rcx,
        2 => regs.rdx,
        3 => regs.rbx,
        4 => regs.frame.rsp,
        5 => regs.rbp,
        6 => regs.rsi,
        _ => regs.rdi,
    }) as u32
}

#[inline(always)]
fn set_reg32(regs: &mut Regs, idx: u8, v: u32) {
    let slot: &mut u64 = match idx {
        0 => &mut regs.rax,
        1 => &mut regs.rcx,
        2 => &mut regs.rdx,
        3 => &mut regs.rbx,
        4 => &mut regs.frame.rsp,
        5 => &mut regs.rbp,
        6 => &mut regs.rsi,
        _ => &mut regs.rdi,
    };
    *slot = (*slot & !0xFFFF_FFFF) | u64::from(v);
}

#[inline(always)]
fn get_seg_sel(regs: &Regs, seg: Segment) -> u16 {
    match seg {
        Segment::Es => regs.es as u16,
        Segment::Cs => regs.code_seg(),
        Segment::Ss => regs.stack_seg(),
        Segment::Ds => regs.ds as u16,
        Segment::Fs => regs.fs as u16,
        Segment::Gs => regs.gs as u16,
    }
}

#[inline(always)]
fn set_seg_sel(regs: &mut Regs, seg: Segment, sel: u16) {
    match seg {
        Segment::Es => regs.es = u64::from(sel),
        Segment::Cs => regs.frame.cs = u64::from(sel),
        Segment::Ss => regs.frame.ss = u64::from(sel),
        Segment::Ds => regs.ds = u64::from(sel),
        Segment::Fs => regs.fs = u64::from(sel),
        Segment::Gs => regs.gs = u64::from(sel),
    }
}

#[inline(always)]
fn stack_sp(regs: &Regs, ss_32: bool) -> u32 {
    if ss_32 {
        regs.sp32()
    } else {
        regs.sp32() & 0xFFFF
    }
}

#[inline(always)]
fn set_stack_sp(regs: &mut Regs, ss_32: bool, sp: u32) {
    if ss_32 {
        regs.set_sp32(sp);
    } else {
        regs.set_sp32((regs.sp32() & !0xFFFF) | (sp & 0xFFFF));
    }
}

#[inline(always)]
fn advance_ip(regs: &mut Regs, cs_32: bool, len: u32) {
    let next = regs.ip32().wrapping_add(len);
    regs.set_ip32(if cs_32 { next } else { next & 0xFFFF });
}

fn effective_offset(regs: &Regs, addr: Address, address32: bool) -> u32 {
    let mut off = addr.displacement;
    if let Some(base) = addr.base {
        off = off.wrapping_add(reg32(regs, base));
    }
    if let Some(index) = addr.index {
        off = off.wrapping_add(reg32(regs, index).wrapping_shl(u32::from(addr.scale)));
    }
    if address32 { off } else { off & 0xFFFF }
}

fn reg_idiom(cs_view: SegmentView, cli_ip: u32, popf_ip: u32) -> Option<(u8, u8)> {
    let pushf = read_u8_checked(cs_view, cli_ip.wrapping_sub(2))?;
    let pop = read_u8_checked(cs_view, cli_ip.wrapping_sub(1))?;
    let push = read_u8_checked(cs_view, popf_ip.wrapping_sub(1))?;
    if pushf == 0x9C && (0x58..=0x5F).contains(&pop) && (0x50..=0x57).contains(&push) {
        let (r1, r2) = (pop - 0x58, push - 0x50);
        if r1 != 4 && r2 != 4 {
            return Some((r1, r2));
        }
    }
    None
}

fn classify_exit(
    regs: &Regs,
    a: &Active,
    op: u8,
    op32: bool,
    sp_before: u32,
    ip_before: u32,
    popped: u32,
) -> Class {
    if op == 0xFB {
        return Class::Sti;
    }
    if op == 0x9D {
        let m = if op32 { u32::MAX } else { 0xFFFF };
        if let Some(r) = a.probe {
            if popped & CARRIER_FLAGS == CARRIER_FLAGS
                && (popped ^ a.snap[r as usize]) & m & !CARRIER_FLAGS == 0
            {
                return Class::Reg(r);
            }
        } else if let Some(cs_view) = seg_view(regs.code_seg())
            && let Some((r1, r2)) = reg_idiom(cs_view, a.cli_ip, ip_before)
            && looks_like_flags(a.snap[r1 as usize])
            && (a.snap[r1 as usize] ^ reg32(regs, r2)) & m & !CARRIER_FLAGS == 0
            && (popped ^ reg32(regs, r2)) & m == 0
        {
            return Class::RegProbe(r1);
        }
    }
    let off: u32 = match (op, op32) {
        (0xCF, true) => 8,
        (0xCF, false) => 4,
        _ => 0,
    };
    Class::Flags(sp_before.wrapping_add(off).wrapping_sub(a.cli_sp) as i32)
}

fn begin_learn(v: &mut VifState, regs: &Regs, probe: Option<u8>) {
    if let Some(a) = &mut v.active {
        a.learning = true;
        a.steps = 0;
        a.probe = probe;
        for (i, s) in a.snap.iter_mut().enumerate() {
            *s = reg32(regs, i as u8);
        }
    }
}

/// Handle a PM `CLI` that just cleared `VIF` (`1 -> 0`).
/// Returns `true` if the kernel must arm `TF_LEARNING` to step an unsupported
/// instruction natively and bounce back into `on_step`.
pub(crate) fn on_cli(regs: &mut Regs, cli_ip: u32, always_step: bool) -> bool {
    let Some(cs_view) = seg_view(regs.code_seg()) else {
        return false;
    };
    let Some(ss_view) = seg_view(regs.stack_seg()) else {
        return false;
    };
    let cli_linear = cs_view.base().wrapping_add(cli_ip);
    let cli_sp = stack_sp(regs, ss_view.default32());
    let v = vif_mut();
    v.active = Some(Active {
        cli_linear,
        cli_ip,
        cli_sp,
        learning: false,
        steps: 0,
        probe: None,
        snap: [0; 8],
    });

    if always_step {
        begin_learn(v, regs, None);
        return learn_loop(v, regs);
    }

    match v.sites.get(cli_linear) {
        Some(Class::Sti) => false,
        Some(Class::Flags(d)) if d >= 0 => {
            let off = cli_sp.wrapping_add(d as u32);
            if let Some(w) = read_u32_checked(ss_view, off)
                && looks_like_flags(w)
                && write_u32_checked(ss_view, off, w | CARRIER_FLAGS)
            {
                false
            } else {
                begin_learn(v, regs, None);
                learn_loop(v, regs)
            }
        }
        Some(Class::Reg(r)) => {
            let val = reg32(regs, r);
            if looks_like_flags(val) {
                set_reg32(regs, r, val | CARRIER_FLAGS);
                false
            } else {
                begin_learn(v, regs, None);
                learn_loop(v, regs)
            }
        }
        Some(Class::RegProbe(r)) => {
            let val = reg32(regs, r);
            if looks_like_flags(val) {
                set_reg32(regs, r, val | CARRIER_FLAGS);
                begin_learn(v, regs, Some(r));
            } else {
                begin_learn(v, regs, None);
            }
            learn_loop(v, regs)
        }
        Some(Class::Flags(_)) => {
            begin_learn(v, regs, None);
            learn_loop(v, regs)
        }
        None => {
            let mut probe = None;
            let prev1 = read_u8_checked(cs_view, cli_ip.wrapping_sub(1)).unwrap_or(0);
            let prev2 = read_u8_checked(cs_view, cli_ip.wrapping_sub(2)).unwrap_or(0);
            if prev1 == 0x9C {
                if let Some(w) = read_u32_checked(ss_view, cli_sp)
                    && looks_like_flags(w)
                {
                    let _ = write_u32_checked(ss_view, cli_sp, w | CARRIER_FLAGS);
                }
            } else if prev2 == 0x9C && (0x58..=0x5F).contains(&prev1) {
                let r = prev1 - 0x58;
                if r != 4 {
                    let val = reg32(regs, r);
                    if looks_like_flags(val) {
                        set_reg32(regs, r, val | CARRIER_FLAGS);
                        probe = Some(r);
                    }
                }
            }
            begin_learn(v, regs, probe);
            learn_loop(v, regs)
        }
    }
}

/// Handle a PM `STI` (or DPMI `0901h`) that re-enabled `VIF` while learning.
pub(crate) fn on_sti(regs: &mut Regs) -> bool {
    regs.set_flags32(regs.flags32() | VIF_FLAG);
    let v = vif_mut();
    if let Some(a) = v.active.take()
        && a.learning
    {
        v.sites.insert(a.cli_linear, Class::Sti);
    }
    false
}

/// Resume Ring-3 interpreter learning after a single unsupported instruction
/// retired natively (or was kernel-emulated) under `TF_LEARNING`.
pub(crate) fn on_step(regs: &mut Regs) -> bool {
    let v = vif_mut();
    if v.active.is_some_and(|a| a.learning) {
        learn_loop(v, regs)
    } else {
        false
    }
}

/// Interpret the active `CLI` window in Ring 3 until:
///  - `STI` / `POPF` / `IRET` re-enables `VIF` (classifies & returns `false`),
///  - `MAX_LEARN_STEPS` is exceeded (stops learning & returns `false`), or
///  - an unsupported instruction / port I/O / fault is reached (returns `true`
///    so the kernel steps that single instruction natively and calls `on_step`).
fn learn_loop(v: &mut VifState, regs: &mut Regs) -> bool {
    // Strip TF while interpreting so `run_segmented_io` doesn't immediately stop
    // with `Stop::DebugOrInterrupt`.
    regs.clear_flag32(TF_FLAG);
    let mut segments = build_segments(regs);

    loop {
        if regs.flags32() & VIF_FLAG != 0 {
            v.active = None;
            return false;
        }
        let Some(a) = v.active else {
            return false;
        };
        if !a.learning {
            return false;
        }
        if a.steps >= MAX_LEARN_STEPS {
            if let Some(act) = &mut v.active {
                act.learning = false;
            }
            return false;
        }

        let rem = (MAX_LEARN_STEPS - a.steps) as usize;
        let chunk = rem.min(INTERP_CHUNK);
        let stop = interpreter::run_segmented_io(
            regs,
            &segments,
            chunk,
            chunk * 2,
            |access, address, bytes| {
                let len = bytes.len() as u64;
                let Some(end) = address.checked_add(len) else {
                    return Err(Stop::Unsupported);
                };
                if end > u64::from(FAST_FILE_MAP_BASE) || (end > 0xA_0000 && address < 0xC_0000) {
                    return Err(Stop::Unsupported);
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
            |_port, _size: IoSize, _value| Err(Stop::Unsupported),
            |_port, _size: IoSize| Err(Stop::Unsupported),
        );

        match stop {
            Stop::Budget => {
                if let Some(act) = &mut v.active {
                    act.steps = act.steps.saturating_add(chunk as u32);
                }
            }
            Stop::Unsupported => {
                match step_special(v, regs) {
                    SpecialOutcome::Continue => {
                        if let Some(act) = &mut v.active {
                            act.steps = act.steps.saturating_add(1);
                        }
                    }
                    SpecialOutcome::ReloadSegments => {
                        segments = build_segments(regs);
                        if let Some(act) = &mut v.active {
                            act.steps = act.steps.saturating_add(1);
                        }
                    }
                    SpecialOutcome::ExitLearned => return false,
                    SpecialOutcome::StepNatively => {
                        if let Some(act) = &mut v.active {
                            act.steps = act.steps.saturating_add(1);
                        }
                        return true;
                    }
                }
            }
            Stop::DebugOrInterrupt
            | Stop::SegmentLimit
            | Stop::Memory { .. }
            | Stop::NeedPages => {
                if let Some(act) = &mut v.active {
                    act.steps = act.steps.saturating_add(1);
                }
                return true;
            }
        }
    }
}

enum SpecialOutcome {
    Continue,
    ReloadSegments,
    ExitLearned,
    StepNatively,
}

fn step_special(v: &mut VifState, regs: &mut Regs) -> SpecialOutcome {
    let Some(cs_view) = seg_view(regs.code_seg()) else {
        return SpecialOutcome::StepNatively;
    };
    let cs_32 = cs_view.default32();
    let ip = if cs_32 { regs.ip32() } else { regs.ip32() & 0xFFFF };

    let mut buf = [0u8; instruction::MAX_LEN];
    let avail = cs_view
        .bytes_remaining(ip)
        .unwrap_or(0)
        .min(instruction::MAX_LEN as u64) as usize;
    if avail == 0 {
        return SpecialOutcome::StepNatively;
    }
    let linear = cs_view.base().wrapping_add(ip);
    if !can_access_linear(linear, avail as u32) {
        return SpecialOutcome::StepNatively;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(linear as *const u8, buf.as_mut_ptr(), avail);
    }

    let Some((decoded, operand)) = instruction::decode_addressed_slice(&buf[..avail], cs_32) else {
        return SpecialOutcome::StepNatively;
    };

    match decoded.operation {
        Operation::Cli => {
            advance_ip(regs, cs_32, decoded.length);
            regs.clear_flag32(VIF_FLAG);
            SpecialOutcome::Continue
        }
        Operation::Sti => {
            advance_ip(regs, cs_32, decoded.length);
            regs.set_flag32(VIF_FLAG);
            if let Some(a) = v.active.take() {
                v.sites.insert(a.cli_linear, Class::Sti);
            }
            regs.clear_flag32(NT_FLAG);
            SpecialOutcome::ExitLearned
        }
        Operation::PushFlags => {
            let Some(ss_view) = seg_view(regs.stack_seg()) else {
                return SpecialOutcome::StepNatively;
            };
            let ss_32 = ss_view.default32();
            let sp = stack_sp(regs, ss_32);
            let f = regs.flags32();
            let guest_f = (f & !(IF_FLAG | VIF_FLAG | TF_FLAG | NT_FLAG))
                | if f & VIF_FLAG != 0 { IF_FLAG } else { 0 };
            if decoded.operand32 {
                let new_sp = sp.wrapping_sub(4);
                let new_sp_masked = if ss_32 { new_sp } else { new_sp & 0xFFFF };
                if !write_u32_checked(ss_view, new_sp_masked, guest_f) {
                    return SpecialOutcome::StepNatively;
                }
                set_stack_sp(regs, ss_32, new_sp);
            } else {
                let new_sp = sp.wrapping_sub(2);
                let new_sp_masked = if ss_32 { new_sp } else { new_sp & 0xFFFF };
                if !write_u16_checked(ss_view, new_sp_masked, guest_f as u16) {
                    return SpecialOutcome::StepNatively;
                }
                set_stack_sp(regs, ss_32, new_sp);
            }
            advance_ip(regs, cs_32, decoded.length);
            SpecialOutcome::Continue
        }
        Operation::PopFlags => {
            let Some(ss_view) = seg_view(regs.stack_seg()) else {
                return SpecialOutcome::StepNatively;
            };
            let ss_32 = ss_view.default32();
            let sp_before = stack_sp(regs, ss_32);
            let ip_before = regs.ip32();
            let (popped, width) = if decoded.operand32 {
                let Some(val) = read_u32_checked(ss_view, sp_before) else {
                    return SpecialOutcome::StepNatively;
                };
                (val, 4u32)
            } else {
                let Some(val) = read_u16_checked(ss_view, sp_before) else {
                    return SpecialOutcome::StepNatively;
                };
                (u32::from(val), 2u32)
            };
            set_stack_sp(regs, ss_32, sp_before.wrapping_add(width));
            advance_ip(regs, cs_32, decoded.length);
            apply_popped_flags(regs, popped);
            if popped & IF_FLAG != 0 {
                if let Some(a) = v.active.take() {
                    let class = classify_exit(
                        regs,
                        &a,
                        0x9D,
                        decoded.operand32,
                        sp_before,
                        ip_before,
                        popped,
                    );
                    v.sites.insert(a.cli_linear, class);
                }
                regs.clear_flag32(NT_FLAG);
                SpecialOutcome::ExitLearned
            } else {
                SpecialOutcome::Continue
            }
        }
        Operation::Iret => {
            let Some(ss_view) = seg_view(regs.stack_seg()) else {
                return SpecialOutcome::StepNatively;
            };
            let ss_32 = ss_view.default32();
            let sp_before = stack_sp(regs, ss_32);
            let ip_before = regs.ip32();
            let (new_ip, new_cs, popped, frame_bytes) = if decoded.operand32 {
                let (Some(nip), Some(ncs), Some(fl)) = (
                    read_u32_checked(ss_view, sp_before),
                    read_u32_checked(ss_view, sp_before.wrapping_add(4)),
                    read_u32_checked(ss_view, sp_before.wrapping_add(8)),
                ) else {
                    return SpecialOutcome::StepNatively;
                };
                (nip, ncs as u16, fl, 12u32)
            } else {
                let (Some(nip), Some(ncs), Some(fl)) = (
                    read_u16_checked(ss_view, sp_before),
                    read_u16_checked(ss_view, sp_before.wrapping_add(2)),
                    read_u16_checked(ss_view, sp_before.wrapping_add(4)),
                ) else {
                    return SpecialOutcome::StepNatively;
                };
                (u32::from(nip), ncs, u32::from(fl), 6u32)
            };
            let Some(target_cs) = seg_view(new_cs) else {
                return SpecialOutcome::StepNatively;
            };
            if !target_cs.executable() {
                return SpecialOutcome::StepNatively;
            }
            set_stack_sp(regs, ss_32, sp_before.wrapping_add(frame_bytes));
            regs.frame.cs = u64::from(new_cs);
            regs.set_ip32(if target_cs.default32() {
                new_ip
            } else {
                new_ip & 0xFFFF
            });
            apply_popped_flags(regs, popped);
            if popped & IF_FLAG != 0 {
                if let Some(a) = v.active.take() {
                    let class = classify_exit(
                        regs,
                        &a,
                        0xCF,
                        decoded.operand32,
                        sp_before,
                        ip_before,
                        popped,
                    );
                    v.sites.insert(a.cli_linear, class);
                }
                regs.clear_flag32(NT_FLAG);
                SpecialOutcome::ExitLearned
            } else {
                SpecialOutcome::ReloadSegments
            }
        }
        Operation::LoadSegment { segment, source } => {
            let sel = if let Some(rm) = source {
                reg32(regs, rm) as u16
            } else {
                let Some(addr) = operand else {
                    return SpecialOutcome::StepNatively;
                };
                let eff_seg = decoded.segment.unwrap_or(addr.segment);
                let Some(view) = seg_view(get_seg_sel(regs, eff_seg)) else {
                    return SpecialOutcome::StepNatively;
                };
                let off = effective_offset(regs, addr, decoded.address32);
                let Some(val) = read_u16_checked(view, off) else {
                    return SpecialOutcome::StepNatively;
                };
                val
            };
            if !valid_data_selector(segment, sel) {
                return SpecialOutcome::StepNatively;
            }
            set_seg_sel(regs, segment, sel);
            advance_ip(regs, cs_32, decoded.length);
            SpecialOutcome::ReloadSegments
        }
        Operation::PopSegment { segment, size } => {
            let Some(ss_view) = seg_view(regs.stack_seg()) else {
                return SpecialOutcome::StepNatively;
            };
            let ss_32 = ss_view.default32();
            let sp = stack_sp(regs, ss_32);
            let Some(sel) = read_u16_checked(ss_view, sp) else {
                return SpecialOutcome::StepNatively;
            };
            if !valid_data_selector(segment, sel) {
                return SpecialOutcome::StepNatively;
            }
            set_stack_sp(regs, ss_32, sp.wrapping_add(u32::from(size.bytes())));
            set_seg_sel(regs, segment, sel);
            advance_ip(regs, cs_32, decoded.length);
            SpecialOutcome::ReloadSegments
        }
        _ => SpecialOutcome::StepNatively,
    }
}

fn valid_data_selector(segment: Segment, sel: u16) -> bool {
    if segment == Segment::Ss {
        seg_view(sel).is_some_and(|v| v.writable())
    } else {
        (sel & !3) == 0 || seg_view(sel).is_some_and(|v| v.readable())
    }
}

fn apply_popped_flags(regs: &mut Regs, popped: u32) {
    let mut f = (regs.flags32() & !(USER_STATUS_FLAGS | VIF_FLAG | eflags::RF_FLAG))
        | (popped & USER_STATUS_FLAGS);
    if popped & IF_FLAG != 0 {
        f |= VIF_FLAG;
    }
    regs.set_flags32(f);
}
