//! Virtual interrupt-flag (IF) virtualization for protected-mode DPMI clients —
//! the single path, owned by the address space.
//!
//! The hole this closes (see `dpmi-iopl3-single-step-cost`): at CPL>IOPL,
//! `CLI`/`STI` `#GP` (pinned real IOPL=1) so we see virtual IF go 1→0, but
//! `POPF`/`IRET` silently drop IF with no fault, so we never see 0→1.
//!
//! The Windows-95 technique (see Raymond Chen, "Getting MS-DOS games to run on
//! Windows 95: the interrupt flag"): don't chase the exit's *address*, tag the
//! saved-flags *data* with TF|NT. The reload drops IF but loads TF (not
//! IOPL-gated), so a `#DB` fires one instruction later and we restore VIF there;
//! NT is the in-band proof that the TF came from this mechanism, not the guest.
//! `STI` exits `#GP` on their own and need no tag.
//!
//! Each CLI site is learned once (by single-stepping the window) into one of
//! three exit shapes, then runs free forever after:
//!   * `Sti`      — the exit `#GP`s on its own.
//!   * `Flags(d)` with `d >= 0` — the saved-flags word was pushed BEFORE the
//!     CLI (at `cli_sp + d`), so it exists and is stable: tag it in memory.
//!   * `Reg(r)`   — the flags round-trip through registers (Watcom's
//!     `pushf; pop r1; cli; …; push r2; popf`; the body may move the image
//!     r1 → … → r2 through registers or memory). The exit word is built AFTER
//!     the CLI by the exit's own `push`, so a memory tag there gets
//!     overwritten; instead tag the *source register* `r1` — the guest's own
//!     copies + push then carry TF onto the stack. The push that would clobber
//!     a memory tag now creates it. Promoted only from a `RegProbe` pass that
//!     OBSERVED the tag propagate, never from byte/value pattern alone.
//!   * `Flags(d)` with `d < 0` and no register idiom — single-step every time.
//!
//! Everything here is POLICY and belongs to the DOS/DPMI personality, NOT arch:
//! the map is per-CLI-site and thus **per address space** (a bare virtual
//! address is meaningless across spaces), lives and dies with the client, and
//! is invalidated per page when code is written. arch's only job is to reflect
//! the `#GP`/`#DB` and let us drive `regs` + guest memory.

use arch_abi::eflags;
use crate::{Core, Regs, UserMode};

// EFLAGS bits.
const CARRIER_FLAGS: u32 = eflags::TF_FLAG | eflags::NT_FLAG;

/// Cap single-step learning on an open `CLI` window. Genuine `pushf; cli; ...;
/// popf` critical sections are short (tens to hundreds of instructions); long
/// interrupts-off computations (e.g. Death Rally decrypting a 1 MB song under
/// `CLI`) must not be single-stepped for millions of instructions — dropping
/// out of learning lets them run at native speed while `STI` still `#GP`s.
const MAX_LEARN_STEPS: u32 = 4096;

/// How a window exits, learned per CLI site.
#[derive(Clone, Copy)]
enum Class {
    /// Exit is an `STI` — it `#GP`s on its own, nothing to tag.
    Sti,
    /// Exit is a `POPF`/`IRET`; its flags word sits at `cli_sp + delta`.
    Flags(i32),
    /// Candidate register tag: `pushf; pop r1` precedes the CLI, the exit is
    /// `push r2; popf`, and r1's CLI-time value equals the word popped. Value
    /// equality alone can't prove the popped image *derives from* r1 (flags
    /// images are near-constant, so a stale copy elsewhere can coincide), so
    /// the next window runs a PROBE: tag r1, step anyway, and promote to
    /// [`Class::Reg`] only if the popped word arrives carrying the tag.
    RegProbe(u8),
    /// Confirmed register tag: a probe observed the TF tag travel
    /// CLI-register → … → push → popf. Tag `r` at the CLI and run free
    /// (x86 index 0..7, never esp).
    Reg(u8),
}

/// The window currently open (transient — swapped in/out WITH the address space,
/// so it is per-thread automatically). Was the global `WIN`/`CUR_SITE`/`CUR_SP`.
#[derive(Clone, Copy)]
struct Active {
    /// Linear address used as the cache/invalidation identity. DPMI code
    /// selectors may have a nonzero base, so `cli_ip` alone is not a page.
    cli_linear: u32,
    cli_ip: u32,
    cli_sp: u32,
    learning: bool,
    steps: u32,
    /// `Some(r)` while this learning window is a PROBE: we set TF in `r` at the
    /// CLI and are stepping to observe whether the exit's popped word carries
    /// it (see [`Class::RegProbe`]).
    probe: Option<u8>,
    /// GPRs (eax..edi) at the CLI, captured when learning — lets the exit
    /// classifier compare a register's CLI-time value against the word the
    /// exit actually popped before nominating a register tag.
    snap: [u32; 8],
}

/// Per-address-space virtual-IF state. A field on the DPMI client; dropped with
/// the address space, so nothing leaks across clients or reboots.
#[derive(Default)]
pub struct VifMap {
    /// `linear CLI address → Class`, learned once per site. Using the real
    /// linear address makes code-page invalidation correct for based selectors.
    sites: SiteTable,
    active: Option<Active>,
    /// Per-client parity counters (windows, tag-closes, post-tag #DBs, steps).
    pub stats: [u32; 4],
}

impl VifMap {
    /// Drop learned sites on pages overwritten by a file read or overlay.
    pub fn invalidate_written_range(&mut self, start: u32, len: u32) {
        if len == 0 { return; }
        let first = start >> 12;
        let last = ((u64::from(start) + u64::from(len) - 1).min(u64::from(u32::MAX)) >> 12) as u32;
        for site in &mut self.sites.slots {
            if site.is_some_and(|(addr, _)| (first..=last).contains(&(addr >> 12))) {
                *site = None;
            }
        }
    }

    pub const fn new() -> Self {
        VifMap { sites: SiteTable::new(), active: None, stats: [0; 4] }
    }

    /// Whether the next #DB belongs to an interrupts-off window currently
    /// being learned or closed. This remains authoritative while the DPMI
    /// client is temporarily executing its VM86 side: CPU mode alone cannot
    /// distinguish this host-owned trace from a real-mode program's INT 1.
    pub fn owns_db(&self) -> bool {
        self.active.is_some()
    }

    /// Whether an open window is currently being traced instruction by
    /// instruction. Fault-emulated instructions do not retire and therefore
    /// produce no hardware #DB; their kernel handlers use this to resume the
    /// learner explicitly at the already-advanced IP.
    pub fn is_learning(&self) -> bool {
        self.active.is_some_and(|active| active.learning)
    }

    pub fn active_site(&self) -> Option<u32> {
        self.active.map(|active| active.cli_ip)
    }

    /// A `CLI` `#GP`'d: virtual IF just went 1→0, a window opens at `cli_ip`.
    /// `arch` gives guest memory + segment bases; `regs` is the fault frame.
    pub fn on_cli<A: Core>(&mut self, arch: &mut A, regs: &mut Regs, cli_ip: u32,
                           always_step: bool) {
        let cli_linear = A::seg_base(regs.code_seg()).wrapping_add(cli_ip);
        let cli_sp = regs.sp32();
        self.active = Some(Active {
            cli_linear, cli_ip, cli_sp, learning: false, steps: 0, probe: None, snap: [0; 8],
        });
        self.stats[0] = self.stats[0].wrapping_add(1);
        // vIOPL=3 is the slow reference mode: learn the exit afresh for every
        // window and never trust a cached tag. It exists to distinguish a bad
        // repair prediction from a broken client or device model.
        if always_step {
            self.begin_learn(regs, None);
            return;
        }
        match self.sites.get(cli_linear) {
            Some(Class::Sti) => {
                // Run free — the STI will #GP and close it.
                self.stats[1] = self.stats[1].wrapping_add(1);
            }
            // Flags saved on the stack BEFORE the CLI (d >= 0): the word exists
            // now and nothing rewrites it before the exit reads it — tag it.
            Some(Class::Flags(d)) if d >= 0 => {
                let addr = stack_base::<A>(regs).wrapping_add(cli_sp.wrapping_add(d as u32));
                let w: u32 = arch.read(addr as u64);
                if looks_like_flags(w) {
                    arch.write(addr as u64, w | CARRIER_FLAGS);
                    self.stats[1] = self.stats[1].wrapping_add(1);
                } else {
                    self.begin_learn(regs, None); // stale delta (wrong page / SMC) → relearn
                }
            }
            // Flags ride in a register: tag the SOURCE. The guest's own `push`
            // writes the tagged image to the stack and the `popf` loads TF → #DB.
            // The looks_like_flags guard means we only ever set bit 8 in a value
            // that is already a flags image, never in a live pointer.
            Some(Class::Reg(r)) => {
                let v = reg32(regs, r);
                if looks_like_flags(v) {
                    set_reg32(regs, r, v | CARRIER_FLAGS);
                    self.stats[1] = self.stats[1].wrapping_add(1);
                } else {
                    self.begin_learn(regs, None); // register isn't flags right now → relearn
                }
            }
            // Probe pass: tag the candidate register AND step. classify_exit
            // promotes to Reg only if the popped word carries the tag — the one
            // observation that proves the image flows from this register.
            Some(Class::RegProbe(r)) => {
                let v = reg32(regs, r);
                if looks_like_flags(v) {
                    set_reg32(regs, r, v | CARRIER_FLAGS);
                    self.begin_learn(regs, Some(r));
                } else {
                    self.begin_learn(regs, None);
                }
            }
            // A word BELOW cli_sp with no register idiom: the exit builds its own
            // flags image after the CLI and we can't predict it — step every time.
            Some(Class::Flags(_)) => self.begin_learn(regs, None),
            None => {
                // Pre-tag an immediately preceding `pushf` (`9C`) or `pushf; pop r`
                // (`9C 58..5F`) even on the first visit: if the window exceeds
                // `MAX_LEARN_STEPS` (e.g. Death Rally decrypting a song under
                // `pushfd; pop eax; cli`), the carrier tag still rides through
                // `flags` so the eventual `popfd` restores VIF via `#DB`.
                let mut probe = None;
                let prev1 = arch.read::<u8>(cli_linear.wrapping_sub(1) as u64);
                let prev2 = arch.read::<u8>(cli_linear.wrapping_sub(2) as u64);
                if prev1 == 0x9C {
                    let addr = stack_base::<A>(regs).wrapping_add(cli_sp);
                    let w: u32 = arch.read(addr as u64);
                    if looks_like_flags(w) {
                        arch.write(addr as u64, w | CARRIER_FLAGS);
                    }
                } else if prev2 == 0x9C && (0x58..=0x5F).contains(&prev1) {
                    let r = prev1 - 0x58;
                    if r != 4 {
                        let v = reg32(regs, r);
                        if looks_like_flags(v) {
                            set_reg32(regs, r, v | CARRIER_FLAGS);
                            probe = Some(r);
                        }
                    }
                }
                self.begin_learn(regs, probe);
            }
        }
    }

    /// An `STI` `#GP`'d: it re-enabled IF on its own. If we were learning, this
    /// site's exit is an STI. (arch has already reflected the fault; we set VIF.)
    pub fn on_sti(&mut self, regs: &mut Regs) {
        regs.set_flags32(regs.flags32() | eflags::VIF_FLAG);
        if let Some(a) = self.active.take()
            && a.learning
        {
            self.sites.insert(a.cli_linear, Class::Sti);
        }
    }

    /// A `#DB`: either the post-tag trap (a tagged `POPF`/`IRET` just ran) or a
    /// learning single-step. Returns whether the client should resume.
    pub fn on_db<A: Core>(&mut self, arch: &mut A, regs: &mut Regs) -> DbResult {
        if self.is_carrier_trap(regs) {
            self.finish_carrier(regs);
            return DbResult::Resume;
        }
        match self.active {
            Some(a) if a.learning => self.step_learn(arch, regs),
            _ => {
                // Post-tag (or self-heal of a leaked tag): restore VIF, one
                // instruction late; clear TF.
                regs.set_flags32(regs.flags32() | eflags::VIF_FLAG);
                self.active = None;
                self.stats[2] = self.stats[2].wrapping_add(1);
                DbResult::Resume
            }
        }
    }

    /// NT is the durable provenance marker. Trap entry may project physical TF
    /// away after attributing the event, but leaves NT in the saved frame.
    /// RetroOS has no hardware nested tasks and reserves NT for this purpose.
    pub fn is_carrier_trap(&self, regs: &Regs) -> bool {
        regs.flags32() & eflags::NT_FLAG != 0
    }

    /// Complete a tagged CLI window without touching the saved flags carrier.
    /// This is shared by its ordinary #DB and the #TS fallback for an IRET
    /// attempted during TF's one-instruction delay.
    pub fn finish_carrier(&mut self, regs: &mut Regs) {
        regs.clear_flag32(eflags::NT_FLAG);
        regs.set_user_tf(false);
        regs.set_flags32(regs.flags32() | eflags::VIF_FLAG);
        regs.project_tf();
        self.active = None;
        self.stats[2] = self.stats[2].wrapping_add(1);
    }

    fn begin_learn(&mut self, regs: &mut Regs, probe: Option<u8>) {
        if let Some(a) = &mut self.active {
            a.learning = true;
            a.steps = 0;
            a.probe = probe;
            for (i, s) in a.snap.iter_mut().enumerate() {
                *s = reg32(regs, i as u8);
            }
        }
    }

    /// Single-step the window, emulating each sensitive op; when one re-enables
    /// VIF it is the exit — record its class and stop stepping.
    fn step_learn<A: Core>(&mut self, arch: &mut A, regs: &mut Regs) -> DbResult {
        const BUDGET: usize = 64;
        for _ in 0..BUDGET {
            if regs.flags32() & eflags::VIF_FLAG != 0 {
                self.active = None;
                return DbResult::Resume;
            }
            if let Some(a) = &mut self.active {
                a.steps = a.steps.saturating_add(1);
                if a.steps > MAX_LEARN_STEPS {
                    a.learning = false;
                    return DbResult::Resume;
                }
            }
            let (cs_base, cs_32) = code_view::<A>(regs);
            let mut p = regs.ip32();
            let mut has66 = false;
            loop {
                let b = arch.read::<u8>(cs_base.wrapping_add(p) as u64);
                if b == 0x66 {
                    has66 = true;
                    p = p.wrapping_add(1);
                } else if matches!(b, 0x67 | 0xF0 | 0xF2 | 0xF3) {
                    p = p.wrapping_add(1);
                } else {
                    break;
                }
            }
            let op = arch.read::<u8>(cs_base.wrapping_add(p) as u64);
            if !matches!(op, 0x9C | 0x9D | 0xCF | 0xFA | 0xFB) {
                self.stats[3] = self.stats[3].wrapping_add(1);
                return DbResult::Resume;
            }
            let op32 = cs_32 ^ has66; // operand width of this instruction
            let sp_before = regs.sp32();
            let ip_before = regs.ip32(); // this instruction's start (the exit's IP)
            // The flags image may carry our TF tag. The shared monitor quite
            // correctly treats popped TF as guest TF in ordinary trap
            // emulation, but inside the VIF learner that bit belongs to this
            // state machine. Preserve the independently tracked guest value.
            let user_tf = regs.user_tf();
            let monitored = arch.monitor(regs);
            regs.set_user_tf(user_tf);
            regs.project_tf();
            match monitored {
                arch_abi::monitor::MonitorResult::Resume => {
                    if regs.flags32() & eflags::VIF_FLAG != 0 {
                        if let Some(a) = self.active {
                            let class = classify_exit(arch, regs, &a, op, op32, sp_before, ip_before);
                            self.sites.insert(a.cli_linear, class);
                        }
                        // A probe carrier was consumed through the monitor, so
                        // no hardware #DB will clear its NT provenance marker.
                        regs.clear_flag32(eflags::NT_FLAG);
                        self.active = None;
                        return DbResult::Resume;
                    }
                }
                arch_abi::monitor::MonitorResult::Event(ev) => return DbResult::Event(ev),
            }
        }
        self.stats[3] = self.stats[3].wrapping_add(1);
        DbResult::Resume
    }
}

/// Decide what kind of exit just re-enabled VIF. `op` is the exit opcode, already
/// emulated (so `regs` is post-exit); `ip_before`/`sp_before` are its pre-emulation
/// IP/SP. Only the ops that set VIF reach here: STI (0xFB), POPF (0x9D), IRET
/// (0xCF) — STI is emulated inline during learning, so it lands here too.
fn classify_exit<A: Core>(
    arch: &mut A,
    regs: &Regs,
    a: &Active,
    op: u8,
    op32: bool,
    sp_before: u32,
    ip_before: u32,
) -> Class {
    // STI re-enables on its own and #GPs at IOPL=1 — no tag needed, runs free.
    if op == 0xFB {
        return Class::Sti;
    }
    // POPF fed from a pushed register: the flags image was captured into `r1`
    // (`pushf; pop r1` before the CLI) and popped from `r2` (`push r2; popf` at
    // the exit) — the body may move it r1 → … → r2 through registers or memory.
    // The byte pattern is a backward read, not an instruction-boundary proof,
    // and value equality can't distinguish dataflow from coincidence (flags
    // images are near-constant), so classification is two-phase:
    //  * learn pass: bytes nominate (r1, r2) and the values line up (r1's CLI
    //    image == r2 at exit == the word popped) → `RegProbe(r1)`;
    //  * probe pass: r1 was tagged at this window's CLI and we stepped anyway —
    //    the tag arriving in the popped word proves the flow end-to-end →
    //    `Reg(r1)` runs free; its absence proves coincidence → fall through to
    //    the memory delta (d < 0 keeps stepping).
    if op == 0x9D {
        // POPF never changes CS, so the code base is still the faulting CS's —
        // resolve it here instead of threading it through the call.
        let cs_base = code_view::<A>(regs).0;
        let popped: u32 = arch.read(stack_base::<A>(regs).wrapping_add(sp_before) as u64);
        let m = if op32 { u32::MAX } else { 0xFFFF };
        if let Some(r) = a.probe {
            if popped & CARRIER_FLAGS == CARRIER_FLAGS
                && (popped ^ a.snap[r as usize]) & m & !CARRIER_FLAGS == 0
            {
                return Class::Reg(r);
            }
        } else if let Some((r1, r2)) = reg_idiom(arch, cs_base, a.cli_ip, ip_before)
            && looks_like_flags(a.snap[r1 as usize])
            && (a.snap[r1 as usize] ^ reg32(regs, r2)) & m & !CARRIER_FLAGS == 0
            && (popped ^ reg32(regs, r2)) & m == 0
        {
            return Class::RegProbe(r1);
        }
    }
    // Otherwise a memory delta. POPF: flags at [sp]. IRET: after EIP+CS,
    // [sp+8] (32-bit) or [sp+4] (16-bit). d >= 0 tags; d < 0 steps.
    let off: u32 = match (op, op32) {
        (0xCF, true) => 8,
        (0xCF, false) => 4,
        _ => 0,
    };
    Class::Flags(sp_before.wrapping_add(off).wrapping_sub(a.cli_sp) as i32)
}

/// Match the Watcom register round-trip idiom: `pushf; pop r1` immediately
/// before the CLI, and `push r2; popf` at the exit. `r1` need not equal `r2` —
/// the body may move the image between registers or through memory; the caller
/// checks the values line up and a probe pass proves the dataflow before the
/// site runs free. Returns `(r1, r2)` (never esp).
fn reg_idiom<A: Core>(arch: &mut A, cs_base: u32, cli_ip: u32, popf_ip: u32) -> Option<(u8, u8)> {
    let at = |ip: u32| -> u8 { arch.read::<u8>(cs_base.wrapping_add(ip) as u64) };
    let pushf = at(cli_ip.wrapping_sub(2)); // 9C
    let pop = at(cli_ip.wrapping_sub(1)); //  58..5F  pop r1
    let push = at(popf_ip.wrapping_sub(1)); // 50..57  push r2
    if pushf == 0x9C && (0x58..=0x5F).contains(&pop) && (0x50..=0x57).contains(&push) {
        let (r1, r2) = (pop - 0x58, push - 0x50);
        if r1 != 4 && r2 != 4 {
            return Some((r1, r2));
        }
    }
    None
}

/// Result of `on_db` — resume the client, or bubble a decoded event (a POPF that
/// turned out to be an INT-reflect, a fault, …) up to the personality.
pub enum DbResult {
    Resume,
    Event(arch_abi::KernelEvent),
}

/// Saved flags we intend to re-enable IF from: IF set, reserved bit 1 set, TF
/// clear. Checks only the low 16 bits, valid for a 16- or 32-bit pushed image.
fn looks_like_flags(w: u32) -> bool {
    w & eflags::IF_FLAG != 0 && w & 2 != 0 && w & CARRIER_FLAGS == 0
}

fn stack_base<A: Core>(regs: &Regs) -> u32 {
    if regs.mode() == UserMode::VM86 {
        (regs.stack_seg() as u32) << 4
    } else {
        A::seg_base(regs.stack_seg())
    }
}
fn code_view<A: Core>(regs: &Regs) -> (u32, bool) {
    let cs = regs.code_seg();
    if regs.mode() == UserMode::VM86 {
        ((cs as u32) << 4, false)
    } else {
        (A::seg_base(cs), A::seg_is_32(cs))
    }
}

/// The low 32 bits of a GPR by x86 register index (0=eax..7=edi).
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
/// Write the low 32 bits of a GPR (esp/idx 4 never reached — filtered at learn).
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
    *slot = (*slot & !0xFFFF_FFFF) | v as u64;
}

// ── Small per-space CLI-site table ───────────────────────────────────────────
// Open-addressed, fixed capacity — a client has a handful of critical sections.
// Stores the `Class` enum directly; `None` = empty slot.

const N: usize = 64;

struct SiteTable {
    slots: [Option<(u32, Class)>; N], // (linear CLI address, class)
}

impl SiteTable {
    const fn new() -> Self {
        SiteTable { slots: [None; N] }
    }
    fn slot(ip: u32) -> usize {
        (ip.wrapping_mul(0x9E37_79B1) >> 26) as usize & (N - 1)
    }
    fn get(&self, ip: u32) -> Option<Class> {
        let first = Self::slot(ip);
        for probe in 0..N {
            if let Some((at, class)) = self.slots[(first + probe) & (N - 1)]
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
        for probe in 0..N {
            let slot = &mut self.slots[(first + probe) & (N - 1)];
            if slot.is_some_and(|(at, _)| at == ip) {
                *slot = Some((ip, c));
                return;
            }
            if slot.is_none() && empty.is_none() {
                empty = Some((first + probe) & (N - 1));
            }
        }
        if let Some(slot) = empty {
            self.slots[slot] = Some((ip, c));
            return;
        }
        // Keep storage bounded if a client really has more than N sites.
        // Eviction only costs another learning pass; it cannot change VIF.
        self.slots[first] = Some((ip, c));
    }
}

impl Default for SiteTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_table_keeps_colliding_cli_sites() {
        let mut table = SiteTable::new();
        let first = 0x7370u32;
        let collision = (1..u32::MAX)
            .map(|n| first.wrapping_add(n))
            .find(|&ip| SiteTable::slot(ip) == SiteTable::slot(first))
            .unwrap();

        table.insert(first, Class::Sti);
        table.insert(collision, Class::Flags(4));

        assert!(matches!(table.get(first), Some(Class::Sti)));
        assert!(matches!(table.get(collision), Some(Class::Flags(4))));
    }

    #[test]
    fn site_invalidation_uses_linear_code_page() {
        let mut vif = VifMap::new();
        let linear = 0x11_7d0;
        vif.sites.insert(linear, Class::Sti);

        // A DOS read into linear page 7 must not invalidate CS:7370 when the
        // code selector's base places that instruction on linear page 0x11.
        vif.invalidate_written_range(0x7000, 4096);
        assert!(matches!(vif.sites.get(linear), Some(Class::Sti)));
        vif.invalidate_written_range(linear, 1);
        assert!(vif.sites.get(linear).is_none());
    }

    #[test]
    fn nt_distinguishes_vif_carrier_from_guest_tf() {
        let mut vif = VifMap::new();
        let mut regs = Regs::empty();
        regs.set_flags32(2 | eflags::TF_FLAG);
        assert!(!vif.is_carrier_trap(&regs));

        // Trap attribution projects physical TF away before VIF consumes it;
        // NT alone must keep identifying the already-attributed carrier.
        regs.set_flags32(2 | eflags::NT_FLAG);
        assert!(vif.is_carrier_trap(&regs));
        vif.finish_carrier(&mut regs);
        assert_eq!(regs.flags32() & CARRIER_FLAGS, 0);
        assert_ne!(regs.flags32() & eflags::VIF_FLAG, 0);
        assert_eq!(vif.stats[2], 1);
    }
}
