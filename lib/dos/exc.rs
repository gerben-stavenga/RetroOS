//! DOS's ring-3 exception entries and the owner of single stepping.
//!
//! Ring 0 interprets no TF. Every client exception with an installed table
//! entry arrives here (or in `gp.rs` for `#GP`) with the client recorded in
//! the scratch page (`landing::GpRecord`), on this DLL's exception stack, the
//! client stack untouched. DOS.DLL single-steps the client for three
//! reasons, all owned here:
//!
//! * VIF learning (`vif.rs`): an instruction the learner cannot interpret
//!   retires natively, then learning continues.
//! * VIF carriers: a learned site tags the flags image its `POPF`/`IRET`
//!   loads with `TF|NT`; the trap after it restores the virtual IF.
//! * The SB DSP probe delay: the kernel asks for N retired instructions
//!   before a tiny DMA transfer may complete (`BURST_MODE_STEP`).
//!
//! The client's own TF is the fourth: its `#DB` becomes INT 1 (VM86) or DPMI
//! exception 1, delivered by the kernel's DPMI host.
//!
//! Every step DOS.DLL starts goes through `burst::step_user_frame`, which
//! marks its TF with ID ([`STEP_MARK`]) and arms [`ARMED`] with the client's
//! own TF. The mark travels with the flags wherever they go: a client
//! `INT n` under the step pushes it into the gate frame, DOS.DLL and the
//! kernel save it in continuations, and whenever that frame resumes, its
//! `#DB` is still recognizably DOS.DLL's. [`ARMED`] covers the stepped
//! instruction reloading the flags itself (`POPF`/`IRET`). Only a `#DB`
//! takes the step: an armed `#DB` is DOS.DLL's, and the client's TF is restored
//! into the state the handler sees, so DOS.DLL's TF never leaks into the
//! client. Other entries on the way (a `#GP` it emulates, port I/O and page
//! faults on the user-PF path, a round trip through the kernel) keep the TF
//! live, so the step completes wherever the instruction retires.
//!
//! Every entry finishes a carrier ([`finish_carrier`]): one cut short by a
//! `#GP` instruction closes its window just before it instead of just after
//! it, as the `POPF` it stands for would have.

use arch_abi::eflags::{ID_FLAG, NT_FLAG, TF_FLAG, VIF_FLAG, VIP_FLAG, VM_FLAG};
use arch_abi::landing;
use arch_abi::Regs;

use crate::irq::USER_PF_CTX_DATA;
use crate::{SYS_SIGRETURN, os_syscall3};

/// TF|ID: DOS.DLL's own step. ID is free at CPL 3 and has no effect.
pub(crate) const STEP_MARK: u32 = TF_FLAG | ID_FLAG;

/// `Some((client_tf, client_id))` while a step DOS.DLL started is in flight.
static mut ARMED: Option<(bool, bool)> = None;
/// SB probe delay: instructions still to retire.
static mut PROBE_STEPS: u32 = 0;

/// Point the exception-1 and exception-10 entries here.
pub(crate) fn install() {
    for (vector, entry) in [(1u8, dos_db_run as *const () as usize), (10, dos_ts_run as *const () as usize)] {
        let at = landing::entry_va(landing::exception_entry(vector)) as usize as *mut u32;
        unsafe { core::ptr::write_volatile(at, entry as u32) };
    }
}

/// The client exception ring 0 recorded, as registers. A protected-mode
/// client's virtual IF lives in the VCPU word, not in its EFLAGS.
pub(crate) fn record(vector: u8) -> Regs {
    let g = unsafe { core::ptr::read_volatile(landing::GP_RECORD_VA as usize as *const landing::GpRecord) };
    let mut regs = Regs::empty();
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
    if g.eflags & VM_FLAG == 0 {
        let bits = unsafe { core::ptr::read_volatile(landing::VCPU_VA as usize as *const u32) }
            & (VIF_FLAG | VIP_FLAG);
        regs.frame.rflags = (regs.frame.rflags & !u64::from(VIF_FLAG | VIP_FLAG)) | u64::from(bits);
    }
    regs
}

/// Arm a step (`burst::step_user_frame`): remember the client's own TF.
/// Re-arming while a step is still in flight keeps the client TF recorded
/// when it started: ring 0 also reflects port I/O and page faults to DOS.DLL
/// (the user-PF path), whose registers carry DOS.DLL's TF, not the client's.
pub(crate) fn arm_step(regs: &Regs) {
    unsafe {
        if core::ptr::read(&raw const ARMED).is_none() {
            let f = regs.flags32();
            ARMED = Some((f & TF_FLAG != 0, f & ID_FLAG != 0));
        }
    }
}

pub(crate) fn step_armed() -> bool {
    unsafe { core::ptr::read(&raw const ARMED).is_some() }
}

/// A VIF carrier in flight (`TF|NT`, which no DOS client sets itself): its
/// window is closed, so the virtual IF comes back on. `true`: it was one.
pub(crate) fn finish_carrier(regs: &mut Regs) -> bool {
    if regs.flags32() & (NT_FLAG | TF_FLAG) != NT_FLAG | TF_FLAG {
        return false;
    }
    regs.clear_flag32(NT_FLAG | TF_FLAG);
    regs.set_flag32(VIF_FLAG);
    let vcpu = landing::VCPU_VA as usize as *mut u32;
    let old = unsafe { core::ptr::read_volatile(vcpu) };
    unsafe { core::ptr::write_volatile(vcpu, old | VIF_FLAG) };
    true
}

/// The client's own TF: under a step DOS.DLL started (marked), the one
/// recorded when it was armed; otherwise the TF in `regs`.
pub(crate) fn client_tf(regs: &Regs) -> bool {
    if let Some((client_tf, _)) = unsafe { core::ptr::read(&raw const ARMED) } {
        client_tf
    } else {
        regs.flags32() & TF_FLAG != 0
    }
}

/// An emulated instruction (`POPF`, `IRET`, `INT n`) set the client's own TF
/// to `tf`. Under a step DOS.DLL started, that step keeps TF and the client's
/// TF comes back when it is taken.
pub(crate) fn set_client_tf(regs: &mut Regs, tf: bool) {
    if let Some((_, client_id)) = unsafe { core::ptr::read(&raw const ARMED) } {
        unsafe { ARMED = Some((tf, client_id)) };
    } else if tf {
        regs.set_flag32(TF_FLAG);
    } else {
        regs.clear_flag32(TF_FLAG);
    }
}

/// Take the in-flight step, putting the client's own TF/ID back into `regs`.
/// `true`: the trap ended a step DOS.DLL started.
pub(crate) fn take_step(regs: &mut Regs) -> bool {
    match unsafe { core::ptr::replace(&raw mut ARMED, None) } {
        Some((client_tf, client_id)) => {
            regs.clear_flag32(STEP_MARK);
            if client_tf {
                regs.set_flag32(TF_FLAG);
            }
            if client_id {
                regs.set_flag32(ID_FLAG);
            }
            true
        }
        None => false,
    }
}

pub(crate) fn start_probe_delay(steps: u32) {
    unsafe { PROBE_STEPS = steps };
    if steps == 0 {
        let _ = report_probe_delay();
    }
}

pub(crate) fn probe_delay_active() -> bool {
    unsafe { PROBE_STEPS != 0 }
}

/// End the probe delay early (the client leaves DOS.DLL's stepping).
pub(crate) fn finish_probe_delay() {
    if probe_delay_active() {
        unsafe { PROBE_STEPS = 0 };
        let _ = report_probe_delay();
    }
}

/// Ring-3 sound: the probe delay's instructions retired. Returns `true` if
/// the Sound Blaster raised an IRQ on the virtual PIC.
fn report_probe_delay() -> bool {
    crate::audio::clear_probe_delay()
}

/// Ask the kernel's DPMI host to deliver exception `vector` to the client.
fn raise(regs: Regs, vector: u8) -> ! {
    unsafe { core::ptr::write(&raw mut USER_PF_CTX_DATA, regs) };
    let _ = os_syscall3(SYS_SIGRETURN, 8, u32::from(vector), 0);
    loop {
        core::hint::spin_loop();
    }
}

fn flat_code(regs: &Regs) -> bool {
    regs.flags32() & VM_FLAG == 0
        && matches!(regs.code_seg(), dos_abi::USER_CS | dos_abi::USER_INT_SEL)
}

/// Exception 1 (`#DB`, `err` = DR6).
extern "C" fn dos_db_run() -> ! {
    let mut regs = record(1);
    if flat_code(&regs) {
        // A client `INT n` under TF reports the step at the gate's entry,
        // with TF already clear. The handler's IRET restores TF and the step
        // continues in the client: leave everything armed.
        crate::burst::pm_jump(&regs, regs.ip32(), regs.code_seg());
    }
    // A learned POPF/IRET loaded the tagged image: the window it closes
    // reopens the virtual IF. Its TF was the carrier's, never the client's.
    let carrier = finish_carrier(&mut regs);
    let own = take_step(&mut regs);
    // A client PUSHFD or INT/IRET saved our STEP_MARK (TF|ID) while DOS.DLL
    // was stepping, and popped it back after ARMED was already taken.
    let stale_mark = !own && regs.flags32() & STEP_MARK == STEP_MARK;
    if stale_mark {
        regs.clear_flag32(STEP_MARK);
    }
    if !carrier && !own && !stale_mark {
        client_step(regs);
    }
    let mut probe_irq = false;
    if own && probe_delay_active() {
        unsafe { PROBE_STEPS -= 1 };
        if !probe_delay_active() {
            probe_irq = report_probe_delay();
        }
    }
    if regs.flags32() & TF_FLAG != 0 {
        // The client stepped itself through DOS.DLL's own step.
        client_step(regs);
    }
    if probe_irq {
        crate::burst::sync_vpic_irq(&regs);
    }
    crate::burst::resume_user_frame(&regs);
}

/// The client's own single step (TF still set in `regs`).
fn client_step(mut regs: Regs) -> ! {
    if regs.flags32() & VM_FLAG != 0 {
        // Real mode: INT 1 through the IVT when the program hooked it
        // (ST3's packer steps itself), else the ROM default ignores it.
        regs.clear_flag32(TF_FLAG);
        crate::irq::reflect_vm86_exception(&mut regs, 1, true);
        crate::burst::resume_user_frame(&regs);
    }
    raise(regs, 1)
}

/// Exception 10 (`#TS`).
extern "C" fn dos_ts_run() -> ! {
    let mut regs = record(10);
    if regs.err_code == 0 && regs.flags32() & VM_FLAG == 0 && finish_carrier(&mut regs) {
        // A carrier (`TF|NT`) whose one-instruction delay met an IRET: x86
        // consults the zero TSS backlink and raises #TS(0). Close the
        // carrier, then perform that IRET with its own IF image.
        crate::vif::emulate_iret(&mut regs);
        crate::burst::resume_user_frame(&regs);
    }
    raise(regs, 10)
}
