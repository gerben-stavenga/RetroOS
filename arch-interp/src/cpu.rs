//! The software x86 core: a persistent Unicorn instance the kernel drives one
//! run-slice at a time via `do_arch_execute`.
//!
//! Design:
//! * The kernel's global `REGS` (a `Vcpu`) is the source of truth for register
//!   state. Each `execute()` loads `REGS` into Unicorn, runs a slice, then
//!   stores Unicorn's registers back into `REGS`.
//! * Guest memory is the software MMU (`mmu.rs`): a reserved, demand-committed
//!   host VA window per address space. Unicorn maps pages of the *active* space
//!   lazily — the first access to a page faults into the mem hook, which asks
//!   the MMU to demand-commit it and maps that host page into Unicorn by
//!   pointer, so guest execution and `arch::mem()` share the same bytes. On a
//!   context switch the active space's lazily-mapped pages are dropped, so the
//!   incoming space re-faults its own pages in.
//! * A run ends at the first sensitive event (software `INT`, port `IN`/`OUT`,
//!   an illegal access → `PageFault`) or the host-time limit (`Irq`).

use arch_abi::eflags;
use crate::sysdesc::{
    ensure_sys_window, if_to_vif, sys_phys, sys_ptr, vif_to_if, ensure_tables, GDT_ADDR, GDT_BYTES,
    KERNEL_CS, KERNEL_DS, LDT_ADDR, LDT_SEL, RING0_SP_TOP, SYS_BASE,
    SYS_SIZE, TRAMP_ADDR,
};
use crate::vcpu;
use arch_abi::{KernelEvent, Regs, UserMode};
use core::cell::RefCell;
use core::ffi::c_void;
use unicorn_engine::unicorn_const::{uc_error, Arch, HookType, MemType, Mode, Prot};
use unicorn_engine::{RegisterX86, RegisterX86 as R, Unicorn};

const LIVE_REGS: [R; 16] = [
    R::EAX, R::ECX, R::EDX, R::EBX, R::ESP, R::EBP, R::ESI, R::EDI,
    R::EIP, R::EFLAGS, R::ES, R::CS, R::SS, R::DS, R::FS, R::GS,
];

fn read_registers<const N: usize>(uc: &Unicorn<'_, Ctx>, regs: [R; N]) -> [u32; N] {
    let ids = regs.map(|reg| reg as i32);
    // These batches contain only registers at most 32 bits wide.
    // The Rust batch wrapper allocates a Vec for the output pointers.
    let mut values = [0u32; N];
    let mut outputs = values.each_mut().map(|value| (value as *mut u32).cast::<c_void>());
    let result = unsafe {
        unicorn_engine::uc_reg_read_batch(uc.get_handle(), ids.as_ptr(), outputs.as_mut_ptr(), N as i32)
    };
    assert_eq!(result, uc_error::OK, "read live guest registers");
    values
}

fn write_registers<const N: usize>(uc: &mut Unicorn<'_, Ctx>, regs: [R; N], values: [u32; N]) {
    let ids = regs.map(|reg| reg as i32);
    let inputs = values.each_ref().map(|value| (value as *const u32).cast_mut().cast::<c_void>());
    let result = unsafe {
        unicorn_engine::uc_reg_write_batch(uc.get_handle(), ids.as_ptr(), inputs.as_ptr(), N as i32)
    };
    assert_eq!(result, uc_error::OK, "write live guest registers");
}

#[derive(Debug)]
enum PendingEvent {
    In { port: u16, size: u32, rip: u64 },
    Out { port: u16, size: u32, rip: u64 },
    PageFault { addr: u64 },
}

/// Per-run hook scratch.
#[derive(Default)]
struct Ctx {
    /// Event a hook stopped the slice with (if any).
    pending: Option<PendingEvent>,
    /// `INT n` / exception vector a hook stopped on (decided in `execute`).
    pending_intr: Option<u8>,
    /// Whether `pending_intr` was a software `int n` (true) or a CPU fault
    /// (false) — decoded from bit 8 of the patched intr-hook vector.
    pending_is_int: bool,
    /// CPU fault error code (e.g. the faulting selector for #GP/#NP) — decoded
    /// from bits 16..31 of the patched intr-hook vector.
    pending_err: u16,
    /// CR2 captured at the FIRST page fault of the slice. With CR0.PG=1 and no
    /// usable guest IDT, a #PF QEMU can't vector escalates to #DF whose own
    /// (faulting) delivery clobbers CR2 — so we snapshot it when the first fault
    /// fires, before the escalation, rather than reading it back afterwards.
    pending_cr2: u32,
    input_sequence: u64,
    deadline: u64,
}

thread_local! {
    /// The single software CPU. Built lazily on first `execute()`; persists
    /// (with its hooks) across slices and address spaces.
    static MACHINE: RefCell<Option<Unicorn<'static, Ctx>>> = const { RefCell::new(None) };
    static USER_PF_HANDLER: core::cell::Cell<Option<(u32, u32, u32, u32, u32, u32)>> =
        const { core::cell::Cell::new(None) };
    static USER_TRAP_CONFIG: core::cell::Cell<arch_abi::UserTrapConfig> =
        const { core::cell::Cell::new(arch_abi::UserTrapConfig {
            handler32: None,
            handler64: None,
            softint_base: None,
            vcpu_va: None,
        }) };
}

pub(crate) fn set_user_pf_handler(cfg: Option<(u32, u32, u32, u32, u32, u32)>) {
    USER_PF_HANDLER.with(|c| c.set(cfg));
}

pub(crate) fn set_user_trap_config(cfg: arch_abi::UserTrapConfig) {
    USER_TRAP_CONFIG.with(|c| c.set(cfg));
    crate::desc::set_landing_base(cfg.softint_base);
}

fn write_guest_bytes_32(va: u32, bytes: &[u8]) -> bool {
    for (i, &b) in bytes.iter().enumerate() {
        let Some(p) = crate::paging::cpu_write_resolve(va.wrapping_add(i as u32)) else {
            return false;
        };
        unsafe { p.write_volatile(b); }
    }
    true
}

fn store_vcpu(bits: u32) {
    if let Some(va) = USER_TRAP_CONFIG.with(|c| c.get().vcpu_va) {
        let masked = bits & arch_abi::trap_config::VCPU_BITS;
        let _ = write_guest_bytes_32(va, &masked.to_le_bytes());
    } else {
        crate::fixed_pages::store_vcpu(bits);
    }
}

fn reflect_to_user(regs: &mut Regs, cr2: u64, err_code: u64) -> bool {
    let Some((entry_eip, ctx_va, stack_top, _, _, _)) = USER_PF_HANDLER.with(|c| c.get()) else {
        return false;
    };
    if regs.mode() == UserMode::Mode64 || !crate::phys::can_fault() {
        return false;
    }
    if regs.mode() != UserMode::VM86
        && matches!(regs.code_seg(), arch_abi::USER_CS | arch_abi::USER_INT_SEL)
    {
        return false;
    }
    let mut user_regs = *regs;
    user_regs.cr2 = cr2;
    user_regs.err_code = err_code;
    crate::vcpu::mem().write::<Regs>(ctx_va as usize, user_regs);
    const CLEAR_ON_REFLECT: u64 =
        (eflags::VM_FLAG | eflags::DF_FLAG | eflags::TF_FLAG | eflags::RF_FLAG | eflags::NT_FLAG)
            as u64;
    let flat_ds = u64::from(arch_abi::USER_DS);
    regs.frame.cs = u64::from(arch_abi::USER_CS);
    regs.frame.rip = u64::from(entry_eip);
    regs.frame.ss = flat_ds;
    regs.frame.rsp = u64::from(stack_top);
    regs.ds = flat_ds;
    regs.es = flat_ds;
    regs.fs = flat_ds;
    regs.gs = flat_ds;
    regs.frame.rflags = (regs.frame.rflags & !CLEAR_ON_REFLECT) | u64::from(eflags::IF_FLAG | 0x2);
    true
}

fn try_reflect_user_pf(regs: &mut Regs, addr: u64) -> bool {
    let Some((_, _, _, range_start, range_end, _)) = USER_PF_HANDLER.with(|c| c.get()) else {
        return false;
    };
    if regs.flags32() & eflags::TF_FLAG != 0
        || addr < u64::from(range_start)
        || addr >= u64::from(range_end)
    {
        return false;
    }
    reflect_to_user(regs, addr, regs.err_code)
}

fn try_reflect_user_out(regs: &mut Regs, port: u16, size: u32) -> bool {
    let Some((_, _, _, _, _, io_packed)) = USER_PF_HANDLER.with(|c| c.get()) else {
        return false;
    };
    if io_packed == 0 {
        return false;
    }
    let io_start = (io_packed >> 16) as u16;
    let io_end = (io_packed & 0xFFFF) as u16;
    if port < io_start || port > io_end {
        return false;
    }
    reflect_to_user(regs, 0xFFFF_0000 | u64::from(port), u64::from(size))
}

fn try_reflect_user_in(regs: &mut Regs, port: u16, size: u32) -> bool {
    let Some((_, _, _, _, _, io_packed)) = USER_PF_HANDLER.with(|c| c.get()) else {
        return false;
    };
    if io_packed == 0 {
        return false;
    }
    let io_start = (io_packed >> 16) as u16;
    let io_end = (io_packed & 0xFFFF) as u16;
    if port < io_start || port > io_end {
        return false;
    }
    reflect_to_user(regs, 0xFFFE_0000 | u64::from(port), u64::from(size))
}

fn try_toggle_vm86(regs: &mut Regs) -> bool {
    // PM16 -> VM86 only: the way back is the personality's `#GP` handler.
    if regs.mode() == UserMode::VM86 {
        return false;
    }
    let pm_cs = regs.code_seg();
    let base = crate::desc::seg_base(pm_cs);
    if base >= 0x10_0000 || (base & 0xF) != 0 {
        return false;
    }
    regs.frame.rflags |= u64::from(eflags::VM_FLAG);
    regs.frame.cs = u64::from((base >> 4) as u16);
    regs.frame.rip &= 0xFFFF;
    regs.frame.ss = 0;
    regs.frame.rsp &= 0xFFFF;
    regs.ds = 0;
    regs.es = 0;
    regs.fs = 0;
    regs.gs = 0;
    true
}

/// Real-mode `INT`/fault reflection done *in place* on the live Unicorn state:
/// push FLAGS/CS/IP, vector CS:IP through the IVT, clear IF/TF. Called from the
/// intr hook so `emu_start` runs straight through the handler (like TCG's
/// `do_interrupt`) instead of bouncing to the kernel per int — letting the batch
/// retire a full slice.
fn reflect_vm86_inline<'a>(uc: &mut Unicorn<'a, Ctx>, vector: u8) {
    use RegisterX86 as R;
    let cs = uc.reg_read(R::CS).unwrap_or(0) as u16;
    let ip = uc.reg_read(R::EIP).unwrap_or(0) as u16;
    let flags = uc.reg_read(R::EFLAGS).unwrap_or(0) as u32;
    let ss = uc.reg_read(R::SS).unwrap_or(0) as u32;
    let mut sp = uc.reg_read(R::ESP).unwrap_or(0) as u16;
    // Guest memory (IVT, stack) goes through the software MMU, not `uc` — the IVT
    // page isn't mapped into Unicorn (the guest never touches it; we do).
    let m = crate::vcpu::mem();
    let base = ss << 4;
    for word in [flags as u16, cs, ip] {
        sp = sp.wrapping_sub(2);
        m.write::<u16>((base + sp as u32) as usize, word);
    }
    let new_ip = m.read::<u16>(vector as usize * 4);
    let new_cs = m.read::<u16>(vector as usize * 4 + 2);
    let _ = uc.reg_write(R::ESP, sp as u64);
    let _ = uc.reg_write(R::CS, new_cs as u64);
    let _ = uc.reg_write(R::EIP, new_ip as u64);
    let _ = uc.reg_write(R::EFLAGS, (flags & !(eflags::IF_FLAG | eflags::TF_FLAG)) as u64); // clear IF and TF
}

/// Build the Unicorn instance and install the event hooks. Guest physical RAM is
/// mapped as ONE region (the `phys` memfd); the CPU runs CR0.PG=1 with our page
/// tables in that RAM, so a TLB miss is a softmmu walk, not a per-page region
/// creation. Demand paging and faults surface as #PF (vector 14), handled in
/// `execute`.
fn build() -> Unicorn<'static, Ctx> {
    let mut uc = Unicorn::new_with_data(Arch::X86, Mode::MODE_32, Ctx::default())
        .expect("unicorn init");
    if let Some(model) = crate::suite_control::cpu_model() {
        uc.ctl_set_cpu_model(model).expect("suite CPU model");
    }

    // The single guest-physical region: [0, PHYS_SIZE) backed by the memfd view.
    // With paging on, unicorn walks our tables and indexes here.
    unsafe {
        uc.mem_map_ptr(
            0,
            crate::phys::PHYS_SIZE as u64,
            Prot::ALL,
            crate::phys::region_base() as *mut c_void,
        )
        .expect("map guest-physical region");
    }
    // Allocate + map the GDT/LDT/iretd-trampoline window into every space.
    ensure_sys_window();

    // Software INT n and CPU exceptions both surface here. Our local Unicorn
    // patch encodes `exception_is_int` in bit 8 of `intno` (vectors are <= 0xFF),
    // so we record the vector and that bit; `execute` turns it into a clean
    // SoftInt (software int) vs Exception (CPU fault) / demand-#PF event.
    uc.add_intr_hook(|uc, intno| {
        let vector = (intno & 0xFF) as u8;
        let is_int = intno & 0x100 != 0;
        let error = ((intno >> 16) & 0xffff) as u16;
        // Debug single-steps are reflected as `KernelEvent::DebugTrap`; DOS
        // attributes the trap to its active TF sources.
        // A page fault is the paging backend's own business: demand-commit or
        // genuine SEGV is decided in `execute` (it needs CR2 + the active page
        // tables). It surfaces as #PF (vector 14) when unicorn can report it, or
        // — because we run the guest with no usable IDT — escalated to #DF
        // (vector 8, error code 0) when unicorn tried and failed to vector the
        // #PF through the (empty) guest IDT. Treat both as the underlying fault
        // so the interp owns paging, exactly as the old PG=0 MEM_UNMAPPED path
        // did (the guest's own IDT must never see our page-table faults).
        if (vector == 14 || vector == 8) && !is_int {
            // Keep the FIRST fault's vector + CR2: a #PF (14) that immediately
            // escalates to #DF (8) calls this hook twice in one instruction, and
            // the escalation's CR2 is garbage. The first call wins.
            if uc.get_data().pending_intr.is_none() {
                let cr2 = uc.reg_read(RegisterX86::CR2).unwrap_or(0) as u32;
                let d = uc.get_data_mut();
                d.pending_intr = Some(vector);
                d.pending_is_int = false;
                d.pending_err = error;
                d.pending_cr2 = cr2;
            }

            let _ = uc.emu_stop();
            return;
        }
        // Genuine VM86 CPU exception the redirection bitmap does not trap (e.g.
        // #DE, #UD): reflect to the IVT *in place* and keep running, so the slice
        // runs through the program's own real-mode handler like TCG does.
        //
        // At IOPL=1 the IOPL-sensitive instructions — `INT n` included — raise
        // #GP (vector 13), NOT a direct software interrupt, so they no longer
        // arrive here as vector n: the personality's #GP handler decodes the
        // #GP and does the IVT reflect. Vector 13 must therefore bubble, never
        // reflect (reflecting it would vector through IVT[0Dh] — a guest
        // disk/UMB handler — instead of the #GP handler).
        // #PF (14/8) is excluded above (the paging backend's). PM faults bubble.
        let _ = is_int;
        let in_vm86 = uc.reg_read(RegisterX86::EFLAGS).unwrap_or(0) & u64::from(eflags::VM_FLAG) != 0;
        if vector == 0 && in_vm86 {
            // VM86 exceptions normally stay inside the arch backend: reflect
            // straight through IVT[0] so a real-mode runtime's own handler can
            // print its diagnostic.  Record #DE before that reflection or the
            // kernel never gets to see the faulting DIV/IDIV and operands.
            let cs = uc.reg_read(RegisterX86::CS).unwrap_or(0) as u16;
            let ip = uc.reg_read(RegisterX86::EIP).unwrap_or(0) as u16;
            let lin = (u32::from(cs) << 4).wrapping_add(u32::from(ip));
            let ss = uc.reg_read(RegisterX86::SS).unwrap_or(0) as u16;
            let sp = uc.reg_read(RegisterX86::ESP).unwrap_or(0) as u16;
            let stack_lin = (u32::from(ss) << 4).wrapping_add(u32::from(sp));
            let mut code = [0u8; 12];
            let mut stack = [0u16; 12];
            let mem = crate::vcpu::mem();
            for (i, byte) in code.iter_mut().enumerate() {
                *byte = mem.read::<u8>(lin.wrapping_add(i as u32) as usize);
            }
            for (i, word) in stack.iter_mut().enumerate() {
                *word = mem.read::<u16>(stack_lin.wrapping_add((i * 2) as u32) as usize);
            }
            eprintln!("[VM86 #DE] {cs:04X}:{ip:04X} linear={lin:05X} SS:SP={ss:04X}:{sp:04X} bytes={code:02x?}");
            eprintln!("[VM86 #DE] EAX={:08X} EDX={:08X} EBX={:08X} ECX={:08X} ESI={:08X} EDI={:08X} EBP={:08X} ESP={:08X}",
                uc.reg_read(RegisterX86::EAX).unwrap_or(0) as u32,
                uc.reg_read(RegisterX86::EDX).unwrap_or(0) as u32,
                uc.reg_read(RegisterX86::EBX).unwrap_or(0) as u32,
                uc.reg_read(RegisterX86::ECX).unwrap_or(0) as u32,
                uc.reg_read(RegisterX86::ESI).unwrap_or(0) as u32,
                uc.reg_read(RegisterX86::EDI).unwrap_or(0) as u32,
                uc.reg_read(RegisterX86::EBP).unwrap_or(0) as u32,
                uc.reg_read(RegisterX86::ESP).unwrap_or(0) as u32);
            eprintln!("[VM86 #DE] stack={stack:04x?}");
        }
        if vector != 3 && vector != 4 && vector != 13
            && in_vm86
            && !matches!(vector, 0x31 | arch_abi::TOGGLE_VM86_VECTOR)
        {
            reflect_vm86_inline(uc, vector);
            return; // no emu_stop → emu_start continues at the handler
        }
        let d = uc.get_data_mut();
        d.pending_intr = Some(vector);
        d.pending_is_int = is_int;
        d.pending_err = ((intno >> 16) & 0xFFFF) as u16;
        let _ = uc.emu_stop();
    })
    .expect("intr hook");

    // Host arrivals and the execution deadline interrupt at a CPU block
    // boundary. DOS virtual interrupt state is carried by the register frame.
    uc.add_block_hook(1, 0, |uc, addr, _size| {
        // Host interruption cannot expose the internal ring-transition frame.
        if (SYS_BASE..SYS_BASE + SYS_SIZE as u64).contains(&addr) { return; }
        let input_arrived = crate::machine::input_sequence() != uc.get_data().input_sequence;
        if input_arrived || crate::machine::now() >= uc.get_data().deadline {
            let _ = uc.emu_stop();
        }
    })
    .expect("block hook");

    // Port OUT → PendingEvent::Out; the value is in EAX (synced back to REGS).
    uc.add_insn_out_hook(|uc, port, size, _val| {
        let rip = uc.reg_read(RegisterX86::EIP).unwrap_or(0);
        let d = uc.get_data_mut();
        d.pending = Some(PendingEvent::Out { port: port as u16, size: io_size(size), rip });

        let _ = uc.emu_stop();
    })
    .expect("out hook");

    // Port IN → PendingEvent::In. The dummy 0 is overwritten by the kernel's EAX.
    uc.add_insn_in_hook(|uc, port, size| {
        let rip = uc.reg_read(RegisterX86::EIP).unwrap_or(0);
        let d = uc.get_data_mut();
        d.pending = Some(PendingEvent::In { port: port as u16, size: io_size(size), rip });

        let _ = uc.emu_stop();
        0
    })
    .expect("in hook");

    // A guest *physical* address outside [0, PHYS_SIZE) — i.e. a page table that
    // points at a non-existent frame, or a bad CR3. That is a hard fault (the
    // demand/permission faults are virtual #PFs handled via the intr hook), so
    // surface the faulting *virtual* address from CR2 and stop.
    uc.add_mem_hook(HookType::MEM_UNMAPPED, 0, u64::MAX, |uc, _t: MemType, _addr, _sz, _v| {
        let cr2 = uc.reg_read(RegisterX86::CR2).unwrap_or(0) as u32;
        let d = uc.get_data_mut();
        d.pending = Some(PendingEvent::PageFault { addr: cr2 as u64 });

        let _ = uc.emu_stop();
        false
    })
    .expect("unmapped hook");

    uc
}

/// Per-slice transition trace, gated by `RETRO_TRACE` (checked once). Logs each
/// run's entry/exit mode, CS:IP, SS:SP and the event that ended it — the lens
/// used to bring up VM86/PM execution on this backend.
fn trace_on() -> bool {
    use std::sync::OnceLock;
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("RETRO_TRACE").is_some())
}

fn io_size(bytes: usize) -> u32 {
    match bytes {
        1 => 1,
        2 => 2,
        _ => 4,
    }
}

fn io_with<R>(f: impl FnOnce(&mut Unicorn<'static, Ctx>) -> R) -> R {
    MACHINE.with(|cell| {
        let mut slot = cell.borrow_mut();
        f(slot.get_or_insert_with(build))
    })
}

/// The guest's x87 ST(0) as its raw 80-bit extended encoding. Non-destructive:
/// the software core's FPU stack is only read.
pub fn fpu_st0() -> [u8; 10] { io_with(|uc| read_fpu_st0(uc)) }
fn read_fpu_st0(uc: &Unicorn<'_, Ctx>) -> [u8; 10] {
    let mut out = [0u8; 10];
    if let Ok(bytes) = uc.reg_read_long(RegisterX86::ST0) {
        let n = bytes.len().min(10);
        out[..n].copy_from_slice(&bytes[..n]);
    }
    out
}

/// Pop the guest's x87 stack by updating FPSW's stack-top field.
pub fn fpu_pop() { io_with(pop_fpu); }
fn pop_fpu(uc: &mut Unicorn<'_, Ctx>) {
    let fpsw = uc.reg_read(RegisterX86::FPSW).unwrap_or(0);
    let top = ((fpsw >> 11) & 7) + 1;
    let _ = uc.reg_write(RegisterX86::FPSW, (fpsw & !(7 << 11)) | ((top & 7) << 11));
}

/// Exchange the software core's x87/SSE registers using the FXSAVE layout.
pub fn fx_switch(fx: &mut crate::machine::FxState) {
    io_with(|uc| {
        let mut outgoing = crate::machine::clean_fx_template();
        let scalar = [
            (RegisterX86::FPCW,0,2),(RegisterX86::FPSW,2,2),
            (RegisterX86::FOP,6,2),(RegisterX86::FIP,8,4),
            (RegisterX86::FCS,12,2),(RegisterX86::FDP,16,4),
            (RegisterX86::FDS,20,2),(RegisterX86::MXCSR,24,4),
        ];
        for &(reg,at,len) in &scalar {
            let value = uc.reg_read(reg).expect("read FPU register").to_le_bytes();
            outgoing.0[at..at+len].copy_from_slice(&value[..len]);
        }
        let tags = uc.reg_read(RegisterX86::FPTAG).expect("read x87 tags");
        outgoing.0[4] = (0..8).fold(0,|tag,n| tag | (u8::from((tags >> (n*2)) & 3 != 3) << n));
        for n in 0..8 {
            let bytes = uc.reg_read_long(RegisterX86::ST0 as i32 + n as i32).expect("read x87 register");
            outgoing.0[32+n*16..42+n*16].copy_from_slice(&bytes[..10]);
        }
        // 32-bit Unicorn exposes XMM0..XMM7 only.
        for n in 0..8 {
            let reg = RegisterX86::XMM0 as i32 + n as i32;
            let bytes = uc.reg_read_long(reg).expect("read SSE register");
            outgoing.0[160+n*16..176+n*16].copy_from_slice(&bytes[..16]);
        }
        for &(reg,at,len) in &scalar {
            let mut value = [0;8]; value[..len].copy_from_slice(&fx.0[at..at+len]);
            uc.reg_write(reg,u64::from_le_bytes(value)).expect("write FPU register");
        }
        for n in 0..8 {
            uc.reg_write_long(RegisterX86::ST0 as i32 + n as i32,&fx.0[32+n*16..42+n*16]).expect("write x87 register");
        }
        let top = (u16::from_le_bytes([fx.0[2],fx.0[3]]) >> 11) as usize & 7;
        let mut full_tags = 0u64;
        for physical in 0..8 {
            let tag = if fx.0[4] & (1 << physical) == 0 { 3 } else {
                let at = 32 + ((physical+8-top)&7)*16;
                let exponent = u16::from_le_bytes([fx.0[at+8],fx.0[at+9]]) & 0x7fff;
                let significand = u64::from_le_bytes(fx.0[at..at+8].try_into().unwrap());
                if exponent == 0 && significand == 0 { 1 }
                else if exponent == 0x7fff || significand >> 63 == 0 { 2 }
                else { 0 }
            };
            full_tags |= tag << (physical*2);
        }
        uc.reg_write(RegisterX86::FPTAG,full_tags).expect("write x87 tags");
        for n in 0..8 {
            let reg = RegisterX86::XMM0 as i32 + n as i32;
            uc.reg_write_long(reg, &fx.0[160+n*16..176+n*16]).expect("write SSE register");
        }
        *fx = outgoing;
    });
}

/// Run the current Vcpu (`REGS`) for one slice and return the next event.
///
/// Two execution modes share one Unicorn instance: 32-bit flat protected mode
/// (Linux) and 16-bit real mode (VM86/DOS). The mode is read from `REGS` each
/// slice; segment registers and `CR0.PE` are configured to match. VM86 `INT n`
/// that the redirection bitmap does NOT intercept is reflected to the guest's
/// real-mode IVT here and execution continues — only trapped vectors (and the
/// DPL=3 gates 3/4) bubble to the kernel.
// `&mut *(&raw mut REGS)` is the `&raw`-first form that avoids a
// `static_mut_refs` reference; clippy's `deref_addrof` rewrite would reintroduce it.
#[allow(clippy::deref_addrof)]
pub fn execute(max_time: core::time::Duration) -> KernelEvent {
    if max_time.is_zero() { return KernelEvent::Irq; }
    // The arch fixed pages; installing them may first need a reserve refill.
    if !crate::fixed_pages::ensure() { return KernelEvent::Irq; }
    let deadline = crate::machine::now().saturating_add(max_time.as_nanos().min(u64::MAX as u128) as u64);
    let input_sequence = crate::machine::input_sequence();
    io_with(|uc| loop {
        uc.get_data_mut().input_sequence = input_sequence;
        uc.get_data_mut().deadline = deadline;
        // Service an off-thread VGA-screen snapshot request, and paint the live
        // terminal view if enabled (both read the active guest space here, where
        // it's valid — the CPU thread).
        crate::screendump::maybe_dump();
        crate::screendump::maybe_render_live();
        // The single `&mut Vcpu` for this iteration — the one unsafe here is
        // dereferencing the `static mut REGS`; everything downstream (register
        // access via `Deref<Target=Regs>`) is a safe reborrow of it.
        let vcpu = unsafe { &mut *(&raw mut vcpu::REGS) };
        let mode = vcpu.mode();
        // Protected-mode virtual IF lives in the arch VCPU word while the
        // guest runs (ring-3 handlers change it), as on metal without PVI.
        if mode == UserMode::Mode32 {
            store_vcpu(vcpu.flags32() & (eflags::VIF_FLAG | eflags::VIP_FLAG));
        }
        // Internal resumes share this call's deadline. A new execute call
        // starts its own limit; no timer state survives the return.
        if crate::machine::now() >= deadline {
            return KernelEvent::Irq;
        }
        let begin = configure(uc, vcpu, mode);
        {
            let d = uc.get_data_mut();
            d.pending = None;
            d.pending_intr = None;
            d.pending_is_int = false;
            d.pending_err = 0;
            d.pending_cr2 = 0;
        }

        if trace_on() {
            eprintln!("[run] mode={:?} cs={:#06x}:{:#010x} ss={:#06x}:{:#010x} ds={:#06x} flags={:#x}",
                mode, vcpu.code_seg(), vcpu.frame.rip, vcpu.frame.ss as u16, vcpu.frame.rsp,
                vcpu.ds as u16, vcpu.frame.rflags);
        }
        let mut run = uc.emu_start(begin, 0xFFFF_FFFF, 0, 0);
        // Resolve interp-internal stops without bubbling to the kernel:
        //  * Demand #PF (vector 14): the faulting VA is absent — commit a fresh
        //    frame, flush the TLB (CR3 rewrite), and re-run at the faulting EIP.
        //    A present-page fault (RO write) or illegal VA bubbles as PageFault.
        //  * Trampoline retire: if the time limit expired with EIP still inside
        //    the CPL-0 iretd scratch window, ring-0
        //    mid-switch state must NOT surface as user vcpu — the kernel would
        //    deliver IRQs onto it and corrupt the client (duke3d/raptor DOS/4GW
        //    wild-jump SEGVs; DN exec-window ffbf panics). Step it out first.
        for _ in 0..256 {
            let d = uc.get_data();
            if matches!(d.pending_intr, Some(14) | Some(8)) && !d.pending_is_int {
                let cr2 = d.pending_cr2;
                assert!(crate::phys::can_fault(), "guest page fault without reserved backing");
                // Absent VA → demand-commit a fresh frame; present VA → a write to
                // a read-only page, which is a COW page to privatise (else genuine).
                let resolved = if crate::paging::space_translate(cr2).is_none() {
                    crate::paging::space_demand(cr2)
                } else {
                    crate::paging::space_cow_fault(cr2)
                };
                if resolved {
                    flush_tlb(uc);
                    {
                        let d = uc.get_data_mut();
                        d.pending_intr = None;
                        d.pending_is_int = false;
                        d.pending_err = 0;
                        d.pending_cr2 = 0;
                    }
                    // The fault was handled with its guaranteed backing.
                    // Check the reserve before resuming, not at the next fault.
                    if !crate::phys::can_fault() {
                        store_regs(uc, vcpu, mode);
                        load_vcpu(vcpu);
                        return KernelEvent::Irq;
                    }
                    let eip = uc.reg_read(RegisterX86::EIP).unwrap_or(0);
                    run = uc.emu_start(eip, 0xFFFF_FFFF, 0, 0);
                    continue;
                }
                break; // genuine fault — handled below as PageFault
            }
            if uc.get_data().pending.is_some() || uc.get_data().pending_intr.is_some() {
                break;
            }
            let eip = uc.reg_read(RegisterX86::EIP).unwrap_or(0);
            if !(SYS_BASE..SYS_BASE + SYS_SIZE as u64).contains(&eip) {
                break;
            }
            run = uc.emu_start(eip, 0xFFFF_FFFF, 0, 1);
        }
        store_regs(uc, vcpu, mode);
        load_vcpu(vcpu);
        // A page fault that demand-paging did not resolve is a genuine SEGV: the
        // kernel signals the thread. Carry CR2 + the #PF error code.
        if matches!(uc.get_data().pending_intr, Some(14) | Some(8)) && !uc.get_data().pending_is_int {
            let cr2 = uc.get_data().pending_cr2;
            vcpu.err_code = uc.get_data().pending_err as u64;
            uc.get_data_mut().pending_intr = None;
            if try_reflect_user_pf(&mut vcpu.regs, cr2 as u64) {
                continue;
            }
            vcpu.regs.cr2 = cr2 as u64;
            let err = vcpu.regs.err_code as u32;
            if let Some(ev) = user_exception(&mut vcpu.regs, 14, err) {
                return ev;
            }
            continue;
        }
        if trace_on() {
            let intr = uc.get_data().pending_intr;
            let ev = &uc.get_data().pending;
            eprintln!("   -> cs={:#06x}:{:#010x} ss={:#06x}:{:#010x} intr={:?} ev={:?} run={:?}",
                vcpu.code_seg(), vcpu.frame.rip, vcpu.frame.ss as u16, vcpu.frame.rsp,
                intr, ev, run.is_ok());
        }

        if let Some(n) = uc.get_data_mut().pending_intr.take() {
            let is_int = uc.get_data().pending_is_int;
            // #DB single-step trap: one instruction retired under TF — reflect it
            // to `dpmi::vif` (post-tag VIF restore, or a learning step). The
            // policy lives in dos; arch only reports the trap.
            if n == 1 && !is_int {
                // A single-stepped port `in`/`out` raises the I/O hook AND the
                // #DB on the SAME instruction. The instruction already retired,
                // so the I/O event must be delivered first — not dropped (losing
                // it silently swallowed a PM IRQ handler's `out 0x20` EOI, leaving
                // IRQ0 stuck in-service forever: Doom timer freeze after
                // I_StartupTimer; the ISR EOIs while IF=0, i.e. single-stepped).
                if let Some(ev) = uc.get_data_mut().pending.take() {
                    match ev {
                        PendingEvent::Out { port, size, .. }
                            if try_reflect_user_out(&mut vcpu.regs, port, size) =>
                        {
                            continue;
                        }
                        PendingEvent::In { port, size, .. }
                            if try_reflect_user_in(&mut vcpu.regs, port, size) =>
                        {
                            continue;
                        }
                        PendingEvent::Out { rip, .. } | PendingEvent::In { rip, .. } => {
                            vcpu.regs.frame.rip = rip;
                            vcpu.int_num = 13;
                            vcpu.err_code = 0;
                            user_exception(&mut vcpu.regs, 13, 0);
                            continue;
                        }
                        PendingEvent::PageFault { addr } => {
                            vcpu.regs.cr2 = addr;
                            user_exception(&mut vcpu.regs, 14, 0);
                            continue;
                        }
                    }
                }
                user_exception(&mut vcpu.regs, 1, DR6_BS);
                continue;
            }
            // A VM86 or 32-bit #GP (error code 0): metal's register-only route
            // (`trap_core::gp_route`). Nothing here reads an instruction byte;
            // decoding is the personality's #GP handler's.
            if n == 13 && !is_int && uc.get_data().pending_err == 0 && mode != UserMode::Mode64 {
                if !crate::phys::can_fault() { return KernelEvent::Irq; }
                vcpu.int_num = 13;
                vcpu.err_code = 0;
                const VIF_VIP: u32 = eflags::VIF_FLAG | eflags::VIP_FLAG;
                let flat = mode == UserMode::Mode32
                    && matches!(vcpu.code_seg(), arch_abi::USER_CS | arch_abi::USER_INT_SEL);
                if vcpu.flags32() & VIF_VIP == VIF_VIP {
                    return KernelEvent::Irq;
                }
                if USER_TRAP_CONFIG.with(|c| c.get().handler32.is_some()) {
                    if let Some(ev) = user_exception(&mut vcpu.regs, 13, 0) {
                        return ev;
                    }
                    continue;
                }
                if !flat {
                    reflect_to_user_trap(&mut vcpu.regs, arch_abi::landing::GP_HANDLER_VA);
                    continue;
                }
                if let Some(ev) = user_exception(&mut vcpu.regs, 13, 0) {
                    return ev;
                }
                continue;
            }
            if mode == UserMode::VM86 {
                if n == 3 {
                    vcpu.int_num = 3;
                    return KernelEvent::Syscall;
                }
                if let Some(ev) = user_exception(&mut vcpu.regs, n, 0) {
                    return ev;
                }
                continue;
            }
            if is_int {
                if n == arch_abi::TOGGLE_VM86_VECTOR && try_toggle_vm86(&mut vcpu.regs) {
                    continue;
                }
                if n == 3 {
                    vcpu.int_num = 3;
                    return KernelEvent::Syscall;
                }
                // Software `INT n` in 32-bit mode: vectors with DPL=3 gates go
                // straight to `slot_va(n)`, and DPL=0 vectors (e.g. `INT 10h`,
                // `INT 13h`) fault `#GP(ERR_IDT)` on metal/KVM and are
                // reflected to the same `slot_va(n)` landing slot. Only `INT 3`
                // (above) and `INT 4` (`INTO`) stay exceptions.
                if mode == UserMode::Mode32 && n != 4
                    && deliver_user_gate(&mut vcpu.regs, n)
                {
                    continue;
                }
                if let Some(ev) = user_exception(&mut vcpu.regs, n, 0) {
                    return ev;
                }
                continue;
            }
            let err = uc.get_data().pending_err;
            vcpu.err_code = u64::from(err);
            if let Some(ev) = user_exception(&mut vcpu.regs, n, u32::from(err)) {
                return ev;
            }
            continue;
        }
        if let Some(ev) = uc.get_data_mut().pending.take() {
            match ev {
                PendingEvent::Out { port, size, .. }
                    if try_reflect_user_out(&mut vcpu.regs, port, size) =>
                {
                    continue;
                }
                PendingEvent::In { port, size, .. }
                    if try_reflect_user_in(&mut vcpu.regs, port, size) =>
                {
                    continue;
                }
                PendingEvent::Out { rip, .. } | PendingEvent::In { rip, .. } => {
                    vcpu.regs.frame.rip = rip;
                    vcpu.int_num = 13;
                    vcpu.err_code = 0;
                    if let Some(ev) = user_exception(&mut vcpu.regs, 13, 0) {
                        return ev;
                    }
                    continue;
                }
                PendingEvent::PageFault { addr } => {
                    vcpu.regs.cr2 = addr;
                    if let Some(ev) = user_exception(&mut vcpu.regs, 14, 0) {
                        return ev;
                    }
                    continue;
                }
            }
        }
        match run {
            Ok(()) => return KernelEvent::Irq,
            Err(uc_error::INSN_INVALID) => {
                vcpu.err_code = 0;
                if let Some(ev) = user_exception(&mut vcpu.regs, 6, 0) {
                    return ev;
                }
                continue;
            }
            Err(_) => {
                vcpu.int_num = 13;
                vcpu.err_code = 0;
                if let Some(ev) = user_exception(&mut vcpu.regs, 13, 0) {
                    return ev;
                }
                continue;
            }
        }
    })
}

/// Flush the softmmu TLB by rewriting CR3 (no global pages, so this drops every
/// cached translation). The keystone for the paging model: after the kernel
/// edits page tables, the next walk must see the new entries.
fn flush_tlb(uc: &mut Unicorn<'static, Ctx>) {
    let cr3 = uc.reg_read(RegisterX86::CR3).unwrap_or(0);
    let _ = uc.reg_write(RegisterX86::CR3, cr3);
    let _ = uc.ctl_flush_tlb();
}

// Sensitive instructions are decoded by nobody here: a VM86 or 32-bit #GP is
// routed from registers like metal's (`trap_core::gp_route`) and decoded by
// the personality's ring-3 #GP handler.

/// Invalidate cached translations for a range after an arch call mutated the
/// active space's page tables. Guest re-entry can retain the current CPU
/// context, so page-table mutations must explicitly invalidate its TLB.
pub fn invalidate_uc(vpage: usize, count: usize) {
    MACHINE.with(|cell| {
        if let Some(uc) = cell.borrow_mut().as_mut() {
            flush_tlb(uc);
            // Also drop cached TRANSLATIONS for the affected linears, not just the
            // softmmu TLB: a COW/remap can repoint a linear at a freshly recycled
            // physical frame that still carries a previous owner's TBs (TBs are
            // keyed by physical addr), and `flush_tlb` alone would leave Unicorn
            // running that stale code. Per page (frames are scattered, so a range
            // isn't physically contiguous — see `invalidate_code_range`).
            for p in 0..count {
                let lin = ((vpage + p) as u64) << 12;
                let _ = uc.ctl_remove_cache(lin, lin + 0x1000);
            }
        }
    });
}

/// Drop Unicorn's cached translations for guest-linear `[addr, addr+len)`. Called
/// from the host-side guest-memory write path (`vcpu.rs`) so that code loaded into
/// guest RAM by the kernel — DOS overlay/EXE loads, relocations, BSS — invalidates
/// any stale TB, restoring the x86 store-vs-fetch coherence the real CPU gives for
/// free (and that Unicorn only honors for stores routed through its own softmmu,
/// which a direct host-pointer write bypasses). Invalidates PER PAGE: the interp's
/// frames are scattered, so `ctl_remove_cache(gva, gva+len)` — which resolves the
/// START gva to a physical addr and adds `len` in PHYSICAL space — would hit the
/// wrong frames past the first page boundary.
///
/// `try_borrow`: the `vcpu.rs` write path runs only in kernel context (between
/// slices); in-`emu_start` reflections write via `InterpView` (direct paging), not
/// this path. The guard keeps a future re-entrant write from panicking — it would
/// silently skip, which `RETRO_FLUSH_TB` would then surface.
pub fn invalidate_code_range(addr: u32, len: u32) {
    if len == 0 {
        return;
    }
    MACHINE.with(|cell| {
        let Ok(mut slot) = cell.try_borrow_mut() else { return };
        let Some(uc) = slot.as_mut() else { return };
        let end = addr as u64 + len as u64;
        let mut p = (addr as u64) & !0xFFF;
        while p < end {
            let page_end = p + 0x1000;
            let _ = uc.ctl_remove_cache(p.max(addr as u64), page_end.min(end));
            p = page_end;
        }
    });
}

/// Flush all cached translations (on a context switch). The incoming space's
/// CR3 is loaded by the next `configure`; this drops the outgoing TLB now.
pub fn flush_uc() {
    MACHINE.with(|cell| {
        if let Some(uc) = cell.borrow_mut().as_mut() {
            flush_tlb(uc);
        }
    });
}

/// Write a memory-management register (GDTR/LDTR) via the `uc_x86_mmr` layout
/// `{ selector:u16, _pad, base:u64@8, limit:u32@16, flags:u32@20 }` (24 bytes).
fn set_mmr(uc: &Unicorn<'static, Ctx>, reg: RegisterX86, selector: u16, base: u64, limit: u32, flags: u32) {
    let mut buf = [0u8; 24];
    buf[0..2].copy_from_slice(&selector.to_le_bytes());
    buf[8..16].copy_from_slice(&base.to_le_bytes());
    buf[16..20].copy_from_slice(&limit.to_le_bytes());
    buf[20..24].copy_from_slice(&flags.to_le_bytes());
    let _ = uc.reg_write_long(reg, &buf);
}

/// Enter the guest through the CPL0 `iretd` trampoline. `frame` is the iret
/// stack image (5 dwords for PM, 9 for VM86 with the VM bit set); `pre_segs`,
/// when present, loads the client's DS/ES/FS/GS at CPL0 before the iret (PM —
/// VM86 carries them in the frame). Returns the trampoline start PC.
fn run_trampoline(uc: &mut Unicorn<'static, Ctx>, frame: &[u32], pre_segs: Option<[u16; 4]>) -> u64 {
    let w = |uc: &mut Unicorn<'static, Ctx>, reg, v: u64| { let _ = uc.reg_write(reg, v); };
    let cr0 = uc.reg_read(RegisterX86::CR0).unwrap_or(0x11);

    // 0. Exit VM86 first. When the previous slice was a VM86 task (the common
    //    case — the next entry is another VM86 task or its INT handler), EFLAGS.VM
    //    is still set; clearing PE/PG and loading flat selectors while VM=1 leaves
    //    the CPU in VM86, where `CS=KERNEL_CS` is misread as a real-mode segment
    //    and the trampoline `iretd` never switches. Forcing EFLAGS=2 (VM=0, ring-0
    //    flags) drops VM86 so the CPL-0 bootstrap below is interpreted as PM.
    w(uc, RegisterX86::EFLAGS, 2);

    // 1. Drop to real mode (clear PE *and* PG together — legal in one write) and
    //    do a real-mode SS load so the cached CPL is 0.
    w(uc, RegisterX86::CR0, cr0 & !0x8000_0001);
    w(uc, RegisterX86::SS, 0);

    // 2. Tables into the SYS frames; GDTR/LDTR at the PHYSICAL base while PG=0.
    let ldt_limit = ensure_tables();
    set_mmr(uc, RegisterX86::GDTR, 0, sys_phys(GDT_ADDR), (GDT_BYTES - 1) as u32, 0);
    set_mmr(uc, RegisterX86::LDTR, LDT_SEL, sys_phys(LDT_ADDR), ldt_limit, 0x8200);

    // 3. PE on (PG still off): load flat ring-0 CS, and the client data segments
    //    for PM (DPL-3 loads fine at CPL 0; they survive the iret).
    w(uc, RegisterX86::CR0, (cr0 & !0x8000_0000) | 1);
    w(uc, RegisterX86::CS, KERNEL_CS as u64);
    if let Some([ds, es, fs, gs]) = pre_segs {
        w(uc, RegisterX86::DS, ds as u64);
        w(uc, RegisterX86::ES, es as u64);
        w(uc, RegisterX86::FS, fs as u64);
        w(uc, RegisterX86::GS, gs as u64);
    }

    // 4. Build the iret frame at the top of the ring-0 stack (linear SYS).
    let frame_addr = RING0_SP_TOP - (frame.len() * 4) as u64;
    let fp = sys_ptr(frame_addr);
    for (i, v) in frame.iter().enumerate() {
        unsafe { core::ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), fp.add(i * 4), 4); }
    }
    w(uc, RegisterX86::SS, KERNEL_DS as u64);
    w(uc, RegisterX86::ESP, frame_addr);
    w(uc, RegisterX86::EFLAGS, 2);
    w(uc, RegisterX86::EIP, TRAMP_ADDR);

    // 5. Enable paging: CR3 = active page directory, then PE|PG. With PG on, the
    //    iret's CS/SS (PM) reload reads GDT/LDT through the page tables, so point
    //    GDTR/LDTR at the LINEAR window now.
    // Enable SSE so SSE2 instructions don't #UD: CR4.OSFXSR|OSXMMEXCPT, and CR0
    // with EM cleared + MP set. rust-musl emits MOVQ/MOVD to XMM in startup;
    // without this the guest faults at its first SSE2 op. Mirrors metal
    // (descriptors.rs sets the same when the CPU reports FXSR).
    w(uc, RegisterX86::CR4, 0x600);
    w(uc, RegisterX86::CR3, crate::paging::frame_phys(crate::paging::active_pd()) as u64);
    w(uc, RegisterX86::CR0, (((cr0 | 0x8000_0001) | 0x10) | 0x2) & !0x4);
    set_mmr(uc, RegisterX86::GDTR, 0, GDT_ADDR, (GDT_BYTES - 1) as u32, 0);
    set_mmr(uc, RegisterX86::LDTR, LDT_SEL, LDT_ADDR, ldt_limit, 0x8200);
    TRAMP_ADDR
}

/// Configure Unicorn for `mode`, load `REGS`, and return the linear start PC.
/// The EFLAGS a protected-mode client runs with on the CPU: virtual IF in the
/// IF slot, real IOPL pinned to 1, NT and VM clear.
fn pm_hardware_flags(r: &Regs) -> u32 {
    vif_to_if((r.flags32() & !eflags::VM_FLAG & !eflags::IOPL_MASK & !eflags::NT_FLAG) | (1 << eflags::IOPL_SHIFT) | eflags::FIXED_ONE)
}

/// DR6.BS: the `#DB` was a single step.
const DR6_BS: u32 = 1 << 14;

/// After the guest ran: protected-mode virtual IF comes back from the VCPU
/// word (ring-3 handlers may have changed it).
fn load_vcpu(vcpu: &mut crate::vcpu::Vcpu) {
    if vcpu.mode() == UserMode::Mode32 {
        let bits = if let Some(va) = USER_TRAP_CONFIG.with(|c| c.get().vcpu_va) {
            let mut raw = [0u8; 4];
            let mut ok = true;
            for (i, b) in raw.iter_mut().enumerate() {
                if let Some(p) = crate::paging::cpu_write_resolve(va.wrapping_add(i as u32)) {
                    *b = unsafe { p.read_volatile() };
                } else {
                    ok = false;
                    break;
                }
            }
            if ok { u64::from(u32::from_le_bytes(raw) & arch_abi::trap_config::VCPU_BITS) } else { 0 }
        } else {
            u64::from(crate::fixed_pages::load_vcpu())
        };
        vcpu.frame.rflags = (vcpu.frame.rflags & !u64::from(eflags::VIF_FLAG | eflags::VIP_FLAG)) | bits;
    }
}

/// Metal's `traps::user_exception`: reflect to registered Ring-3 `handler32`/`handler64`
/// (or return `Some(KernelEvent::Exception(vector))` if unset / already on handler stack).
fn user_exception(regs: &mut Regs, vector: u8, detail: u32) -> Option<KernelEvent> {
    let cfg = USER_TRAP_CONFIG.with(|c| c.get());
    if regs.mode() == UserMode::Mode64 {
        regs.int_num = u64::from(vector);
        regs.err_code = u64::from(detail);
        return Some(KernelEvent::Exception(vector));
    }
    if let Some((entry_eip, stack_page)) = cfg.handler32 {
        let on_stack = !regs.is_vm86()
            && regs.stack_seg() == arch_abi::USER_DS
            && arch_abi::trap_config::in_stack_page(u64::from(regs.sp32()), u64::from(stack_page));
        if on_stack {
            regs.int_num = u64::from(vector);
            regs.err_code = u64::from(detail);
            return Some(KernelEvent::Exception(vector));
        }
        let frame = arch_abi::TrapFrame32::from_regs(regs, vector, detail, regs.cr2 as u32);
        let frame_va = stack_page
            .wrapping_add(4096)
            .wrapping_sub(arch_abi::trap_config::TRAP_FRAME32_STACK_SIZE);
        if !write_guest_bytes_32(frame_va, &frame.to_bytes()) {
            regs.int_num = u64::from(vector);
            regs.err_code = u64::from(detail);
            return Some(KernelEvent::Exception(vector));
        }
        const CLEAR: u64 = (eflags::TF_FLAG | eflags::DF_FLAG | eflags::NT_FLAG | eflags::RF_FLAG
            | eflags::AC_FLAG | eflags::VM_FLAG) as u64;
        let flat = u64::from(arch_abi::USER_DS);
        regs.frame.cs = u64::from(arch_abi::USER_CS);
        regs.frame.rip = u64::from(entry_eip);
        regs.frame.ss = flat;
        regs.frame.rsp = u64::from(frame_va);
        regs.ds = flat;
        regs.es = flat;
        regs.fs = flat;
        regs.gs = flat;
        regs.rax = u64::from(vector);
        regs.frame.rflags = (regs.frame.rflags & !CLEAR)
            | u64::from(eflags::IF_FLAG | eflags::FIXED_ONE);
        return None;
    }
    let flat = regs.mode() == UserMode::Mode32
        && matches!(regs.code_seg(), arch_abi::USER_CS | arch_abi::USER_INT_SEL);
    let client = match regs.mode() {
        UserMode::VM86 => true,
        UserMode::Mode32 => vector == 1 || !flat,
        UserMode::Mode64 => unreachable!(),
    };
    regs.err_code = u64::from(detail);
    let entry = if client {
        arch_abi::landing::EXC_DISPATCH_VA
    } else {
        arch_abi::landing::UNHANDLED_VA
    };
    reflect_to_user_trap(regs, entry);
    regs.rax = u64::from(vector);
    None
}

/// Metal's `traps::reflect_to_user_trap`: the client state goes to the
/// scratch record; ring 3 continues at `entry` in flat segments on the arch
/// stack, TF/DF/NT/RF/AC/VM clear.
fn reflect_to_user_trap(regs: &mut Regs, entry: u64) {
    use arch_abi::landing::{self, GpRecord};
    let record = GpRecord {
        eip: regs.ip32(),
        cs: u32::from(regs.code_seg()),
        eflags: regs.flags32(),
        esp: regs.sp32(),
        ss: u32::from(regs.stack_seg()),
        ds: regs.ds as u32,
        es: regs.es as u32,
        fs: regs.fs as u32,
        gs: regs.gs as u32,
        eax: regs.rax as u32,
        ebx: regs.rbx as u32,
        ecx: regs.rcx as u32,
        edx: regs.rdx as u32,
        esi: regs.rsi as u32,
        edi: regs.rdi as u32,
        ebp: regs.rbp as u32,
        err: regs.err_code as u32,
        cr2: regs.cr2 as u32,
    };
    crate::fixed_pages::write_scratch_at(
        (landing::GP_RECORD_VA - landing::SCRATCH_VA) as usize,
        &record.to_bytes(),
    );
    const CLEAR: u64 = (eflags::TF_FLAG | eflags::DF_FLAG | eflags::NT_FLAG | eflags::RF_FLAG
        | eflags::AC_FLAG | eflags::VM_FLAG) as u64;
    let flat = u64::from(arch_abi::USER_DS);
    regs.frame.cs = u64::from(arch_abi::USER_CS);
    regs.frame.rip = entry;
    regs.frame.ss = flat;
    regs.frame.rsp = landing::ARCH_STACK_TOP;
    regs.ds = flat;
    regs.es = flat;
    regs.fs = flat;
    regs.gs = flat;
    regs.frame.rflags &= !CLEAR & 0xFFFF_FFFF;
}

/// The personality's resume gate: enter the target in its resume record.
/// `INT v` through its ring-3 trap gate, as the metal IDT delivers it: push a
/// 32-bit `EIP, CS, EFLAGS` frame (the flags the CPU ran with) on `SS:ESP`,
/// clear TF/NT/RF, and continue at the landing slot `USER_CS:slot32_va(v)`.
/// `false` when the push faults; nothing has changed then.
fn deliver_user_gate(r: &mut Regs, v: u8) -> bool {
    let ss = r.stack_seg();
    let base = crate::desc::seg_base(ss);
    let stack_32 = crate::desc::seg_is_32(ss);
    let sp_in = r.sp32();
    let sp = if stack_32 { sp_in.wrapping_sub(12) } else { (sp_in & !0xFFFF) | (sp_in as u16).wrapping_sub(12) as u32 };
    let offset = if stack_32 { sp } else { sp & 0xFFFF };
    let mut frame = [0u8; 12];
    frame[0..4].copy_from_slice(&r.ip32().to_le_bytes());
    frame[4..8].copy_from_slice(&u32::from(r.code_seg()).to_le_bytes());
    frame[8..12].copy_from_slice(&pm_hardware_flags(r).to_le_bytes());
    let mut dst = [core::ptr::null_mut::<u8>(); 12];
    for (i, slot) in dst.iter_mut().enumerate() {
        // A 16-bit stack wraps within its segment, exactly like the CPU's push.
        let off = if stack_32 { offset.wrapping_add(i as u32) } else { (offset as u16).wrapping_add(i as u16) as u32 };
        match crate::paging::cpu_write_resolve(base.wrapping_add(off)) {
            Some(p) => *slot = p,
            None => return false,
        }
    }
    for (p, b) in dst.iter().zip(frame) { unsafe { p.write_volatile(b); } }
    crate::engine::invalidate_code_range(base.wrapping_add(offset), 12);
    r.set_sp32(sp);
    if USER_TRAP_CONFIG.with(|c| c.get().softint_base.is_some()) {
        r.set_cs32(u32::from(arch_abi::LANDING_CS));
        r.set_ip32(u32::from(v) * arch_abi::trap_config::SOFTINT_SLOT_STRIDE);
    } else {
        r.set_cs32(u32::from(arch_abi::USER_CS));
        r.set_ip32(arch_abi::landing::slot_va(v) as u32);
    }
    r.frame.rflags &= !u64::from(eflags::TF_FLAG | eflags::NT_FLAG | eflags::RF_FLAG);
    true
}

fn configure(uc: &mut Unicorn<'static, Ctx>, r: &Regs, mode: UserMode) -> u64 {
    // DIAGNOSTIC "no-translation-cache" mode (RETRO_FLUSH_TB=1): flush ALL
    // translation blocks at every slice entry, forcing Unicorn to re-decode every
    // instruction from current guest memory. With caching disabled this way, no
    // stale TB can survive a host-side code overwrite — so if a bug REPRODUCES
    // with caching but VANISHES here, it is a missing TB-invalidation (see
    // `invalidate_code_range`). Too slow for normal use; a CI run with this on is
    // the regression net for the stale-TB class (see TODO.md §9).
    if std::env::var_os("RETRO_FLUSH_TB").is_some() {
        let _ = uc.ctl_flush_tb();
    }
    let w = |uc: &mut Unicorn<'static, Ctx>, reg, v: u64| { let _ = uc.reg_write(reg, v); };

    write_registers(uc, [R::EAX, R::EBX, R::ECX, R::EDX, R::ESI, R::EDI, R::EBP], [
        r.rax as u32, r.rbx as u32, r.rcx as u32, r.rdx as u32, r.rsi as u32,
        r.rdi as u32, r.rbp as u32,
    ]);

    // Most device exits change only general registers and IP. Keep the loaded
    // segment caches and paging context when they still describe this frame;
    // rebuilding them through real mode + IRET flushes the TLB on every VGA
    // store. Descriptor edits and address-space changes require a full entry.
    if mode == UserMode::Mode32 && !crate::desc::tables_dirty() && {
        let [cr0, flags, cr3, cs, ss, ds, es, fs, gs] =
            read_registers(uc, [R::CR0, R::EFLAGS, R::CR3, R::CS, R::SS, R::DS, R::ES, R::FS, R::GS]);
        cr0 & 0x8000_0001 == 0x8000_0001
            && flags & eflags::VM_FLAG == 0
            && cr3 == crate::paging::frame_phys(crate::paging::active_pd())
            && [cs, ss, ds, es, fs, gs].map(|seg| seg as u16)
                == [r.code_seg(), r.stack_seg(), r.ds as u16, r.es as u16, r.fs as u16, r.gs as u16]
    } {
        let flags = pm_hardware_flags(r);
        w(uc, RegisterX86::EFLAGS, flags as u64);
        w(uc, RegisterX86::ESP, r.sp32() as u64);
        return r.ip32() as u64;
    }

    match mode {
        UserMode::VM86 => {
            // VM86 runs PAGED now (PE=1, VM=1, PG=1) — its real-mode seg<<4 linear
            // addresses translate through the per-thread page tables, giving DOS
            // isolation under the single shared physical region. Entry is by IRET
            // into a frame whose EFLAGS image has VM=1 (the only valid v86 entry),
            // pinned at IOPL=1 exactly like arch-metal's ring-3 guests. At IOPL<3
            // every VM86 IOPL-sensitive op — CLI/STI/PUSHF/POPF/IRET *and* `INT n`
            // — #GPs into the shared monitor, which tracks the virtual IF and
            // IVT-reflects the INTs; the host, not unicorn's native IF, owns
            // interrupt state. NEVER IOPL=3: that lets the guest toggle the real
            // IF behind the kernel's back and bypasses the per-swap-in IO bitmap.
            // Project VIF (bit 19) into the bit-9 IF slot the guest runs with.
            let flags = vif_to_if((r.flags32() & !eflags::IOPL_MASK) | eflags::VM_FLAG | (1 << eflags::IOPL_SHIFT) | eflags::FIXED_ONE);
            let frame = [
                r.ip32() & 0xFFFF,
                r.code_seg() as u32,
                flags,
                r.sp32() & 0xFFFF,
                r.stack_seg() as u32,
                (r.es & 0xFFFF) as u32,
                (r.ds & 0xFFFF) as u32,
                (r.fs & 0xFFFF) as u32,
                (r.gs & 0xFFFF) as u32,
            ];
            run_trampoline(uc, &frame, None)
        }
        UserMode::Mode32 => {
            // The client runs CPL=3, IOPL=1 — exactly like the real processor on
            // metal. CLI/STI #GP and toggle the virtual IF (the guest observes it
            // in the bit-9 IF slot); POPF/IRET silently drop IF at CPL>IOPL and
            // are caught by `dpmi::vif`'s tag-TF technique. TF rides in the
            // client's own flags — set by `dpmi::vif` when it wants to learn a
            // window's exit — so the run single-steps exactly when dos asked. The
            // *virtual* IOPL rides in the saved flags too and must not reach the
            // CPU: the real IOPL is pinned to 1 (never 3 — that would let the
            // client toggle the host's interrupt flag and bypass the I/O bitmap).
            let flags = pm_hardware_flags(r);
            let frame = [r.ip32(), r.code_seg() as u32, flags, r.sp32(), r.frame.ss as u32];
            let segs = [r.ds as u16, r.es as u16, r.fs as u16, r.gs as u16];
            run_trampoline(uc, &frame, Some(segs))
        }
        UserMode::Mode64 => {
            // 64-bit guests aren't interpreted yet (the core runs in 32-bit mode);
            // run flat-32 at CPL3 via the same trampoline so memory still goes
            // through the page tables. (Smoke paths only.) IOPL=1 like every
            // other ring-3 guest — never IOPL=3.
            let flags = (r.frame.rflags as u32 & !eflags::IOPL_MASK) | (1 << eflags::IOPL_SHIFT) | eflags::FIXED_ONE;
            use arch_abi::{USER_CS, USER_DS};
            let frame = [r.frame.rip as u32, USER_CS as u32, flags, r.frame.rsp as u32, USER_DS as u32];
            run_trampoline(uc, &frame, Some([USER_DS, USER_DS, USER_DS, USER_DS]))
        }
    }
}

fn store_regs(uc: &mut Unicorn<'static, Ctx>, r: &mut Regs, mode: UserMode) {
    let [ax, cx, dx, bx, sp, bp, si, di, ip, flags, es, cs, ss, ds, fs, gs] =
        read_registers(uc, LIVE_REGS);
    r.rax = u64::from(ax);
    r.rbx = u64::from(bx);
    r.rcx = u64::from(cx);
    r.rdx = u64::from(dx);
    r.rsi = u64::from(si);
    r.rdi = u64::from(di);
    r.rbp = u64::from(bp);
    r.frame.rsp = u64::from(sp);
    r.frame.rip = u64::from(ip);
    if mode != UserMode::Mode64 {
        // Far jumps and segment loads may have changed the live selectors.
        r.set_cs32(cs);
        r.set_ss32(ss);
        r.ds = u64::from(ds);
        r.es = u64::from(es);
        r.fs = u64::from(fs);
        r.gs = u64::from(gs);
    }

    match mode {
        UserMode::VM86 => {
            // Re-assert VM86 so `regs.mode()` stays VM86 for the kernel. Mirror
            // the emulated IF (bit 9) into the canonical VIF (bit 19) and set the
            // real IF = 1. The guest ran at real IOPL=1; its *virtual* IOPL — the
            // per-thread `IfMode` — rides in the saved flags and is preserved
            // across the run, exactly as metal stashes it (see `store_regs` for
            // Mode32: forcing it to 1 here would erase the thread's IF policy on
            // its first exit).
            r.frame.rflags = u64::from(if_to_vif(flags)) | u64::from(eflags::VM_FLAG);
        }
        UserMode::Mode32 => {
            // The guest ran at CPL=3/IOPL=1, so CLI/STI #GP'd into the monitor;
            // mirror the emulated IF (bit 9) into the canonical VIF (bit 19) and
            // set the real IF = 1.
            //
            // Preserve the guest's *virtual* IOPL (bits 12-13): that is where the
            // thread's `IfMode` lives (Repair / Iopl3 / Iopl1), carried across the
            // run like VIF/VIP — exactly as metal stashes it around the iret.
            // Forcing it to 1 here erased the policy on the client's first exit,
            // which made every hosted DPMI client an `Iopl1` one.
            //
            // TF is kept, not stripped: it is the monitor's request for one more
            // hardware step, and it is the monitor that clears it when the window
            // closes. (Nothing else can set it: the client's own PUSHF/POPF go
            // through the monitor while a window is open.)
            r.frame.rflags = u64::from(if_to_vif(flags));
            // On a 16-bit stack/code segment only SP / IP are meaningful. The
            // ring-0 → ring-3 `iretd` trampoline leaves the high half of ESP
            // (and possibly EIP) holding stale bits from the trampoline's own
            // 32-bit stack, since x86 keeps the upper bits when SS/CS are 16-bit.
            // The kernel treats these as flat offsets, so normalize them here.
            if !crate::desc::seg_is_32(ss as u16) {
                r.frame.rsp &= 0xFFFF;
            }
            if !crate::desc::seg_is_32(cs as u16) {
                r.frame.rip &= 0xFFFF;
            }
        }
        UserMode::Mode64 => {
            r.frame.rflags = u64::from(flags);
        }
    }
}

#[cfg(test)]
mod execution_tests {
    use arch_abi::eflags;
    use arch_abi::{Core as _, KernelEvent, Regs};
    use lib::Irq;

    #[test]
    fn port_io_stops_before_the_next_instruction() {
        use super::{Arch, Mode, Prot, RegisterX86, Unicorn};
        // Immediate and DX-addressed IN/OUT must retire exactly once, without
        // running the following instruction with stale input/output registers.
        for instruction in [&[0xe6, 0x20][..], &[0xee], &[0xe4, 0x21], &[0xec]] {
            let mut uc = Unicorn::new(Arch::X86, Mode::MODE_32).unwrap();
            uc.mem_map(0x1000, 4096, Prot::ALL).unwrap();
            let mut code = instruction.to_vec();
            code.extend_from_slice(&[0x40, 0xcd, 0x31]); // inc eax; int 31h
            uc.mem_write(0x1000, &code).unwrap();
            uc.reg_write(RegisterX86::EAX, 0x20).unwrap();
            uc.reg_write(RegisterX86::EDX, 0x20).unwrap();
            uc.add_insn_out_hook(|uc, _, _, value| {
                assert_eq!(value, 0x20);
                uc.emu_stop().unwrap();
            }).unwrap();
            uc.add_insn_in_hook(|uc, _, _| {
                uc.emu_stop().unwrap();
                0x42
            }).unwrap();
            uc.add_intr_hook(|_, _| panic!("executed beyond port I/O")).unwrap();
            uc.emu_start(0x1000, 0x2000, 0, 0).unwrap();
            assert_eq!(uc.reg_read(RegisterX86::EIP).unwrap(), 0x1000 + instruction.len() as u64);
            let expected = if instruction[0] == 0xe4 || instruction[0] == 0xec { 0x42 } else { 0x20 };
            assert_eq!(uc.reg_read(RegisterX86::EAX).unwrap(), expected);
        }
    }

    #[test]
    fn protected_reentry_observes_flags_and_descriptor_changes() {
        crate::phys::init_test_ram();
        let mut machine = crate::backend::Interp::local();
        let mut ldt = [0,
            crate::sysdesc::gdt_desc(0, 0xfffff, 0xfa, 0xc),
            crate::sysdesc::gdt_desc(0, 0xfffff, 0xf2, 0xc)];
        crate::desc::load_ldt(&ldt);
        // mov al,[9000h]; adc al,0; int 31h
        machine.copy_to(0x8000, &[0xa0, 0x00, 0x90, 0, 0, 0x14, 0, 0xcc], crate::test_memory::input(5));
        machine.copy_to(0x9000, &[0x10], crate::test_memory::input(5));
        machine.copy_to(0xa000, &[0x30], crate::test_memory::input(5));
        let mut regs = Regs::empty();
        regs.set_cs32(0x0f);
        regs.set_ss32(0x17);
        regs.ds = 0x17; regs.es = 0x17; regs.fs = 0x17; regs.gs = 0x17;
        // The stack sits below the null guard, so the ring-3 gate push faults
        // and `INT 31h` takes the kernel `SoftInt` path this test observes.
        regs.set_sp32(0x7000);
        let io = arch_abi::IoPolicy::deny_all();
        for (carry, expected) in [(1, 0x11), (0, 0x10), (0, 0x30)] {
            if expected == 0x30 {
                // Same selector, different hidden segment base: must reload.
                ldt[2] = crate::sysdesc::gdt_desc(0x1000, 0xfffff, 0xf2, 0xc);
                crate::desc::mark_ldt_dirty();
            }
            regs.set_ip32(0x8000);
            regs.set_flags32(eflags::VIF_FLAG | 2 | carry);
            assert!(matches!(machine.execute(&mut regs, &io, core::time::Duration::from_millis(100)).0, KernelEvent::Syscall));
            assert_eq!(regs.rax as u8, expected);
        }
    }

    #[test]
    fn ring3_gate_delivers_through_landing_slot_and_table() {
        use arch_abi::landing;
        crate::phys::init_test_ram();
        let mut machine = crate::backend::Interp::local();
        let ldt = [0,
            crate::sysdesc::gdt_desc(0, 0xfffff, 0xfa, 0xc),
            crate::sysdesc::gdt_desc(0, 0xfffff, 0xf2, 0xc)];
        crate::desc::load_ldt(&ldt);
        crate::phys::refill_test_reserve();
        assert!(crate::fixed_pages::ensure());
        // INT 31h, then a handler (ud2) installed in this space's table.
        machine.copy_to(0x8000, &[0xcd, 0x31], crate::test_memory::input(5));
        machine.copy_to(0x8100, &[0x0f, 0x0b], crate::test_memory::input(5));
        machine.copy_to(landing::entry_va(landing::int_entry(0x31)), &0x8100u32.to_le_bytes(), crate::test_memory::input(5));
        crate::phys::refill_test_reserve();
        let mut regs = Regs::empty();
        regs.set_cs32(0x0f);
        regs.set_ss32(0x17);
        regs.ds = 0x17; regs.es = 0x17; regs.fs = 0x17; regs.gs = 0x17;
        regs.set_sp32(0x2_0000); // demand-zero: the push commits it
        regs.set_ip32(0x8000);
        regs.set_flags32(eflags::VIF_FLAG | 2);
        let io = arch_abi::IoPolicy::deny_all();
        let event = machine.execute(&mut regs, &io, core::time::Duration::from_millis(100)).0;
        assert!(matches!(event, KernelEvent::Syscall), "{event:?}");
        assert_eq!(regs.rax, 6);
        let mut raw = [0u8; landing::GP_RECORD_BYTES];
        assert!(machine.copy_from(landing::GP_RECORD_VA, &mut raw, arch_abi::page_supply::PageInput::new()).0.is_some());
        let g = landing::GpRecord::from_bytes(&raw);
        assert_eq!((g.cs as u16, g.eip), (arch_abi::USER_CS, 0x8100));
        assert_eq!(g.esp, 0x2_0000 - 12);
        let mut frame = [0u8; 12];
        let _ = machine.copy_from(0x2_0000 - 12, &mut frame, crate::test_memory::input(5));
        let word = |i: usize| u32::from_le_bytes([frame[i], frame[i + 1], frame[i + 2], frame[i + 3]]);
        assert_eq!((word(0), word(4)), (0x8002, 0x0f));
        // The flags the CPU ran with: virtual IF in the IF slot, IOPL pinned to 1.
        assert_eq!(word(8) & (eflags::IF_FLAG | eflags::IOPL_MASK), eflags::IF_FLAG | (1 << eflags::IOPL_SHIFT));
    }

    static INPUT: std::sync::Mutex<std::vec::Vec<(lib::Irq, u64)>> = std::sync::Mutex::new(std::vec::Vec::new());
    fn receive_input(event: lib::Irq, timestamp: u64) { INPUT.lock().unwrap().push((event, timestamp)); }
    fn drain_input(f: &mut dyn FnMut(lib::Irq, u64)) {
        let events = core::mem::take(&mut *INPUT.lock().unwrap());
        for (event, timestamp) in events { f(event, timestamp); }
    }

    #[test]
    fn execution_returns_interruptions_not_queue_contents() {
        crate::phys::init_test_ram();
        crate::machine::install_input_sink(receive_input);
        crate::phys::init_test_ram();
        let mut machine = crate::backend::Interp::local();
        crate::backend::check_virtual_irq_frame(&mut machine);
        machine.copy_to(0x7c00, &[0xcd, 0x31], crate::test_memory::input(5));
        machine.copy_to(0x7e00, &[0xeb, 0xfe], crate::test_memory::input(5));
        let vm86_at = |ip: u32| {
            let mut r = Regs::empty();
            r.set_cs32(0);
            r.set_ss32(0);
            r.set_sp32(0x7000);
            r.set_flags32(eflags::VM_FLAG | eflags::VIF_FLAG | 2);
            r.set_ip32(ip);
            r
        };
        let io = arch_abi::IoPolicy::deny_all();

        let mut regs = vm86_at(0x7c00);
        assert!(matches!(machine.execute(&mut regs, &io, core::time::Duration::ZERO).0, KernelEvent::Irq));
        assert_eq!(regs.ip32(), 0x7c00, "zero budget must not retire instructions");
        crate::machine::post_irq(Irq::Key(lib::KeyEvent::press(0x2e)));
        let mut regs = vm86_at(0x7c00);
        assert!(matches!(machine.execute(&mut regs, &io, core::time::Duration::from_millis(100)).0, KernelEvent::Syscall));
        let mut queued = 0;
        drain_input(&mut |event, _| {
            assert!(matches!(event, Irq::Key(k) if k == lib::KeyEvent::press(0x2e)));
            queued += 1;
        });
        assert_eq!(queued, 1);

        let mut regs = vm86_at(0x7e00);
        assert!(matches!(machine.execute(&mut regs, &io, core::time::Duration::from_millis(1)).0, KernelEvent::Irq));
        let mut regs = vm86_at(0x7c00);
        assert!(matches!(machine.execute(&mut regs, &io, core::time::Duration::from_millis(100)).0, KernelEvent::Syscall));


        let poster = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            crate::machine::post_irq(Irq::Key(lib::KeyEvent::release(0x2e)));
        });
        let mut regs = vm86_at(0x7e00);
        assert!(matches!(machine.execute(&mut regs, &io, core::time::Duration::from_millis(100)).0, KernelEvent::Irq));
        poster.join().unwrap();
        let mut regs = vm86_at(0x7c00);
        assert!(matches!(machine.execute(&mut regs, &io, core::time::Duration::from_millis(100)).0, KernelEvent::Syscall));
        drain_input(&mut |event, _| assert!(matches!(event, Irq::Key(k) if k == lib::KeyEvent::release(0x2e))));
    }

}
