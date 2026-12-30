//! Descriptor construction, installation order and mode transitions.
#![forbid(unsafe_code)]

use crate::descriptors::*;
use crate::x86_defs as x86;
use arch_abi::USER_CS;

use crate::core_state::{Core, Machine};
use crate::hardware::{Hardware, address_of};

/// Boot assembly patches the TLS base before enabling paging.
pub const fn boot_gdt() -> [x86::GdtEntry; GDT_ENTRIES] {
    let base = (crate::x86_defs::KERNEL_PHYS as u32).wrapping_sub(crate::x86_defs::KERNEL_BASE as u32);
    let mut gdt = [x86::GdtEntry(0); GDT_ENTRIES];
    gdt[1] = x86::GdtEntry(gdt_segment32(true, 0, base));
    gdt[2] = x86::GdtEntry(gdt_segment32(false, 0, base));
    gdt[GDT_KERNEL_TLS] = x86::GdtEntry(gdt_segment32(false, 1, 0));
    gdt
}

/// The BSP's boot-time facts: capabilities and both IDTs over the entry.asm
/// vector table at `vector_base`. Built once, before any AP starts.
pub fn build_machine(machine: &mut Machine, caps: crate::cpu::CpuCapabilities, vector_base: u32) {
    machine.caps = caps;
    for i in 0..crate::trap::IDT_ENTRIES {
        machine.idt32[i] = build_idt32_entry_core(i, vector_base);
        machine.idt64[i] = [build_idt64_entry_lo_core(i, vector_base), 0];
    }
}

pub fn install_io_policy<H: Hardware>(ctx: &mut Core<H>, policy: &arch_abi::IoPolicy) {
    let bitmap = install_io_policy_core(arch_ring0::io_policy_bitmap(policy));
    ctx.state.tss32.iopb = bitmap;
    ctx.state.tss64.iopb = bitmap;
}

pub fn setup_descriptor_tables<H: Hardware>(ctx: &mut Core<H>, stack: u32) {
    // Deny ports by default. Every VM86 `INT n` goes through the IVT.
    let redirect = [0u8; 32];
    ctx.state.tss32.sp0 = (u64::from(KERNEL_DS) << 32) | u64::from(stack);
    ctx.state.tss32.int_redir = redirect;
    ctx.state.tss64.sp0 = u64::from(stack);
    let tss_limit = core::mem::size_of::<x86::Tss>() as u32 - 1;
    let tss32 = address_of(&ctx.state.tss32);
    let tss64 = address_of(&ctx.state.tss64);
    let tls = ctx.hw.thread_pointer();
    let espfix = address_of(&ctx.state.espfix);
    ctx.state.gdt = build_runtime_gdt_core(
        u64::from(tss32),
        tss_limit,
        espfix,
        (ESPFIX_SLOT_BYTES - 1) as u16,
        u64::from(tss64),
        tss_limit,
        tls,
    );
    load_gdt(ctx);
    let caps = ctx.hw.machine().caps;
    let mut flags = 0;
    if caps.vme() {
        flags |= x86::cr4::VME;
    }
    if caps.sse() {
        flags |= x86::cr4::OSFXSR | x86::cr4::OSXMMEXCPT;
    }
    if flags != 0 {
        let cr4 = ctx.hw.read_cr4();
        ctx.hw.write_cr4(cr4 | flags);
    }
    // Report x87 faults through #MF and start new threads with clean FPU state.
    let cr0 = ctx.hw.read_cr0();
    ctx.hw.write_cr0((cr0 & !x86::cr0::EM) | x86::cr0::MP | x86::cr0::NE);
    ctx.hw.fninit();
    crate::cpu::capture_clean_fx(ctx);
    load_prot_mode_descriptors(ctx);
}

/// Load this CPU's GDT and reload every segment register from it.
fn load_gdt<H: Hardware>(ctx: &mut Core<H>) {
    let base = address_of(&ctx.state.gdt);
    ctx.hw.lgdt(base, (GDT_ENTRIES * 8 - 1) as u16);
    ctx.hw.reload_segments(KERNEL_DS, KERNEL_CS, x86::KERNEL_TLS_SEL);
}

/// LTR requires an available TSS descriptor: clear the busy bit first.
fn load_task<H: Hardware>(ctx: &mut Core<H>, slot: usize, selector: u16) {
    ctx.state.gdt[slot] &= !(1 << 41);
    ctx.hw.ltr(selector);
}

fn load_prot_mode_descriptors<H: Hardware>(ctx: &mut Core<H>) {
    ctx.state.gdt[GDT_USER_CS64] &= !(1 << 47);
    let base = address_of(&ctx.hw.machine().idt32);
    ctx.hw.lidt(base, (crate::trap::IDT_ENTRIES * 8 - 1) as u16);
    load_task(ctx, GDT_TSS32, TSS32_SEL);
}

fn load_long_mode_descriptors<H: Hardware>(ctx: &mut Core<H>) {
    ctx.state.gdt[GDT_USER_CS64] |= 1 << 47;
    let base = address_of(&ctx.hw.machine().idt64);
    ctx.hw.lidt(base, (crate::trap::IDT_ENTRIES * 16 - 1) as u16);
    load_task(ctx, GDT_TSS64_LO, TSS64_SEL);
}

pub fn set_tls_entry<H: Hardware>(ctx: &mut Core<H>, index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
    set_tls_entry_core(&mut ctx.state.gdt, index, base, limit, limit_in_pages)
}

pub fn load_ldt<H: Hardware>(ctx: &mut Core<H>, base: u32, limit: u32) {
    load_ldt_core(&mut ctx.state.gdt, base, limit);
    ctx.hw.lldt(x86::LDT_SEL);
}

fn descriptor_base(desc: u64) -> u32 {
    ((desc >> 16) as u32 & 0x00ff_ffff) | ((desc >> 32) as u32 & 0xff00_0000)
}

/// Null selectors and entries outside the active table return zero.
fn read_descriptor<H: Hardware>(ctx: &mut Core<H>, sel: u16) -> u64 {
    let offset = u32::from(sel & !7);
    if sel & 4 == 0 {
        let slot = offset as usize / 8;
        return if slot == 0 || slot >= GDT_ENTRIES { 0 } else { ctx.state.gdt[slot] };
    }
    let ldt = ctx.state.gdt[GDT_LDT];
    if ldt & (1 << 47) == 0 {
        return 0;
    }
    let mut limit = (ldt as u32 & 0xffff) | ((ldt >> 32) as u32 & 0xf0000);
    if ldt & (1 << 55) != 0 {
        limit = (limit << 12) | 4095;
    }
    if offset + 7 > limit {
        return 0;
    }
    ctx.hw.load::<u64>(descriptor_base(ldt).wrapping_add(offset) as usize)
}

fn descriptor_limit(desc: u64) -> u32 {
    let mut limit = (desc as u32 & 0xffff) | ((desc >> 32) as u32 & 0xf0000);
    if desc & (1 << 55) != 0 {
        limit = (limit << 12) | 4095;
    }
    limit
}

fn valid_guest_code<H: Hardware>(ctx: &mut Core<H>, sel: u16, expect_64: bool) -> Option<u64> {
    if sel & 3 != 3 {
        return None;
    }
    let mut desc = read_descriptor(ctx, sel);
    // In PAE mode, `GDT_USER_CS64` has P=0 until `toggle_mode_if_needed`
    // switches to Compat mode right after validation.
    if expect_64 && sel == arch_abi::USER_CS64 && ctx.hw.machine().caps.long_mode() {
        desc |= 1 << 47;
    }
    let s = desc & (1 << 44) != 0;
    let p = desc & (1 << 47) != 0;
    let code = desc & (1 << 43) != 0;
    let conforming = desc & (1 << 42) != 0;
    let dpl = (desc >> 45) & 3;
    let l = desc & (1 << 53) != 0;
    let d = desc & (1 << 54) != 0;
    if !(s && p && code && (conforming || dpl == 3)) {
        return None;
    }
    // L=1 with D=1 is reserved (#GP), and 64-bit code segments are only valid
    // on a long-mode exit (`expect_64`).
    if l && d {
        return None;
    }
    if l != expect_64 {
        return None;
    }
    Some(desc)
}

fn valid_guest_stack<H: Hardware>(ctx: &mut Core<H>, sel: u16) -> bool {
    if sel & 3 != 3 {
        return false;
    }
    let desc = read_descriptor(ctx, sel);
    let s = desc & (1 << 44) != 0;
    let p = desc & (1 << 47) != 0;
    let code = desc & (1 << 43) != 0;
    let writable = desc & (1 << 41) != 0;
    let dpl = (desc >> 45) & 3;
    s && p && !code && writable && dpl == 3
}

fn valid_guest_data<H: Hardware>(ctx: &mut Core<H>, sel: u16) -> bool {
    if sel & !3 == 0 {
        return true;
    }
    let desc = read_descriptor(ctx, sel);
    let s = desc & (1 << 44) != 0;
    let p = desc & (1 << 47) != 0;
    let code = desc & (1 << 43) != 0;
    let conforming = desc & (1 << 42) != 0;
    let readable = desc & (1 << 41) != 0;
    let dpl = (desc >> 45) & 3;
    if !s || !p {
        return false;
    }
    if code && !readable {
        return false;
    }
    if (!code || !conforming) && dpl != 3 {
        return false;
    }
    true
}

fn is_canonical(addr: u64) -> bool {
    let top = addr >> 47;
    top == 0 || top == 0x1_ffff
}

/// Validate every Ring-0 → Ring-3 exit condition that could fault in
/// `exit_interrupt_32` (`mov gs/fs/es/ds` + `iret`) or `exit_interrupt_64`
/// (`iretq`):
/// - VM86: clears `ds/es/fs/gs` (overwritten by VM86 `iret` tail anyway) so
///   `mov seg` cannot fault, and checks `EIP <= 0xFFFF`.
/// - 64-bit: checks `CS` (`L=1, D=0, P=1, S=1, DPL=3`), canonical `RIP`,
///   `SS`, and `ds/es/fs/gs`.
/// - 16/32-bit protected/compat: checks `CS` (`L=0, P=1, S=1, DPL=3`),
///   `EIP <= CS.limit`, `SS`, and `ds/es/fs/gs`.
///
/// Returns `Err(error_code)` (`bad_sel & !3` or `0` for `RIP`/`EIP` violations)
/// so the caller escalates `#GP` to Ring 1 instead of faulting at CPL 0.
pub(crate) fn validate_guest_exit<H: Hardware>(
    ctx: &mut Core<H>,
    regs: &mut arch_abi::Regs,
) -> Result<(), u16> {
    if regs.is_vm86() {
        regs.ds = 0;
        regs.es = 0;
        regs.fs = 0;
        regs.gs = 0;
        if (regs.frame.rip as u32) > 0xffff {
            return Err(0);
        }
        return Ok(());
    }
    let expect_64 = regs.mode() == arch_abi::UserMode::Mode64;
    let cs = regs.frame.cs as u16;
    let Some(cs_desc) = valid_guest_code(ctx, cs, expect_64) else {
        return Err(cs & !3);
    };
    if expect_64 {
        if !is_canonical(regs.frame.rip) {
            return Err(0);
        }
    } else if (regs.frame.rip as u32) > descriptor_limit(cs_desc) {
        return Err(0);
    }
    let ss = regs.frame.ss as u16;
    if !valid_guest_stack(ctx, ss) {
        return Err(ss & !3);
    }
    for sel in [regs.ds as u16, regs.es as u16, regs.fs as u16, regs.gs as u16] {
        if !valid_guest_data(ctx, sel) {
            return Err(sel & !3);
        }
    }
    Ok(())
}

/// Toggle between protected mode and long mode (compatibility)
///
/// Switches to the other mode by toggling EFER.LME and loading new page tables.
/// - From protected mode: switches to long mode (compatibility)
/// - From long mode (compat): switches to protected mode
///
/// The appropriate IDT/TSS is loaded based on EFER.LMA after the switch.
/// Preserve the caller's interrupt state across the entire transition.
///
/// Safety: Requires trampoline copied to 0xF000 and identity-mapped.
pub fn toggle_mode<H: Hardware>(ctx: &mut Core<H>, new_cr3: u32) {
    let restore_if = ctx.hw.interrupts_enabled();
    ctx.hw.cli();
    ctx.hw.toggle_prot_compat(new_cr3);
    // Reload IDT/TSS for the new mode. The long-mode reload runs HERE, in compat
    // mode (LMA=1), so a 32-bit lidt zero-extends the base into the now-64-bit
    // IDTR.
    let efer = ctx.hw.rdmsr(x86::EFER_MSR);
    debug_assert!(ctx.state.paging.is_pae());
    ctx.state.paging.set_long_mode_active(efer & x86::efer::LMA != 0);
    if efer & x86::efer::LMA != 0 {
        load_long_mode_descriptors(ctx);
        // Clear RSP[63:32] before enabling interrupts. UEFI/OVMF runs in 64-bit
        // mode before GRUB drops to 32-bit, leaving garbage in the high half of
        // RSP that 32-bit/compat code never clears. The kernel runs on ESP in
        // compat mode, but a long-mode interrupt pushes its frame on the FULL
        // 64-bit RSP — garbage high bits make that push non-canonical and the
        // CPU triple-faults on the first IRQ. A brief 64-bit `mov esp, esp`
        // zero-extends it; compat stack ops then preserve the zero high half.
        ctx.hw.zero_rsp_high();
    } else {
        load_prot_mode_descriptors(ctx);
    }
    // A trap-handler caller entered with IF clear; only its final IRET may
    // re-enable interrupts. Other callers recover their original IF state.
    if restore_if {
        ctx.hw.sti();
    }
}

/// SYSCALL/SYSRET MSR addresses
const STAR_MSR: u32 = 0xC0000081;
const LSTAR_MSR: u32 = 0xC0000082;
const FMASK_MSR: u32 = 0xC0000084;

/// Set up SYSCALL MSRs for 64-bit user processes.
/// Call once during init, after GDT/TSS are configured.
pub fn setup_syscall<H: Hardware>(ctx: &mut Core<H>) {
    if !ctx.hw.machine().caps.long_mode() {
        return;
    }
    ctx.hw.wrmsr(STAR_MSR, build_syscall_star_core(USER_CS));
    ctx.hw.wrmsr(LSTAR_MSR, H::syscall_entry());
    ctx.hw.wrmsr(FMASK_MSR, SYSCALL_FMASK);
    let efer = ctx.hw.rdmsr(x86::EFER_MSR);
    ctx.hw.wrmsr(x86::EFER_MSR, efer | x86::efer::SCE);
    // IA32_KERNEL_GS_BASE: SWAPGS finds the kernel RSP at offset 0.
    let kernel_rsp = ctx.state.tss64.sp0;
    ctx.state.syscall_stack[0] = kernel_rsp;
    let stack = address_of(&ctx.state.syscall_stack);
    ctx.hw.wrmsr(0xC0000102, u64::from(stack));
}

/// Bytes in this CPU's ESPFIX slot (`[u32; 6]`), the whole `ESPFIX_SS` segment.
const ESPFIX_SLOT_BYTES: usize = 24;
const _: () = assert!(core::mem::size_of::<[u32; 6]>() == ESPFIX_SLOT_BYTES);

/// IRET to a 16-bit stack restores only SP. Use this CPU's POP ESP slot
/// (`ESPFIX_SS`, based at the slot, so SP starts at 0) to restore the high
/// half as well. Both native frame layouts arrive here
/// as Frame64 before the assembly boundary packs the final IRET tail.
pub fn prepare_return<H: Hardware>(ctx: &mut Core<H>, frame: &mut arch_abi::Frame64, wide: bool) {
    use arch_abi::eflags::{IF_FLAG, NT_FLAG, TF_FLAG, VM_FLAG};
    if frame.cs & 3 == 0
        || (wide && frame.cs as u16 == arch_abi::USER_CS64)
        || (!wide && frame.rflags & u64::from(VM_FLAG) != 0)
    {
        return;
    }
    if frame.ss as u16 != x86::ESPFIX_SS {
        if frame.cs & 3 != 3 || frame.ss as u16 == arch_abi::USER_DS {
            return;
        }
        let descriptor = read_descriptor(ctx, frame.ss as u16);
        if descriptor == 0 || descriptor & (1 << 54) != 0 {
            return;
        }
        if wide && read_descriptor(ctx, frame.cs as u16) & (1 << 53) != 0 {
            return;
        }
        ctx.state.espfix = [
            (frame.rsp as u32 & 0xffff0000) | 4,
            frame.rip as u32,
            frame.cs as u32,
            frame.rflags as u32,
            frame.rsp as u32,
            frame.ss as u32,
        ];
        frame.cs = u64::from(RING1_CS);
        frame.rflags &= !u64::from(VM_FLAG | NT_FLAG | IF_FLAG | TF_FLAG);
        frame.ss = u64::from(x86::ESPFIX_SS);
    }
    // An interrupt inside ESPFIX resumes the existing slot at POP ESP.
    frame.rip = H::espfix_return();
    frame.rsp = 0;
}
