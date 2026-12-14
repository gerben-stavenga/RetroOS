//! Descriptor construction, installation order and mode transitions.
#![forbid(unsafe_code)]

use crate::descriptors::*;
use crate::glue::descriptors as hw;
use crate::x86;
use arch_abi::USER_CS;

/// Boot assembly patches the TLS base before enabling paging.
pub const fn boot_gdt(kernel_phys: usize) -> [hw::GdtEntry; GDT_ENTRIES] {
    let base = (kernel_phys as u32).wrapping_sub(crate::glue::paging::KERNEL_BASE as u32);
    let mut gdt = [hw::GdtEntry(0); GDT_ENTRIES];
    gdt[1] = hw::GdtEntry(gdt_segment32(true, 0, base));
    gdt[2] = hw::GdtEntry(gdt_segment32(false, 0, base));
    gdt[GDT_KERNEL_TLS] = hw::GdtEntry(gdt_segment32(false, 1, 0));
    gdt
}

pub fn install_io_policy(policy: &arch_abi::IoPolicy) {
    hw::set_io_bitmap(install_io_policy_core(policy.denied_bytes()));
}

pub fn setup_descriptor_tables(stack: u32) {
    // Deny ports by default. Reflect VM86 interrupts through the IVT except
    // for INT 31h and the protected-mode transition gate.
    let mut redirect = [0u8; 32];
    for vector in [0x31, arch_abi::TOGGLE_VM86_VECTOR as usize] {
        redirect[vector / 8] |= 1 << (vector % 8);
    }
    hw::init_tss((u64::from(KERNEL_DS) << 32) | u64::from(stack), u64::from(stack), redirect);
    let gdt = build_runtime_gdt_core(
        hw::TSS32.get() as u64,
        hw::TSS_LIMIT,
        crate::entry::ESPFIX.get() as u32,
        (crate::entry::ESPFIX_BYTES - 1) as u16,
        hw::TSS64.get() as u64,
        hw::TSS_LIMIT,
        x86::thread_pointer(),
    );
    hw::install_gdt(gdt);
    if crate::current_core_id() == 0 {
        let base = hw::vector_base();
        for i in 0..256 {
            hw::write_gate(i, build_idt32_entry_core(i, base), build_idt64_entry_lo_core(i, base));
        }
    }
    hw::load_gdt();
    let caps = x86::cpu_capabilities();
    let mut flags = 0;
    if caps.vme() {
        flags |= x86::cr4::VME;
    }
    if caps.sse() {
        flags |= x86::cr4::OSFXSR | x86::cr4::OSXMMEXCPT;
    }
    if flags != 0 {
        hw::set_cr4(x86::read_cr4() | flags);
    }
    // Report x87 faults through #MF and start new threads with clean FPU state.
    hw::set_cr0((x86::read_cr0() & !x86::cr0::EM) | x86::cr0::MP | x86::cr0::NE);
    hw::init_fpu();
    x86::capture_clean_fx_template();
    load_prot_mode_descriptors();
}

pub(crate) fn load_prot_mode_descriptors() {
    hw::load_idt32();
    hw::load_task(GDT_TSS32, TSS32_SEL);
}

pub(crate) fn load_long_mode_descriptors() {
    hw::load_idt64();
    hw::load_task(GDT_TSS64_LO, TSS64_SEL);
}

pub fn set_tls_entry(index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
    let mut raw = [0; GDT_ENTRIES];
    let slot = set_tls_entry_core(&mut raw, index, base, limit, limit_in_pages);
    if slot >= 0 {
        hw::write_gdt(slot as usize, raw[slot as usize]);
    }
    slot
}

pub fn load_ldt(base: u32, limit: u32) {
    let mut raw = [0; GDT_ENTRIES];
    load_ldt_core(&mut raw, base, limit);
    hw::write_gdt(GDT_LDT, raw[GDT_LDT]);
    hw::load_ldtr();
}

pub fn set_landing_cs(base: Option<u32>) {
    hw::write_gdt(GDT_LANDING_CS, gdt_landing_cs(base));
}

fn descriptor_base(desc: u64) -> u32 {
    ((desc >> 16) as u32 & 0x00ff_ffff) | ((desc >> 32) as u32 & 0xff00_0000)
}

/// Null selectors and entries outside the active table return zero.
pub(crate) fn read_descriptor(sel: u16) -> u64 {
    let offset = u32::from(sel & !7);
    if sel & 4 == 0 {
        let slot = offset as usize / 8;
        return if slot == 0 || slot >= GDT_ENTRIES { 0 } else { hw::read_gdt(slot) };
    }
    let ldt = hw::read_gdt(GDT_LDT);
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
    hw::read_ldt(descriptor_base(ldt).wrapping_add(offset))
}

pub fn seg_base(sel: u16) -> u32 {
    descriptor_base(read_descriptor(sel))
}
pub fn seg_is_32(sel: u16) -> bool {
    sel == 0 || read_descriptor(sel) & (1 << 54) != 0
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
pub(crate) fn toggle_mode(cpu: &mut crate::glue::paging::CpuPaging, new_cr3: u32) {
    let restore_if = x86::interrupts_enabled();
    x86::cli();
    hw::switch_mode(new_cr3);
    // Reload IDT/TSS for the new mode. The long-mode reload runs HERE, in compat
    // mode (LMA=1), so a 32-bit lidt zero-extends the base into the now-64-bit
    // IDTR.
    let efer = x86::rdmsr(x86::EFER_MSR);
    debug_assert!(cpu.is_pae());
    cpu.set_long_mode_active(efer & x86::efer::LMA != 0);
    if efer & x86::efer::LMA != 0 {
        load_long_mode_descriptors();
        // Clear RSP[63:32] before enabling interrupts. UEFI/OVMF runs in 64-bit
        // mode before GRUB drops to 32-bit, leaving garbage in the high half of
        // RSP that 32-bit/compat code never clears. The kernel runs on ESP in
        // compat mode, but a long-mode interrupt pushes its frame on the FULL
        // 64-bit RSP — garbage high bits make that push non-canonical and the
        // CPU triple-faults on the first IRQ. A brief 64-bit `mov esp, esp`
        // zero-extends it; compat stack ops then preserve the zero high half.
        hw::clear_rsp_high();
    } else {
        load_prot_mode_descriptors();
    }
    // A trap-handler caller entered with IF clear; only its final IRET may
    // re-enable interrupts. Other callers recover their original IF state.
    if restore_if {
        x86::sti();
    }
}

/// SYSCALL/SYSRET MSR addresses
const STAR_MSR: u32 = 0xC0000081;
const LSTAR_MSR: u32 = 0xC0000082;
const FMASK_MSR: u32 = 0xC0000084;

/// Set up SYSCALL MSRs for 64-bit user processes.
/// Call once during init, after GDT/TSS are configured.
pub fn setup_syscall() {
    if !x86::cpu_capabilities().long_mode() {
        return;
    }
    hw::write_msr(STAR_MSR, build_syscall_star_core(USER_CS));
    hw::write_msr(LSTAR_MSR, hw::syscall_entry());
    hw::write_msr(FMASK_MSR, SYSCALL_FMASK);
    hw::write_msr(x86::EFER_MSR, x86::rdmsr(x86::EFER_MSR) | x86::efer::SCE);
    hw::write_msr(0xC0000102, hw::syscall_stack());

    if crate::current_core_id() == 0 {
        lib::compact_println!("SYSCALL enabled");
    }
}

/// IRET to a 16-bit stack restores only SP. Use a per-CPU POP ESP slot
/// to restore the high half as well. Both native frame layouts arrive here
/// as Frame64 before the assembly boundary packs the final IRET tail.
pub(crate) fn prepare_return(frame: &mut arch_abi::Frame64, wide: bool) {
    use arch_abi::eflags::{IF_FLAG, NT_FLAG, TF_FLAG, VM_FLAG};
    if frame.cs & 3 == 0
        || (wide && frame.cs as u16 == arch_abi::USER_CS64)
        || (!wide && frame.rflags & u64::from(VM_FLAG) != 0)
    {
        return;
    }
    let id = crate::current_core_id() as usize;
    let offset = (id * core::mem::size_of::<[u32; 6]>()) as u32;
    if frame.ss as u16 != hw::ESPFIX_SS {
        if frame.cs & 3 != 3 || frame.ss as u16 == arch_abi::USER_DS {
            return;
        }
        let descriptor = read_descriptor(frame.ss as u16);
        if descriptor == 0 || descriptor & (1 << 54) != 0 {
            return;
        }
        if wide && read_descriptor(frame.cs as u16) & (1 << 53) != 0 {
            return;
        }
        crate::entry::write_espfix(
            id,
            [
                (frame.rsp as u32 & 0xffff0000) | (offset + 4),
                frame.rip as u32,
                frame.cs as u32,
                frame.rflags as u32,
                frame.rsp as u32,
                frame.ss as u32,
            ],
        );
        frame.cs = u64::from(RING1_CS);
        frame.rflags &= !u64::from(VM_FLAG | NT_FLAG | IF_FLAG | TF_FLAG);
        frame.ss = u64::from(hw::ESPFIX_SS);
    }
    // An interrupt inside ESPFIX resumes the existing slot at POP ESP.
    frame.rip = crate::entry::espfix_return as *const () as u64;
    frame.rsp = u64::from(offset);
}
