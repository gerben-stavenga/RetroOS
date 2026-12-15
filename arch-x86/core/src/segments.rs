//! Descriptor construction, installation order and mode transitions.
#![forbid(unsafe_code)]

use crate::descriptors::*;
use crate::x86_defs as x86;
use arch_abi::USER_CS;

pub trait SegmentHardware {
    fn init_tss(&mut self, sp32: u64, sp64: u64, redirect: [u8; 32]);
    fn set_io_bitmap(&mut self, bitmap: [u8; IOPB_SIZE]);
    fn vector_base(&self) -> u32;
    fn write_gate(&mut self, index: usize, narrow: u64, wide: u64);
    fn install_gdt(&mut self, table: [u64; GDT_ENTRIES]);
    fn write_gdt(&mut self, index: usize, entry: u64);
    fn read_gdt(&self, index: usize) -> u64;
    fn read_ldt(&self, address: u32) -> u64;
    fn load_gdt(&mut self);
    fn load_idt32(&mut self);
    fn load_idt64(&mut self);
    fn load_task(&mut self, slot: usize, selector: u16);
    fn load_ldtr(&mut self);
    fn set_cr0(&mut self, value: u32);
    fn set_cr4(&mut self, value: u32);
    fn init_fpu(&mut self);
    fn switch_mode(&mut self, cr3: u32);
    fn clear_rsp_high(&mut self);
    fn set_msr(&mut self, msr: u32, value: u64);
    fn syscall_entry(&self) -> u64;
    fn syscall_stack(&self) -> u64;
    fn interrupts_enabled(&self) -> bool;
    fn cli(&mut self);
    fn sti(&mut self);
    fn rdmsr(&self, msr: u32) -> u64;
    fn read_cr4(&self) -> u32;
    fn read_cr0(&self) -> u32;
    fn capture_clean_fx_template(&mut self);
    fn thread_pointer(&self) -> u32;
    fn current_core_id(&self) -> u32;
    fn write_espfix(&mut self, id: usize, slot: [u32; 6]);
    fn cpu_capabilities(&self) -> crate::cpu::CpuCapabilities;
    fn tss32(&self) -> u64;
    fn tss64(&self) -> u64;
    fn espfix_base(&self) -> u32;
    fn espfix_size(&self) -> usize;
    fn espfix_return(&self) -> u64;
}

/// Boot assembly patches the TLS base before enabling paging.
pub const fn boot_gdt(kernel_phys: usize) -> [x86::GdtEntry; GDT_ENTRIES] {
    let base = (kernel_phys as u32).wrapping_sub(crate::x86_defs::KERNEL_BASE as u32);
    let mut gdt = [x86::GdtEntry(0); GDT_ENTRIES];
    gdt[1] = x86::GdtEntry(gdt_segment32(true, 0, base));
    gdt[2] = x86::GdtEntry(gdt_segment32(false, 0, base));
    gdt[GDT_KERNEL_TLS] = x86::GdtEntry(gdt_segment32(false, 1, 0));
    gdt
}

pub fn install_io_policy<H: SegmentHardware>(hw: &mut H, policy: &arch_abi::IoPolicy) {
    hw.set_io_bitmap(install_io_policy_core(policy.denied_bytes()));
}

pub fn setup_descriptor_tables<H: SegmentHardware>(hw: &mut H, stack: u32) {
    // Deny ports by default. Reflect VM86 interrupts through the IVT except
    // for INT 31h and the protected-mode transition gate.
    let mut redirect = [0u8; 32];
    for vector in [0x31, arch_abi::TOGGLE_VM86_VECTOR as usize] {
        redirect[vector / 8] |= 1 << (vector % 8);
    }
    hw.init_tss((u64::from(KERNEL_DS) << 32) | u64::from(stack), u64::from(stack), redirect);
    let gdt = build_runtime_gdt_core(
        hw.tss32(),
        core::mem::size_of::<x86::Tss>() as u32 - 1,
        hw.espfix_base(),
        (hw.espfix_size() - 1) as u16,
        hw.tss64(),
        core::mem::size_of::<x86::Tss>() as u32 - 1,
        hw.thread_pointer(),
    );
    hw.install_gdt(gdt);
    if hw.current_core_id() == 0 {
        let base = hw.vector_base();
        for i in 0..256 {
            hw.write_gate(i, build_idt32_entry_core(i, base), build_idt64_entry_lo_core(i, base));
        }
    }
    hw.load_gdt();
    let caps = hw.cpu_capabilities();
    let mut flags = 0;
    if caps.vme() {
        flags |= x86::cr4::VME;
    }
    if caps.sse() {
        flags |= x86::cr4::OSFXSR | x86::cr4::OSXMMEXCPT;
    }
    if flags != 0 {
        let cr4 = hw.read_cr4();
        hw.set_cr4(cr4 | flags);
    }
    // Report x87 faults through #MF and start new threads with clean FPU state.
    let cr0 = hw.read_cr0();
    hw.set_cr0((cr0 & !x86::cr0::EM) | x86::cr0::MP | x86::cr0::NE);
    hw.init_fpu();
    hw.capture_clean_fx_template();
    load_prot_mode_descriptors(hw);
}

pub fn load_prot_mode_descriptors<H: SegmentHardware>(hw: &mut H) {
    hw.load_idt32();
    hw.load_task(GDT_TSS32, TSS32_SEL);
}

pub fn load_long_mode_descriptors<H: SegmentHardware>(hw: &mut H) {
    hw.load_idt64();
    hw.load_task(GDT_TSS64_LO, TSS64_SEL);
}

pub fn set_tls_entry<H: SegmentHardware>(hw: &mut H, index: i32, base: u32, limit: u32, limit_in_pages: bool) -> i32 {
    let mut raw = [0; GDT_ENTRIES];
    let slot = set_tls_entry_core(&mut raw, index, base, limit, limit_in_pages);
    if slot >= 0 {
        hw.write_gdt(slot as usize, raw[slot as usize]);
    }
    slot
}

pub fn load_ldt<H: SegmentHardware>(hw: &mut H, base: u32, limit: u32) {
    let mut raw = [0; GDT_ENTRIES];
    load_ldt_core(&mut raw, base, limit);
    hw.write_gdt(GDT_LDT, raw[GDT_LDT]);
    hw.load_ldtr();
}

pub fn set_landing_cs<H: SegmentHardware>(hw: &mut H, base: Option<u32>) {
    hw.write_gdt(GDT_LANDING_CS, gdt_landing_cs(base));
}

fn descriptor_base(desc: u64) -> u32 {
    ((desc >> 16) as u32 & 0x00ff_ffff) | ((desc >> 32) as u32 & 0xff00_0000)
}

/// Null selectors and entries outside the active table return zero.
pub fn read_descriptor<H: SegmentHardware>(hw: &H, sel: u16) -> u64 {
    let offset = u32::from(sel & !7);
    if sel & 4 == 0 {
        let slot = offset as usize / 8;
        return if slot == 0 || slot >= GDT_ENTRIES { 0 } else { hw.read_gdt(slot) };
    }
    let ldt = hw.read_gdt(GDT_LDT);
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
    hw.read_ldt(descriptor_base(ldt).wrapping_add(offset))
}

pub fn seg_base<H: SegmentHardware>(hw: &H, sel: u16) -> u32 {
    descriptor_base(read_descriptor(hw, sel))
}
pub fn seg_is_32<H: SegmentHardware>(hw: &H, sel: u16) -> bool {
    sel == 0 || read_descriptor(hw, sel) & (1 << 54) != 0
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
pub fn toggle_mode<H: SegmentHardware>(hw: &mut H, cpu: &mut crate::x86_defs::CpuPaging, new_cr3: u32) {
    let restore_if = hw.interrupts_enabled();
    hw.cli();
    hw.switch_mode(new_cr3);
    // Reload IDT/TSS for the new mode. The long-mode reload runs HERE, in compat
    // mode (LMA=1), so a 32-bit lidt zero-extends the base into the now-64-bit
    // IDTR.
    let efer = hw.rdmsr(x86::EFER_MSR);
    debug_assert!(cpu.is_pae());
    cpu.set_long_mode_active(efer & x86::efer::LMA != 0);
    if efer & x86::efer::LMA != 0 {
        load_long_mode_descriptors(hw);
        // Clear RSP[63:32] before enabling interrupts. UEFI/OVMF runs in 64-bit
        // mode before GRUB drops to 32-bit, leaving garbage in the high half of
        // RSP that 32-bit/compat code never clears. The kernel runs on ESP in
        // compat mode, but a long-mode interrupt pushes its frame on the FULL
        // 64-bit RSP — garbage high bits make that push non-canonical and the
        // CPU triple-faults on the first IRQ. A brief 64-bit `mov esp, esp`
        // zero-extends it; compat stack ops then preserve the zero high half.
        hw.clear_rsp_high();
    } else {
        load_prot_mode_descriptors(hw);
    }
    // A trap-handler caller entered with IF clear; only its final IRET may
    // re-enable interrupts. Other callers recover their original IF state.
    if restore_if {
        hw.sti();
    }
}

/// SYSCALL/SYSRET MSR addresses
const STAR_MSR: u32 = 0xC0000081;
const LSTAR_MSR: u32 = 0xC0000082;
const FMASK_MSR: u32 = 0xC0000084;

/// Set up SYSCALL MSRs for 64-bit user processes.
/// Call once during init, after GDT/TSS are configured.
pub fn setup_syscall<H: SegmentHardware>(hw: &mut H) {
    if !hw.cpu_capabilities().long_mode() {
        return;
    }
    hw.set_msr(STAR_MSR, build_syscall_star_core(USER_CS));
    let entry = hw.syscall_entry();
    hw.set_msr(LSTAR_MSR, entry);
    hw.set_msr(FMASK_MSR, SYSCALL_FMASK);
    let efer = hw.rdmsr(x86::EFER_MSR);
    hw.set_msr(x86::EFER_MSR, efer | x86::efer::SCE);
    let stack = hw.syscall_stack();
    hw.set_msr(0xC0000102, stack);
}

/// Bytes in one per-CPU ESPFIX slot (`[u32; 6]`), shared with the glue's slot array.
pub const ESPFIX_SLOT_BYTES: usize = 24;
#[cfg(not(charon_extract))]
const _: () = assert!(core::mem::size_of::<[u32; 6]>() == ESPFIX_SLOT_BYTES);

/// IRET to a 16-bit stack restores only SP. Use a per-CPU POP ESP slot
/// to restore the high half as well. Both native frame layouts arrive here
/// as Frame64 before the assembly boundary packs the final IRET tail.
pub fn prepare_return<H: SegmentHardware>(hw: &mut H, frame: &mut arch_abi::Frame64, wide: bool) {
    use arch_abi::eflags::{IF_FLAG, NT_FLAG, TF_FLAG, VM_FLAG};
    if frame.cs & 3 == 0
        || (wide && frame.cs as u16 == arch_abi::USER_CS64)
        || (!wide && frame.rflags & u64::from(VM_FLAG) != 0)
    {
        return;
    }
    let id = hw.current_core_id() as usize;
    let offset = (id * ESPFIX_SLOT_BYTES) as u32;
    if frame.ss as u16 != x86::ESPFIX_SS {
        if frame.cs & 3 != 3 || frame.ss as u16 == arch_abi::USER_DS {
            return;
        }
        let descriptor = read_descriptor(hw, frame.ss as u16);
        if descriptor == 0 || descriptor & (1 << 54) != 0 {
            return;
        }
        if wide && read_descriptor(hw, frame.cs as u16) & (1 << 53) != 0 {
            return;
        }
        hw.write_espfix(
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
        frame.ss = u64::from(x86::ESPFIX_SS);
    }
    // An interrupt inside ESPFIX resumes the existing slot at POP ESP.
    frame.rip = hw.espfix_return();
    frame.rsp = u64::from(offset);
}
