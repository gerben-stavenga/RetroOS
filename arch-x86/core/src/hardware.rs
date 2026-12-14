//! CPU and interrupt controller operations available during trap dispatch.
use crate::trap::IrqController;

pub trait Hardware: InterruptHardware + PageHardware + crate::segments::SegmentHardware {
    type Fx;
    type FaultSample;
    fn load_guest(addr: u64, regs: &mut Regs);
    fn save_guest(addr: u64, regs: &Regs);
    fn regs_bytes(regs: &Regs) -> &[u8];
    fn espfix_slot() -> [u32; 6];
    fn time(stage: arch_abi::ExecutionProfileStage);
    fn sample_fault() -> Self::FaultSample;
    fn halt_forever();
    fn switch_fx(fx: &mut Self::Fx, cpu: &crate::paging::CpuPaging);
    fn espfix_fault(v: u8, regs: &Regs, slot: [u32; 6]);
    fn panic_with_regs(cpu: &CpuPaging, msg: &str, regs: &Regs);
    fn has_pending_irqs(&self) -> bool;
    fn wait_for_irq(&mut self);
    fn read_msr(&self, msr: u32) -> u64;
    fn vme_enabled(&self) -> bool;
    fn read_dr6(&self) -> u32;
    fn write_dr6(&mut self, value: u32);
}

/// The nested Ring-0 path can acknowledge and queue an IRQ without
/// accessing the interrupted transition's core state or live page tables.
pub trait InterruptHardware {
    fn write_msr(&mut self, msr: u32, value: u64);
    fn read_cr2(&self, wide: bool) -> u64;
    fn irq_controller(&self) -> IrqController;
    fn queue_irq(&mut self, bit: u8);
    fn inb(&mut self, port: u16) -> u8;
    fn outb(&mut self, port: u16, value: u8);
    fn read_ioapic(&mut self, reg: u32) -> u32;
    fn write_ioapic(&mut self, reg: u32, value: u32);
    fn lapic_eoi(&mut self);
}

use crate::mapping::UserAccess;
use crate::paging::{Entry, Entry64};
use crate::x86_defs::CpuPaging;
use arch_abi::Regs;

/// Access to the current CPU's page windows and shared kernel root.
/// The native implementation is private to the entry and boot boundary.
pub trait PageHardware {
    type Guard;
    type Window: Default;
    fn lock() -> Self::Guard;
    fn generation() -> u32;
    fn publish_generation();
    fn physical_bits() -> u32;
    fn zero_address() -> usize;
    fn store_kernel_root<E: Entry>(index: usize, entry: E);
    fn reload_kernel_root<E: Entry>();
    fn pml4_address() -> usize;
    fn temp_address() -> usize;
    fn trampoline_page() -> u64;
    fn heap_base() -> usize;
    fn heap_end() -> usize;
    fn ipc_alias_va() -> usize;
    fn read_cr3() -> u32;
    fn flush_tlb();
    fn invlpg(address: usize);
    fn read_link() -> u64;
    fn write_link(next: u64);
    fn temp_buffer(window: &mut Self::Window) -> &mut [u8; 4096];
    fn write_cr3(cr3: u32);
    fn pdpt_address(cpu: &CpuPaging) -> usize;
    fn buffer_address(bytes: &[u8]) -> usize;
    fn copy_from(access: UserAccess, bytes: &[u8]);
    fn load(access: UserAccess) -> u32;
    fn store(access: UserAccess, value: u32);
    fn root(index: usize) -> Entry64;
    fn set_root(index: usize, entry: Entry64);
    fn read_slot(index: usize) -> Entry64;
    fn write_slot(index: usize, entry: Entry64);
    fn swap_temp_entry<E: Entry>(entry: E) -> E;
    fn rodata() -> core::ops::Range<usize>;
    fn copy_window(offset: usize, buffer: usize, len: usize, write: bool);
}
