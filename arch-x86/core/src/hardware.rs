//! CPU and interrupt controller operations available during trap dispatch.
use crate::trap::IrqController;

pub trait Hardware: InterruptHardware + PageHardware + crate::segments::SegmentHardware {
    type Fx;
    type FaultSample;
    fn load_guest(&self, addr: u64, regs: &mut Regs);
    fn save_guest(&mut self, addr: u64, regs: &Regs);
    fn regs_bytes(regs: &Regs) -> &[u8];
    fn espfix_slot(&self) -> [u32; 6];
    fn time(&mut self, stage: arch_abi::ExecutionProfileStage);
    fn sample_fault(&self) -> Self::FaultSample;
    fn halt_forever(&mut self);
    fn switch_fx(&mut self, fx: &mut Self::Fx, cpu: &crate::paging::CpuPaging);
    fn espfix_fault(&mut self, v: u8, regs: &Regs, slot: [u32; 6]);
    fn panic_with_regs(&self, cpu: &CpuPaging, msg: &str, regs: &Regs);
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

use crate::live_paging::KernelBuffer;
use crate::mapping::UserAccess;
use crate::paging::{Entry, Entry64};
use crate::x86_defs::CpuPaging;
use arch_abi::Regs;

/// The recursive window is sparse. Each operation resolves its slot through
/// the current parents. A parent replacement may change the next lookup.
/// Callers establish reachability before access and invalidate stale translations.
pub trait LiveEntries {
    type Slot: Entry;
    fn load_entry(&self, index: usize) -> Self::Slot;
    fn swap_entry(&mut self, index: usize, value: Self::Slot) -> Self::Slot;
}

/// Access to the current CPU's page windows and shared kernel root.
/// The native implementation is private to the entry and boot boundary.
pub trait PageHardware: LiveEntries + arch_abi::backend::SupplyMemOps + arch_abi::backend::FrameRefs {
    type Guard;
    fn lock(&self) -> Self::Guard;
    fn generation(&self) -> u32;
    fn publish_generation(&mut self);
    fn physical_bits(&self) -> u32;
    fn zero_address(&self) -> usize;
    fn store_kernel_root<E: Entry>(&mut self, index: usize, entry: E);
    fn reload_kernel_root<E: Entry>(&mut self);
    fn pml4_address(&self) -> usize;
    fn temp_address(&self) -> usize;
    fn trampoline_page(&self) -> u64;
    fn heap_base(&self) -> usize;
    fn heap_end(&self) -> usize;
    fn ipc_alias_va(&self) -> usize;
    fn read_cr3(&self) -> u32;
    fn flush_tlb(&mut self);
    fn invlpg(&mut self, address: usize);
    fn temp_buffer(&mut self) -> &mut [u8; 4096];
    fn write_cr3(&mut self, cr3: u32);
    fn pdpt_address(&self, cpu: &CpuPaging) -> usize;
    fn buffer_address(&self, bytes: &[u8]) -> usize;
    fn copy_from(&mut self, access: UserAccess, bytes: &[u8]);
    fn load(&self, access: UserAccess) -> u32;
    fn store(&mut self, access: UserAccess, value: u32);
    fn root(&self, index: usize) -> Entry64;
    fn set_root(&mut self, index: usize, entry: Entry64);
    fn read_slot(&self, index: usize) -> Entry64;
    fn write_slot(&mut self, index: usize, entry: Entry64);
    fn rodata(&self) -> core::ops::Range<usize>;
    fn copy_window(&mut self, offset: usize, buffer: KernelBuffer, len: usize, write: bool);
}
