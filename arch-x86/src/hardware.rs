//! CPU and interrupt controller operations available during trap dispatch.
use crate::trap::IrqController;

pub(crate) trait Hardware {
    fn has_pending_irqs(&self) -> bool;
    fn wait_for_irq(&mut self);
    fn read_msr(&self, msr: u32) -> u64;
    fn write_msr(&mut self, msr: u32, value: u64);
    fn vme_enabled(&self) -> bool;
    fn read_cr2(&self, wide: bool) -> u64;
    fn read_dr6(&self) -> u32;
    fn write_dr6(&mut self, value: u32);
    fn irq_controller(&self) -> IrqController;
    fn queue_irq(&mut self, bit: u8);
    fn inb(&mut self, port: u16) -> u8;
    fn outb(&mut self, port: u16, value: u8);
    fn read_ioapic(&mut self, reg: u32) -> u32;
    fn write_ioapic(&mut self, reg: u32, value: u32);
    fn lapic_eoi(&mut self);
}
