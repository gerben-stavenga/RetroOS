//! Exercise the supervisor without native hardware, TLS or assembly.
use crate::dispatch::handle_ring0;
use crate::hardware::InterruptHardware;
use crate::trap::{HW_IRQ_FIRST, IrqController};

#[derive(Debug, PartialEq)]
enum Step {
    Read,
    Mask,
    Eoi,
    Queued,
}

struct Controller(Option<Step>);

impl InterruptHardware for Controller {
    fn irq_controller(&self) -> IrqController {
        IrqController::ApicX2
    }
    fn read_ioapic(&mut self, reg: u32) -> u32 {
        assert_eq!(reg, 0x12);
        assert_eq!(self.0.replace(Step::Read), None);
        0x8041
    }
    fn write_ioapic(&mut self, reg: u32, value: u32) {
        assert_eq!((reg, value), (0x12, 0x18041));
        assert_eq!(self.0.replace(Step::Mask), Some(Step::Read));
    }
    fn write_msr(&mut self, msr: u32, value: u64) {
        assert_eq!((msr, value), (0x80b, 0));
        assert_eq!(self.0.replace(Step::Eoi), Some(Step::Mask));
    }
    fn queue_irq(&mut self, bit: u8) {
        assert_eq!(bit, 1);
        assert_eq!(self.0.replace(Step::Queued), Some(Step::Eoi));
    }
    fn read_cr2(&self, _: bool) -> u64 {
        unreachable!()
    }
    fn inb(&mut self, _: u16) -> u8 {
        unreachable!()
    }
    fn outb(&mut self, _: u16, _: u8) {
        unreachable!()
    }
    fn lapic_eoi(&mut self) {
        unreachable!()
    }
}

#[test]
fn nested_x2apic_irq_masks_then_acknowledges_then_queues() {
    let mut hw = Controller(None);
    handle_ring0(&mut hw, HW_IRQ_FIRST + 1, 0, 8, 0, false);
    assert_eq!(hw.0, Some(Step::Queued));
}
