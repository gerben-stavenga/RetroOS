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

/// Only the path to page zero exists. The parent selects one of two
/// physical tables. Access through a missing parent must never occur.
struct SparseWindow<E> {
    parent: E,
    children: [E; 2],
}

impl<E: crate::paging::Entry> crate::hardware::LiveEntries for SparseWindow<E> {
    type Slot = E;

    fn load_entry(&self, index: usize) -> E {
        let parent = crate::paging::parent_index_for_epp(0, E::epp());
        if index == parent {
            return self.parent;
        }
        if E::is_pae() && index == crate::paging::parent_index_for_epp(parent, E::epp()) {
            return E::new(3, true, true);
        }
        assert_eq!(index, 0);
        assert!(self.parent.present());
        self.children[self.parent.page() as usize - 1]
    }

    fn swap_entry(&mut self, index: usize, value: E) -> E {
        let old = self.load_entry(index);
        if index == 0 {
            self.children[self.parent.page() as usize - 1] = value;
        } else {
            assert_eq!(index, crate::paging::parent_index_for_epp(0, E::epp()));
            self.parent = value;
        }
        old
    }
}

fn check_rebinding<E: crate::paging::Entry>() {
    use crate::live_paging::leaf_entry_fast;
    use crate::paging::{parent_index_for_epp, write_live_entry};

    let mut hw = SparseWindow {
        parent: E::default(),
        children: [E::new(7, true, true), E::new(9, true, true)],
    };
    let parent = parent_index_for_epp(0, E::epp());
    assert!(leaf_entry_fast(&hw, 0, false).is_none());
    let _ = write_live_entry(&mut hw, parent, E::new(1, true, true));
    assert_eq!(leaf_entry_fast(&hw, 0, true).unwrap().page(), 7);
    let (first, _) = write_live_entry(&mut hw, parent, E::new(2, true, true));
    assert_eq!(leaf_entry_fast(&hw, 0, true).unwrap().page(), 9);
    let (old, _) = write_live_entry(&mut hw, 0, E::new(11, true, true));
    assert_eq!(old.page(), 9);
    let _ = write_live_entry(&mut hw, parent, first);
    assert_eq!(leaf_entry_fast(&hw, 0, true).unwrap().page(), 7);
    assert_eq!(hw.children[1].page(), 11);
}

#[test]
fn recursive_access_follows_the_current_parent() {
    check_rebinding::<crate::paging::Entry32>();
    check_rebinding::<crate::paging::Entry64>();
}
