//! BIOS keyboard services: blocking INT 16h park (INT 09h lives in BIOS.ROM).
use arch_abi::eflags;
use crate::Regs;
use crate::kernel::dos::machine;
use super::Bda;

/// Ring head/tail values as the guest stores them: segment-0x40 offsets.
pub(super) const KB_RING_FIRST: u16 = core::mem::offset_of!(Bda, kb_ring) as u16;
pub(super) const KB_RING_END: u16 = KB_RING_FIRST + (16 * 2);

// ============================================================================
// INT 16h: keyboard
// ============================================================================

#[derive(PartialEq)]
pub(super) enum Parked {
    Yes,
    No,
}

/// BDA 40:96 bit 4 — an enhanced (101/102-key) keyboard is installed. A real
/// POST sets it; software reads it to decide between the conventional
/// (AH=00/01) and enhanced (AH=10/11) INT 16h calls.
pub(super) const KB3_ENHANCED: u8 = 0x10;

/// Fold an enhanced keystroke back to what the *conventional* INT 16h calls
/// (AH=00/01) report: they predate the 101-key keyboard, so the gray keys must
/// look like the 83-key ones whose scancodes they share. AL=0xE0 becomes 0x00
/// (an extended key with no ASCII), and gray Enter / gray `/` — which carry the
/// 0xE0 in the scancode slot — get their real scancodes back. AH=10/11 report
/// the word untouched; that difference is the whole point of the enhanced calls.
fn conventional(word: u16) -> u16 {
    match ((word >> 8) as u8, word as u8) {
        (0xE0, 0x0D) => 0x1C0D, // gray Enter → the main Enter's scancode
        (0xE0, 0x2F) => 0x352F, // gray /     → the main /'s scancode
        (scan, 0xE0) if scan != 0 => word & 0xFF00, // gray cursor block: AL=0
        _ => word,
    }
}

pub(super) fn int16<A: crate::Core>(machine: &mut A, regs: &mut Regs, stub_ip: u16) -> Parked {
    // A real INT 16h opens with `STI`, and its wait loop keeps interrupts on
    // (IBM's K16 spins `sti; nop; cli; check-buffer`) — so calling it is how a
    // program with interrupts OFF gets them back on, and the only reason the
    // very IRQ1 it is waiting for can ever arrive. We are that ROM here, so
    // raise virtual IF the same way; `vm86_iret` restores the caller's
    // own IF from its stacked FLAGS on return, exactly as the ROM's IRET does.
    //
    // Without this, a guest that CLI'd before the call parked forever: VIF
    // stayed 0, so `pick_pending_vec` delivered neither the keystroke nor the
    // timer (Xenon 2's video-mode menu hung on "press ENTER" — its keys were
    // queued in the vkbd and never surfaced as an INT 09). Native-BIOS boots
    // were unaffected because there the ROM's own `sti` did this, which is
    // what made it look like a firmware bug.
    regs.frame.rflags |= eflags::VIF_FLAG as u64;

    let ah = (regs.rax >> 8) as u8;
    let head: u16 = bda_field!(machine, kb_head);
    let tail: u16 = bda_field!(machine, kb_tail);
    match ah {
        0x00 | 0x10 => {
            // Blocking read. Empty ring: park by rewinding IP onto the
            // stub's own CD 31 — the thread re-traps and re-polls every
            // slice until the host keyboard IRQ (INT 09 below) fills the
            // ring. Guest-visibly identical to the C BIOS's in-guest spin,
            // but the kernel never blocks, and a parked launch_int16_read
            // continuation (INT 21 console reads) stays parked alongside.
            if head == tail {
                machine::set_vm86_ip(regs, stub_ip.wrapping_sub(1));
                return Parked::Yes;
            }
            let key: u16 = machine.read((Bda::BASE + head as usize) as u64);
            let mut next = head + 2;
            if next >= KB_RING_END {
                next = KB_RING_FIRST;
            }
            bda_field!(machine, kb_head = next);
            let key = if ah == 0x00 { conventional(key) } else { key };
            regs.rax = (regs.rax & !0xFFFF) | key as u64;
        }
        _ => {}
    }
    Parked::No
}
