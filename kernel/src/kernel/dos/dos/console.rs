//! DOS console output helper.

use crate::kernel::thread;

pub(super) fn log_dos_byte(c: u8) {
    if c < 0x80 {
        lib::log::debug_byte(c);
    } else {
        let mut utf8 = [0u8; 4];
        for &byte in lib::codepage::current_codepage().decode(c).encode_utf8(&mut utf8).as_bytes() {
            lib::log::debug_byte(byte);
        }
    }
}

pub(in crate::kernel::dos) fn dos_putchar<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>, c: u8) {
    // Mirror to the log stream. This is the half worth keeping: the log is
    // unowned and non-ephemeral, so a program's output survives the scroll and
    // shows up in order next to everything else, whoever holds the screen.
    log_dos_byte(c);
    // Render through DOS's own teletype — the same one INT 10h AH=0Eh uses,
    // on the BDA cursor that DOS programs read directly.
    crate::kernel::dos::bios::video::teletype(machine, dos, c, 0x07);
}
