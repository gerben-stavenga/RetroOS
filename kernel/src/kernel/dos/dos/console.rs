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

pub(in crate::kernel::dos) fn dos_putchar<A: crate::Core>(_machine: &mut A, _dos: &mut thread::DosState<A>, c: u8) {
    // Mirror to the log stream; screen teletype rendering runs in Ring-3 DOS.DLL.
    log_dos_byte(c);
}
