//! Toggle Ring-3 DOS.DLL native vs emulated VGA mode on display ownership changes.
#![forbid(unsafe_code)]

pub fn install<A: crate::Core>(
    machine: &mut A,
    video: &crate::kernel::bios_display::DosVideo,
    runtime: &mut super::DosRuntime,
) {
    let native = video.is_native();
    runtime.set_native_vga(native);
    runtime.set_planar_vga(!native);
    // The physical display's owner keeps its registers on its own page,
    // where DOS.DLL emulates the VGA ports a native VBE mode traps.
    if let Some(page) = video.native_registers() {
        page.map(machine, (dos_abi::VGA_USER_REGS_BASE as usize) >> 12, 1, true);
    }
}

pub fn uninstall() {}

pub fn collect() -> u64 { 0 }
