//! Planar handler lifetime follows the active DOS device, not execute calls.
#![forbid(unsafe_code)]

enum Installed {
    None,
    Planar(::vga::registers::RegisterFile),
}

#[thread_local]
static INSTALLED: core::cell::RefCell<Installed> =
    const { core::cell::RefCell::new(Installed::None) };

pub fn install<A: crate::Core>(
    machine: &mut A,
    video: &crate::kernel::bios_display::DosVideo,
    runtime: &mut super::DosRuntime,
) {
    runtime.set_native_vga(video.is_native());
    // The physical display's owner keeps its registers on its own page,
    // where DOS.DLL emulates the VGA ports a native VBE mode traps.
    if let Some(page) = video.native_registers() {
        page.map(machine, (dos_abi::VGA_USER_REGS_BASE as usize) >> 12, 1, true);
    }
    let state = video
        .emulated()
        .filter(|vga| vga.vram.is_some())
        .map(|vga| &vga.planar);
    // Display handoffs may keep the same device. They do not reinstall it.
    // DOS.DLL emulates page faults in the VGA window of an emulated card.
    runtime.set_planar_vga(video.emulated().is_some());
    match (&*INSTALLED.borrow(), state) {
        (Installed::Planar(old), Some(new)) if old.same_device(new) => return,
        (Installed::None, None) => return,
        _ => {}
    }
    uninstall();
    if let Some(state) = state {
        state.profile_enabled.set(crate::kernel::startup::profile_enabled() as u8);
        *INSTALLED.borrow_mut() = Installed::Planar(state.share());
    }
}
pub fn uninstall() {
    *INSTALLED.borrow_mut() = Installed::None;
}
/// Read already-published counters; no arch call and no handler changes.
pub fn collect() -> u64 {
    let installed = INSTALLED.borrow();
    let Installed::Planar(state) = &*installed else { return 0 };
    let report = state.profile.take();
    state.profile_enabled.set(crate::kernel::startup::profile_enabled() as u8);
    if crate::kernel::startup::profile_enabled() {
        crate::kernel::event_profile::record_device_entries(report.details);
    }
    report.cycles
}
