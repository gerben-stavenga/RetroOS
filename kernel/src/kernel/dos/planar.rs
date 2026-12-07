//! Planar handler lifetime follows the active DOS device, not execute calls.
#![forbid(unsafe_code)]

enum Installed {
    None,
    PortsOnly,
    Planar(::vga::registers::RegisterFile),
}

#[thread_local]
static INSTALLED: core::cell::RefCell<Installed> =
    const { core::cell::RefCell::new(Installed::None) };

fn user_pf_cfg(range_start: u32, range_end: u32) -> (u32, u32, u32, u32, u32, u32) {
    let hdr = super::dosabi::dos_dll_header();
    (
        dos_abi::DOS_DLL_BASE + dos_abi::DLL_USER_PF_ENTRY_OFF,
        hdr.user_pf_ctx,
        hdr.pf_stack_top,
        range_start,
        range_end,
        (0x0000 << 16) | 0xFFFF,
    )
}

pub fn install<A: crate::Core>(machine: &mut A, video: &crate::kernel::bios_display::DosVideo) {
    let hdr = super::dosabi::dos_dll_header();
    machine.write::<u8>(
        hdr.data as u64 + core::mem::offset_of!(dos_abi::DosDllData, native_vga) as u64,
        video.is_native() as u8,
    );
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
    match (&*INSTALLED.borrow(), state) {
        (Installed::Planar(old), Some(new)) if old.same_device(new) => return,
        (Installed::PortsOnly, None) => return,
        _ => {}
    }
    uninstall(machine);
    if let Some(state) = state {
        state.profile_enabled.set(crate::kernel::startup::profile_enabled() as u8);
        machine.set_user_pf_handler(Some(user_pf_cfg(0xA0000, 0xC0000)));
        *INSTALLED.borrow_mut() = Installed::Planar(state.share());
    } else {
        // Native/passthrough VGA or no emulated planes: still reflect trapped
        // chipset IN/OUT (PIT, PIC, kbd, speaker, CMOS) straight into DOS.DLL.
        machine.set_user_pf_handler(Some(user_pf_cfg(0, 0)));
        *INSTALLED.borrow_mut() = Installed::PortsOnly;
    }
}
pub fn uninstall<A: crate::Core>(machine: &mut A) {
    let mut installed = INSTALLED.borrow_mut();
    if !matches!(*installed, Installed::None) {
        machine.set_user_pf_handler(None);
        *installed = Installed::None;
    }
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
