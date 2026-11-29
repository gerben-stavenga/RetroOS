//! Planar handler lifetime follows the active DOS device, not execute calls.
#![forbid(unsafe_code)]

#[thread_local]
static INSTALLED: core::cell::RefCell<Option<::vga::registers::RegisterFile>> =
    const { core::cell::RefCell::new(None) };

#[thread_local]
static PAUSED: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };

const fn user_pf_cfg() -> (u32, u32, u32, u32, u32, u32) {
    (
        super::mode_transitions::DPMI_HOST_BASE + dos_abi::DLL_USER_PF_ENTRY_OFF,
        dos_abi::DLL_USER_PF_CTX_ADDR,
        dos_abi::DLL_USER_PF_STACK_TOP,
        0xA0000,
        0xB0000,
        (0x0000 << 16) | 0xFFFF,
    )
}

pub fn install<A: crate::Core>(machine: &mut A, video: &crate::kernel::bios_display::DosVideo) {
    let state = video.emulated().map(|vga| &vga.planar);
    // Display handoffs may keep the same device. They do not reinstall it.
    if INSTALLED.borrow().as_ref().zip(state).is_some_and(|(old, new)| old.same_device(new)) { return; }
    uninstall(machine);
    if let Some(state) = state
        && super::machine::vga::live_planes().is_some()
    {
        state.profile_enabled.set(crate::kernel::startup::profile_enabled() as u8);
        PAUSED.set(false);
        machine.set_user_pf_handler(Some(user_pf_cfg()));
        *INSTALLED.borrow_mut() = Some(state.share());
    }
}
pub fn uninstall<A: crate::Core>(machine: &mut A) {
    let mut installed = INSTALLED.borrow_mut();
    PAUSED.set(false);
    if installed.is_some() {
        machine.set_user_pf_handler(None);
        *installed = None;
    }
}
/// Temporarily suspend Ring-3 trap reflection so the very next guest #PF/OUT
/// traps to Ring 0 and delivers a pending virtual IRQ without starvation.
pub fn pause_reflection<A: crate::Core>(machine: &mut A) {
    if INSTALLED.borrow().is_some() && !PAUSED.get() {
        PAUSED.set(true);
        machine.set_user_pf_handler(None);
    }
}
/// Re-enable Ring-3 trap reflection once execution is back in guest code.
pub fn resume_reflection<A: crate::Core>(machine: &mut A) {
    if PAUSED.get() {
        PAUSED.set(false);
        if INSTALLED.borrow().is_some() {
            machine.set_user_pf_handler(Some(user_pf_cfg()));
        }
    }
}
/// Read already-published counters; no arch call and no handler changes.
pub fn collect() -> u64 {
    let installed = INSTALLED.borrow();
    let Some(state) = installed.as_ref() else { return 0 };
    let report = state.profile.take();
    state.profile_enabled.set(crate::kernel::startup::profile_enabled() as u8);
    if crate::kernel::startup::profile_enabled() {
        crate::kernel::event_profile::record_device_entries(report.details);
    }
    report.cycles
}
