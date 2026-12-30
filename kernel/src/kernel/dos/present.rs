//! Putting the machine's picture on the machine's display.
//!
//! The emulated VGA and Voodoo produce process-owned pictures; `platform`
//! describes the sink. Linear output binds a resident renderer to the device:
//! VGA and VBE share their device registers and memory with the same scanout.
//! Hosted and banked sinks retain their synchronous presentation paths.
//!
//! Kernel work, not machine work, which is why it is here and not beside the
//! cards. Everything it names on the display side — `Display`,
//! `Sink` and `Scanout` — is a capability or a
//! sink the kernel owns; the machine below produces a picture and has no
//! opinion about where it goes.

#![forbid(unsafe_code)]

use crate::Regs;
use crate::kernel::bios_display::{DosVideo, FullscreenVga};
use core::sync::atomic::Ordering;

use super::machine::PcMachine;

/// Frame throttle for the synchronous UserSurface fallback path (60 Hz).
fn frame_due(now_ns: u64, hz: u64) -> bool {
    let frame = (u128::from(now_ns) * u128::from(hz) / 1_000_000_000) as u32;
    static LAST: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);
    LAST.swap(frame, Ordering::Relaxed) != frame
}

/// Present an active `UserToKernel` RGB surface (e.g. Ring-3 Voodoo) on the
/// synchronous display fallback path. Returns true when the surface owns the
/// display, so the VGA path stands down.
fn user_surface_display_tick<A: crate::Core>(
    machine: &mut A,
    bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    pc: &mut PcMachine,
    now_ns: u64,
    external: Option<&mut crate::kernel::display::Display>,
) -> bool {
    let Some((_, surface)) = &pc.user_surface else {
        return false;
    };
    if !surface.active() {
        return false;
    }
    let refresh_due = frame_due(now_ns, 60);
    let osd_open = crate::kernel::osd::is_open();
    let (w, h) = surface.dimensions();
    if w == 0 || h == 0 {
        return true;
    }
    let display = external.or(match &mut pc.vga {
        DosVideo::Fullscreen(FullscreenVga::Surface(_, display)) => Some(display),
        DosVideo::Detached(_) | DosVideo::Fullscreen(FullscreenVga::Native(..)) => None,
    });
    if let Some(display) = display {
        if display.is_host() {
            display.shadow_width = w;
        }
        let step = display.rgb.bytes_per_pixel as usize;
        let Some(shadow) = pc.scanout.packed_surface(w, h, display.rgb) else {
            return true;
        };
        if surface.copy_frame(shadow, step, osd_open && refresh_due) {
            display.present_dos(machine, bios, w, h, shadow);
        }
    }
    true
}

/// Publish one completed emulated-VGA frame. State-only DOS enters the shared
/// desktop as an opaque content node; fullscreen DOS keeps its direct display
/// path because it deliberately owns the whole adapter.
fn publish_vga_surface(
    width: usize,
    height: usize,
    desktop: &mut crate::kernel::gui::Desktop,
    endpoint: crate::kernel::gui::EndpointId,
) {
    const DOS_SCANOUT: crate::kernel::gui::PresentationKey =
        crate::kernel::gui::PresentationKey(2);
    const DOS_SURFACE: crate::kernel::gui::SurfaceKey = crate::kernel::gui::SurfaceKey(2);
    desktop.focus(endpoint);
    let surface_id = desktop
        .ensure_surface(endpoint, DOS_SURFACE)
        .expect("create DOS VGA surface");
    let node = desktop
        .ensure_window_node(
            endpoint,
            DOS_SCANOUT,
            crate::kernel::gui::Rect::new(0, 0, width as u32, height as u32),
        )
        .expect("create DOS VGA presentation node");
    let placement = desktop.geometry(node).expect("live DOS VGA presentation node");
    let geometry = crate::kernel::gui::Rect::new(
        placement.x, placement.y, width as u32, height as u32,
    );
    let structural = desktop.node_state(node).is_none_or(|current| {
        current.geometry != geometry
            || current.content != Some(surface_id)
            || !current.visible
    });
    if structural {
        let mut transaction = crate::kernel::gui::Transaction::new(endpoint);
        transaction
            .set_geometry(node, geometry)
            .attach(node, Some(surface_id))
            .set_visible(node, true);
        desktop.commit(transaction).expect("commit DOS VGA presentation node");
    }
    desktop.damage_surface(endpoint, DOS_SURFACE);

}

/// Attach a completed background snapshot without changing compositor focus.
pub(super) fn attach_retained_vga_surface(
    width: usize,
    height: usize,
    desktop: &mut crate::kernel::gui::Desktop,
    endpoint: crate::kernel::gui::EndpointId,
) {
    const DOS_SCANOUT: crate::kernel::gui::PresentationKey =
        crate::kernel::gui::PresentationKey(2);
    const DOS_SURFACE: crate::kernel::gui::SurfaceKey = crate::kernel::gui::SurfaceKey(2);
    let surface_id = desktop
        .ensure_surface(endpoint, DOS_SURFACE)
        .expect("create retained DOS VGA surface");
    let node = desktop
        .ensure_window_node(
            endpoint,
            DOS_SCANOUT,
            crate::kernel::gui::Rect::new(0, 0, width as u32, height as u32),
        )
        .expect("create retained DOS VGA presentation node");
    let placement = desktop.geometry(node).expect("retained DOS VGA presentation node");
    let geometry = crate::kernel::gui::Rect::new(
        placement.x, placement.y, width as u32, height as u32,
    );
    let structural = desktop.node_state(node).is_none_or(|current| {
        current.geometry != geometry
            || current.content != Some(surface_id)
            || !current.visible
    });
    if structural {
        let mut transaction = crate::kernel::gui::Transaction::new(endpoint);
        transaction
            .set_geometry(node, geometry)
            .attach(node, Some(surface_id))
            .set_visible(node, true);
        desktop.commit(transaction).expect("commit retained DOS VGA presentation node");
    }
    desktop.damage_surface(endpoint, DOS_SURFACE);
}

/// Copy the process's Ring-3 rendered `UserSurface` into its retained preview.
pub(super) fn snapshot_retained_surface<A: crate::Core>(
    _machine: &mut A,
    dos: &mut crate::kernel::thread::DosState<A>,
    _regs: &Regs,
) {
    let pc = &mut dos.pc;
    let Some((_, surface)) = pc.user_surface.as_ref().filter(|(_, s)| s.active()) else {
        return;
    };
    let (w, h) = surface.dimensions();
    if w == 0 || h == 0 {
        return;
    }
    let format = pc.scanout.format();
    let step = usize::from(format.bytes_per_pixel);
    if let Some(shadow) = pc.scanout.packed_surface(w, h, format) {
        let _ = surface.copy_frame(shadow, step, true);
    }
}

pub fn display_tick<A: crate::Core>(
    machine: &mut A,
    bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    pc: &mut PcMachine,
    runtime: &mut super::DosRuntime,
    _regs: &Regs,
    now_ns: u64,
    mut external: Option<&mut crate::kernel::display::Display>,
    mut presentation: Option<(
        &mut crate::kernel::gui::Desktop,
        crate::kernel::gui::EndpointId,
    )>,
) {
    // A physical Voodoo board takes the monitor away from the VGA card with
    // its pass-through relay.  Our Voodoo is a software producer, so on a
    // native-VGA machine it instead needs the adapter converted into a packed
    // Display sink before it can own scanout.  Preserve the guest's complete
    // VGA/VBE state in EmulatedVga; that same state is then ready to render
    // again when Glide switches the relay back to VGA.
    //
    // Do this only on the Native -> Emulated edge.  Once detached, the Display
    // remains beside the emulated VGA and both VGA and Voodoo can select it
    // without further firmware mode changes or ownership transactions.
    if pc.user_surface.as_ref().is_some_and(|(_, s)| s.active())
        && pc.vga.is_native()
    {
        let handoff = super::machine::vga::release_fullscreen(&mut pc.vga, machine, &mut *bios);
        let display = handoff.into_voodoo_surface(machine, &mut *bios);
        pc.vga.map(|vga| match vga {
            DosVideo::Detached(snapshot) => (
                DosVideo::Fullscreen(FullscreenVga::Surface(snapshot, display)),
                (),
            ),
            DosVideo::Fullscreen(_) => unreachable!("user surface display detach left fullscreen VGA active"),
        });
        super::planar::install(machine, &pc.vga, runtime);
    }

    if let Some((_, surface)) = pc.user_surface.as_ref().filter(|(_, s)| s.active()) {
        let display = external.as_deref_mut().or(match &mut pc.vga {
            DosVideo::Fullscreen(FullscreenVga::Surface(_, display)) => Some(display),
            _ => None,
        });
        if let Some(display) = display {
            let owner = presentation.as_ref().map(|(_, endpoint)| *endpoint);
            if display.publish_user_surface(surface, owner) {
                let (w, h) = surface.dimensions();
                if let Some((desktop, endpoint)) = presentation.as_mut() {
                    publish_vga_surface(w, h, desktop, *endpoint);
                }
                return;
            }
        }
    }

    if user_surface_display_tick(machine, &mut *bios, pc, now_ns, external.as_deref_mut()) {
        return;
    }
    // Native VBE scans out the guest's directly mapped framebuffer. Its only
    // present-side work is loading the DAC DOS.DLL programmed (raw port
    // writes) into the card. Native legacy VGA owns its real DAC.
    // Emulated VGA and Voodoo both render in Ring-3 DOS.DLL into `pc.user_surface`
    // and are published above.
    if let DosVideo::Fullscreen(FullscreenVga::Native(native, page)) = &mut pc.vga {
        if !bios.native_legacy_active() {
            let registers = page.register_file();
            let _ = bios.load_palette(machine, native.cap_mut(), &registers);
        }
    }
}
