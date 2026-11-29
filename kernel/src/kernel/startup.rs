//! Kernel startup, filesystem mounts and configured program launch.

extern crate alloc;

use alloc::{alloc::{Layout, handle_alloc_error}, boxed::Box};
use arch_abi::eflags;
use pinned_init::{InPlaceInit, init};
use crate::Regs;
use crate::kernel::thread;
use crate::kernel::{
    fs::disk::FilesystemVolume,
    vfs,
};

/// Storage supplied by platform setup: native devices or an already-open root.
pub enum Storage {
    Disks(alloc::vec::Vec<&'static dyn crate::kernel::block::Disk>),
    Root {
        root: &'static dyn vfs::Filesystem,
        runtime: alloc::vec::Vec<HostedRuntimeDirectory>,
        boot_runtime: Option<&'static dyn vfs::Filesystem>,
        session: Option<HostedSession>,
    },
}

pub struct HostedRuntimeDirectory {
    pub name: &'static [u8],
    pub shipped: &'static dyn vfs::Filesystem,
    pub user: Option<&'static dyn vfs::Filesystem>,
}

pub struct HostedSession {
    pub home: Option<alloc::vec::Vec<u8>>,
    pub uid: u32,
    pub gid: u32,
}

/// Startup: the kernel's ordered init spine — probe, then derive, then run.
/// Each phase is a named function below; this stays short enough to read as
/// the boot story. Called from enter_ring1 — we are already at ring 1.
pub fn startup<A: crate::Core>(machine: &mut A, boot: &crate::BootConfig,
    storage: Storage) -> ! {
    let StartupState {
        mut runtime,
        screen,
        sb_card,
        sink,
    } = prepare_startup(machine, boot, storage);

    run(
        machine,
        boot,
        &runtime.master_env,
        &mut runtime.bios_workspace,
        &mut runtime.dos_template,
        &mut runtime.threads,
        screen,
        sb_card,
        sink,
    )
}

struct StartupState<A: crate::Core> {
    runtime: alloc::boxed::Box<Runtime<A>>,
    screen: crate::kernel::console::Console,
    sb_card: Option<crate::kernel::drivers::sb16::Sb16>,
    sink: Option<crate::kernel::sound::Sink>,
}

struct Runtime<A: crate::Core> {
    master_env: alloc::vec::Vec<u8>,
    bios_workspace: crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    dos_template: crate::kernel::dos::DosTemplate<A>,
    threads: thread::ThreadTable<A>,
}

/// Keep one-shot discovery and the resident runtime allocation out of the
/// non-returning event loop's stack frame.
#[inline(never)]
fn prepare_startup<A: crate::Core>(
    machine: &mut A,
    boot: &crate::BootConfig,
    storage: Storage,
) -> StartupState<A> {
    super::platform::init_user_tsc_clock(boot.user_tsc_clock);
    // The global allocator is installed by the binary glue before startup runs
    // (metal: `arch/boot.rs`; hosted: std), so heap-using code is safe here on.

    super::memory::service(machine);
    crate::kernel::cache::install(vfs::mapping::reclaim_frame);
    crate::compact_println!("{}", crate::build_info::VersionBanner);

    // GRUB config is available before physical storage discovery.
    let modules = crate::multiboot::module_volumes(boot);
    if modules.boot_config.is_none() && (modules.root.is_some() || modules.config.is_some()) {
        lib::compact_panic!("GRUB must supply BOOT.INI");
    }
    let early_config = modules.boot_config.as_ref().map(|bytes|
        crate::kernel::mount_config::Config::parse_boot(bytes)
            .unwrap_or_else(|e| lib::compact_panic!("BOOT.INI: {}", e)));
    // Probe the machine ONCE and freeze the result; all hardware policy
    // (VGA passthrough, BIOS choice, audio, console, IOPB) derives from this.
    // It no longer touches storage — the mount decision is made below, from
    // the partition tables, by the layer that owns it.
    let crate::kernel::platform::ProbedPlatform {
        facts: _,
        display,
        audio,
    } = discover_platform(machine, boot);

    // Select the kernel display once, before anything draws through it.
    // Preserve a pristine real-mode environment for this and all later
    // firmware calls; DOS personalities receive their separate substitute BIOS.
    let mut bios_workspace = crate::kernel::bios_display::BiosDisplayWorkspace::new(machine);
    let mut screen = select_display(machine, &mut bios_workspace, display);
    screen.present(machine, &mut bios_workspace);

    // The thread table is a plain owned Vec now (fixed MAX_THREADS slots,
    // reused) — startup owns it and threads `&mut threads` down through run →
    // run_program → event_loop. No global; no `&'static mut`.
    let threads = crate::kernel::thread::init_threading();
    crate::compact_screenln!(&mut screen, "Threading initialized");
    screen.present(machine, &mut bios_workspace);

    match storage {
        Storage::Disks(disks) => {
            let disks = apply_disk_policy(disks, boot.ram_overlay, &mut screen);
            prepare_storage(machine, boot, disks, BootMounts { modules, config: early_config },
                &mut screen, &mut bios_workspace);
        }
        Storage::Root { root, runtime, boot_runtime, session } => {
            vfs::mount(b"", root);
            if let Some(session) = session {
                crate::kernel::linux::environment::configure_session(
                    session.home.as_deref(), Some((session.uid, session.gid)), true);
            }
            crate::kernel::dos::configure_c_root(boot.c_root());
            for directory in runtime {
                let prefix = Box::leak([boot.c_root(), directory.name, b"/"].concat().into_boxed_slice());
                vfs::mount_union_readonly(prefix, directory.shipped);
                if let Some(user) = directory.user {
                    vfs::mount_union(prefix, user);
                }
            }
            if let Some(bundle) = boot_runtime {
                vfs::mount_readonly(b"bootbundle/", bundle);
                vfs::hide_mount(b"bootbundle/");
                crate::kernel::mount_config::bind_host_runtime(boot.c_root(), b"bootbundle/");
            }
            mount_kernel_log_fs();
            crate::kernel::fs::cdrom::init();
            crate::kernel::fs::floppy::init();
        }
    }
    screen.present(machine, &mut bios_workspace);

    let PreparedAudio {
        master_env,
        sb_card,
        sink,
    } = prepare_audio(machine, boot, audio);
    screen.present(machine, &mut bios_workspace);

    configure_locale(&master_env);
    crate::kernel::net::init(machine);
    crate::kernel::clock::configure(
        crate::kernel::dos::config_var(&master_env, b"RTC"),
        crate::kernel::dos::config_var(&master_env, b"UTC_OFFSET"),
    ).unwrap_or_else(|error| lib::compact_panic!("RETROOS.INI: {}", error));
    crate::kernel::fs::smb::mount_configured();
    // C: may be supplied by SMB. Load guest assets only after the final
    // namespace is mounted, while no guest can yet need the instruments.
    load_midi_bank(machine, &mut bios_workspace, &mut screen,
        crate::kernel::platform::get().audio);
    // DOS worlds are cloned from their substitute-BIOS template.
    let dos_template = crate::kernel::dos::DosTemplate::new(machine);

    let runtime = Box::init(init!(Runtime::<A> { master_env, bios_workspace, dos_template, threads }))
        .unwrap_or_else(|_| handle_alloc_error(Layout::new::<Runtime<A>>()));
    StartupState { runtime, screen, sb_card, sink }
}

struct PreparedAudio {
    master_env: alloc::vec::Vec<u8>,
    sb_card: Option<crate::kernel::drivers::sb16::Sb16>,
    sink: Option<crate::kernel::sound::Sink>,
}

/// Resolve audio policy and transfer each hardware capability to its runtime
/// owner before the first guest starts.
#[inline(never)]
fn prepare_audio<A: crate::Core>(
    machine: &mut A,
    boot: &crate::BootConfig,
    audio: crate::kernel::platform::AudioToken,
) -> PreparedAudio {
    // RETROOS.INI is readable now: apply its sound-mode policy before anything
    // consumes the verdict (IOPB grants, the bank burn, the first guest).
    // `SB_AUDIO=native|mixed`; QEMU's `-fw_cfg opt/audio=mixed` overrides it
    // for testing without editing the disk.
    let master_env = load_master_env();
    configure_config_serial(boot, &master_env);
    configure_serial_control(machine, boot, &master_env);
    crate::kernel::drivers::hda::configure_output_route(crate::kernel::dos::config_var(
        &master_env,
        b"HDA_OUTPUT",
    ));
    crate::kernel::osd::configure_master_volume(crate::kernel::dos::config_var(
        &master_env,
        b"AUDIO_VOLUME",
    ));
    let sb_audio = crate::kernel::dos::config_var(&master_env, b"SB_AUDIO")
        .map(alloc::vec::Vec::from)
        .unwrap_or_default();
    let mixed = boot.audio_mixed
        || sb_audio
            .split(|&b| b == b' ')
            .next()
            .is_some_and(|m| m.eq_ignore_ascii_case(b"mixed"));
    // Mints the machine's one Sound Blaster, if it has a drivable one. We hold
    // it while reconciling it against BLASTER, then leave it unclaimed for
    // whichever owner the mode selected to take.
    // BLASTER is also the resource request for an ISA PnP card.
    // Once activated, discovery reads the physical wiring back; mixed mode
    // still keeps its independently emulated guest-card state.
    let pnp = crate::kernel::dos::config_var(&master_env, b"BLASTER")
        .and_then(blaster_resources);
    if boot.isa_lpc_disappointment {
        let lpc_ranges = crate::kernel::dos::config_var(&master_env, b"LPC_RANGES");
        crate::kernel::drivers::isa_lpc::setup(machine, lpc_ranges);
    }
    let sb_card = crate::kernel::platform::apply_audio_mode(
        machine, mixed, parse_sb_wiring(&sb_audio), pnp);
    let platform = crate::kernel::platform::get();

    // BLASTER describes THE CARD THE GUEST SEES.
    //
    //   mixed  — that card is our emulated SB16, so RETROOS.INI's BLASTER
    //            stands verbatim: the owner picks whatever settings their
    //            games are configured for. (The real card's own wiring is
    //            the sink driver's business, read from its mixer.)
    //   native — that card is the physical one, so BLASTER is fabricated
    //            from what the card reported. An SB16 reports its own
    //            IRQ/DMA; below DSP 4 those straps are invisible to
    //            software and the owner declares them on the SB_AUDIO line
    //            (`SB_AUDIO=native <irq> <dma8>`). Nothing is guessed — a
    //            wrong IRQ silently swallows every completion.
    // BLASTER is authoritative in both modes — it declares the card the
    // guest sees, and the owner sets it to whatever their games expect.
    //
    // In MIXED mode that card is ours, so every value is honoured as-is.
    //
    // In NATIVE mode the guest drives real silicon, and only one of those
    // values is physical: the PORT is granted through the IOPB, so the
    // guest's writes land wherever BLASTER points — the card's base or
    // nothing at all. IRQ and DMA are labels the machine translates (the
    // card's line is relayed onto the guest's vPIC line, its 8237 channels
    // are remapped onto the card's), so those stay free. We verify rather
    // than rewrite: a mismatch is the owner's to fix, and silently
    // "correcting" it would break the games whose own configs agree with
    // RETROOS.INI.
    let mut sb_card = sb_card;
    if platform.audio == crate::kernel::platform::Audio::NativeSb
        && let Some(card) = sb_card.as_mut()
    {
        let blaster = crate::kernel::dos::config_var(&master_env, b"BLASTER")
            .map(alloc::vec::Vec::from)
            .unwrap_or_default();
        match blaster_base(&blaster) {
            Some(b) if b == card.base => {}
            Some(b) => crate::compact_println!(
                "Audio: BLASTER declares A{:03X}, the card answers at {:#05X} — translating (the \
                 DSP window traps anyway, so the guest sees its declared card)",
                b,
                card.base
            ),
            None => crate::compact_println!(
                "Audio: no BLASTER port declared, card is at {:#05X}",
                card.base
            ),
        }
        // Legacy SB16s can change IRQ/DMA through mixer 0x80/0x81; Creative
        // PnP boards expose these as read-only and were configured via PnP.
        // These are not just routing labels: the 0x81 high bits report/enable
        // the 16-bit DMA channel. Only attempt a change when wiring differs.
        // Bochs's SB16 powers up without one ("DMA 1/0"), so a guest's
        // 16-bit auto-init never moves and its position poll spins for the
        // whole intro (Pinball Fantasies). Strap the card to BLASTER; the
        // relay/remap then act on what the card really accepted (readback).
        // NOT on QEMU: its sb16 is launched deliberately misaligned (run.sh
        // irq=5) as permanent relay/remap coverage, and its mixer accepts
        // the strap write without rerouting the actual line. The guest can
        // never undo this: the mixer pair always traps (vsb::trap_mask).
        if !card.is_pnp()
            && crate::kernel::platform::get().host != crate::kernel::platform::Host::Qemu
            && let Some(want) = blaster_wiring(&blaster)
            && card.wiring() != want
        {
            let got = card.restrap(machine, want);
            if got == want {
                match got.dma16 {
                    Some(dma16) => crate::compact_println!(
                        "Audio: SB16 restrapped to BLASTER (IRQ{} DMA{} HDMA{})",
                        got.irq, got.dma8, dma16,
                    ),
                    None => crate::compact_println!(
                        "Audio: SB16 restrapped to BLASTER (IRQ{} DMA{})",
                        got.irq, got.dma8,
                    ),
                }
            } else {
                match got.dma16 {
                    Some(dma16) => crate::compact_println!(
                        "Audio: SB16 kept IRQ{} DMA{} HDMA{} (strap write refused) — relaying to BLASTER's IRQ{} DMA{}",
                        got.irq, got.dma8, dma16, want.irq, want.dma8,
                    ),
                    None => crate::compact_println!(
                        "Audio: SB16 kept IRQ{} DMA{} (strap write refused) — relaying to BLASTER's IRQ{} DMA{}",
                        got.irq, got.dma8, want.irq, want.dma8,
                    ),
                }
            }
        }
        // Only a DOS-owned native SB needs its hardware IRQ. Mixer ownership
        // polls DMA position, so routing its completion line would create a
        // wakeup and acknowledgement path with no accounting purpose.
        if matches!(platform.audio, crate::kernel::platform::Audio::NativeSb) {
            machine.isa_enable_irq(card.irq);
            crate::compact_println!("Audio: SB IRQ{} routed", card.irq);
        }

        // Judge the H-declaration against the acting straps — the restrap just
        // above may have enabled the 16-bit channel.
        if card.dma16.is_none()
            && blaster
                .split(|&b| b == b' ')
                .any(|t| t.first().is_some_and(|c| c.eq_ignore_ascii_case(&b'H')))
        {
            crate::compact_println!("Audio: BLASTER declares a 16-bit channel but this card has none");
        }
    }
    // Reconciliation done: settle who the card belongs to. In mixer mode the
    // sink takes it and keeps it; otherwise the sink is built without one and
    // the card travels — into whichever DOS thread holds the console, and back
    // out when that thread gives up focus or exits, exactly as the display
    // token does.
    if let Some(card) = sb_card.as_mut() {
        crate::kernel::platform::prepare_sb_dma(card);
    }
    let for_sink = matches!(platform.audio,
        crate::kernel::platform::Audio::SbSink
            | crate::kernel::platform::Audio::EmulatedHda)
        .then(|| sb_card.take())
        .flatten();

    // Take the selected output capability into runtime ownership. `None` is a
    // silent runtime, not a dummy sink.
    let sink = crate::kernel::sound::Sink::new(machine, audio, for_sink);
    init_console_pipe();
    PreparedAudio {
        master_env,
        sb_card,
        sink,
    }
}

/// Enable a late kernel serial mirror requested by RETROOS.INI. Firmware-free
/// launchers such as 86Box cannot supply a Multiboot or fw_cfg command line,
/// but RETROOS.INI is available before the first DOS personality starts. Early
/// boot messages remain in klog; all subsequent diagnostics are mirrored to
/// the selected UART.
fn configure_config_serial(boot: &crate::BootConfig, master_env: &[u8]) {
    if boot.serial_console_port.is_some() {
        return;
    }
    let Some(value) = crate::kernel::dos::config_var(master_env, b"SERIAL") else {
        return;
    };
    let Some(value) = value.split(|byte| *byte == b' ').next() else {
        return;
    };
    let Some(port) = arch_abi::ComPort::parse_ascii(value) else {
        crate::compact_println!("serial: invalid RETROOS.INI SERIAL value");
        return;
    };
    if crate::kernel::serial_log::init(port) {
        crate::compact_println!("serial: {:?} logging enabled from RETROOS.INI", port);
    } else {
        crate::compact_println!("serial: {:?} unavailable", port);
    }
}

/// Enable the command/reply diagnostic UART. Firmware (`mcp=` on the command
/// line, or fw_cfg `opt/mcp`) wins over RETROOS.INI `MCP=`. The port must not
/// share the ambient log UART: the stream may contain arbitrary
/// bytes.
fn configure_serial_control<A: crate::Core>(machine: &mut A, boot: &crate::BootConfig, master_env: &[u8]) {
    if let Some(port) = boot.mcp_port {
        start_serial_control(machine, boot, master_env, port);
        return;
    }
    let Some(value) = crate::kernel::dos::config_var(master_env, b"MCP") else {
        return;
    };
    let Some(value) = value.split(|byte| *byte == b' ').next() else {
        return;
    };
    let Some(port) = arch_abi::ComPort::parse_ascii(value) else {
        crate::compact_println!("serial-control: invalid RETROOS.INI MCP value");
        return;
    };
    start_serial_control(machine, boot, master_env, port);
}

fn config_serial_port(master_env: &[u8]) -> Option<arch_abi::ComPort> {
    crate::kernel::dos::config_var(master_env, b"SERIAL")
        .and_then(|value| value.split(|byte| *byte == b' ').next())
        .and_then(arch_abi::ComPort::parse_ascii)
}

fn start_serial_control<A: crate::Core>(machine: &mut A, boot: &crate::BootConfig, master_env: &[u8], port: arch_abi::ComPort) {
    if boot.serial_console_port == Some(port)
        || config_serial_port(master_env) == Some(port)
    {
        crate::compact_println!("serial-control: {:?} already has another owner", port);
        return;
    }
    if crate::kernel::serial_control::init(machine, port) {
        crate::compact_println!("serial-control: {:?} enabled at 115200 8N1", port);
    } else {
        crate::compact_println!("serial-control: {:?} unavailable", port);
    }
}

/// Freeze the machine facts before any subsystem derives policy from them.
#[inline(never)]
fn discover_platform<A: crate::Core>(
    machine: &mut A,
    boot: &crate::BootConfig,
) -> crate::kernel::platform::ProbedPlatform {
    crate::kernel::platform::probe(machine, boot)
}

/// Consume the probed display capability and leave the persistent BIOS
/// workspace in the caller's final slot.
#[inline(never)]
fn select_display<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    display: crate::kernel::display::Display,
) -> crate::kernel::console::Console {
    let vbe_mode = display
        .vga_capability()
        .and_then(|native| native.bios_discover_vbe(machine, bios_workspace));
    crate::kernel::platform::set_vbe_mode(vbe_mode);
    crate::kernel::dos::reserve_live_vram(bios_workspace.curated_modes());
    crate::kernel::platform::set_voodoo_vbe_mode(
        bios_workspace.curated_modes(),
        !display.is_headless(),
    );
    let display = match display.into_native_capability() {
        Ok(native) => crate::kernel::display::Display::new_selected(
            machine,
            bios_workspace,
            native,
        ),
        Err(display) => display,
    };
    let (width, height) = display.composition_size(640, 480);
    crate::kernel::windows::set_screen_size(width, height);
    crate::kernel::console::Console::new(display)
}

#[inline(never)]
fn load_midi_bank<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    screen: &mut crate::kernel::console::Console,
    audio: crate::kernel::platform::Audio,
) {
    // Native SB uses the real MPU and only needs this bank if its owner later
    // switches to kernel mixing. A silent machine has no output for it.
    if !matches!(audio,
        crate::kernel::platform::Audio::NativeSb
            | crate::kernel::platform::Audio::EmulatedSilent)
    {
        crate::screenln!(screen => machine, bios_workspace; "Loading General MIDI bank...");
        crate::kernel::midi_bank::load_from_c_root(crate::kernel::dos::c_root().as_bytes());
        crate::screenln!(screen => machine, bios_workspace; "General MIDI bank load complete");
    }
}

/// Apply the owner's disk-write policy before any `Volume` borrows a disk.
/// Whether a disk is precious cannot be inferred from its controller or host.
#[inline(never)]
fn apply_disk_policy(
    mut disks: alloc::vec::Vec<&'static dyn crate::kernel::block::Disk>,
    ram_overlay: bool,
    screen: &mut crate::kernel::console::Console,
) -> alloc::vec::Vec<&'static dyn crate::kernel::block::Disk> {
    if ram_overlay {
        crate::screenln!(
            screen,
            "Disk writes: volatile RAM overlay (ram-overlay) — changes will NOT persist"
        );
        for disk in &mut disks {
            *disk = alloc::boxed::Box::leak(alloc::boxed::Box::new(
                crate::kernel::block::overlay::RamOverlay::wrap(*disk),
            ));
        }
    } else {
        crate::screenln!(
            screen,
            "\x1b[91mDisk writes: PERSISTENT\x1b[0m — pass `ram-overlay` to protect the disk"
        );
    }
    disks
}

struct BootMounts {
    modules: crate::multiboot::ModuleVolumes,
    config: Option<crate::kernel::mount_config::Config>,
}

/// Establish the complete mount namespace. Disk and partition discovery are
/// boot temporaries and are dropped before audio and guest construction.
#[inline(never)]
fn prepare_storage<A: crate::Core>(
    machine: &mut A,
    boot: &crate::BootConfig,
    disks: alloc::vec::Vec<&'static dyn crate::kernel::block::Disk>,
    bundle: BootMounts,
    screen: &mut crate::kernel::console::Console,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
) {
    crate::kernel::dos::set_c_root(boot.c_root());

    crate::compact_screenln!(screen, "Filesystems: scanning partition tables...");
    let mut parts = alloc::vec::Vec::new();
    for disk in disks {
        let whole = crate::kernel::block::Volume::whole(disk);
        let partitions = crate::kernel::block::partition::scan(whole);
        if partitions.is_empty() {
            // Unpartitioned filesystem media ("superfloppies") have no table;
            // the same filesystem probes below decide whether to accept them.
            parts.push(crate::kernel::block::partition::Partition {
                volume: whole,
                kind: crate::kernel::block::partition::PartKind::Other(0),
            });
        } else {
            parts.extend(partitions);
        }
    }
    crate::compact_screenln!(screen, "Filesystems: {} partition(s) found", parts.len());

    mount_filesystems(&parts, screen, bundle.modules, bundle.config, boot);
    screen.present(machine, bios_workspace);

    // Stable empty proxies let the OSD insert and eject media later.
    crate::kernel::fs::cdrom::init();
    crate::kernel::fs::floppy::init();
}

/// Build one namespace from physical volumes and optional RAM boot content.
#[inline(never)]
fn mount_filesystems(
    parts: &[crate::kernel::block::partition::Partition],
    screen: &mut crate::kernel::console::Console,
    modules: crate::multiboot::ModuleVolumes,
    early_config: Option<crate::kernel::mount_config::Config>,
    boot: &crate::BootConfig,
) {
    use crate::kernel::block::partition::PartKind;
    crate::compact_screenln!(screen, "Filesystems: probing ext4/FAT volumes...");
    let volumes: alloc::vec::Vec<_> = parts.iter()
        .filter(|p| p.kind != PartKind::BootBundle)
        .filter_map(|p| {
            let mut volume = FilesystemVolume::probe(crate::kernel::block::cache::volume(p.volume))?;
            volume.is_esp = p.kind == PartKind::EfiSystem;
            Some(volume)
        }).collect();
    crate::compact_screenln!(screen, "Filesystems: {} supported partition(s)", volumes.len());
    // GRUB supplies explicit storage policy. The older native bootloader has
    // no INI module transport; retain its directory-backed development images.
    let selected = if let Some(config) = early_config {
        let (bundle, home) = config.select_bundle(modules.root, &volumes)
            .unwrap_or_else(|e| lib::compact_panic!("BOOT.INI: {}", e));
        Some((bundle, config, home))
    } else {
        let source = modules.root.or_else(|| volumes.iter().find(|v|
            crate::kernel::mount_config::read_bundle(**v).ok().flatten().is_some()).copied());
        source.and_then(|bundle| crate::kernel::mount_config::read_bundle(bundle)
            .unwrap_or_else(|e| lib::compact_panic!("BOOT.INI: {}", e))
            .map(|(config, home)| (bundle, config, home)))
    };
    if let Some((bundle, config, home)) = selected {
        crate::kernel::mount_editor::init_editor(&volumes, &config, boot);
        crate::kernel::mount_config::apply(&config, bundle, home, &volumes, boot.ram_overlay, modules.extra)
            .unwrap_or_else(|e| lib::compact_panic!("BOOT.INI mounts: {}", e));
        mount_kernel_log_fs();
        if let Some(bytes) = modules.config.as_ref() {
            let user = crate::kernel::user_config::Config::parse(bytes)
                .unwrap_or_else(|e| lib::compact_panic!("RETROOS.INI: {}", e));
            let disk_settings = config.mounts.iter().any(|m| m.drive == Some(b'C') && m.source != "bundle");
            expose_user_config(bytes, disk_settings);
            if let Some(mode) = user.dos_scaling { crate::kernel::display::set_dos_scaling(mode); }
            crate::kernel::linux::environment::configure(user.linux_environment);
            crate::kernel::wifi::configure(user.wifi);
            *BOOT_ENV.lock() = Some(user.environment);
        }
        return;
    }
    lib::compact_panic!("No boot bundle with BOOT.INI available");
}

/// The supplied user INI is visible to COMMAND.COM and application launch policy.
/// A persistent C: file keeps its original backing; USB uses an editable RAM copy.
fn expose_user_config(bytes: &[u8], disk_settings: bool) {
    let path = [crate::kernel::dos::c_root().as_bytes(), b"RETROOS/RETROOS.INI"].concat();
    if disk_settings && let Some(file) = vfs::open_backing(&path) {
        file.close();
        return;
    }
    let fs = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
    let node = fs.create(b"RETROOS.INI").expect("user configuration file");
    assert_eq!(fs.write(node.handle, 0, bytes), bytes.len() as i32);
    fs.clunk(node.handle);
    vfs::mount(b"userconfig/", fs);
    vfs::hide_mount(b"userconfig/");
    vfs::bind(alloc::boxed::Box::leak(path.into_boxed_slice()), b"userconfig/RETROOS.INI");
}

fn mount_kernel_log_fs() {
    vfs::mount_readonly(b"proc/sys/kernel/random/", &crate::kernel::fs::proc_sys::RANDOM_SYSCTL);
    vfs::mount_union(b"dev/", &crate::kernel::fs::devices::DEVICES);
    vfs::mount_union(b"proc/", &crate::kernel::klog::KLOG_FS);
    vfs::mount_union_readonly(b"proc/", &crate::kernel::fs::processes::PROCESSES);

    let c_root = crate::kernel::dos::c_root();
    let c_root = c_root.as_bytes();
    if !c_root.is_empty() {
        let dos_proc_prefix: &'static [u8] =
            alloc::boxed::Box::leak([c_root, b"proc/"].concat().into_boxed_slice());
        vfs::mount_union(dos_proc_prefix, &crate::kernel::klog::KLOG_FS);
    }
}

/// Startup policy is parsed once from RETROOS.INI before guest construction.
static BOOT_ENV: spin::Mutex<Option<alloc::vec::Vec<u8>>> = spin::Mutex::new(None);

fn load_master_env() -> alloc::vec::Vec<u8> {
    if let Some(env) = BOOT_ENV.lock().as_ref() { return env.clone(); }
    // Directory-backed and hosted boots use the same INI format.
    let root = crate::kernel::dos::c_root();
    let root = root.as_bytes();
    let path = [root, b"RETROOS/RETROOS.INI"].concat();
    match crate::kernel::exec::load_file_resolved(&path) {
        Ok(bytes) => {
            let user=crate::kernel::user_config::Config::parse(&bytes)
                .unwrap_or_else(|error| lib::compact_panic!("RETROOS.INI: {}", error));
            if let Some(mode) = user.dos_scaling { crate::kernel::display::set_dos_scaling(mode); }
            crate::kernel::linux::environment::configure(user.linux_environment);
            crate::kernel::wifi::configure(user.wifi);
            user.environment
        },
        Err(_) => alloc::vec![0, 0],
    }
}

/// Select shared regional policy and OEM encoding before building DOS fonts.
fn configure_locale(env: &[u8]) {
    if let Some(raw) = crate::kernel::dos::config_var(env, b"LOCALE") {
        let valid = core::str::from_utf8(trim_ascii(raw)).ok().is_some_and(lib::locale::select);
        if !valid { crate::compact_println!("Invalid RETROOS.INI LOCALE (available: en-US, ru-RU, pl-PL, de-DE, it-IT, nl-NL)"); }
    }
    let profile = lib::locale::current();
    lib::locale::set_system_oem(profile.oem);
    crate::compact_println!("Locale: {} (ANSI {}, OEM {})", profile.tag, profile.ansi, profile.oem);
    lib::keyboard::select(profile.keyboard);
    if let Some(raw) = crate::kernel::dos::config_var(env, b"KEYBOARD") {
        let valid = core::str::from_utf8(trim_ascii(raw)).ok().is_some_and(lib::keyboard::select);
        if !valid { crate::compact_println!("Invalid RETROOS.INI KEYBOARD (available: us, de, it, ru, pl)"); }
    }
    crate::compact_println!("Keyboard: {}", lib::keyboard::current().name());
    let Some(raw) = crate::kernel::dos::config_var(env, b"CODEPAGE") else { return };
    let id = core::str::from_utf8(trim_ascii(raw)).ok()
        .and_then(|value| value.parse::<u16>().ok());
    match id.and_then(lib::codepage::codepage) {
        Some(page) => {
            lib::locale::set_system_oem(page.id);
            crate::compact_println!("DOS code page: {}", page.id);
        }
        None => crate::compact_println!(
            "Invalid RETROOS.INI CODEPAGE (available: 437, 850, 852, 866)"),
    }
}

/// START is one executable plus its command tail, with paths relative to C:.
/// DOS C:\ paths and absolute VFS paths are also accepted.
fn startup_command(env: &[u8], root: &[u8]) -> Option<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)> {
    let raw = crate::kernel::dos::config_var(env, b"START")
        .map(trim_ascii).filter(|v| !v.is_empty())?;
    let end = raw.iter().position(u8::is_ascii_whitespace).unwrap_or(raw.len());
    let program = &raw[..end];
    let tail = trim_ascii(&raw[end..]).to_vec();
    let normalized: alloc::vec::Vec<u8> = program.iter()
        .map(|&b| if b == b'\\' { b'/' } else { b }).collect();
    let path = if normalized.len() >= 2 && normalized[..2].eq_ignore_ascii_case(b"C:") {
        let relative = normalized[2..].strip_prefix(b"/").unwrap_or(&normalized[2..]);
        [root, relative].concat()
    } else if program.starts_with(b"/") {
        normalized
    } else {
        [root, normalized.strip_prefix(b"/").unwrap_or(&normalized)].concat()
    };
    Some((path, tail))
}

/// `SB_AUDIO=native <irq> <dma8>` — the wiring an owner declares for a card
/// that cannot report its own (pre-SB16). `None` when absent or malformed.
fn parse_sb_wiring(v: &[u8]) -> Option<crate::kernel::drivers::sb16::SbWiring> {
    let mut it = v.split(|&b| b == b' ').filter(|t| !t.is_empty()).skip(1);
    let irq = parse_u8(it.next()?)?;
    let dma8 = parse_u8(it.next()?)?;
    Some(crate::kernel::drivers::sb16::SbWiring {
        irq,
        dma8,
        dma16: None,
    })
}

fn parse_u8(s: &[u8]) -> Option<u8> {
    let mut n: u32 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n * 10 + (b - b'0') as u32;
    }
    (!s.is_empty() && n < 256).then_some(n as u8)
}

/// The `A` token of a BLASTER string, as a port number.
fn blaster_base(v: &[u8]) -> Option<u16> {
    for tok in v.split(|&b| b == b' ').filter(|t| !t.is_empty()) {
        if tok[0].eq_ignore_ascii_case(&b'A') {
            let mut n: u16 = 0;
            for &c in &tok[1..] {
                n = n.checked_mul(16)?.checked_add((c as char).to_digit(16)? as u16)?;
            }
            return Some(n);
        }
    }
    None
}

/// BLASTER resources requested when configuring an ISA PnP card.
fn blaster_resources(value: &[u8]) -> Option<crate::kernel::drivers::isapnp::SbResources> {
    let mut mpu = 0x330;
    for token in value.split(|b| b.is_ascii_whitespace()).filter(|t| !t.is_empty()) {
        if token[0].eq_ignore_ascii_case(&b'P') {
            mpu = token[1..].iter().try_fold(0u16, |n, &b|
                n.checked_mul(16)?.checked_add((b as char).to_digit(16)? as u16))?;
        }
    }
    Some(crate::kernel::drivers::isapnp::SbResources {
        base: blaster_base(value)?, mpu, wiring: blaster_wiring(value)?,
    })
}

/// BLASTER's I/D/H tokens as a wiring triple — what the owner wants the card
/// strapped to. None if I or D is missing (H is optional: pre-SB16 declares).
fn blaster_wiring(v: &[u8]) -> Option<crate::kernel::drivers::sb16::SbWiring> {
    let mut irq = None;
    let mut dma8 = None;
    let mut dma16 = None;
    for tok in v.split(|&b| b == b' ').filter(|t| !t.is_empty()) {
        let num = || -> Option<u8> {
            let mut n: u8 = 0;
            for &c in &tok[1..] {
                n = n
                    .checked_mul(10)?
                    .checked_add((c as char).to_digit(10)? as u8)?;
            }
            Some(n)
        };
        match tok[0].to_ascii_uppercase() {
            b'I' => irq = num(),
            b'D' => dma8 = num(),
            b'H' => dma16 = num(),
            _ => {}
        }
    }
    Some(crate::kernel::drivers::sb16::SbWiring {
        irq: irq?,
        dma8: dma8?,
        dma16,
    })
}

/// Allocate the console stdin pipe (keyboard → Linux stdin). The kernel
/// itself is the writer (via process_key during the event loop drain), so
/// register a phantom writer permanently — without it, has_writers returns
/// false and the first read on fd 0 reports EOF immediately, which makes
/// busybox/sh bail out at startup.
fn init_console_pipe() {
    let console_pipe = crate::kernel::kpipe::alloc().expect("Failed to allocate console pipe");
    crate::kernel::kpipe::add_writer(console_pipe);
    crate::kernel::thread::set_console_pipe(console_pipe);
}

/// Run what the boot asked for: the headless `-fw_cfg opt/cmdline` program
/// sequence (shut down after), or the configurable interactive startup loop.
fn is_kernel_launch_directive(key: &[u8]) -> bool {
    arch_abi::cmdline::key_eq(key, b"serial")
        || arch_abi::cmdline::key_eq(key, b"mcp")
}

#[cfg(test)]
mod launch_directive_tests {
    use super::is_kernel_launch_directive;

    #[test]
    fn startup_command_uses_configured_path_and_arguments() {
        let root = b"/home/retroos/";
        let env = b"START=C:\\RETROOS\\COMMAND.COM /C echo hello\0\0";
        let (path, tail) = super::startup_command(env, root).unwrap();
        assert_eq!(path, b"/home/retroos/RETROOS/COMMAND.COM");
        assert_eq!(tail, b"/C echo hello");
        assert_eq!(super::startup_command(b"START=TOOLS\\APP.COM arg\0", root),
            Some((b"/home/retroos/TOOLS/APP.COM".to_vec(), b"arg".to_vec())));
        assert_eq!(super::startup_command(b"START=/usr/bin/dash -i\0", root),
            Some((b"/usr/bin/dash".to_vec(), b"-i".to_vec())));
    }

    #[test]
    fn startup_command_requires_an_explicit_program() {
        for env in [b"".as_slice(), b"START=   \0".as_slice()] {
            assert_eq!(super::startup_command(env, b"/home/retroos/"), None);
        }
    }

    #[test]
    fn serial_directive_is_not_treated_as_a_program() {
        let segment = arch_abi::cmdline::segments(b"serial=com2;mcp=com1;TESTS/X.COM arg")
            .nth(2)
            .unwrap();
        let launch = arch_abi::cmdline::launch(segment, is_kernel_launch_directive).unwrap();
        assert_eq!(launch.program(), b"TESTS/X.COM");
        let mut args = [0u8; 8];
        let len = launch.write_arguments(&mut args);
        assert_eq!(&args[..len], b"arg");
    }
}

#[allow(clippy::too_many_arguments)]
fn run<A: crate::Core>(
    machine: &mut A,
    boot: &crate::BootConfig,
    master_env: &[u8],
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    dos_template: &mut crate::kernel::dos::DosTemplate<A>,
    threads: &mut thread::ThreadTable<A>,
    mut screen: crate::kernel::console::Console,
    mut sb: Option<crate::kernel::drivers::sb16::Sb16>,
    mut sink: Option<crate::kernel::sound::Sink>,
) -> ! {
    if boot.boot_log_only {
        // Snapshot before replaying selected lines so the replay cannot feed
        // back into itself or overwrite the original boot evidence.
        let mut log = alloc::vec![0; klog::byte_len() as usize];
        let len = klog::read(0, &mut log);
        log.truncate(len);
        let saved = crate::kernel::klog::save_boot_snapshot(machine);
        lib::term::term().clear();
        crate::compact_screenln!(&mut screen, "RetroOS boot diagnostics (startup disabled)");
        for line in log.split(|&byte| byte == b'\n') {
            if [b"xHCI:".as_slice(), b"IRQ: no i8042", b"Storage:",
                b"Filesystems:", b"C: backing", b"DOS C:", b"ISA LPC:", b"ISA PnP:", b"sb:"]
                .iter().any(|prefix| line.starts_with(prefix)) {
                crate::compact_screenln!(&mut screen,
                    "{}", core::str::from_utf8(line).unwrap_or("?"));
            }
        }
        match saved {
            Ok(()) => {
                let filename = crate::kernel::klog::saved_filename();
                crate::compact_screenln!(&mut screen, "Boot log saved to C:\\{}",
                    core::str::from_utf8(&filename).unwrap_or("?"));
            }
            Err(error) => crate::compact_screenln!(&mut screen,
                "Boot log: could not save on C: (error {})", error),
        }
        if boot.ram_overlay {
            crate::compact_screenln!(&mut screen, "Protected disk: log writes stay in RAM.");
        }
        crate::compact_screenln!(&mut screen, "Stopped for photo. Restart to boot normally.");
        screen.present(machine, bios_workspace);
        machine.halt_forever();
    }

    // What to run headlessly, from whichever channel the backend has. QEMU and
    // the hosted interpreter pass a cmdline through `opt/cmdline`; 86Box and
    // Bochs have NO such channel — `--cmd` was silently ignored there, so every
    // "probe run" on the one backend that models a real SB16 faithfully booted
    // the normal image and sat at DN. `TEST=` in RETROOS.INI is the channel that
    // needs no hypervisor cooperation: it travels in the image, so it works on
    // every backend and on real metal too. Same sequence, same shutdown after.
    let cmdline = boot
        .cmdline()
        .or_else(|| crate::kernel::dos::config_var(master_env, b"TEST"));
    if let Some(raw) = cmdline {
        // CWD: explicit `opt/cwd` key wins; else fall back to each program's
        // own directory.
        let explicit_cwd = boot.cwd().map(trim_ascii);

        for segment in arch_abi::cmdline::segments(raw) {
            let Some(launch) = arch_abi::cmdline::launch(segment, is_kernel_launch_directive)
            else {
                continue;
            };
            let path = launch.program();

            // Build the DOS PSP tail from the filtered token stream. The
            // protocol reserves 126 bytes for the tail; Psp::set_cmdline
            // applies the same bound when installing it.
            let mut tail_buf = [0u8; 126];
            let tail_len = launch.write_arguments(&mut tail_buf);
            let tail = &tail_buf[..tail_len];

            let cwd: &[u8] = match explicit_cwd {
                Some(c) => c,
                None => {
                    let cwd_end = path.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
                    &path[..cwd_end]
                }
            };
            crate::screenln!(
                &mut screen,
                "Starting {} {} (cwd={})...",
                core::str::from_utf8(path).unwrap_or("?"),
                core::str::from_utf8(tail).unwrap_or(""),
                core::str::from_utf8(cwd).unwrap_or("?")
            );
            (screen, sb) = run_program_with_screen(
                machine,
                bios_workspace,
                dos_template,
                threads,
                path,
                tail,
                cwd,
                master_env,
                boot.debug_watch,
                screen,
                sb,
                &mut sink,
            );
        }
        if profile_enabled() {
            print_profile();
        }
        crate::compact_screenln!(&mut screen, "All commands done — shutting down.");
        crate::kernel::klog::sync_live();
        if crate::kernel::vfs::shutdown_all() < 0 {
            crate::compact_screenln!(&mut screen, "Storage sync failed before shutdown.");
        }
        crate::kernel::drivers::hda::emergency_quiesce(); // codec must not ride into poweroff unparked
        screen.present(machine, bios_workspace);
        machine.shutdown();
    }

    // COMMAND.COM is prebuilt (in-OS TCC at image-build time —
    // //tools/command:command_com) and ships at C:\RETROOS\COMMAND.COM, which is
    // where COMSPEC points. The per-boot self-build from
    // BOOT\SRC\COMMAND.C is gone with it; the BCC EXEC-path exercise it
    // doubled as lives on in test/dpmi_smoke.sh.

    crate::compact_screenln!(&mut screen, "Welcome to RetroOS! F12 opens the host monitor.");

    let c_root = crate::kernel::dos::c_root();
    let Some((start_path, start_tail)) = startup_command(master_env, c_root.as_bytes()) else {
        crate::compact_screenln!(&mut screen, "Set [system] start= in C:\\RETROOS\\RETROOS.INI to choose a startup program.");
        let _ = crate::kernel::klog::save_boot_snapshot(machine);
        screen.present(machine, bios_workspace);
        machine.halt_forever();
    };
    crate::compact_screenln!(&mut screen, "Starting {}...",
        core::str::from_utf8(&start_path).unwrap_or("?"));
    match crate::kernel::klog::save_boot_snapshot(machine) {
        Ok(()) => {
            let filename = crate::kernel::klog::saved_filename();
            crate::compact_screenln!(&mut screen, "Boot log saved to C:\\{}",
                core::str::from_utf8(&filename).unwrap_or("?"));
            if crate::kernel::klog::start_live_capture().is_ok() {
                crate::kernel::klog::sync_live();
            }
        }
        Err(error) => crate::compact_screenln!(&mut screen,
            "Boot log: could not save on C: (error {})", error),
    }
    loop {
        (screen, sb) = run_program_with_screen(
            machine,
            bios_workspace,
            dos_template,
            threads,
            &start_path,
            &start_tail,
            b"",
            master_env,
            boot.debug_watch,
            screen,
            sb,
            &mut sink,
        );
        crate::compact_screenln!(&mut screen, "Startup program exited, restarting...");
    }
}

#[allow(clippy::too_many_arguments)]
fn run_program_with_screen<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    dos_template: &mut crate::kernel::dos::DosTemplate<A>,
    threads: &mut thread::ThreadTable<A>,
    path: &[u8],
    cmdline_tail: &[u8],
    cwd: &[u8],
    env: &[u8],
    debug_watch: Option<(u32, u32)>,
    screen: crate::kernel::console::Console,
    sb: Option<crate::kernel::drivers::sb16::Sb16>,
    sink: &mut Option<crate::kernel::sound::Sink>,
) -> (
    crate::kernel::console::Console,
    Option<crate::kernel::drivers::sb16::Sb16>,
) {
    crate::compact_dbg_println!("boot launch: releasing console");
    crate::kernel::klog::sync_live();
    let (card, display) = screen.release(machine, bios_workspace);
    crate::compact_dbg_println!("boot launch: console released");
    crate::kernel::klog::sync_live();
    let (display, sb) = run_program(
        machine,
        bios_workspace,
        dos_template,
        threads,
        path,
        cmdline_tail,
        cwd,
        env,
        debug_watch,
        display,
        sb,
        sink,
    );
    (
        crate::kernel::console::Console::acquire(machine, card, display),
        sb,
    )
}

/// Load and run a single cmdline program until it exits. ELF binaries run
/// through the Linux loader (a fresh process thread); `.COM` / MZ `.EXE`
/// through the DOS VM86 loader. `cmdline_tail`/`env` apply only to the DOS
/// path (PSP:0080h cmdline + environment).
#[allow(clippy::too_many_arguments)]
fn run_program<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    dos_template: &mut crate::kernel::dos::DosTemplate<A>,
    threads: &mut thread::ThreadTable<A>,
    path: &[u8],
    cmdline_tail: &[u8],
    cwd: &[u8],
    env: &[u8],
    debug_watch: Option<(u32, u32)>,
    display: crate::kernel::display::Display,
    sb: Option<crate::kernel::drivers::sb16::Sb16>,
    sink: &mut Option<crate::kernel::sound::Sink>,
) -> (
    crate::kernel::display::Display,
    Option<crate::kernel::drivers::sb16::Sb16>,
) {
    let (tid, display) = prepare_program(
        machine,
        bios_workspace,
        dos_template,
        threads,
        path,
        cmdline_tail,
        cwd,
        env,
        debug_watch,
        display,
    );
    event_loop(machine, bios_workspace, threads, tid, sb, sink, display)
}

/// Load and install a program, returning only the live execution identity and
/// display capability.  File buffers, argv construction, and loader scratch
/// are gone before the event loop is entered.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn prepare_program<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    dos_template: &mut crate::kernel::dos::DosTemplate<A>,
    threads: &mut thread::ThreadTable<A>,
    path: &[u8],
    cmdline_tail: &[u8],
    cwd: &[u8],
    env: &[u8],
    debug_watch: Option<(u32, u32)>,
    display: crate::kernel::display::Display,
) -> (usize, Option<crate::kernel::display::Display>) {
    use crate::kernel::{dos, exec};

    // A batch file is input to COMMAND.COM, not a flat .COM image.  The DOS
    // EXEC path already makes this distinction, but top-level launches (DN's
    // app launcher and hosted --cmd) arrive here directly.  Loading the BAT
    // bytes as a COM program executes its text and then runs through zeroed
    // memory.  Translate the requested VFS path to an absolute DOS path so it
    // remains valid when the caller also supplied that file's directory as cwd.
    let is_batch = path.len() >= 4
        && path[path.len() - 4..].eq_ignore_ascii_case(b".BAT");
    let mut launch_path = path.to_vec();
    let mut launch_tail = cmdline_tail.to_vec();
    if is_batch {
        let mut dos_path = [0u8; dos::DFS_PATH_MAX];
        let dos_len = dos::vfs_to_dos(path, &mut dos_path);
        launch_path = [dos::c_root().as_bytes(), b"RETROOS/COMMAND.COM"].concat();
        launch_tail = b"/C ".to_vec();
        launch_tail.extend_from_slice(&dos_path[..dos_len]);
        if !cmdline_tail.is_empty() {
            launch_tail.push(b' ');
            launch_tail.extend_from_slice(cmdline_tail);
        }
    }

    // A cmdline path is user-facing: accept both a full VFS path and a DOS
    // C:-relative one (the common `--cmd GAMES/...` form — C: = c_root, same
    // resolution the DOS personality applies to the program's own file I/O).
    crate::compact_dbg_println!("boot launch: loading {}", core::str::from_utf8(&launch_path).unwrap_or("?"));
    crate::kernel::klog::sync_live();
    let (buf, loaded_path) = match exec::load_executable_resolved(&launch_path) {
        Ok(buf) => (buf, launch_path.clone()),
        Err(_) => {
            let path = [crate::kernel::dos::c_root().as_bytes(), &launch_path].concat();
            let buf = exec::load_executable_resolved(&path)
                .unwrap_or_else(|_| lib::compact_panic!("{} not found", core::str::from_utf8(&launch_path).unwrap_or("?")));
            (buf, path)
        }
    };
    crate::compact_dbg_println!("boot launch: file loaded ({} bytes)", buf.file_size());
    crate::kernel::klog::sync_live();
    // argv = path + the cmdline tail split into words. The ELF/Linux path
    // consumes the full argv (`--cmd "/usr/bin/dash -c 'echo hi'"` must reach
    // dash as ["-c", "echo hi"]); DOS ignores the extra entries and gets the
    // raw tail as PSP:0080h instead. Quotes group words, nothing more — the
    // launcher is not a shell.
    let mut args = alloc::vec![launch_path.clone()];
    {
        let mut word: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        let mut quote: u8 = 0;
        for &b in &launch_tail {
            match b {
                b'\'' | b'"' if quote == 0 => quote = b,
                b if quote != 0 && b == quote => quote = 0,
                b' ' if quote == 0 => {
                    if !word.is_empty() {
                        args.push(core::mem::take(&mut word));
                    }
                }
                b => word.push(b),
            }
        }
        if !word.is_empty() {
            args.push(word);
        }
    }
    let cmdline_tail = launch_tail;
    let cwd = cwd.to_vec();
    let env = crate::kernel::locale::process_environment(env);

    // No screen handoff bookkeeping: on-screen kernel text requires the
    // `Console` value, which our caller holds and does not touch until this
    // program's world ends — so kernel logs cannot trample user-space pixel
    // data when the program is in graphics mode (CGA modes use B8000 as a
    // pixel framebuffer, identical address to text-mode char+attr storage).
    // dos_putchar's direct VGA writes are the program's own output, not
    // kernel text, and keep working for text-mode programs.

    machine.set_debug_watch(None);

    // Format-detect: protected-mode native formats get their personalities;
    // everything else is DOS. (The
    // cmdline launcher used to force every program through the DOS loader,
    // which silently load_com'd an ELF and ran its header as VM86 garbage.)
    crate::compact_dbg_println!("boot launch: constructing program thread");
    crate::kernel::klog::sync_live();
    let tid = match exec::detect_format(&buf, &launch_path) {
        exec::BinaryFormat::Elf => launch_elf(machine, threads, buf, &launch_path, args, &cwd),
        exec::BinaryFormat::Lx => launch_os2(machine, threads, buf.into_bytes(), &launch_path, &cwd, &env, &cmdline_tail),
        exec::BinaryFormat::Ne => launch_win16(machine, threads, buf.into_bytes(), &launch_path, &cwd, &cmdline_tail),
        exec::BinaryFormat::Pe => launch_windows(machine, threads, buf.into_bytes(), &loaded_path, &env),
        _ => dos::run_init_program(
            machine,
            dos_template,
            threads,
            buf.into_bytes(),
            args,
            cmdline_tail,
            cwd,
            env,
        ),
    };
    crate::compact_dbg_println!("boot launch: program thread ready (tid={})", tid);
    crate::kernel::klog::sync_live();

    // The initial program owns the console outright (nothing to repaint) and
    // gets its port permissions from policy, not from boot-time leftovers.
    crate::kernel::focus::adopt(tid);
    let display = {
        let t = thread::get_thread(threads, tid).expect("init program thread");
        t.kernel.set_comm(path); // name the boot program for the F12 picker
        t.personality
            .adopt_display(machine, bios_workspace, display)
    };
    crate::compact_dbg_println!("boot launch: display adopted");
    crate::kernel::klog::sync_live();

    if let Some((addr0, addr1)) = debug_watch {
        machine.set_debug_watch(Some((addr0, addr1)));
        if addr1 != 0 {
            crate::compact_dbg_println!(
                "[WATCH] armed write watchpoints at {:08X} and {:08X}",
                addr0,
                addr1
            );
        } else {
            crate::compact_dbg_println!("[WATCH] armed write watchpoint at {:08X}", addr0);
        }
    }
    (tid, display)
}

/// Launch an ELF as a fresh Linux process thread and return its tid: stdin is
/// the shared console pipe, stdout/stderr go to the console — mirroring the
/// hosted bare-ELF path (`host_run_elf`). The fresh empty address space is
/// already clean, so the ELF loader can write straight into it.
fn launch_elf<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    buf: crate::kernel::exec::ExecutableImage,
    path: &[u8],
    args: alloc::vec::Vec<alloc::vec::Vec<u8>>,
    cwd: &[u8],
) -> usize {
    let cpipe = thread::console_pipe();
    let tid = {
        let t = thread::create_thread(threads, machine, None, A::AddressSpace::default(), true)
            .expect("create ELF thread");
        t.kernel.fds[0] = thread::FdKind::PipeRead(cpipe);
        t.kernel.fds[1] = thread::FdKind::ConsoleOut;
        t.kernel.fds[2] = thread::FdKind::ConsoleOut;
        t.kernel.tid as usize
    };
    crate::kernel::kpipe::add_reader(cpipe);
    crate::kernel::linux::exec_elf_image_into(machine, threads, tid, &buf, path, &args, None).unwrap_or_else(
        |e| {
            lib::compact_panic!(
                "ELF exec failed ({}): errno {}",
                core::str::from_utf8(path).unwrap_or("?"),
                e
            )
        },
    );
    if let thread::Personality::Linux(linux) = &mut threads[tid].personality {
        // Startup uses an empty VFS path for the root directory; chdir("")
        // is correctly rejected by the Linux syscall interface.
        let cwd = if cwd.is_empty() { b"/".as_slice() } else { cwd };
        let status = crate::kernel::linux::do_chdir(&[], cwd, &mut linux.cwd, &mut linux.cwd_len);
        if status < 0 { lib::compact_panic!("ELF initial cwd failed: errno {}", status); }
    }
    tid
}

/// Launch a native 32-bit OS/2 LX image as a fresh process.
fn launch_os2<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    buf: alloc::vec::Vec<u8>,
    path: &[u8],
    cwd: &[u8],
    env: &[u8],
    cmdtail: &[u8],
) -> usize {
    let cpipe = thread::console_pipe();
    let tid = {
        let t = thread::create_thread(threads, machine, None, A::AddressSpace::default(), true)
            .expect("create OS/2 thread");
        t.kernel.fds[0] = thread::FdKind::PipeRead(cpipe);
        t.kernel.fds[1] = thread::FdKind::ConsoleOut;
        t.kernel.fds[2] = thread::FdKind::ConsoleOut;
        t.kernel.tid as usize
    };
    crate::kernel::kpipe::add_reader(cpipe);
    crate::kernel::os2::exec_lx_into(machine, threads, tid, buf, path, cwd, None, env, cmdtail).unwrap_or_else(
        |e| {
            lib::compact_panic!(
                "OS/2 LX exec failed ({}): errno {}",
                core::str::from_utf8(path).unwrap_or("?"),
                e
            )
        },
    );
    tid
}

/// Launch a native 32-bit Windows PE image as a fresh process.
fn launch_windows<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    buf: alloc::vec::Vec<u8>,
    path: &[u8],
    env: &[u8],
) -> usize {
    let cpipe = thread::console_pipe();
    let tid = {
        let t = thread::create_thread(threads, machine, None, A::AddressSpace::default(), true)
            .expect("create Windows thread");
        t.kernel.fds[0] = thread::FdKind::PipeRead(cpipe);
        t.kernel.fds[1] = thread::FdKind::ConsoleOut;
        t.kernel.fds[2] = thread::FdKind::ConsoleOut;
        t.kernel.tid as usize
    };
    crate::kernel::kpipe::add_reader(cpipe);
    crate::kernel::windows::exec_pe_into(machine, threads, tid, buf, path, b"", None, env)
        .unwrap_or_else(|e| {
            lib::compact_panic!(
                "Windows PE exec failed ({}): errno {}",
                core::str::from_utf8(path).unwrap_or("?"),
                e
            )
        });
    tid
}

/// Launch a native 16-bit Windows NE image as a fresh process.
fn launch_win16<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    buf: alloc::vec::Vec<u8>,
    path: &[u8],
    cwd: &[u8],
    cmdtail: &[u8],
) -> usize {
    let cpipe = thread::console_pipe();
    let tid = {
        let t = thread::create_thread(threads, machine, None, A::AddressSpace::default(), true)
            .expect("create Win16 thread");
        t.kernel.fds[0] = thread::FdKind::PipeRead(cpipe);
        t.kernel.fds[1] = thread::FdKind::ConsoleOut;
        t.kernel.fds[2] = thread::FdKind::ConsoleOut;
        t.kernel.tid as usize
    };
    crate::kernel::kpipe::add_reader(cpipe);
    crate::kernel::windows::exec_ne_into(machine, threads, tid, buf, path, cwd, None, cmdtail, &[])
        .unwrap_or_else(|e| {
            lib::compact_panic!(
                "Windows NE exec failed ({}): errno {}",
                core::str::from_utf8(path).unwrap_or("?"),
                e
            )
        });
    tid
}

/// Ring-1 kernel event loop. Returns when no threads remain.
///
/// One iteration is the whole kernel, in order: advance the running
/// thread's world (virtual time, console input, delivery), lend it the CPU,
/// canonicalize whatever came back into a `KernelAction`, and ask the
/// scheduler. Every concept lives behind its seam — `ExecutionContext`
/// (the CPU loan), `console` (input routing), `Personality` (the slice
/// hooks + event dispatch), `sched` (policy), `focus` (console ownership,
/// moved together with execution by `switch_focus_and_run` for now). The
/// loop's `display` is `Some` exactly while it is compositing Linux, OSD, or
/// state-only DOS VGA; fullscreen DOS owns the output and leaves it `None`.
fn present_desktop<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    threads: &thread::ThreadTable<A>,
    display: &mut crate::kernel::display::Display,
    windows: &mut crate::kernel::gui::WindowManager,
    sound: crate::kernel::osd::SoundView,
    dos_scanout: bool,
) {
    let extent = windows.desktop().extent();
    let compose_sample = crate::kernel::osd_profile::Sample::start(machine);
    let (canvas_width, canvas_height) = display.composition_size(
        extent.width as usize,
        extent.height as usize,
    );
    // Picker geometry is compositor policy, synchronized at the producer's
    // normal publication edge. Browsing does not schedule the highlighted
    // task: its retained surface is composed above the stack while the active
    // endpoint remains the only live producer, drawn in the corner.
    windows.sync_task_switcher(
        threads[crate::kernel::focus::focused()].window_endpoint(),
        canvas_width,
        canvas_height,
    );
    let osd_sample = crate::kernel::osd_profile::Sample::start(machine);
    if crate::kernel::osd::is_open() {
        crate::kernel::osd::set_display_output(display.output());
    }
    windows.sync_osd(
        canvas_width,
        canvas_height,
        display.composition_scale_y(canvas_height),
        display.rgb,
        sound,
        display.resident_video(),
    );
    osd_sample.finish(machine, crate::kernel::osd_profile::Stage::Osd, 0);
    let format = display.rgb;
    let terminal = crate::kernel::term::surface();
    let resolve = |endpoint: crate::kernel::gui::EndpointId,
                   key: crate::kernel::gui::SurfaceKey| {
        if endpoint == crate::kernel::linux::CONSOLE_ENDPOINT {
            return (key == crate::kernel::gui::SurfaceKey(1))
                .then(|| terminal.buffer()).flatten();
        }
        threads
            .get(endpoint.0 as usize)?
            .personality
            .surface_buffer(key, format)
    };
    let scene_sample = crate::kernel::osd_profile::Sample::start(machine);
    if display.publish_composition(machine, windows, canvas_width, canvas_height, dos_scanout, resolve) {
        scene_sample.finish(machine, crate::kernel::osd_profile::Stage::Scene, 0);
        compose_sample.finish(machine, crate::kernel::osd_profile::Stage::Compose, 0);
        return;
    }
    let frame = windows
        .compose_processes(resolve, canvas_width, canvas_height, display.rgb)
        .expect("compose process-owned surfaces");
    scene_sample.finish(machine, crate::kernel::osd_profile::Stage::Scene,
        frame.damage.iter().map(|r| r.width as usize * r.height as usize).sum());
    compose_sample.finish(machine, crate::kernel::osd_profile::Stage::Compose,
        frame.damage.iter().map(|r| r.width as usize * r.height as usize).sum());
    let present_sample = crate::kernel::osd_profile::Sample::start(machine);
    let presented = display.present_packed_regions(
        machine, bios_workspace, canvas_width, canvas_height,
        frame.pixels, &frame.damage,
    );
    present_sample.finish(machine, crate::kernel::osd_profile::Stage::Present,
        presented);
}

fn event_loop<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    threads: &mut thread::ThreadTable<A>,
    first_tid: usize,
    sb_card: Option<crate::kernel::drivers::sb16::Sb16>,
    sink: &mut Option<crate::kernel::sound::Sink>,
    mut display: Option<crate::kernel::display::Display>,
) -> (
    crate::kernel::display::Display,
    Option<crate::kernel::drivers::sb16::Sb16>,
) {
    crate::compact_dbg_println!("event_loop entered, tid={}", first_tid);
    crate::kernel::klog::sync_live();
    let mut ctx = crate::kernel::exec_ctx::ExecutionContext::seed(threads, first_tid);
    let mut parallel = crate::kernel::parallel::Parallel::new();
    let mut stats = EventStats::new(machine);
    let mut last_osd_refresh_tick = u64::MAX;
    let mut last_osd_composite_period = u64::MAX;
    let mut last_world_ns = machine.now();
    let mut exiting_display = None;
    let audio = crate::kernel::media::AudioService::new(
        crate::kernel::sound::Engine::new(sink.take(), machine.now()),
        crate::kernel::sound::Engine::due,
        crate::kernel::sound::Engine::poll,
    );
    let mut audio_source = None;
    let mut cached_sound = crate::kernel::osd::SoundView::KernelSilent;
    let mut sound_view_tick = u64::MAX;
    let mut execution_profile_on = false;
    let mut pending_events = crate::kernel::irq_dispatch::PendingEvents::default();
    // The event loop is the execution engine and sole owner of window policy.
    // A missing display means the initial DOS window holds the fullscreen
    // direct-scanout lease; otherwise the compositor starts on the desktop.
    let initial_window = crate::kernel::gui::WindowManager::primary_window(
        threads[first_tid].window_endpoint(),
    );
    let initial_presentation = if display.is_some() {
        crate::kernel::gui::Presentation::Desktop
    } else {
        crate::kernel::gui::Presentation::Fullscreen(initial_window)
    };
    let mut windows = crate::kernel::gui::WindowManager::new(initial_presentation);
    windows.focus(initial_window);
    // The machine's Sound Blaster lives in this frame for the loop's life,
    // beside the display token and for the same reason: it is one piece of
    // hardware with at most one guest owner, and the loop is what outlives
    // every owner. `None` here means a thread currently holds it — or that
    // the kernel mixer owns the card and it never travels at all.
    let mut sb_handoff = thread::get_thread(threads, first_tid)
        .and_then(|t| t.personality.adopt_sb(machine, sb_card));

    // Live KLOG writes flush the backing FAT file. DOS programs may issue one
    // INT 21h call per printed character, so flushing on every loop pass makes
    // text appear one letter at a time. Keep the ring immediate and persist it
    // at a bounded interval instead.
    const KLOG_SYNC_NS: u64 = 500_000_000;
    let mut next_klog_sync_ns = last_world_ns.saturating_add(KLOG_SYNC_NS);
    use super::alarm::{Deadlines, Periodic};
    let mut network_service = Periodic::new(last_world_ns, 1_000_000);
    let mut display_service = Periodic::new(last_world_ns, 16_666_667);
    let mut blocked_io_service = Periodic::new(last_world_ns, 1_000_000);
    let mut injected_keys = Periodic::new(last_world_ns, 1_000_000);
    let mut quantum = Periodic::new(last_world_ns, 10_000_000);
    let mut quantum_due = false;
    // Ordinary writes become visible immediately but need not force durability
    // every 100 ms. Full batches apply backpressure; explicit sync and clean
    // shutdown persist sooner. Keep unsynced background transactions bounded.
    let mut writeback = Periodic::new(last_world_ns, 5_000_000_000);
    let mut writeback_error_reported = false;
    let mut linux_timeslice_cursor = first_tid;
    let mut hardware_deadline = None;
    let mut hardware_initialized = false;

    loop {
        super::parallel::collect_finished::<A>(threads);
        let prelude_sample = super::event_profile::FileIoScope::start(super::event_profile::LOOP_PRELUDE, 0);
        let world_now_ns = machine.now();
        if !hardware_initialized || hardware_deadline.is_some_and(|end| end <= world_now_ns) {
            hardware_deadline = crate::kernel::drivers::xhci::poll_deadline(world_now_ns);
            hardware_initialized = true;
        }
        let network_active = crate::kernel::net::needs_poll();
        let network_due = network_active && network_service.consume(world_now_ns);
        let fullscreen = matches!(&threads[ctx.tid].personality,
            thread::Personality::Dos(dos) if dos.pc.vga.is_fullscreen());
        let display_active = display.is_some() || fullscreen || !crate::kernel::media::enabled();
        let display_due = display_active && display_service.consume(world_now_ns);
        let blocked_io_due = blocked_io_service.consume(world_now_ns);
        let injected_due = injected_keys.consume(world_now_ns);
        let quantum_elapsed = quantum.consume(world_now_ns);
        quantum_due |= quantum_elapsed;
        if quantum_elapsed { super::vfs::mapping::reclaim_pressure(); }
        // Service synchronous VGA before handling queued kernel events.
        // The linear VBE fallback still uses the guest-memory handoff.
        // Audio DMA and legacy VGA read resident device storage independently.
        super::media::kernel_entry();
        crate::kernel::linux::reap_waited_child(machine, threads, ctx.tid);
        crate::kernel::linux::refresh_system_tasks(threads, ctx.tid, machine.now() / 1_000_000);
        if display.is_none() {
            windows.release_output_buffers();
        }
        let requested_profile = profile_enabled();
        if requested_profile != execution_profile_on {
            machine.execution_profile_set(requested_profile);
            execution_profile_on = requested_profile;
        }
        drop(prelude_sample);
        stats.slice_begin(machine);
        pending_events.drain();
        stats.part(machine, PROFILE_IRQ);
        let events = &mut pending_events.events;
        // RX IRQs wake the diagnostic UART; injected keys have a service deadline.
        let serial_dump = crate::kernel::serial_control::poll(machine, events, injected_due, &mut stats);
        let osd_dump = DEBUG_DUMP_REQUESTED.swap(false, core::sync::atomic::Ordering::Relaxed);
        if serial_dump || osd_dump {
            let focused = crate::kernel::focus::focused();
            let target = crate::kernel::linux::console_kill_target(threads, focused);
            crate::compact_dbg_println!("[DEBUG DUMP] current={} focused={} terminal_task={}", ctx.tid, focused, target);
            crate::kernel::linux::debug_processes(threads, ctx.tid);
            let thread = ctx.thread(threads);
            let dos = match &thread.personality {
                thread::Personality::Dos(dos) => Some(&**dos),
                thread::Personality::Linux(_)
                | thread::Personality::Os2(_)
                | thread::Personality::Windows(_) => None,
            };
            dump_interrupted_thread(machine, &ctx.regs, dos);
            if osd_dump { crate::kernel::klog::sync_live(); }
        }
        stats.part(machine, PROFILE_SERIAL_CONTROL);
        if network_due {
            let _sample = super::event_profile::FileIoScope::start(super::event_profile::LOOP_NETWORK, 0);
            crate::kernel::net::poll();
        }
        crate::kernel::linux::wake_record_locks(threads, ctx.tid, &mut ctx.regs);
        if world_now_ns >= next_klog_sync_ns {
            let _sample = super::event_profile::FileIoScope::start(super::event_profile::LOOP_KLOG_SYNC, 0);
            crate::kernel::klog::sync_live();
            next_klog_sync_ns = machine.now().saturating_add(KLOG_SYNC_NS);
        }
        if writeback.consume(world_now_ns) {
            let _sample = super::event_profile::FileIoScope::start(super::event_profile::LOOP_WRITEBACK, 0);
            if crate::kernel::vfs::writeback_all() < 0 && !writeback_error_reported {
                crate::compact_println!("Filesystem background writeback failed");
                writeback_error_reported = true;
            }
        }
        let now_tick = world_now_ns / 1_000_000;
        // Keep the F12 window list fresh while it is open,
        // but not on every port/interrupt exit: millisecond resolution is
        // ample for a menu and polling games can cross this loop hundreds of
        // times per tick.
        if crate::kernel::osd::is_open() && now_tick != last_osd_refresh_tick {
            last_osd_refresh_tick = now_tick;
            crate::kernel::osd::refresh_windows(
                threads,
                crate::kernel::focus::focused(),
                !windows.uses_desktop(),
            );
        }
        stats.part(machine, PROFILE_LOOP);
        let elapsed_ns = world_now_ns.saturating_sub(last_world_ns);
        last_world_ns = world_now_ns;

        {
            let thread = ctx.thread(threads);
            debug_assert_eq!(
                display.is_some(),
                thread.personality.uses_compositor(),
                "event-loop display ownership disagrees with personality video state",
            );
            debug_assert!(
                !windows.uses_desktop() || display.is_some(),
                "desktop presentation lost the compositor display",
            );

            let source = match &thread.personality {
                thread::Personality::Dos(dos) => Some(&dos.pc.audio),
                _ => None,
            };
            let source_id = source.map_or(0, |source| alloc::sync::Arc::as_ptr(source) as usize);
            if audio_source != Some(source_id) {
                audio.lock().source(source);
                audio_source = Some(source_id);
            }
            let audio_frontier = crate::kernel::sound::produced_frames();
            // Audio precedes display publication: a synchronous framebuffer
            // write may be slow, but cannot delay the samples due this tick.
            thread.personality.advance_world(
                machine,
                world_now_ns,
                elapsed_ns,
                audio_frontier,
            );
            stats.mark(machine, PROFILE_DEVICES);
            if thread.kernel.state == thread::ThreadState::Blocked
                && thread.personality.has_pending_message()
            {
                thread.kernel.state = thread::ThreadState::Ready;
            }
            if !crate::kernel::media::enabled() {
                audio.lock().poll_inline_due(machine, world_now_ns);
            }
            stats.mark(machine, PROFILE_AUDIO);
            // Fullscreen scanout is display work too. Keeping it inside
            // advance_world incorrectly charged it to the devices bucket.
            if display_due
                && let thread::Personality::Dos(dos) = &mut thread.personality
                && dos.pc.vga.is_fullscreen()
            {
                crate::kernel::dos::pump_fullscreen(machine, &mut *bios_workspace,
                    dos, &ctx.regs, world_now_ns);
            }
            if display_due
                && thread.has_primary_window()
                && let Some(display) = display.as_mut()
            {
                let endpoint = thread.window_endpoint();
                thread.personality.render(
                    machine,
                    &mut *bios_workspace,
                    &ctx.regs,
                    world_now_ns,
                    display,
                    windows.desktop_mut(),
                    endpoint,
                );
            }
            stats.mark(machine, PROFILE_DISPLAY);
        }
        // Refresh UI status and publish scene transactions at 20 Hz while
        // the OSD is open. The resident renderer samples VGA and paints the
        // complete scene independently at the device refresh rate.
        let osd_composite_due = if !display_due {
            false
        } else if crate::kernel::osd::is_open() {
            const OSD_COMPOSITOR_HZ: u128 = 20;
            let period = (u128::from(world_now_ns) * OSD_COMPOSITOR_HZ
                / 1_000_000_000) as u64;
            if period != last_osd_composite_period {
                last_osd_composite_period = period;
                true
            } else {
                false
            }
        } else {
            last_osd_composite_period = u64::MAX;
            true
        };
        // UI status never joins a mixing quantum. Retry next slice if either
        // media lock is busy; rendering can keep using the previous status.
        if (crate::kernel::osd::is_open() || !events.is_empty())
            && sound_view_tick != now_tick
            && let Some(sound) = try_sound_view(&audio, sb_handoff.as_ref(),
                threads.get(ctx.tid).map(|thread| &thread.personality))
        {
            if cached_sound != sound { crate::kernel::osd::request_repaint(); }
            cached_sound = sound;
            sound_view_tick = now_tick;
        }
        if osd_composite_due
            && let Some(display) = display.as_mut()
        {
            let _stall = crate::kernel::portio::StallWatch::new("OSD/desktop publication");
            let sound = cached_sound;
            present_desktop(
                machine,
                &mut *bios_workspace,
                threads,
                display,
                &mut windows,
                sound,
                matches!(threads[ctx.tid].personality, thread::Personality::Dos(_)),
            );
        }
        stats.mark(machine, PROFILE_DISPLAY);
        {
            if !events.is_empty() {
                let _stall = crate::kernel::portio::StallWatch::new("input dispatch");
                let sound = cached_sound;
                let thread = ctx.thread(threads);
                crate::kernel::console::dispatch(
                    machine,
                    &mut *bios_workspace,
                    &mut ctx.regs,
                    &mut thread.kernel,
                    &mut thread.personality,
                    &mut display,
                    sound,
                    events,
                );
            }
            let thread = ctx.thread(threads);
            if crate::kernel::osd::picker_preview_tid().is_none() {
                windows.finish_task_switcher();
            }
            if let Some(tid) = crate::kernel::osd::take_window_request() {
                windows.finish_task_switcher();
                let window = crate::kernel::gui::WindowManager::primary_window(
                    crate::kernel::osd::window_endpoint_for_tid(tid)
                        .unwrap_or(crate::kernel::gui::EndpointId(tid as u32)),
                );
                windows.select_window(window);
                crate::kernel::osd::finish_presentation_change();
                thread::request_switch_to(tid);
                if tid == ctx.tid {
                    apply_current_presentation(
                        machine,
                        &mut *bios_workspace,
                        &mut thread.personality,
                        &mut display,
                        &windows,
                    );
                }
            }
            if crate::kernel::osd::take_presentation_request() {
                let window = crate::kernel::gui::WindowManager::primary_window(
                    thread.window_endpoint(),
                );
                windows.toggle_presentation(window);
                crate::kernel::osd::finish_presentation_change();
                apply_current_presentation(
                    machine,
                    &mut *bios_workspace,
                    &mut thread.personality,
                    &mut display,
                    &windows,
                );
            }
            stats.part(machine, PROFILE_INPUT);
            thread
                .personality
                .after_input(machine, &mut thread.kernel, &mut ctx.regs);
        }
        if let Some(request) = crate::kernel::osd::take_sound_mode_request() {
            apply_sound_mode_request(
                machine,
                threads,
                ctx.tid,
                &mut sb_handoff,
                &mut audio.lock().sink,
                request,
            );
        }
        if crate::kernel::osd::take_midi_route_request()
            && audio.lock().sink.as_ref().is_some_and(crate::kernel::sound::Sink::is_hda)
        {
            let software = !crate::kernel::osd::midi_hda_enabled();
            if software && crate::kernel::midi_bank::get().is_none() {
                crate::kernel::midi_bank::load_from_c_root(crate::kernel::dos::c_root().as_bytes());
            }
            if software && crate::kernel::midi_bank::get().is_none() {
                crate::compact_println!("MIDI: HDA synth unavailable: no General MIDI bank");
            } else {
                for tid in threads.active_ids() {
                    let thread = &mut threads[tid];
                    if let thread::Personality::Dos(dos) = &mut thread.personality {
                        if software {
                            dos.pc.audio.lock().mpu.start_software_route();
                        } else {
                            dos.pc.audio.lock().mpu.stop_software_route();
                        }
                    }
                }
                crate::kernel::osd::set_midi_hda(software);
                if !software
                    && let Some(base) = thread::get_thread(threads, ctx.tid).and_then(|thread| {
                        if let thread::Personality::Dos(dos) = &thread.personality {
                            { let audio = dos.pc.audio.lock(); audio.mpu.present.then_some(audio.mpu.base) }
                        } else {
                            None
                        }
                    })
                    && machine.inb(base + 1) & 0x40 == 0
                {
                    // A game started with software MIDI may never have put the
                    // physical MPU into UART mode. Initialize it before granting
                    // the ports directly; consume the command ACK ourselves.
                    machine.outb(base + 1, 0x3f);
                    for _ in 0..100_000 {
                        if machine.inb(base + 1) & 0x80 == 0 {
                            let _ = machine.inb(base);
                            break;
                        }
                    }
                }
                crate::compact_println!("MIDI: {}", if software {
                    "software synth through HDA"
                } else {
                    "physical MPU port"
                });
            }
        }
        if let Some(raw) = crate::kernel::osd::take_sb_master_request() {
            let applied = audio.lock().sink.as_ref().is_some_and(|sink| sink.set_sb_master(machine, raw))
                || sb_handoff.as_ref().is_some_and(|card| {
                    card.set_master(machine, raw);
                    true
                });
            if !applied {
                let _ = thread::get_thread(threads, ctx.tid)
                    .is_some_and(|thread| thread.personality.set_physical_sb_master(machine, raw));
            }
        }
        while let Some((source, level)) = crate::kernel::osd::take_sb_source_request() {
            let applied = audio.lock().sink.as_ref().is_some_and(|sink| sink.set_sb_source(machine, source, level))
                || sb_handoff.as_ref().is_some_and(|card| {
                    card.set_source(machine, source, level);
                    true
                });
            if !applied {
                let _ = thread::get_thread(threads, ctx.tid)
                    .is_some_and(|thread| thread.personality.set_physical_sb_source(machine, source, level));
            }
        }
        stats.part(machine, PROFILE_INPUT);

        let kill = crate::kernel::osd::take_kill_request()
            .map(|focused| crate::kernel::linux::console_kill_target(threads, focused))
            .filter(|&tid| {
            threads.get(tid).is_some_and(|task| matches!(task.kernel.state,
                thread::ThreadState::Ready | thread::ThreadState::Running
                | thread::ThreadState::Blocked | thread::ThreadState::OnCpu))
                && !crate::kernel::sched::vfork_suspended(threads, tid)
        });
        if let Some(tid) = kill
            && tid != ctx.tid
        {
            switch_focus_and_run(machine, &mut *bios_workspace, threads, &mut ctx, tid,
                &mut exiting_display, &mut sb_handoff, &mut display, &mut windows);
        }

        let deadline_sample = super::event_profile::FileIoScope::start(super::event_profile::LOOP_DEADLINES, 0);
        let mut deadlines = Deadlines::new(world_now_ns);
        deadlines.include(Some(writeback.deadline()));
        deadlines.include(super::media::inline_video_deadline(world_now_ns));
        deadlines.include(hardware_deadline);
        if crate::kernel::klog::needs_sync() { deadlines.include(Some(next_klog_sync_ns)); }
        if network_active { deadlines.include(Some(network_service.deadline())); }
        if display_active { deadlines.include(Some(display_service.deadline())); }
        if !crate::kernel::media::enabled() { deadlines.include(audio.lock().next_deadline()); }
        if let Some(end) = crate::kernel::serial_control::next_deadline(world_now_ns) {
            deadlines.include(Some(if end == world_now_ns { end } else { injected_keys.deadline() }));
        }
        let mut blocked_polling = false;
        for tid in threads.active_ids() {
            let thread = &mut threads[tid];
            if matches!(thread.kernel.state, thread::ThreadState::Unused | thread::ThreadState::Zombie | thread::ThreadState::OnCpu) { continue; }
            if tid != ctx.tid { thread.personality.advance_background_timers(world_now_ns); }
            deadlines.include(thread.personality.next_deadline(world_now_ns, tid == ctx.tid));
            blocked_polling |= thread.kernel.state == thread::ThreadState::Blocked
                && thread.personality.needs_io_poll();
        }
        if blocked_polling { deadlines.include(Some(blocked_io_service.deadline())); }
        drop(deadline_sample);
        if kill.is_none() && deadlines.immediate() { continue; }

        if kill.is_none()
            && let Some(next) = crate::kernel::parallel::Parallel::pending(threads, ctx.tid)
        {
            switch_focus_and_run(machine, &mut *bios_workspace, threads, &mut ctx, next,
                &mut exiting_display, &mut sb_handoff, &mut display, &mut windows);
            continue;
        }

        if kill.is_none() && threads[ctx.tid].kernel.pending_event.is_none() && quantum_due {
            // Draining a parallel batch can span the quantum boundary. Keep
            // that request until pending events are dispatched, or ready
            // peers that did not fit in the batch can starve indefinitely.
            quantum_due = false;
            if let Some(next) = crate::kernel::sched::linux_timeslice_successor(threads, ctx.tid, &mut linux_timeslice_cursor) {
                switch_focus_and_run(machine, &mut *bios_workspace, threads, &mut ctx, next,
                    &mut exiting_display, &mut sb_handoff, &mut display, &mut windows);
                continue;
            }
        }

        // A blocked thread holds the console but not the CPU: wait for input
        // to unblock it (above) or the F12 window picker to move on.
        if kill.is_none() && threads[ctx.tid].kernel.state == thread::ThreadState::Blocked {
            let dependency_wait = match &threads[ctx.tid].personality {
                thread::Personality::Linux(linux) => linux.waits_for_record_lock(),
                thread::Personality::Windows(windows) => windows.waits_for_child(),
                _ => false,
            };
            let next = crate::kernel::sched::focus_request(threads, ctx.tid)
                .or_else(|| if dependency_wait { thread::schedule(threads, ctx.tid) } else { None })
                .or_else(|| crate::kernel::sched::linux_blocked_successor(threads, ctx.tid, blocked_io_due));
            match next {
                Some(next) => switch_focus_and_run(
                    machine,
                    &mut *bios_workspace,
                    threads,
                    &mut ctx,
                    next,
                    &mut exiting_display,
                    &mut sb_handoff,
                    &mut display,
                    &mut windows,
                ),
                None => {
                    stats.idle(machine, deadlines.next());
                },
            }
            continue;
        }

        // Keep servicing input, audio and real-time virtual devices while a
        // DOS client's explicit CPU duty limit delays its next guest slice.
        let paced = kill.is_none() && matches!(&threads[ctx.tid].personality, thread::Personality::Dos(dos)
            if dos.cpu_pacer.limited());
        let run_started = if paced {
            let now = world_now_ns;
            if let thread::Personality::Dos(dos) = &threads[ctx.tid].personality
                && !dos.cpu_pacer.ready(now)
            {
                // Hosted execution normally supplies clock wakeups on return
                // from a guest slice. There is no slice while pacing it.

                stats.idle(machine, deadlines.next());
                continue;
            }
            now
        } else { 0 };

        // A CPU loan has an absolute budget. Pure clock reads neither change
        // task topology nor invalidate deadlines: resume them within this same
        // loan instead of publishing every task and rebuilding all deadlines.
        // IRQs, other syscalls and lifecycle actions return to the full loop.
        deadlines.include(Some(quantum.deadline()));
        let loan_deadline = deadlines.next();
        let mut scheduled = false;
        let (action, hide_window, old_endpoint) = loop {
            if kill.is_some() {
                let target = ctx.thread(threads);
                // DOS critical termination restores the parent's pre-child
                // VGA state. Other personalities receive the SIGKILL status.
                let code = if matches!(target.personality, thread::Personality::Dos(_)) {
                    0x0200
                } else { -9 };
                break (thread::KernelAction::Exit(code), false, target.window_endpoint());
            }
            stats.pre_run(machine, &ctx.regs);
            let event_sample = super::event_profile::Sample::start(machine);
            ctx.device_cycles = 0;
            if !scheduled {
                parallel.schedule(machine, threads, &mut ctx, loan_deadline.unwrap());
                scheduled = true;
            }
            let mut kevent = if let Some(event) = threads[ctx.tid].kernel.pending_event.take() {
                event
            } else if threads[ctx.tid].personality.timer_due(machine.now()) {
                crate::KernelEvent::Irq
            } else {
                machine.execution_profile_begin();
                ctx.prepare_io(bios_workspace, &threads[ctx.tid].personality);
                machine.execution_profile_time(arch_abi::ExecutionProfileStage::PolicyLookup);
                let (event, supply) = machine.execute(&mut ctx.regs, &ctx.io_policy,
                    core::time::Duration::from_nanos(loan_deadline.unwrap().saturating_sub(machine.now())));
                super::memory::replenish(machine, supply);
                ctx.device_cycles = super::dos::planar::collect();
                event
            };
            if matches!(kevent, crate::KernelEvent::SoftInt(3))
                && let Some(vec) = super::user_int::translate_trampoline_int3(
                    machine,
                    threads[ctx.tid].personality.ldt(),
                    &mut ctx.regs,
                )
            {
                kevent = crate::KernelEvent::SoftInt(vec);
            }
            let peers_pending = threads.active_ids().any(|tid| threads[tid].kernel.pending_event.is_some());
            let thread = ctx.thread(threads);
            let clock_read = matches!(&thread.personality, thread::Personality::Linux(_))
                && matches!(kevent, crate::KernelEvent::Syscall | crate::KernelEvent::SoftInt(0x80))
                && match ctx.regs.mode() {
                    crate::UserMode::Mode64 => ctx.regs.rax as u32 == 228,
                    _ => matches!(ctx.regs.rax as u32, 265 | 403),
                };
            if paced && let thread::Personality::Dos(dos) = &mut thread.personality {
                dos.cpu_pacer.charge(run_started, machine.now());
            }
            stats.post_run(machine, &kevent, &ctx.regs, ctx.device_cycles, parallel.take_kernel_cycles());
            let event_dispatch = event_sample.returned(machine, &kevent, &ctx.regs, &thread.personality);
            super::media::kernel_entry();
            let had_window = thread.has_primary_window();
            let action = if let Some(action) = thread.kernel.pending_action.take() { action }
                else { dispatch(machine, &mut *bios_workspace, thread, &mut ctx.regs, kevent) };
            let hide_window = had_window && !thread.has_primary_window();
            let old_endpoint = thread.window_endpoint();
            event_dispatch.finish(machine);
            stats.after_dispatch(machine);
            let device_access = if matches!(&thread.personality, thread::Personality::Dos(_)) {
                match kevent {
                    crate::KernelEvent::PageFault { .. }
                    | crate::KernelEvent::In { port: 0x3C7..=0x3C9 | 0x3DA, .. }
                    | crate::KernelEvent::Out { port: 0x3C7..=0x3C9 | 0x324 | 0x327 | 0x344 | 0x347 | 0x364 | 0x367, .. } => true,
                    crate::KernelEvent::Outs { .. } => matches!(
                        ctx.regs.rdx as u16,
                        0x3C7..=0x3C9 | 0x324 | 0x327 | 0x344 | 0x347 | 0x364 | 0x367
                    ),
                    _ => false,
                }
            } else {
                false
            };
            if (clock_read || device_access) && !peers_pending && matches!(action, thread::KernelAction::Done)
                && matches!(thread.kernel.state, thread::ThreadState::Ready | thread::ThreadState::Running)
                && loan_deadline.is_some_and(|end| machine.now() < end)
            {
                continue;
            }
            break (action, hide_window, old_endpoint);
        };

        // The OSD holds foreground scanout while the personality targets its
        // headless display.
        // Before an owner exits, return that capability so exit_thread can
        // perform its ordinary single release into `exiting_display`.
        if matches!(&action, thread::KernelAction::Exit(_)) && crate::kernel::osd::is_open() {
            crate::kernel::osd::dismiss();
            crate::kernel::console::restore_from_monitor(
                machine,
                &mut *bios_workspace,
                &mut threads[ctx.tid].personality,
                &mut display,
            );
        }

        super::parallel::prepare_action(machine, threads, ctx.tid, &action);
        crate::kernel::linux::notify_thread_exits(threads, ctx.tid);

        // Ask the scheduler.
        let exiting = matches!(action, thread::KernelAction::Exit(_));
        let verdict = crate::kernel::sched::verdict(
            machine,
            &mut *bios_workspace,
            threads,
            &mut ctx.regs,
            ctx.tid,
            action,
            &mut exiting_display,
            &mut sb_handoff,
            &mut display,
        );
        if hide_window {
            // Keep launch presentation policy for the child to inherit,
            // while removing the helper's actual scene nodes and surfaces.
            windows.desktop_mut().remove_endpoint(old_endpoint);
        }
        if exiting && (old_endpoint != crate::kernel::linux::CONSOLE_ENDPOINT
            || crate::kernel::linux::console_foreground(threads).is_none()) {
            windows.remove_endpoint(old_endpoint);
        }
        match verdict {
            crate::kernel::sched::Verdict::Stay => {}
            crate::kernel::sched::Verdict::Switch(next) => {
                switch_focus_and_run(
                    machine,
                    &mut *bios_workspace,
                    threads,
                    &mut ctx,
                    next,
                    &mut exiting_display,
                    &mut sb_handoff,
                    &mut display,
                    &mut windows,
                );
            }
            crate::kernel::sched::Verdict::ContinueAs(next) => {
                if threads[ctx.tid].has_primary_window()
                    && let thread::Personality::Dos(parent) = &threads[ctx.tid].personality {
                    crate::kernel::dos::attach_retained_surface(
                        parent,
                        windows.desktop_mut(),
                        crate::kernel::gui::EndpointId(ctx.tid as u32),
                    );
                }
                let old_window = crate::kernel::gui::WindowManager::primary_window(
                    threads[ctx.tid].window_endpoint(),
                );
                let new_window = crate::kernel::gui::WindowManager::primary_window(
                    threads[next].window_endpoint(),
                );
                windows.inherit_mode(old_window, new_window);
                ctx.continue_as(threads, machine, next);
                windows.select_window(new_window);
                let thread = ctx.thread(threads);
                if !crate::kernel::osd::is_open()
                    && !windows.uses_desktop()
                    && matches!(thread.personality, thread::Personality::Dos(_))
                    && let Some(surface) = display.take()
                {
                    let handoff =
                        crate::kernel::display::DisplayHandoff::from_surface(surface);
                    thread.personality.acquire_display_restore(
                        machine,
                        &mut *bios_workspace,
                        handoff,
                    );
                }
            }
            crate::kernel::sched::Verdict::AllDead => {
                // The loop's contract: no thread resources survive it —
                // callers never inherit zombies.
                thread::reap_all_zombies(threads, machine);
                if parallel.batches() != 0 {
                    crate::compact_println!("SMP: Linux batches={} peak_worker_loans={} peak_concurrent_handlers={} parallel_lifecycles={} bsp_events_with_workers={}",
                        parallel.batches(), crate::kernel::parallel::peak_workers(), crate::kernel::parallel::peak_handlers(), crate::kernel::parallel::parallel_lifecycles(), crate::kernel::parallel::bsp_events_with_workers());
                    for (cpu, row) in super::parallel::worker_stats::<A>() {
                        crate::compact_println!("SMP: CPU {} syscalls={} handler_ns={} kernel_lock_wait_ns={}",
                            cpu, row.syscalls, row.handler_ns, row.lock_wait_ns);
                    }
                }
                // Every owner is gone, so both capabilities are back in this
                // frame — hand them to whoever runs the next program.
                {
                    let mut engine = audio.lock();
                    engine.source(None);
                    *sink = engine.sink.take();
                }
                let display = match display.take() {
                    Some(display) => display,
                    None => exiting_display.take().expect("dead display owner lost token")
                        .into_surface(machine, &mut *bios_workspace),
                };
                display.pause_video();
                return (display, sb_handoff.take());
            }
        }
    }
}

fn apply_sound_mode_request<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    tid: usize,
    sb_handoff: &mut Option<crate::kernel::drivers::sb16::Sb16>,
    sink: &mut Option<crate::kernel::sound::Sink>,
    request: crate::kernel::osd::SoundModeRequest,
) {
    use crate::kernel::osd::SoundModeRequest;

    match request {
        SoundModeRequest::Kernel => {
            if sink.as_ref().is_some_and(crate::kernel::sound::Sink::is_sb) {
                return;
            }
            let owned = thread::get_thread(threads, tid)
                .and_then(|thread| thread.personality.release_sb(machine));
            let card = match owned {
                Some(card) => {
                    debug_assert!(sb_handoff.is_none());
                    card
                }
                None => match sb_handoff.take() {
                    Some(card) => card,
                    None => return,
                },
            };
            if crate::kernel::midi_bank::get().is_none() {
                crate::compact_println!("Loading General MIDI bank for SB kernel mixing...");
                crate::kernel::midi_bank::load_from_c_root(crate::kernel::dos::c_root().as_bytes());
            }
            if let Some(hda) = sink.as_mut().filter(|sink| sink.is_hda()) {
                hda.park_sb(card);
                crate::compact_println!("sound: switched SB to kernel mixing through HDA");
                return;
            }
            match crate::kernel::sound::Sink::new_sb(machine, card) {
                Ok(new_sink) => {
                    *sink = Some(new_sink);
                    crate::compact_println!("sound: switched SB to kernel mixing");
                }
                Err(card) => {
                    *sb_handoff = match thread::get_thread(threads, tid) {
                        Some(thread) => thread.personality.adopt_sb(machine, Some(card)),
                        None => Some(card),
                    };
                }
            }
        }
        SoundModeRequest::Native => {
            if let Some(hda) = sink.as_mut().filter(|sink| sink.is_hda()) {
                let Some(card) = hda.take_parked_sb() else { return; };
                machine.isa_enable_irq(card.irq);
                *sb_handoff = match thread::get_thread(threads, tid) {
                    Some(thread) => thread.personality.adopt_sb(machine, Some(card)),
                    None => Some(card),
                };
                crate::compact_println!("sound: switched SB to native ownership; HDA remains active");
                return;
            }
            if !sink.as_ref().is_some_and(crate::kernel::sound::Sink::is_sb) {
                return;
            }
            if sink.as_ref().is_some_and(crate::kernel::sound::Sink::has_parked_hda) {
                let mut hda = match sink.take().unwrap().switch_sb_to_hda() {
                    crate::kernel::sound::OutputSwitch::Changed(hda) => hda,
                    crate::kernel::sound::OutputSwitch::Unchanged(original) => {
                        *sink = Some(original); return;
                    }
                };
                let card = hda.take_parked_sb().expect("SB sink carried its card");
                *sink = Some(hda);
                machine.isa_enable_irq(card.irq);
                *sb_handoff = match thread::get_thread(threads, tid) {
                    Some(thread) => thread.personality.adopt_sb(machine, Some(card)),
                    None => Some(card),
                };
                crate::compact_println!("sound: switched SB to native ownership; HDA remains active");
                return;
            }
            let Some(card) = sink.take().and_then(crate::kernel::sound::Sink::into_sb) else {
                return;
            };
            machine.isa_enable_irq(card.irq);
            *sb_handoff = match thread::get_thread(threads, tid) {
                Some(thread) => thread.personality.adopt_sb(machine, Some(card)),
                None => Some(card),
            };
            crate::compact_println!("sound: switched SB to native ownership");
        }
        SoundModeRequest::Hda => {
            let Some(current) = sink.take() else { return; };
            *sink = Some(match current.switch_sb_to_hda() {
                crate::kernel::sound::OutputSwitch::Changed(hda) => {
                    crate::compact_println!("sound: kernel mixing through HDA");
                    hda
                }
                crate::kernel::sound::OutputSwitch::Unchanged(current) => current,
            });
        }
        SoundModeRequest::Sb => {
            let Some(current) = sink.take() else { return; };
            *sink = Some(match current.switch_hda_to_sb(machine) {
                crate::kernel::sound::OutputSwitch::Changed(sb) => {
                    crate::compact_println!("sound: kernel mixing through SB");
                    sb
                }
                crate::kernel::sound::OutputSwitch::Unchanged(current) => current,
            });
        }
    }
}

fn try_sound_view<A: crate::Core>(
    audio: &crate::kernel::media::AudioService<crate::kernel::sound::Engine>,
    handoff: Option<&crate::kernel::drivers::sb16::Sb16>,
    personality: Option<&thread::Personality<A>>,
) -> Option<crate::kernel::osd::SoundView> {
    let engine = audio.try_lock()?;
    let physical = match personality {
        Some(thread::Personality::Dos(dos)) => {
            let devices = dos.pc.audio.try_lock()?;
            devices.sb.physical().map(|sb| (sb.base, sb.dma16, sb.has_ct1745()))
        }
        _ => None,
    };
    Some(sound_view(engine.sink.as_ref(), handoff, physical))
}

fn sound_view(
    sink: Option<&crate::kernel::sound::Sink>,
    handoff: Option<&crate::kernel::drivers::sb16::Sb16>,
    physical: Option<(u16, Option<u8>, bool)>,
) -> crate::kernel::osd::SoundView {
    use crate::kernel::osd::SoundView;
    use crate::kernel::platform::Audio;
    match sink.and_then(crate::kernel::sound::Sink::sb_port) {
        Some(port) => SoundView::KernelSb {
            port,
            can_hda: sink.is_some_and(crate::kernel::sound::Sink::has_parked_hda),
        },
        None if let Some(card) = sink.and_then(crate::kernel::sound::Sink::parked_sb) =>
            SoundView::KernelHda { can_native: true, can_sb: card.dma16 == Some(5) },
        None => match handoff.map(|sb| (sb.base, sb.dma16, sb.has_ct1745())).or(physical) {
            Some((port, dma16, has_mixer)) => SoundView::NativeSb {
                port,
                can_mix: sink.is_some_and(crate::kernel::sound::Sink::is_hda)
                    || dma16 == Some(5),
                has_mixer,
                hda_midi: sink.is_some_and(crate::kernel::sound::Sink::is_hda),
            },
            None => match crate::kernel::platform::get().audio {
                Audio::EmulatedHda => SoundView::KernelHda { can_native: false, can_sb: false },
                Audio::NativeSb if sink.is_some_and(crate::kernel::sound::Sink::is_hda) =>
                    SoundView::KernelHda { can_native: false, can_sb: false },
                Audio::EmulatedAc97 => SoundView::KernelAc97,
                Audio::EmulatedPortWindow | Audio::EmulatedHost => SoundView::KernelHost,
                Audio::EmulatedSilent => SoundView::KernelSilent,
                Audio::NativeSb | Audio::SbSink => SoundView::KernelSilent,
            },
        },
    }
}

/// Guest stack words and the saved-frame chain, for a user fault whose stack
/// is the Windows stack just below 0xBFF00000. Stops at the first link that
/// leaves the mapped stack or jumps by more than 64 KiB, so a garbage frame
/// pointer is not chased into an unmapped page.
fn dump_fault_stack<A: crate::Core>(machine: &A, regs: &Regs) {
    let rsp = regs.frame.rsp as u32;
    if !(0xbf00_0000..0xbff0_0000).contains(&rsp) {
        return;
    }
    let mut words = [0u32; 8];
    for (i, word) in words.iter_mut().enumerate() {
        let at = rsp.wrapping_add(i as u32 * 4);
        if at < rsp || at >= 0xbff0_0000 {
            break;
        }
        *word = machine.read::<u32>(at as u64);
    }
    crate::compact_println!(
        "  stack {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x}",
        words[0], words[1], words[2], words[3], words[4], words[5], words[6], words[7]
    );
    let ebx = regs.rbx as u32;
    if (0x1000..0xc000_0000).contains(&ebx) {
        let p34 = machine.read::<u32>((ebx as usize + 0x34) as u64);
        let p40 = machine.read::<u32>((ebx as usize + 0x40) as u64);
        let p1c = machine.read::<u32>((ebx as usize + 0x1c) as u64);
        crate::compact_println!(
            "  obj {:#x} +1c={:#x} +34={:#x} +40={:#x}",
            ebx, p1c, p34, p40
        );
    }
    let mut ebp = regs.rbp as u32;
    for _ in 0..8 {
        if !(0xbf00_0000..0xbff0_0000).contains(&ebp) || !ebp.is_multiple_of(4) {
            break;
        }
        let prev = machine.read::<u32>(ebp as u64);
        let ret = machine.read::<u32>(((ebp as usize).wrapping_add(4)) as u64);
        crate::compact_println!("  frame ebp={:#x} ret={:#x}", ebp, ret);
        if prev <= ebp || prev.wrapping_sub(ebp) > 0x1_0000 || prev >= 0xbff0_0000 {
            break;
        }
        ebp = prev;
    }
}

/// Canonicalize a kernel event into the action the scheduler decides on.
/// Page faults are decided here — an unhandled user fault is a SEGV exit,
/// and `signal_thread` wants the whole `Thread` for its diagnostics;
/// everything else is the personality's call.
#[inline(never)]
fn dispatch<A: crate::Core>(
    machine: &mut A,
    bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    thread: &mut thread::Thread<A>,
    regs: &mut Regs,
    kevent: crate::KernelEvent,
) -> thread::KernelAction {
    if let crate::KernelEvent::PageFault { addr } = kevent {
        // A VGA planar-trap access (A0000 unmapped while unchained graphics
        // needs the write/read planar logic) is emulated here on hosted
        // backends. Native VGA is handled in ring 0; Voodoo still comes here.
        if matches!(thread.personality, thread::Personality::Linux(_))
            && crate::kernel::linux::try_vsyscall(machine, regs, addr, thread.kernel.execution_cpu) {
            return thread::KernelAction::Done;
        }
        if let thread::Personality::Linux(linux) = &mut thread.personality
            && crate::kernel::linux::try_signal_fault(machine, linux, thread.kernel.tid, regs, addr) {
            return thread::KernelAction::Done;
        }
        let stepped = arch_abi::monitor::stepping(regs);
        let user_was = regs.user_tf();
        if addr <= u32::MAX as u64 && thread.personality.try_vga_fault(machine, regs, addr as u32) {
            return if stepped {
                thread.personality.handle_event(machine, bios_display, &mut thread.kernel, regs,
                    crate::KernelEvent::EmulatedStep { user_was })
            } else { thread::KernelAction::Done };
        }
        crate::compact_println!(
            "  fault rip={:#x} addr={:#x} err={:#x}",
            regs.frame.rip,
            addr,
            regs.err_code
        );
        crate::compact_println!(
            "  rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} rbp={:#x} rsp={:#x}",
            regs.rax,
            regs.rbx,
            regs.rcx,
            regs.rdx,
            regs.rsi,
            regs.rdi,
            regs.rbp,
            regs.frame.rsp
        );
        crate::compact_println!(
            "  r8={:#x} r9={:#x} r10={:#x} r11={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x}",
            regs.r8,
            regs.r9,
            regs.r10,
            regs.r11,
            regs.r12,
            regs.r13,
            regs.r14,
            regs.r15
        );
        dump_fault_stack(machine, regs);
        crate::kernel::windows::print_recent_apis();
        let code = match thread.personality {
            thread::Personality::Dos(_) => 0x020E, // type 02h, vector 0Eh (#PF)
            thread::Personality::Linux(_)
            | thread::Personality::Os2(_)
            | thread::Personality::Windows(_) => -11,
        };
        thread::signal_thread(thread, addr as usize);
        return thread::KernelAction::Exit(code);
    }
    thread
        .personality
        .handle_event(machine, bios_display, &mut thread.kernel, regs, kevent)
}

/// Switch console focus and execution together, except that processes sharing
/// one Linux terminal keep its display in place across CPU ownership changes.
/// Other switches release the outgoing presentation with its address space
/// live and acquire the incoming one after switching address spaces.
///
/// Zombies skip the release because `exit_thread` already released the
/// display before `arch_user_clean` unmapped 0xA0000. On normal DOS return,
/// the incoming parent is marked to adopt that still-live adapter; on an
/// error or ordinary background switch it restores its detached snapshot.
#[allow(clippy::too_many_arguments)]
fn switch_focus_and_run<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    threads: &mut thread::ThreadTable<A>,
    ctx: &mut crate::kernel::exec_ctx::ExecutionContext<A>,
    new_tid: usize,
    exiting_display: &mut Option<crate::kernel::display::ExitDisplay>,
    sb_handoff: &mut Option<crate::kernel::drivers::sb16::Sb16>,
    display: &mut Option<crate::kernel::display::Display>,
    windows: &mut crate::kernel::gui::WindowManager,
) {
    let focused = crate::kernel::focus::focused();
    let same_terminal = new_tid != ctx.tid
        && matches!((&threads[ctx.tid].personality, &threads[new_tid].personality),
            (thread::Personality::Linux(old), thread::Personality::Linux(new))
                if old.shares_terminal(new));
    if same_terminal && (focused == ctx.tid || focused == new_tid)
        && display.is_some() && exiting_display.is_none()
    {
        // A shell and its helpers share the same presentation. A display
        // handoff clears the framebuffer, so polling their blocked I/O must
        // only switch registers/address spaces, without selecting or repainting
        // the window. The focused CPU owner still routes the shared tty input.
        ctx.switch_to(threads, machine, new_tid);
        crate::kernel::focus::adopt(new_tid);
        crate::kernel::linux::foreground_console(new_tid);
        return;
    }
    if new_tid == ctx.tid {
        let focused = crate::kernel::focus::focused();
        if focused == new_tid {
            return;
        }
        // Focus-only handoff: move the output without changing address space.
        let owner_zombie = thread::get_thread(threads, focused)
            .is_none_or(|t| t.kernel.state == thread::ThreadState::Zombie);
        if owner_zombie {
            return; // exit transaction owns the display; nothing to move here
        }
        let owner = thread::get_thread(threads, focused).expect("focus handoff: owner");
        let handoff = match display.take() {
            Some(display) => crate::kernel::display::DisplayHandoff::from_surface(display),
            None => owner.personality.release_display(machine, bios_workspace),
        };
        let card = owner.personality.release_sb(machine);
        if card.is_some() {
            assert!(sb_handoff.is_none(), "stale SB handoff");
            *sb_handoff = card;
        }
        let new = thread::get_thread(threads, new_tid).expect("focus handoff: new owner");
        select_window_for_thread(windows, new);
        if crate::kernel::osd::is_open()
            || windows.uses_desktop()
            || matches!(
                new.personality,
                thread::Personality::Linux(_)
                    | thread::Personality::Os2(_)
                    | thread::Personality::Windows(_)
            )
        {
            *display = Some(handoff.into_surface(machine, bios_workspace));
            new.personality.repaint_osd();
        } else {
            new.personality
                .acquire_display_restore(machine, bios_workspace, handoff);
        }
        crate::kernel::focus::adopt(new_tid);
        *sb_handoff = new.personality.adopt_sb(machine, sb_handoff.take());
        return;
    }
    // Normal DOS return has already named the parent as focus, but the child
    // VGA remains in the explicit exit transaction until the parent space is
    // active.
    if crate::kernel::focus::focused() == new_tid {
        let old = thread::get_thread(threads, ctx.tid).expect("switch: invalid old thread");
        if let Some(card) = old.personality.release_sb(machine) {
            assert!(sb_handoff.is_none(), "stale SB handoff");
            *sb_handoff = Some(card);
        }
        let transfer = exiting_display.take();
        ctx.switch_to(threads, machine, new_tid);
        let new = thread::get_thread(threads, new_tid).expect("switch: invalid new thread");
        select_window_for_thread(windows, new);
        match transfer {
            Some(crate::kernel::display::ExitDisplay::DosReplace { video, bios_video }) => {
                let thread::Personality::Dos(dos) = &mut new.personality else {
                    unreachable!("DOS VGA returned to non-DOS parent")
                };
                dos.adopt_child_video(machine, video, bios_video);
                crate::kernel::dos::snapshot_retained_surface(machine, dos, &new.kernel.vcpu.regs);
                windows.desktop_mut().damage_surface(
                    crate::kernel::gui::EndpointId(new_tid as u32),
                    crate::kernel::gui::SurfaceKey(2),
                );
            }
            Some(crate::kernel::display::ExitDisplay::Restore(handoff)) => {
                if crate::kernel::osd::is_open()
                    || windows.uses_desktop()
                    || matches!(
                        new.personality,
                        thread::Personality::Linux(_)
                            | thread::Personality::Os2(_)
                            | thread::Personality::Windows(_)
                    )
                {
                    *display = Some(handoff.into_surface(machine, bios_workspace));
                } else {
                    new.personality
                        .acquire_display_restore(machine, bios_workspace, handoff);
                }
            }
            None => {}
        }
        *sb_handoff = new.personality.adopt_sb(machine, sb_handoff.take());
        return;
    }
    let old_is_zombie = thread::get_thread(threads, ctx.tid)
        .expect("switch: invalid old thread")
        .kernel
        .state
        == thread::ThreadState::Zombie;
    let transfer = if !old_is_zombie {
        assert!(exiting_display.is_none(), "stale exiting display");
        let old = thread::get_thread(threads, ctx.tid).expect("switch: invalid old thread");
        let handoff = match display.take() {
            Some(display) => crate::kernel::display::DisplayHandoff::from_surface(display),
            None => old.personality.release_display(machine, bios_workspace),
        };
        let card = old.personality.release_sb(machine);
        if card.is_some() {
            assert!(sb_handoff.is_none(), "stale SB handoff");
            *sb_handoff = card;
        }
        Some(crate::kernel::display::ExitDisplay::Restore(handoff))
    } else {
        exiting_display.take()
    };
    ctx.switch_to(threads, machine, new_tid);
    let new = thread::get_thread(threads, new_tid).expect("switch: invalid new thread");
    select_window_for_thread(windows, new);
    match transfer {
        Some(crate::kernel::display::ExitDisplay::Restore(handoff)) => {
            if crate::kernel::osd::is_open()
                || windows.uses_desktop()
                || matches!(
                    new.personality,
                    thread::Personality::Linux(_)
                        | thread::Personality::Os2(_)
                        | thread::Personality::Windows(_)
                )
            {
                *display = Some(handoff.into_surface(machine, bios_workspace));
                new.personality.repaint_osd();
            } else {
                new.personality
                    .acquire_display_restore(machine, bios_workspace, handoff);
            }
        }
        Some(crate::kernel::display::ExitDisplay::DosReplace { video, bios_video }) => {
            let thread::Personality::Dos(dos) = &mut new.personality else {
                unreachable!("DOS VGA returned to non-DOS parent")
            };
            dos.adopt_child_video(machine, video, bios_video);
            crate::kernel::dos::snapshot_retained_surface(machine, dos, &new.kernel.vcpu.regs);
            windows.desktop_mut().damage_surface(
                crate::kernel::gui::EndpointId(new_tid as u32),
                crate::kernel::gui::SurfaceKey(2),
            );
        }
        None => assert!(display.is_some(), "zombie lost display"),
    }
    if !crate::kernel::osd::is_open()
        && !windows.uses_desktop()
        && matches!(new.personality, thread::Personality::Dos(_))
        && let Some(surface) = display.take()
    {
        let handoff = crate::kernel::display::DisplayHandoff::from_surface(surface);
        new.personality
            .acquire_display_restore(machine, bios_workspace, handoff);
    }
    crate::kernel::focus::adopt(new_tid);
    *sb_handoff = new.personality.adopt_sb(machine, sb_handoff.take());
}

fn select_window_for_thread<A: crate::Core>(windows: &mut crate::kernel::gui::WindowManager, thread: &thread::Thread<A>) {
    if matches!(thread.personality, thread::Personality::Linux(_)) {
        crate::kernel::linux::foreground_console(thread.kernel.tid as usize);
    }
    let window = crate::kernel::gui::WindowManager::primary_window(thread.window_endpoint());
    windows.select_window(window);
}

fn apply_current_presentation<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    personality: &mut thread::Personality<A>,
    display: &mut Option<crate::kernel::display::Display>,
    windows: &crate::kernel::gui::WindowManager,
) {
    if windows.uses_desktop() {
        if display.is_none() {
            let handoff = personality.release_display(machine, bios_workspace);
            *display = Some(handoff.into_surface(machine, bios_workspace));
        }
    } else if matches!(personality, thread::Personality::Dos(_))
        && let Some(surface) = display.take()
    {
        let handoff = crate::kernel::display::DisplayHandoff::from_surface(surface);
        personality.acquire_display_restore(machine, bios_workspace, handoff);
    }
}

/// Fork the current process and exec a binary (DOS .COM/.EXE or ELF) in the child.
/// Blocks parent, returns child tid on success, None on error (caller stays on parent).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(crate) fn handle_fork_exec<A: crate::Core>(
    machine: &mut A,
    bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    threads: &mut thread::ThreadTable<A>,
    vcpu: &mut Regs,
    parent_tid: usize,
    path: &[u8],
    cmdtail: &[u8],
    child_cwd: &[u8],
    personality_name: Option<thread::PersonalityName>,
    policy: crate::kernel::dos::LaunchPolicy,
    on_error: fn(&mut crate::Regs, i32),
    on_success: fn(&mut crate::Regs, i32),
    sb_handoff: &mut Option<crate::kernel::drivers::sb16::Sb16>,
    event_display: &mut Option<crate::kernel::display::Display>,
) -> Option<usize> {
    use crate::kernel::exec;

    // Synchronous and discard-result OS/2 children have already returned
    // their status. Recycle them with the parent's address space active.
    let completed = match &mut thread::get_thread(threads, parent_tid).unwrap().personality {
        thread::Personality::Os2(os2) => os2.take_completed_children(),
        thread::Personality::Windows(windows) => windows.take_completed_children(),
        _ => alloc::vec::Vec::new(),
    };
    for child in completed { thread::reap(threads, machine, child); }

    let parent = thread::get_thread(threads, parent_tid).expect("fork_exec: invalid parent");
    let parent_was_focused = crate::kernel::focus::focused() == parent_tid;

    // Snapshot the parent's cwd and (DOS-only) env block while we're still in
    // the parent's address space. The COW fork + arch_user_clean inside
    // exec_dos_into tears the parent's pages out from under us, so anything
    // the child needs from parent memory must be copied to the kernel heap.
    //
    // cwd lives in the personality state (`DfsState` for DOS, `LinuxState`
    // for Linux); convert to common VFS-form (lowercase, forward-slash) for
    // child init.
    let mut parent_cwd_buf = [0u8; 66];
    let parent_cwd_len: usize;
    let parent_env_snapshot: Option<alloc::vec::Vec<u8>>;
    let parent_is_dos: bool;
    let parent_fds = thread::copy_fds(&parent.kernel.fds);
    match &mut parent.personality {
        thread::Personality::Dos(dos) => {
            parent_is_dos = true;
            // Drive-qualified ("D:", "C:BOOT"): the child inherits the
            // parent's CURRENT DRIVE, not just the path within it — a
            // program launched from D:\ must resolve relative opens
            // against D:\ (init_from_vfs decodes the "X:" prefix).
            let dos_cwd = dos.dfs.get_cwd();
            parent_cwd_buf[0] = b'A' + dos.dfs.current_drive_number();
            parent_cwd_buf[1] = b':';
            let n = dos_cwd.len().min(parent_cwd_buf.len() - 2);
            for i in 0..n {
                parent_cwd_buf[2 + i] = if dos_cwd[i] == b'\\' {
                    b'/'
                } else {
                    dos_cwd[i]
                };
            }
            parent_cwd_len = 2 + n;

            let guest_env = crate::kernel::dos::snapshot_parent_env(machine, vcpu, dos);
            parent_env_snapshot = Some(crate::kernel::text::Encoding::oem().decode(&guest_env, false).unwrap().into_bytes());
        }
        thread::Personality::Linux(lin) => {
            parent_is_dos = false;
            let cwd = lin.cwd_str();
            parent_cwd_buf[..cwd.len()].copy_from_slice(cwd);
            parent_cwd_len = cwd.len();
            parent_env_snapshot = None;
        }
        thread::Personality::Os2(os2) => {
            parent_is_dos = false;
            let cwd = os2.cwd_str();
            parent_cwd_buf[..cwd.len()].copy_from_slice(cwd);
            parent_cwd_len = cwd.len();
            parent_env_snapshot = Some(os2.child_environment());
        }
        thread::Personality::Windows(windows) => {
            parent_is_dos = false;
            let cwd = windows.cwd_str();
            parent_cwd_buf[..cwd.len()].copy_from_slice(cwd);
            parent_cwd_len = cwd.len();
            parent_env_snapshot = Some(windows.child_environment());
        }
    }

    // `path` is in the launcher's namespace. For a DOS launcher it's a DOS path
    // — map it to VFS (DOS layer's translator) only for the read; the DOS form
    // is kept as-is for the program name. Otherwise it's already VFS.
    let read_path: alloc::vec::Vec<u8> = match personality_name {
        Some(thread::PersonalityName::Dos) => match crate::kernel::dos::dos_abs_to_vfs(path) {
            Some(v) => v,
            None => {
                on_error(vcpu, 2);
                return None;
            }
        },
        _ => path.to_vec(),
    };
    let buf = match exec::load_executable_resolved(&read_path) {
        Ok(b) => b,
        Err(_) => {
            on_error(vcpu, 2);
            return None;
        }
    };

    let format = if parent_is_dos {
        exec::detect_format_for_dos(&buf, path)
    } else {
        exec::detect_format(&buf, path)
    };
    crate::compact_dbg_println!(
        "handle_fork_exec: {:?} size={} format={} free_pages={}",
        core::str::from_utf8(path).unwrap_or("<non-UTF-8>"),
        buf.file_size(),
        match format {
            exec::BinaryFormat::Elf => "elf",
            exec::BinaryFormat::Lx => "lx",
            exec::BinaryFormat::Pe => "pe",
            exec::BinaryFormat::Ne => "ne",
            exec::BinaryFormat::MzExe => "exe",
            exec::BinaryFormat::Com => "com",
        },
        crate::kernel::phys_mm::free_page_count()
    );

    // Release while the parent's address space is live. The returned token is
    // the only physical display ownership during construction; the parent's
    // record is now a complete emulated recovery image.
    let fork_display = parent_was_focused.then(|| match event_display.take() {
        Some(display) => crate::kernel::display::DisplayHandoff::from_surface(display),
        None => {
            let parent = thread::get_thread(threads, parent_tid).unwrap();
            parent.personality.release_display(machine, bios_workspace)
        }
    });
    let mut fork_sb = if parent_was_focused {
        sb_handoff.take()
    } else {
        None
    };
    if parent_was_focused
        && let Some(card) = thread::get_thread(threads, parent_tid)
            .unwrap()
            .personality
            .release_sb(machine)
    {
        assert!(fork_sb.is_none(), "two Sound Blaster owners at fork");
        fork_sb = Some(card);
    }

    let exec_vga = match format {
        exec::BinaryFormat::Elf | exec::BinaryFormat::Lx | exec::BinaryFormat::Ne
            | exec::BinaryFormat::Pe => {
            exec::ExecVga::None
        }
        _ if parent_is_dos => {
            let parent = thread::get_thread(threads, parent_tid).unwrap();
            let thread::Personality::Dos(parent) = &mut parent.personality else {
                unreachable!("parent_is_dos without DOS personality")
            };
            let vga = parent
                .pc
                .vga
                .clone_detached_for_child()
                .unwrap_or_else(|| {
                    crate::kernel::bios_display::DosVideo::Vga(
                        crate::kernel::bios_display::EmulatedVga::initial_mode3(),
                    )
                });
            crate::kernel::dos::snapshot_retained_surface(machine, parent, vcpu);
            exec::ExecVga::Dos(vga)
        }
        _ => exec::ExecVga::Dos(crate::kernel::bios_display::DosVideo::Vga(
            crate::kernel::bios_display::EmulatedVga::initial_mode3(),
        )),
    };

    // Reserve a child record, then COW the live address space into the parent
    // continuation. The unchanged live address space is henceforth the child.
    let child_tid = {
        let child = match thread::reserve_live_child(threads, machine, parent_tid) {
            Some(t) => t,
            None => {
                if let Some(display) = fork_display {
                    let parent = thread::get_thread(threads, parent_tid).unwrap();
                    if crate::kernel::osd::is_open()
                        || matches!(
                            parent.personality,
                            thread::Personality::Linux(_)
                                | thread::Personality::Os2(_)
                                | thread::Personality::Windows(_)
                        )
                    {
                        *event_display = Some(display.into_surface(machine, bios_workspace));
                    } else {
                        parent.personality.acquire_display_restore(
                            machine,
                            bios_workspace,
                            display,
                        );
                    }
                }
                if parent_was_focused {
                    *sb_handoff = thread::get_thread(threads, parent_tid)
                        .unwrap()
                        .personality
                        .adopt_sb(machine, fork_sb);
                }
                on_error(vcpu, 8);
                return None;
            }
        };
        child.kernel.tid as usize
    };
    {
        let parent = thread::get_thread(threads, parent_tid).unwrap();
        parent.personality.on_suspend(machine);
        crate::kernel::memory::fork(machine, &mut parent.kernel.vcpu.space);
    }

    // ELF needs user pages freed before loading; DOS handles its own address space
    if matches!(
        format,
        exec::BinaryFormat::Elf | exec::BinaryFormat::Lx | exec::BinaryFormat::Ne
            | exec::BinaryFormat::Pe
    ) {
        crate::compact_dbg_println!("  fork done, loading protected-mode image...");
        machine.free_user_pages();
    }

    let args = alloc::vec![path.to_vec()];
    let cmdtail = if parent_is_dos {
        crate::kernel::text::Encoding::oem().decode(cmdtail, false).unwrap().into_bytes()
    } else { cmdtail.to_vec() };
    let env = parent_env_snapshot.unwrap_or_default();
    let cwd_override = (!child_cwd.is_empty()).then(|| child_cwd.to_vec());
    let cwd = cwd_override
        .clone()
        .unwrap_or_else(|| parent_cwd_buf[..parent_cwd_len].to_vec());
    if exec::init_thread(
        machine,
        threads,
        child_tid,
        buf,
        path,
        args,
        cmdtail,
        env,
        cwd,
        personality_name,
        policy,
        exec_vga,
    )
    .is_err()
    {
        // Tear down the half-built live child before returning to the parked
        // parent, then restore the parent's saved display image.
        {
            let child = thread::get_thread(threads, child_tid).unwrap();
            if let thread::Personality::Dos(dos) = &mut child.personality {
                dos.on_exit(machine, &mut child.kernel.vcpu, false);
            }
            child.kernel.close_all_fds();
        }
        machine.free_user_pages();
        let parent_space = {
            let parent = thread::get_thread(threads, parent_tid).unwrap();
            core::mem::take(&mut parent.kernel.vcpu.space)
        };
        let discarded_child =
            machine.activate(parent_space);
        {
            let child = thread::get_thread(threads, child_tid).unwrap();
            child.kernel.vcpu.space = discarded_child;
            machine.destroy_space(&mut child.kernel.vcpu.space);
            child.personality = thread::Personality::Linux(crate::kernel::linux::LinuxState::new());
        }
        threads.release_slot(child_tid);
        let parent = thread::get_thread(threads, parent_tid).unwrap();
        parent.personality.on_resume(machine);
        if let Some(display) = fork_display {
            if crate::kernel::osd::is_open()
                || matches!(
                    parent.personality,
                    thread::Personality::Linux(_)
                        | thread::Personality::Os2(_)
                        | thread::Personality::Windows(_)
                )
            {
                *event_display = Some(display.into_surface(machine, bios_workspace));
            } else {
                parent
                    .personality
                    .acquire_display_restore(machine, bios_workspace, display);
            }
        }
        if parent_was_focused {
            *sb_handoff = parent.personality.adopt_sb(machine, fork_sb);
        }
        on_error(vcpu, 11);
        return None;
    }

    // Hardware/current surface wins on successful EXEC. Bind it to the live
    // child without replaying the parent's recovery image.
    if let Some(display) = fork_display {
        let child = thread::get_thread(threads, child_tid).unwrap();
        if crate::kernel::osd::is_open()
            || matches!(
                child.personality,
                thread::Personality::Linux(_)
                    | thread::Personality::Os2(_)
                    | thread::Personality::Windows(_)
            )
        {
            *event_display = Some(display.into_surface(machine, bios_workspace));
        } else {
            child
                .personality
                .acquire_display_replace(machine, bios_workspace, display);
        }
    }
    if parent_was_focused {
        *sb_handoff = thread::get_thread(threads, child_tid)
            .unwrap()
            .personality
            .adopt_sb(machine, fork_sb);
    }

    let child = thread::get_thread(threads, child_tid).unwrap();

    match &mut child.personality {
        thread::Personality::Linux(_) => {
            // init_thread already translated the inherited cwd into Linux's
            // VFS namespace. Only connect the child's terminal descriptors.
            let cpipe = thread::console_pipe();
            child.kernel.fds[0] = thread::FdKind::PipeRead(cpipe);
            child.kernel.fds[1] = thread::FdKind::ConsoleOut;
            child.kernel.fds[2] = thread::FdKind::ConsoleOut;
            crate::kernel::kpipe::add_reader(cpipe);
        }
        thread::Personality::Os2(os2) => {
            // DOS keeps its cwd as "C:DIR"; OS/2 uses canonical VFS paths.
            let inherited = if let Some(cwd) = cwd_override.as_ref() {
                Some(cwd.clone())
            } else if parent_is_dos && parent_cwd_len >= 2 {
                let mut dos_path = alloc::vec![parent_cwd_buf[0], b':', b'\\'];
                dos_path.extend(parent_cwd_buf[2..parent_cwd_len].iter().map(
                    |&b| if b == b'/' { b'\\' } else { b },
                ));
                crate::kernel::dos::windows_abs_to_vfs(&dos_path, false)
            } else if parent_is_dos {
                None
            } else {
                Some(parent_cwd_buf[..parent_cwd_len].to_vec())
            };
            if let Some(cwd) = inherited {
                let n = cwd.len().min(os2.cwd.len());
                os2.cwd[..n].copy_from_slice(&cwd[..n]);
                os2.cwd_len = n;
            }
            let cpipe = thread::console_pipe();
            child.kernel.fds[0] = thread::FdKind::PipeRead(cpipe);
            child.kernel.fds[1] = thread::FdKind::ConsoleOut;
            child.kernel.fds[2] = thread::FdKind::ConsoleOut;
            crate::kernel::kpipe::add_reader(cpipe);
        }
        thread::Personality::Windows(windows) => {
            // DOS stores its cwd as "C:DIR", while WindowsState stores a VFS
            // path. Translate the inherited directory before replacing the
            // executable directory selected by exec_pe_into.
            let inherited = if let Some(cwd) = cwd_override.as_ref() {
                Some(cwd.clone())
            } else if parent_is_dos && parent_cwd_len >= 2 {
                let mut dos_path = alloc::vec![
                    parent_cwd_buf[0], b':', b'\\',
                ];
                dos_path.extend(parent_cwd_buf[2..parent_cwd_len].iter().map(
                    |&b| if b == b'/' { b'\\' } else { b },
                ));
                crate::kernel::dos::windows_abs_to_vfs(&dos_path, false)
            } else if parent_is_dos {
                None
            } else {
                Some(parent_cwd_buf[..parent_cwd_len].to_vec())
            };
            if let Some(cwd) = inherited {
                let n = cwd.len().min(windows.cwd.len());
                windows.cwd[..n].copy_from_slice(&cwd[..n]);
                windows.cwd_len = n;
                windows.sync_process_cwd(machine);
            }
            let cpipe = thread::console_pipe();
            child.kernel.fds[0] = thread::FdKind::PipeRead(cpipe);
            child.kernel.fds[1] = thread::FdKind::ConsoleOut;
            child.kernel.fds[2] = thread::FdKind::ConsoleOut;
            crate::kernel::kpipe::add_reader(cpipe);
        }
        thread::Personality::Dos(_) => {
            // DOS EXEC semantics: the child inherits the parent's JFT —
            // including handles the parent just redirected. Borland's IDE
            // depends on this: it forces the transfer program's stdout into
            // its message pipe (AH=45h/46h), EXECs, and restores after.
            // Exit closes them again (close_all_fds), so the refcounts pair.
            if parent_is_dos {
                for (slot, inherited) in child.kernel.fds.iter_mut().zip(parent_fds.iter()) {
                    *slot = match *inherited {
                        k @ thread::FdKind::Vfs(h) => {
                            crate::kernel::vfs::add_vfs_ref(h);
                            k
                        }
                        k @ thread::FdKind::ConsoleOut => k,
                        thread::FdKind::PipeRead(p) => {
                            crate::kernel::kpipe::add_reader(p);
                            thread::FdKind::PipeRead(p)
                        }
                        thread::FdKind::PipeWrite(p) => {
                            crate::kernel::kpipe::add_writer(p);
                            thread::FdKind::PipeWrite(p)
                        }
                        // Sockets/dirs have no DOS-handle meaning; don't
                        // clone what the child can't address.
                        _ => thread::FdKind::None,
                    };
                }
            }
            machine.outb(0x3D4, 0x0E);
            let cursor_hi = machine.inb(0x3D5) as u16;
            machine.outb(0x3D4, 0x0F);
            let cursor_lo = machine.inb(0x3D5) as u16;
            let cursor_off = (cursor_hi << 8) | cursor_lo;
            let col = (cursor_off % 80) as u8;
            let row = (cursor_off / 80) as u8;
            // BDA 0040:0050 — the page-0 cursor position the child's BIOS
            // sees. Must go through the Vcpu guest accessor: a guest address
            // is a host address only on metal's low-mem identity window — on
            // the interp backend treating the guest address as a host pointer
            // hits the host null page (SEGV'd on DN→PRINCE.EXE, the first
            // task-spawn EXEC on interp).
            crate::kernel::dos::Bda::set_page0_cursor(machine, col, row);
        }
    }

    if parent_was_focused {
        crate::kernel::focus::adopt(child_tid);
    }

    on_success(vcpu, child_tid as i32);
    {
        let parent = thread::get_thread(threads, parent_tid).unwrap();
        if let thread::Personality::Os2(os2) = &mut parent.personality && os2.child_started(child_tid as u32 + 1) {
            parent.kernel.state = thread::ThreadState::Blocked;
        }
    }
    let suspended = {
        let parent=thread::get_thread(threads,parent_tid).unwrap();
        match &mut parent.personality {
            thread::Personality::Windows(w) => w.child_started(child_tid as u32+1),
            _ => false,
        }
    };
    if suspended {
        let space=core::mem::take(&mut thread::get_thread(threads,parent_tid).unwrap().kernel.vcpu.space);
        let child_space=machine.activate(space);
        let child=thread::get_thread(threads,child_tid).unwrap();
        child.kernel.vcpu.space=child_space;
        for fd in 3..thread::MAX_FDS { child.kernel.close_fd(fd); }
        child.kernel.state=thread::ThreadState::Blocked;
        let parent=thread::get_thread(threads,parent_tid).unwrap();
        parent.personality.on_resume(machine);
        if parent_was_focused {crate::kernel::focus::adopt(parent_tid);}
        return None;
    }
    let parent = thread::get_thread(threads, parent_tid).unwrap();
    crate::compact_dbg_println!("  child tid={}, parent tid={} {}", child_tid, parent_tid,
        if parent.kernel.state == thread::ThreadState::Blocked { "waits for child" }
        else { "continues without blocking" });
    {
        let (parent, child) = thread::get_two_threads(threads, parent_tid, child_tid);
        parent.kernel.vcpu.regs = *vcpu;
        // ForkExec returns `ContinueAs`: unlike an ordinary scheduler switch,
        // ExecutionContext::switch_to will not park and re-hash the outgoing
        // parent for us. This assignment is the authoritative parked parent
        // frame (including the successful child-TID return registers), so its
        // integrity hash must be advanced at the same boundary.
        thread::refresh_cpu_hash(parent);
        let mut clean_child_fx = machine.clean_fx_template();
        machine.switch_fx(&mut clean_child_fx);
        parent.kernel.fx_state = clean_child_fx;
        *vcpu = child.kernel.vcpu.regs;
    }
    Some(child_tid)
}

/// F12 handler: dump the user thread state that was interrupted when F12 was
/// pressed. `regs` is always a user frame — the kernel event loop is never
/// interrupted by hardware IRQs.
/// - VM86: print guest CS:IP, common registers, BIOS timer, code bytes, and
///   the 80x25 VGA text buffer (for diagnosing hung DOS programs).
/// - PM: Rust stack trace via frame-pointer walking through user symbols.
///
/// `dos` (when present) adds virtual PIC/PIT state — useful for diagnosing
/// stuck IRQ delivery (e.g. an in-service bit never cleared by a missed EOI).
pub fn arch_dump_exception<A: crate::Core>(
    machine: &mut A,
    dos: &thread::DosState<A>,
    regs: &Regs,
) {
    dump_interrupted_thread(machine, regs, Some(dos));
}

// F12 cannot borrow the task table while handling input. Defer its dump to
// the event-loop owner, just like the COM2 diagnostic command.
static DEBUG_DUMP_REQUESTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub(crate) fn request_debug_dump() {
    DEBUG_DUMP_REQUESTED.store(true, core::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn dump_interrupted_thread<A: crate::Core>(
    machine: &mut A,
    regs: &Regs,
    dos: Option<&thread::DosState<A>>,
) {
    let vm86 = regs.flags32() & eflags::VM_FLAG != 0;
    if vm86 {
        // The guest's interrupt flag is VIF (bit 19); canonical bit 9 is
        // pinned to 1 and carries nothing.
        let vif = regs.flags32() & eflags::VIF_FLAG != 0;
        let lin = (regs.cs32() << 4) + regs.ip32();
        // Guest reads via arch::mem() (identity on metal, mmap offset on the
        // interpreter) — raw `lin as *const u8` would fault on the interp.
        let mut b = [0u8; 8];
        machine.copy_from(lin as u64, &mut b);
        let ticks = crate::kernel::dos::Bda::tick_count(machine);
        crate::compact_dbg_println!(
            "[DBG] VM86 {:04X}:{:04X} AX={:04X} BX={:04X} CX={:04X} DX={:04X} DS={:04X} SS:SP={:04X}:{:04X} flags={:04X} VIF={} ticks={} code={:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            regs.code_seg(),
            regs.ip32(),
            regs.rax as u16,
            regs.rbx as u16,
            regs.rcx as u16,
            regs.rdx as u16,
            regs.ds as u16,
            regs.stack_seg(),
            regs.sp32(),
            regs.flags32() as u16,
            vif as u8,
            ticks,
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            b[6],
            b[7]
        );
        if let Some(d) = dos {
            dump_virtual_hw(machine, d);
        }
        // Dump VGA hardware register state (which one differs vs working
        // is the first thing to check when buffer paints but screen is
        // black — most often SEQ[1] bit 5 = screen-off, GC[6] framebuffer
        // mapping, or AC mode register text-vs-graphics).
        {
            use crate::kernel::portio::{inb, outb};
            let _ = inb(0x3DA);
            let misc = inb(0x3CC);
            let mut seq = [0u8; 5];
            for i in 0..5u8 {
                outb(0x3C4, i);
                seq[i as usize] = inb(0x3C5);
            }
            let mut crtc = [0u8; 25];
            for i in 0..25u8 {
                outb(0x3D4, i);
                crtc[i as usize] = inb(0x3D5);
            }
            let mut gc = [0u8; 9];
            for i in 0..9u8 {
                outb(0x3CE, i);
                gc[i as usize] = inb(0x3CF);
            }
            let _ = inb(0x3DA);
            let mut ac = [0u8; 21];
            for i in 0..21u8 {
                let _ = inb(0x3DA);
                outb(0x3C0, i | 0x20);
                ac[i as usize] = inb(0x3C1);
            }
            let _ = inb(0x3DA);
            outb(0x3C0, 0x20); // re-enable display by setting PAS
            crate::compact_dbg_println!(
                "[VGA HW] misc={:02X} seq=[{:02X} {:02X} {:02X} {:02X} {:02X}]",
                misc,
                seq[0],
                seq[1],
                seq[2],
                seq[3],
                seq[4]
            );
            crate::compact_dbg_println!(
                "[VGA HW] gc=[{:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X}]",
                gc[0],
                gc[1],
                gc[2],
                gc[3],
                gc[4],
                gc[5],
                gc[6],
                gc[7],
                gc[8]
            );
            crate::compact_dbg_println!(
                "[VGA HW] ac[10..14]={:02X} {:02X} {:02X} {:02X}  crtc[0C..0F]={:02X} {:02X} {:02X} {:02X}",
                ac[0x10],
                ac[0x11],
                ac[0x12],
                ac[0x13],
                crtc[0x0C],
                crtc[0x0D],
                crtc[0x0E],
                crtc[0x0F]
            );
        }
        // Dump VGA text buffer (80x25, char+attr interleaved at 0xB8000).
        // Through arch::mem() so it works on both backends — `0xB8000` is a
        // guest address, identity-mapped on metal but an mmap offset on the
        // interpreter (a raw `0xB8000 as *const u8` would fault there).
        let mut vga = [0u8; 4000];
        machine.copy_from(0xB8000, &mut vga);
        for row in 0..25 {
            let mut line = [b'.'; 80];
            for col in 0..80 {
                let ch = vga[(row * 80 + col) * 2];
                line[col] = if (0x20..0x7F).contains(&ch) { ch } else { b'.' };
            }
            crate::compact_dbg_println!(
                "[VGA {:02}] {}",
                row,
                core::str::from_utf8(&line).unwrap_or("???")
            );
        }
    } else {
        let fl = regs.flags32();
        crate::compact_dbg_println!(
            "[DBG] PM CS:EIP={:04x}:{:#010x} SS:ESP={:04x}:{:#010x} EFLAGS={:#010x} VIF={} vIOPL={}",
            regs.code_seg(),
            regs.ip32(),
            regs.stack_seg(),
            regs.sp32(),
            fl,
            (fl >> 19) & 1,
            (fl & eflags::IOPL_MASK) >> eflags::IOPL_SHIFT
        );
        crate::compact_dbg_println!(
            "[DBG] AX={:08x} BX={:08x} CX={:08x} DX={:08x} SI={:08x} DI={:08x} BP={:08x}",
            regs.rax as u32,
            regs.rbx as u32,
            regs.rcx as u32,
            regs.rdx as u32,
            regs.rsi as u32,
            regs.rdi as u32,
            regs.rbp as u32
        );
        crate::compact_dbg_println!(
            "[DBG] DS={:04x} ES={:04x} FS={:04x} GS={:04x}",
            regs.ds as u16,
            regs.es as u16,
            regs.fs as u16,
            regs.gs as u16
        );
        if let Some(d) = dos {
            crate::kernel::dos::dump_dpmi_state(machine, d, regs);
            dump_virtual_hw(machine, d);
        }
        crate::kernel::stacktrace::stack_trace_regs(regs);
    }
}

/// Print virtual PIC/PIT state — the actual IRQ-delivery gating lives here,
/// so hangs that look like "timer stopped" usually show up as a stuck in-
/// service bit (a higher-priority pending line is blocked by it) or a
/// requested-but-masked line.
fn dump_virtual_hw<A: crate::Core>(machine: &mut A, dos: &thread::DosState<A>) {
    let (mirr, misr, mimr, sirr, sisr, simr) = dos.pc.vpic.debug_state();
    crate::compact_dbg_println!(
        "[DBG] vpic master irr={:#04x} isr={:#04x} imr={:#04x}  slave irr={:#04x} isr={:#04x} imr={:#04x}",
        mirr,
        misr,
        mimr,
        sirr,
        sisr,
        simr
    );

    let (en, mode, reload, now, next) = dos.pc.vpit.debug_state();
    let delta = (next as i64).wrapping_sub(now as i64);
    crate::compact_dbg_println!(
        "[DBG] vpit ch0 en={} mode={} reload={} now={} next={} (next-now={})",
        en,
        mode,
        reload,
        now,
        next,
        delta
    );

    crate::kernel::dos::dump_if_ring();
    let audio = dos.pc.audio.lock();
    audio.sb.dump_state();
    audio.gus.dump_state();
    if audio.gus.present && audio.gus.irq < 16 {
        let vector = if audio.gus.irq < 8 {
            0x08u8 + audio.gus.irq
        } else {
            0x70u8 + audio.gus.irq - 8
        };
        let (pm_sel, pm_off) = crate::kernel::dos::read_pm_vector(machine, vector);
        let ivt = usize::from(vector) * 4;
        let rm_off = machine.read::<u16>(ivt as u64);
        let rm_seg = machine.read::<u16>((ivt + 2) as u64);
        crate::compact_dbg_println!(
            "[GUSIRQ] irq={} vector={:02X} pm={:04X}:{:08X} rm={:04X}:{:04X}",
            audio.gus.irq, vector, pm_sel, pm_off, rm_seg, rm_off
        );
        // DOS extenders may install a callback on a remapped or chained IRQ
        // vector. Show the whole legacy IRQ ranges while diagnosing silence.
        for vec in (0x08usize..0x10).chain(0x70..0x78) {
            let (sel, off) = crate::kernel::dos::read_pm_vector(machine, vec as u8);
            let ivt = vec * 4;
            let rm_off = machine.read::<u16>(ivt as u64);
            let rm_seg = machine.read::<u16>((ivt + 2) as u64);
            crate::compact_dbg_println!(
                "[IRQVEC] {:02X} pm={:04X}:{:08X} rm={:04X}:{:04X}",
                vec, sel, off, rm_seg, rm_off
            );
        }
    }
    crate::kernel::dos::dump_gus_ring();
}

/// The monitor controls cycle profiling for the event loop and workers.
static PROFILE_DUMP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn reset_profile() {
    lib::heap::profile_reset();
    PROFILE_RESET.store(true, core::sync::atomic::Ordering::Relaxed);
    *PROFILE_SNAPSHOT.lock() = ProfileSnapshot::EMPTY;
    *PROFILE_TOTALS.lock() = ProfileTotals::EMPTY;
    PROFILE_GENERATION.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    crate::kernel::osd_profile::reset();
    super::event_profile::reset();
    super::voodoo_profile::reset();
}

/// Set profiling explicitly; unlike the OSD toggle this is idempotent, which
/// makes it safe for a remote control client to retry after a lost reply.
pub fn set_profile(on: bool) {
    lib::heap::profile_enable(on);
    let was_on = profile_enabled();
    if on && !was_on { reset_profile(); }
    PROFILE_DUMP.store(on, core::sync::atomic::Ordering::Release);
    crate::compact_println!("[prof] cycle profiling {}", if on { "ON" } else { "off" });
}

/// Toggle the profile dump and report its new state.
pub fn toggle_profile() { set_profile(!profile_enabled()); }

pub fn profile_enabled() -> bool {
    !super::parallel::on_worker() && detail_profile_enabled()
}

/// Per-core detail counters are CPU time, separate from the BSP wall ledger.
pub(crate) fn detail_profile_enabled() -> bool {
    PROFILE_DUMP.load(core::sync::atomic::Ordering::Acquire)
}

/// Runtime syscall-trace gate, consulted by both `dos_trace!` (DOS/DPMI) and
/// `linux_trace!` (Linux). Distinct from [`profile_enabled`]: that's the
/// periodic cycle profiler, this is per-syscall log lines. Toggled by the F12
/// monitor's Trace item, and bracketed by COMMAND.COM around a child exec (INT
/// 31h synth AH=02/03) so a log captures just that program. Default OFF so
/// boot/init/DN startup stay silent until something enables it.
static SYSCALL_TRACE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static FILESYSTEM_TRACE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static PROCESS_TRACE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Set the trace gate directly (the COMMAND.COM bracket path).
pub fn set_trace(on: bool) {
    PROCESS_TRACE.store(false, core::sync::atomic::Ordering::Relaxed);
    SYSCALL_TRACE.store(on, core::sync::atomic::Ordering::Relaxed);
    FILESYSTEM_TRACE.store(false, core::sync::atomic::Ordering::Relaxed);
}

/// Trace Linux filesystem metadata without clock/futex traffic obscuring I/O.
pub fn set_filesystem_trace() {
    set_trace(true);
    FILESYSTEM_TRACE.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Trace process lifecycle and signal syscalls without clock/read traffic.
pub fn set_process_trace() {
    set_trace(true);
    PROCESS_TRACE.store(true, core::sync::atomic::Ordering::Relaxed);
}

pub fn trace_linux_syscall(nr: u32, wide: bool) -> bool {
    if !trace_enabled() { return false; }
    if PROCESS_TRACE.load(core::sync::atomic::Ordering::Relaxed) {
        return if wide { matches!(nr, 56..=62 | 200 | 231 | 234 | 435) }
            else { matches!(nr, 1 | 2 | 7 | 11 | 37 | 114 | 120 | 190 | 238 | 252 | 270 | 435) };
    }
    if !FILESYSTEM_TRACE.load(core::sync::atomic::Ordering::Relaxed) { return true; }
    if wide {
        matches!(nr, 2..=6 | 8 | 21 | 72..=91 | 217 | 257..=269 | 280 | 316 | 332 | 436)
    } else {
        matches!(nr, 5 | 6 | 8 | 10 | 12 | 15 | 19 | 33 | 38..=41 | 54 | 55 | 63 | 83 | 85 | 92 | 93 | 99 | 106..=108 | 141 | 195..=197 | 220 | 295..=305 | 383)
    }
}

/// Toggle syscall tracing, reporting which way it went (the F12 Trace item).
pub fn toggle_trace() {
    PROCESS_TRACE.store(false, core::sync::atomic::Ordering::Relaxed);
    FILESYSTEM_TRACE.store(false, core::sync::atomic::Ordering::Relaxed);
    let on = !SYSCALL_TRACE.fetch_xor(true, core::sync::atomic::Ordering::Relaxed);
    crate::compact_println!("[trace] syscall tracing {}", if on { "ON" } else { "off" });
}

pub fn trace_enabled() -> bool {
    SYSCALL_TRACE.load(core::sync::atomic::Ordering::Relaxed)
}

const PROFILE_LOOP: usize = 0;
const PROFILE_IRQ: usize = 1;
const PROFILE_DEVICES: usize = 2;
const PROFILE_AUDIO: usize = 3;
const PROFILE_DISPLAY: usize = 4;
const PROFILE_INPUT: usize = 5;
const PROFILE_DISPATCH: usize = 6;
const PROFILE_SCHEDULER: usize = 7;
const PROFILE_BUCKETS: usize = 8;
// Internal subdivision of IRQ time; the public eight-part breakdown still
// includes this in IRQ so existing OSD/accounting semantics remain intact.
const PROFILE_SERIAL_CONTROL: usize = PROFILE_BUCKETS;

#[derive(Clone, Copy)]
pub struct ProfileSnapshot {
    pub guest: u32,
    pub kernel: u32,
    pub parts: [u32; PROFILE_BUCKETS],
    pub irq_parts: [u32; 2],
    pub cycles: u64,
}

impl ProfileSnapshot {
    const EMPTY: Self = Self { guest: 0, kernel: 0, parts: [0; PROFILE_BUCKETS], irq_parts: [0; 2], cycles: 0 };
}

static PROFILE_SNAPSHOT: spin::Mutex<ProfileSnapshot> = spin::Mutex::new(ProfileSnapshot::EMPTY);
pub(super) const PROFILE_TOTAL_NAMES: [&str; 11] = [
    "guest_arch", "loop", "irq_drain", "devices", "audio", "display",
    "input", "dispatch", "scheduler", "serial_control", "idle",
];
#[derive(Clone, Copy)]
pub(super) struct ProfileTotals {
    pub elapsed_ns: u64,
    pub started_ns: u64,
    pub stopped_ns: u64,
    pub cycles: [u64; 11],
}
impl ProfileTotals {
    const EMPTY: Self = Self { elapsed_ns: 0, started_ns: 0, stopped_ns: 0, cycles: [0; 11] };
}
static PROFILE_TOTALS: spin::Mutex<ProfileTotals> = spin::Mutex::new(ProfileTotals::EMPTY);
static PROFILE_GENERATION: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
pub(super) fn profile_generation() -> u32 { PROFILE_GENERATION.load(core::sync::atomic::Ordering::Relaxed) }
pub(super) fn profile_totals() -> ProfileTotals {
    *PROFILE_TOTALS.lock()
}
static PROFILE_RESET: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static PROFILE_REBASE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

pub fn profile_snapshot() -> ProfileSnapshot {
    *PROFILE_SNAPSHOT.lock()
}

fn profile_bytes(bytes: &[u8]) {
    for &byte in bytes {
        lib::log::stream(byte);
    }
}

fn profile_u64(mut value: u64) {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    profile_bytes(&digits[at..]);
}

/// One shared report encoder keeps profiling independent of `core::fmt`.
fn profile_line(label: &[u8], fields: &[(&[u8], u64)]) {
    profile_bytes(b"[prof] ");
    profile_bytes(label);
    for &(name, value) in fields {
        profile_bytes(b" ");
        profile_bytes(name);
        profile_bytes(b"=");
        profile_u64(value);
    }
    profile_bytes(b"\n");
}

/// Emit the current OSD snapshot as two pasteable log lines. The next phase
/// marker rebases its clock so formatting and debug-port I/O are not profiled.
pub fn print_profile() {
    let s = profile_snapshot();
    profile_line(b"cpu-permille", &[
        (b"guest", s.guest as u64),
        (b"kernel", s.kernel as u64),
        (b"cycles", s.cycles),
    ]);
    profile_line(b"kernel-permille", &[
        (b"loop", s.parts[PROFILE_LOOP] as u64),
        (b"irq", s.parts[PROFILE_IRQ] as u64),
        (b"devices", s.parts[PROFILE_DEVICES] as u64),
        (b"audio", s.parts[PROFILE_AUDIO] as u64),
        (b"display", s.parts[PROFILE_DISPLAY] as u64),
        (b"input", s.parts[PROFILE_INPUT] as u64),
        (b"dispatch", s.parts[PROFILE_DISPATCH] as u64),
        (b"scheduler", s.parts[PROFILE_SCHEDULER] as u64),
    ]);
    profile_line(b"irq-detail-permille", &[
        (b"drain", s.irq_parts[0] as u64),
        (b"serial", s.irq_parts[1] as u64),
    ]);
    if profile_enabled() {
        crate::kernel::osd_profile::print();
        super::event_profile::print();
        super::voodoo_profile::print();
        PROFILE_REBASE.store(true, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Coarse accounting for the two questions the permanent profiler answers:
/// guest versus kernel time, and which broad kernel phase consumed that time.
pub(super) struct EventStats {
    active: bool,
    last_tsc: u64,
    last_publish: u64,
    guest_cycles: u64,
    kernel_cycles: [u64; PROFILE_BUCKETS + 1],
    started_ns: u64,
    idle_cycles: u64,
}

impl EventStats {
    const PUBLISH_CYCLES: u64 = 100_000_000;

    /// Called by the event-loop control handler, before changing recording
    /// state. Publish the current boundary, not last iteration's snapshot.
    pub(super) fn control_checkpoint(&mut self, machine: &mut impl crate::Core) {
        if !self.active { return; }
        self.mark(machine, PROFILE_SERIAL_CONTROL);
        let totals = self.totals(machine.now().saturating_sub(self.started_ns));
        *PROFILE_TOTALS.lock() = totals;
    }

    pub(super) fn control_start(&mut self, machine: &mut impl crate::Core) {
        self.active = false;
        self.slice_begin(machine);
    }

    pub(super) fn control_stop(&mut self, machine: &mut impl crate::Core) {
        self.control_checkpoint(machine);
        self.active = false;
    }

    fn new<A: crate::Core>(_machine: &mut A) -> Self {
        let now = crate::kernel::event_profile::cycles();
        Self {
            active: false,
            last_tsc: now,
            last_publish: now,
            guest_cycles: 0,
            kernel_cycles: [0; PROFILE_BUCKETS + 1],
            started_ns: 0,
            idle_cycles: 0,
        }
    }

    /// Start an iteration and charge everything after the prior dispatch to
    /// scheduler/control. The disabled path performs no timestamp read.
    fn slice_begin<A: crate::Core>(&mut self, machine: &mut A) {
        if !profile_enabled() {
            self.active = false;
            return;
        }
        let now = crate::kernel::event_profile::cycles();
        let reset = PROFILE_RESET.swap(false, core::sync::atomic::Ordering::Relaxed);
        if self.active && !reset {
            self.kernel_cycles[PROFILE_SCHEDULER] = self.kernel_cycles[PROFILE_SCHEDULER]
                .wrapping_add(now.wrapping_sub(self.last_tsc));
        } else {
            self.active = true;
            self.last_publish = now;
            self.guest_cycles = 0;
            self.kernel_cycles = [0; PROFILE_BUCKETS + 1];
            self.started_ns = machine.now();
            self.idle_cycles = 0;
        }
        self.last_tsc = now;
        let totals = self.totals(machine.now().saturating_sub(self.started_ns));
        *PROFILE_TOTALS.lock() = totals;
    }

    fn totals(&self, elapsed_ns: u64) -> ProfileTotals {
        let mut cycles = [0; 11];
        cycles[0] = self.guest_cycles;
        cycles[1..10].copy_from_slice(&self.kernel_cycles);
        // Sleeping was charged to scheduler by slice_begin. Expose it as a
        // separate, disjoint category instead of labelling sleep as CPU work.
        let idle = self.idle_cycles.min(cycles[1 + PROFILE_SCHEDULER]);
        cycles[1 + PROFILE_SCHEDULER] -= idle;
        cycles[10] = idle;
        ProfileTotals { elapsed_ns, started_ns: self.started_ns,
            stopped_ns: self.started_ns.saturating_add(elapsed_ns), cycles }
    }

    fn idle<A: crate::Core>(&mut self, machine: &mut A, deadline: Option<u64>) {
        let max_time = core::time::Duration::from_nanos(deadline.map_or(1_000_000, |end| end.saturating_sub(machine.now())).min(1_000_000));
        if !self.active { machine.idle(max_time); return; }
        let start = crate::kernel::event_profile::cycles();
        machine.idle(max_time);
        self.idle_cycles = self.idle_cycles.wrapping_add(crate::kernel::event_profile::cycles().wrapping_sub(start));
    }

    fn mark<A: crate::Core>(&mut self, _machine: &mut A, bucket: usize) {
        if !self.active {
            return;
        }
        let now = crate::kernel::event_profile::cycles();
        if PROFILE_REBASE.swap(false, core::sync::atomic::Ordering::Relaxed) {
            self.last_tsc = now;
            return;
        }
        self.kernel_cycles[bucket] = self.kernel_cycles[bucket]
            .wrapping_add(now.wrapping_sub(self.last_tsc));
        self.last_tsc = now;
    }

    fn part<A: crate::Core>(&mut self, machine: &mut A, bucket: usize) {
        self.mark(machine, bucket);
    }

    fn pre_run<A: crate::Core>(&mut self, machine: &mut A, _regs: &Regs) {
        self.mark(machine, PROFILE_LOOP);
    }

    fn post_run<A: crate::Core>(
        &mut self,
        _machine: &mut A,
        _event: &crate::KernelEvent,
        _regs: &Regs,
        device_cycles: u64,
        parallel_cycles: u64,
    ) {
        if !self.active {
            return;
        }
        let now = crate::kernel::event_profile::cycles();
        let elapsed = now.wrapping_sub(self.last_tsc);
        let device_cycles = device_cycles.min(elapsed);
        let parallel_cycles = parallel_cycles.min(elapsed - device_cycles);
        self.guest_cycles = self.guest_cycles.wrapping_add(elapsed - device_cycles - parallel_cycles);
        self.kernel_cycles[PROFILE_SCHEDULER] = self.kernel_cycles[PROFILE_SCHEDULER].wrapping_add(parallel_cycles);
        self.kernel_cycles[PROFILE_DISPATCH] = self.kernel_cycles[PROFILE_DISPATCH].wrapping_add(device_cycles);
        self.last_tsc = now;
        if now.wrapping_sub(self.last_publish) >= Self::PUBLISH_CYCLES {
            *PROFILE_SNAPSHOT.lock() = self.snapshot();
            self.last_publish = now;
        }
    }

    fn after_dispatch<A: crate::Core>(&mut self, machine: &mut A) {
        self.mark(machine, PROFILE_DISPATCH);
    }

    fn snapshot(&self) -> ProfileSnapshot {
        let kernel = self.kernel_cycles.iter().copied().fold(0u64, u64::wrapping_add);
        let total = self.guest_cycles.wrapping_add(kernel).max(1);
        let share = |cycles: u64, denominator: u64| {
            (cycles.saturating_mul(1000) / denominator.max(1)) as u32
        };
        let mut parts = [0; PROFILE_BUCKETS];
        for (part, &cycles) in parts.iter_mut().zip(&self.kernel_cycles) {
            *part = share(cycles, kernel);
        }
        let drain = self.kernel_cycles[PROFILE_IRQ];
        let serial = self.kernel_cycles[PROFILE_SERIAL_CONTROL];
        let irq = drain.wrapping_add(serial);
        parts[PROFILE_IRQ] = share(irq, kernel);
        ProfileSnapshot {
            guest: share(self.guest_cycles, total),
            kernel: share(kernel, total),
            parts,
            irq_parts: [share(drain, irq), share(serial, irq)],
            cycles: total,
        }
    }
}

fn trim_ascii(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&c| c > b' ').unwrap_or(s.len());
    let end = s.iter().rposition(|&c| c > b' ').map_or(start, |i| i + 1);
    &s[start..end]
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn irq_detail_preserves_total_kernel_time() {
        let mut stats = EventStats {
            active: true, last_tsc: 0, last_publish: 0, guest_cycles: 800,
            kernel_cycles: [0; PROFILE_BUCKETS + 1],
            started_ns: 0, idle_cycles: 0,
        };
        stats.kernel_cycles[PROFILE_IRQ] = 120;
        stats.kernel_cycles[PROFILE_SERIAL_CONTROL] = 40;
        stats.kernel_cycles[PROFILE_DISPATCH] = 40;
        let snapshot = stats.snapshot();
        assert_eq!((snapshot.guest, snapshot.kernel, snapshot.cycles), (800, 200, 1000));
        assert_eq!(snapshot.parts[PROFILE_IRQ], 800);
        assert_eq!(snapshot.parts[PROFILE_DISPATCH], 200);
        assert_eq!(snapshot.irq_parts, [750, 250]);
    }

    #[test]
    fn cumulative_totals_separate_sleep_without_losing_time() {
        let mut stats = EventStats {
            active: true, last_tsc: 0, last_publish: 0, guest_cycles: 80,
            kernel_cycles: [0; PROFILE_BUCKETS + 1], started_ns: 0, idle_cycles: 35,
        };
        stats.kernel_cycles[PROFILE_SCHEDULER] = 50;
        stats.kernel_cycles[PROFILE_DISPATCH] = 20;
        let totals = stats.totals(150);
        assert_eq!(totals.elapsed_ns, 150);
        assert_eq!(totals.cycles[1 + PROFILE_SCHEDULER], 15);
        assert_eq!(totals.cycles[10], 35);
        assert_eq!(totals.cycles.iter().sum::<u64>(), 150);
    }
}
