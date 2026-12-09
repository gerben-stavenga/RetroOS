# RetroOS

RetroOS is an experimental x86 operating system written mostly in Rust and built
with Bazel. It has a small ring-0 `arch` layer, a ring-1 kernel event loop, and
user execution support for 32-bit ELF, 64-bit ELF, native 32-bit OS/2 LX,
native Win32 PE console programs, and VM86/DOS programs
(including DPMI — it runs Quake, Commander Keen, Borland C++ self-builds, and
other real DOS software).

The same kernel runs two ways, selected by the `arch` backend it links:

- **metal** — on the real CPU, from a 386 to a modern UEFI x86-64 laptop. Boots
  via its own MBR bootloader or via the machine's existing GRUB (multiboot), with
  GOP-framebuffer console, ATA/NVMe/AHCI storage, APIC/LAPIC timer, USB (xHCI) and i8042 keyboard,
  and AC'97 / Intel HDA sound.
- **interp** — as an ordinary host process, with guest instructions executed by a
  software x86 core (Unicorn). The kernel logic is identical; this is the
  DOSBox-shaped path for running old software on a new machine.

The main design rule is to canonicalize and unify behavior wherever possible:

- one small privileged `arch` interface, with swappable metal/interp backends
- one event-loop kernel model across execution modes
- one recursive paging model across legacy, PAE, and compat mode
- one shared core for process, file, and compatibility mechanisms where practical

`arch` is the hard boundary and should stay boring, small, and mechanically
defensible. Compatibility layers above it can move faster and be more pragmatic
while DOS/Linux/Windows support is being developed.

See [DESIGN.md](DESIGN.md) for the architecture and [OUTLOOK.md](OUTLOOK.md) for
where it is heading — one safe-Rust core running code for any OS, any ISA, on
any host (native on the diagonal, interpreted off it).

For an existing ext4 Linux machine, see [BOOTING.md](BOOTING.md). Prepare with
`tools/install_kernel.sh --prepare`, then install with
`sudo tools/install_kernel.sh`.

GRUB supplies two ordinary INI files. `BOOT.INI` selects the boot bundle and
filesystem mounts; `RETROOS.INI` holds user settings. Disk installations open
bundle files directly from the configured filesystem, without a RAM bundle
module. USB boots use a small GRUB bundle module because kernel USB storage
is not supported yet. The 16 MiB core contains DN, BusyBox and native system files. Windows DLLs
load from disk on installed systems and accompany the optional live-media
application image;
VC, MC, RC, NDN (DOS/Windows/OS/2), DN/2 (DOS/Windows/OS/2), and games
live directly under `showcase-bundle/`, which mirrors their `C:` paths and is
packaged with one recursive glob into a single showcase image. USB loads it by default; the GRUB “Core only
(less RAM)” choice omits it. Disk installations use the games and apps already on their C: filesystem;
the installer supplies only the core runtime and DN.

The showcase also includes Alley Cat (`GAMES/ALLEYCAT/CAT.EXE`), Cosmo
(`GAMES/COSMO/COSMO1.EXE`), Descent (`GAMES/DESCENT/DESCENT.BAT`), Duke Nukum
(`GAMES/DUKE1/DN1.EXE`), Jill of the Jungle (`GAMES/JILL/JILL.EXE`), Rogue
(`GAMES/ROGUE/10ROGUE.EXE`), Scorched Earth (`GAMES/SCORCH/SCORCH.EXE`), and
Sopwith (`GAMES/SOPWITH/SOPWITH.EXE`). Each directory preserves the original
distribution files and records its archive sources and checksums in `SOURCE.TXT`.

Runtime files and DN have writable session views; `C:\TEMP` is RAM. A mounted
Linux root keeps its own `/bin` and `/usr/bin`. Bundled BusyBox serves the RAM
root or an explicit bundle mount at `/bin`. Unlisted partitions remain unmounted.

## Releases

`bazelisk build //:release` produces public bundles in `bazel-bin/`:

- `retroos-vm.tar.gz` (`//:release_vm`): boot/data images and prebuilt QEMU and UniPCemu launchers.
- `retroos-machine.tar.gz` (`//:release_machine`): matched kernel/runtime and installer.
- `retroos_grub_module_usb.zip` (`//:grub_module_usb_zip`): extract the editable BIOS/UEFI USB image with one 512 MiB FAT32 partition (MBR type `0x0C`).
- `retroos_grub_module.iso` (`//:grub_module_iso`): bootable BIOS/UEFI CD image with the same kernel and RAM modules as the USB image.
- `retroos-usb-diagnostic.zip` (`//:usb_diagnostic_zip`): compact USB image for boot diagnostics.
- `SHA256SUMS` (`//:release_checksums`): checksums for all release artifacts.

The USB image's FAT32 partition holds the GRUB menu, kernel, and RAM modules
and can be edited from a host OS. RetroOS cannot yet access it after boot:
the kernel does not have a USB mass-storage driver. Persistent C: requires a
disk that RetroOS can enumerate, such as NVMe or AHCI.

CI tests these artifacts and uploads them on successful runs. The bundles require
no compiler or Bazel to use. Extract upgrades separately and preserve your existing
data image; replace only the boot image. See the bundled README for installation.

## Build

```bash
bazelisk build //:image \
    --platforms=//toolchain:i686_retro_none \
    --@rules_rust//rust/toolchain/channel:channel=nightly
```

Useful targets:
- `//:image` - public bootable disk image
- `//kernel:kernel_elf` - kernel ELF
- `//boot:bootloader_bin` - bootloader binary

## Run

Everything goes through one launcher, `run.sh`, which picks the backend,
firmware, sound card, and image:

```bash
./run.sh qemu                         # fresh UEFI boot + persistent data
./run.sh qemu --arch x64              # boot as an x86-64 machine
./run.sh qemu --firmware uefi         # OVMF/UEFI: GRUB + GOP framebuffer
./run.sh qemu --hd ahci               # data disk on AHCI (also: ata, nvme)
./run.sh qemu --sound ac97            # AC'97 instead of the default HDA
./run.sh qemu --kvm                   # run on the host CPU (near-metal semantics)
./run.sh qemu --live-root             # use the configured live SMB profile
./run.sh hosted --cmd GAMES/SKYROADS  # interp backend: DOSBox-style hosted run
./run.sh bochs | ./run.sh 86box       # other emulators, same flags
./run.sh unipcemu                    # Pentium/i430fx; uses local UniPCemu build and ROM when present
./run.sh rust-dos                    # experimental: native BIOS loader; kernel currently halts
./run.sh rust-dos-games              # Rust-DOS shell with a disposable FAT16 C:
```

`run.sh` defaults to the shared disk layout on QEMU, Bochs and 86Box:

- `bazel-bin/boot_disk.bin`: GRUB, kernel and `C:\RETROOS` system files, rebuilt from current sources.
- `build/data.bin`: one writable disk, shared across backends. FAT32 holds `C:` and ext4 holds the Linux root. Guest writes persist.

QEMU uses the same disk by default with TCG and KVM. Use `--live-root` with either
accelerator to share host files over SMB. See [QEMU live-files setup](BOOTING.md#qemu-with-the-live-machine-files).

Install the pinned [Rust-DOS](https://github.com/dividebysandwich/rust-dos)
build with `bash tools/install_rust_dos.sh`. It installs a standalone executable
at `~/.local/bin/rust-dos`, with provenance under `~/.local/share/retroos/rust-dos`.
Its managed source lives under `~/.local/share/retroos/rust-dos/source` and its
build cache under `~/.cache/retroos/rust-dos-build`. Neither launcher uses a
`tmp/` checkout. Set `RUST_DOS_PREFIX` to change the installation prefix, or
`RUST_DOS_BIN` to select another executable. `./run.sh rust-dos` boots the same BIOS
data disk as the other emulators, but builds `native_boot_disk.bin` with
RetroOS's own BIOS MBR loader instead of GRUB. It keeps the current kernel and
`C:\RETROOS` files on that disposable disk. Use `RUST_DOS_BIN` to select a
different executable. Rust-DOS supports BIOS disk images here, with
up to 64 MiB RAM. The default 486 model reaches the RetroOS kernel, but
Rust-DOS exposes mounted hard disks through BIOS INT 13h only. RetroOS's
runtime probes ATA/AHCI/NVMe directly and finds no storage, so it halts with
`No root filesystem available` before DN starts. This is not yet a playable
setup.

`./run.sh rust-dos-games` runs Rust-DOS itself, with `C:` built from the current
`c_drive_tar` and `boot_dir_tar` packages. It includes `C:\GAMES` and
`C:\RETROOS`; when `apps-proprietary/` is present it uses the proprietary game
package too. The image is FAT16 because Rust-DOS cannot mount the shared
FAT32 data image as a DOS drive yet. It is copied to a temporary file for
each launch, so game saves in this mode are discarded on exit. The launcher
reads `PATH`, `DN`, `DNSWP`, `TEMP` and `start` from `etc/RETROOS.INI`, matching
RetroOS's DOS paths; the default `START` opens DN automatically. After DN
exits, the DOS prompt remains. Rust-DOS's built-in DPMI host uses its default
enabled setting.

To start a game directly, use
`./run.sh rust-dos-games --cmd GAMES/KEEN1/KEEN1.EXE`. The launcher accepts
DOS or Unix path separators, changes into the game's directory, and leaves
the DOS prompt visible when the game exits. This mode uses Rust-DOS's own
`COMMAND.COM`, the dynamic CPU core, VGA and automatic speed with a 20000-cycle
minimum; override with `-- --cycles N --core normal` when needed.

The data disk is seeded only when missing, using proprietary content when
`apps-proprietary/` exists. Rebuilding a seed never replaces the live disk.
Use `--data-image /path/to/data.bin` (or `RETROOS_DATA_IMAGE`) to choose another
persistent disk. A launcher lock prevents simultaneous use of the same disk.

Edit [filesystem_layout.bzl](filesystem_layout.bzl) for packaged file destinations
and partition sizes. Size/seed changes apply to newly created data images;
existing disks retain their contents and layout. `C:\RETROOS\RETROOS.INI`
contains COMMAND.COM launch policy in `[launch]`, including Aladdin's `xms32k` setting.
The runtime bundle and DN have writable RAM views, including shipped files;
changes disappear on reboot. Persistent settings can use explicit writable
mounts at the appropriate application directory.

`RETROOS.INI` contains system, locale, display, sound, environment and launch sections.
Set `[display]` `scaling=fill_screen` to stretch DOS output to the whole framebuffer
on each boot. Other modes are `original_aspect` (default), `sharp_pixels`, and
`square_pixels`. The OSD display setting still changes the mode for the current
session; it does not rewrite the INI file.
`[system] start=C:\RETROOS\DN\DN.COM` selects the startup program; `[locale]
language=it-IT` selects shared regional settings. `keyboard=us` and
`codepage=850` override the locale defaults. Regional policy is shared by DOS,
Windows, OS/2 and Linux.

USB keeps editable `BOOT.INI` and `RETROOS.INI` under `/boot/retroos/`, outside
`releases/<version>/`. GRUB loads them as `retroos.config=boot` and
`retroos.config=ini` modules. RetroOS exposes the supplied user settings as an
editable session copy at `C:\RETROOS\RETROOS.INI`; persistent USB edits require
another OS until kernel USB storage works.

Disk installation keeps `/boot/retroos/BOOT.INI` separate from versioned runtime
files. User settings remain permanently at `$HOME/DOS/RETROOS/RETROOS.INI` on Linux
(`C:\RETROOS\RETROOS.INI`). GRUB loads that file from its permanent location.
The installer preserves it and existing mount choices across upgrades.

`BOOT.INI` selects storage mounts, DOS drives and `[session] home`. Linux
installations default to `$HOME/DOS` for C: while Linux `HOME` stays at the
installing user's home. FAT installations use the volume root for C: (mounted
at `/dos` for Linux programs), with a persistent BusyBox home at
`/RETROOS/HOME`, backed by the FAT `\RETROOS\HOME` directory. Both expose
settings at `C:\RETROOS\RETROOS.INI`. `/tmp`, `/run`, `C:\TEMP` and the session
home's `TEMP` directory use RAM. Existing BOOT.INI files without `[session]`
retain the previous HOME default; no existing data is moved.

| Locale | OEM code page | Windows ANSI | Keyboard |
| --- | --- | --- | --- |
| `en-US` (default) | 437 | 1252 | `us` |
| `de-DE` | 850 | 1252 | `de` |
| `it-IT` | 850 | 1252 | `it` |
| `nl-NL` | 850 | 1252 | `us` |
| `pl-PL` | 852 | 1250 | `pl` (programmer) |
| `ru-RU` | 866 | 1251 | `ru` |

For example, `[locale] language=it-IT` selects Italian country/date/number
settings and keyboard input. `keyboard=us`, `de`, `it`, `pl` or `ru` overrides the keyboard
independently. Right Alt selects AltGr characters; German dead keys compose
accents; Caps Lock changes letter case. Russian input switches between Cyrillic
and Latin with Left Alt+Shift. Dutch defaults to a US keyboard.

`codepage=437`, `850`, `852`, or `866` overrides the locale's OEM encoding;
`CHCP` can change the active OEM page during a session. Neither changes the
regional settings or Windows ANSI page. DOS and OS/2 receive OEM input bytes,
Windows console W APIs receive UTF-16 and A APIs use the console input page,
and Linux receives UTF-8. DOS programs that hook IRQ1 or read the keyboard
controller directly still receive the original scancodes and own their mapping.

DOS/OS/2 country structures use the ISO currency code when their OEM page
cannot encode the Unicode symbol (for example, `EUR` on page 850).
Linux starts with the locale's UTF-8 `LANG`; userspace libraries remain
responsible for their own locale data and formatting.

Mounts are explicit in `BOOT.INI`; unlisted physical partitions remain
unmounted. The default is a self-contained RAM C:. For example, the existing
workspace disk image can supply C: on bare metal without copying it:

```ini
[bundle]
source=UUID=<ext4-filesystem-UUID>
subdir=/boot/retroos/releases/<version>

[mount "linux"]
source=UUID=<ext4-filesystem-UUID>
path=/
access=rw
grant=/home/priv-gerben

[mount "data"]
source=file:/home/priv-gerben/project/RetroOS/build/data.bin
partition=1
path=/home/retroos
drive=C
access=rw
```

`grant` identifies the home directory whose owner UID grants ext4 writes; existing
inode ownership and owner-write permissions still apply. `subdir` exposes a
subtree of a volume. Image mounts are ordered after their containing mount;
cycles are rejected. Partitioned images with several supported partitions
require `partition=`, numbered from 1. Raw filesystem images need no selector.
The current file interface limits images to less than 4 GiB.

Mount access modes are `ro` (reject writes), `rw` (persist writes), and `ram`
(accept writes into a sector overlay). GRUB's **Protected Disk** boot forces
physical `rw` mounts into RAM without editing the INI. Missing configured
sources stop boot with a diagnostic; another partition is never selected silently.

ISO images use `source=file:/path/game.iso`, `format=iso9660`, `path=/cdrom`,
`drive=D`, `access=ro`. The optional showcase module mounts separately at `/showcase`,
normally G:, without merging physical game directories. Explicit mount paths
and drive assignments win over the optional module defaults.

The CD image catalogue supports cooked ISO files and single-file BINARY
CUE/BIN images with `MODE1/2048`, `MODE1/2352`, or `MODE2/2352` data tracks.
`MODE2/2352` exposes the 2048-byte XA Form 1 payload for ISO filesystem reads.
Raw images may also contain AUDIO tracks; CD music playback and XA Form 2
streaming are not implemented. Multi-file CUE sheets and tracks with differing
stored sector sizes in one BIN are not supported.

F12 **Disk → Mnt** stages physical partition mappings. On a partition row,
left/right changes its drive; on its access row it selects ro/rw/ram. Choose an
export destination and **Export BOOT.INI** to save the proposed configuration.
Changes take effect on the next boot after copying the export to the boot medium
from another OS. Exporting in Protected Disk mode is RAM-only. RetroOS still
cannot write USB storage. The full partition UUIDs are also printed in KLOG.

The VM launchers generate this mount policy from the explicitly attached data
disk's UUIDs in their disposable boot copy, preserving the shared `build/data.bin`
workflow without modifying the persistent disk or relying on discovery order.


Sound Blaster discovery checks ISA Plug and Play first. A Creative PnP audio
device, including one already initialized by firmware, is configured using the
`BLASTER` setting in `[environment]` in RETROOS.INI, for example
`BLASTER=A220 I7 D1 H5 P330 T6`. Its A/I/D/H/P fields request the SB port,
IRQ, 8-bit DMA, optional 16-bit DMA, and MPU port (`P` defaults to `330`).
RetroOS checks the card's advertised resource alternatives and other active
ISA PnP devices, activates the audio function, then verifies the DSP and reads
back its wiring. In mixed mode, BLASTER also continues to describe the
emulated guest card. Only when no PnP Sound Blaster is found does RetroOS try
legacy DSP probing and mixer restrapping. A PnP configuration failure does
not fall through to legacy restrapping. Discovery always logs the IDs of all
readable ISA PnP logical devices, including non-audio functions.
ESS ES1868/ES1869 audio functions are also activated as SB-compatible devices.
Their FM/MPU port order follows the ESS resource layout, and their verified
PnP IRQ/8-bit DMA settings supply the native card's wiring. SB16 `H` requests
are ignored for ESS; its second DMA engine is disabled for SB compatibility.
Select Sound Blaster Pro in DOS games (for example, `BLASTER=A220 I7 D1 P330 T5`);
ESS extended audio and kernel mixing through the ESS card are not implemented.

When both HDA and a real Sound Blaster are present, native mode gives the SB
to DOS and keeps HDA available for kernel audio. `SB_AUDIO=mixed` starts with
kernel mixing through HDA and parks the SB so DOS sees an emulated card. The
Sound tab (F12) can switch among native SB, mixing through HDA, and mixing
through SB. Mixing through SB requires a 16-bit DMA channel; on systems without
HDA, the original native SB and SB mixing choices remain available.
In native SB16 mode, the Sound tab also adjusts the card's Master, Wave (DSP),
FM/MIDI, and CD input levels independently in 10% steps. The CD control changes
the analog CD input on the card; CD-ROM data support does not provide Redbook
audio playback. These levels are live mixer settings and may be changed by a
DOS program that reprograms the card.

For dISAppointment hardware, select the USB GRUB **dISAppointment ISA bridge**
submenu, or append `isa-lpc=disappointment` to the `multiboot` line (press `e`
in GRUB, edit, then Ctrl-X to boot). This opt-in runs before PnP discovery.
Supported Intel LPC controllers include ICH6/ICH7, 6/7/8/9-series PCH, and
X99 at 00:1f.0, with a Fintek F85226 at 4E/4F. Unknown chipsets or
missing bridges are logged and skipped; the option is not required for normal
PnP discovery or cards with working firmware/DOS routing. Setup replaces the
four generic LPC decode windows with the dISAppointment sound/PnP ranges,
configures the bridge timing, and resets ISA DMA while preserving PIC masks.
It also restores LDRQ1# from GPIO23 mode when GPIO control is unlocked, so
boards that use this pin for LPC DMA can transfer audio data.
Readback failure restores previous bridge/decode settings. Physical validation
is still needed; a bridge strapped to 2E/2F is not supported. Some ASUS
boards reportedly route only ports below 3FFh to LPC, preventing ISA PnP
configuration through the default A00h window. The diagnostic submenu leaves
logs on screen for a photo.
Inspired by [rasteri's dISAppointment / sapphisa](https://github.com/rasteri/dISAppointment/blob/main/software/sapphisa.c);
see `THIRD_PARTY_LICENSES.md` for attribution and adaptation licensing.
Allocation against all legacy/PCI devices and AWE synthesis initialization
are not implemented.

Before the interactive startup program runs, RetroOS saves a boot log snapshot
to the first unused file on C:, starting with `KLOG.TXT`, then `KLOG0001.TXT`,
`KLOG0002.TXT`, and so on. Earlier logs are preserved across boots. The file's
VFS modification time follows the host RTC while the log is written. It then
appends and flushes new log output after each completed line. If the line is emitted from an
interrupt or while the filesystem lock is held, the bytes remain in the log
ring and are flushed at the next safe line or event-loop pass. Failure to save
does not stop startup. Live appends stop at 16 MiB to avoid filling C:. The file survives
reboot only on a persistent data volume; protected-disk and RAM-only boots
keep it in RAM. This captures boots that reach the
startup program even when keyboard input is unavailable, but cannot capture an
earlier boot hang. The USB GRUB submenu **Boot diagnostics
(no DN; stop for photo)** saves the log, displays USB/storage discovery results,
and stops before launching any program. This is also available via the kernel
argument `boot-log-only`.

Saved logs use UTF-8, including characters printed by DOS programs in the
active codepage. The DOS `LOG` command maps UTF-8 text back to that codepage
for display; common Unicode punctuation has ASCII fallbacks, and unavailable
glyphs show as a square.

The shared Uni-VGA 8×16 atlas contains 2,899 Unicode glyphs (about 57 KiB).
Linux terminal cells retain Unicode scalars and render directly from the atlas;
Linux defaults to `LANG=en_US.UTF-8`, selected by `LOCALE=`. Windows and OS/2
window text also looks up
Unicode glyphs directly; DOS VGA fonts
are assembled from the selected OEM page's Unicode mapping. Missing glyphs
render as `?`; CJK, emoji and text shaping are not included. The existing
8×8 and 8×14 fonts are retained for those video modes. Source attribution and
regeneration instructions are in [lib/fonts/uni-vga](lib/fonts/uni-vga/README.md).

`--freedos` boots FreeDOS directly from the same data disk on a BIOS emulator.
Host-directory sharing uses authenticated SMB mounts configured in
`RETROOS/RETROOS.INI`; see [SMB network mounts](BOOTING.md#smb-network-mounts).
The deprecated `--host DIR` launcher shortcut and serial file-sharing backend
setup have been removed. `./run.sh hosted` uses the host filesystem directly
with the launching user's home, UID, GID, and file permissions.
`--c-root /path/to/dos` selects the host directory for DOS `C:`.
Linux sees it at its real host path. The default is
the configured live profile's `c_root`, or `~/DOS` when no profile exists.
The directory must exist and should contain the programs you want to run.
`--directory` is an alias for `--c-root`. See [live profile setup](BOOTING.md#qemu-with-the-live-machine-files).
`--cmd` is supported on QEMU and hosted; the launcher does not inject
temporary commands or serial settings into the persistent disk.
The old `-i` image modes, installer flow, and `--gpt` assembly are removed.

`run.sh` owns the build/data lifecycle; `tools/run/` contains only backend
launch arguments and configuration. See `./run.sh --help` for options.

For 86Box, the disposable boot image is padded to 504 MiB (1024 cylinders)
so the emulated IDE disk advertises LBA support. Its filesystem and the
persistent data image keep their original sizes.
This works around the TX97 BIOS's automatic CHS translation; the kernel also
supports CHS-only IDE disks, using their reported geometry. CHS/LBA addressing
is independent of PIO/DMA transfers.

For booting on a real UEFI machine via its installed GRUB, see [BOOTING.md](BOOTING.md).

New standalone bundles mount physical filesystems only when listed in
BOOT.INI. `access=rw` persists permitted writes; `access=ro` rejects them;
`access=ram` keeps changes in memory. The GRUB `ram-overlay` option protects
all physical writes for that boot. Unlisted physical partitions stay unmounted. See
[BOOTING.md](BOOTING.md#disk-writes-and-ram-overlay).

### Reuse a DOSBox C: directory

Use the directory you mount as `C:` in DOSBox as `C:` in RetroOS. Your
programs, game data, and saves stay in place.

For hosted RetroOS, pass the directory to the launcher.

```sh
./run.sh hosted --c-root /path/to/dos
```

On metal, prepare the installation with an ext4 directory or a FAT volume
mountpoint, then install the prepared release.

```sh
tools/install_kernel.sh --prepare --c-root /path/to/dos
sudo tools/install_kernel.sh
```

Set `start=` in the `[system]` section of `C:\RETROOS\RETROOS.INI` to choose
the startup program. Use the sample INI as a template when creating that file.
RetroOS uses its own hardware settings, so some games may need their sound
or memory options adjusted. [Sample RETROOS.INI](etc/RETROOS.INI)

## Game regression tests

`python3 test/rustdos_suite.py --list` lists the complete pinned RustDOS suite:
15 games, 16 installations and 72 scenarios. Use `--fetch-only` to install its
verified archives and `--native-profile` to replay single-machine scripts on
RetroOS while recording hardware differences. Unsupported variants and actual
game failures remain visible. See [the suite guide](docs/game-suite.md).

`python3 test/game_suite.py --compare` plays bundled Digger, Commander Keen,
and Doom on isolated hosted kernels, checks graphics and progress, and saves
screenshots, audio and logs. It builds the hosted kernel and requires
`mkfs.ext4`; it is opt-in and does not modify the main disk or game assets.
See [the game suite guide](docs/game-suite.md) for filtering, KVM, reference
pictures, and the currently known hosted audio failure.

## Architecture

### Layers

- `arch-abi` - the kernel-facing arch interface (the contract both backends implement)
- `arch-metal` - ring-0 supervisor on the real CPU: paging, traps, descriptor
  tables, mode switching, plus the metal device drivers (NVMe, xHCI, APIC)
- `arch-interp` - the hosted backend: the same interface implemented over a
  software x86 core (Unicorn), running guest code interpreted in a host process
- `kernel` - ring-1 policy code: scheduler, syscalls, VFS, ELF loading,
  VM86/DOS/DPMI runtime, OS/2 LX and Win32 PE personalities, emulated VGA,
  sound, platform/focus/io-policy
- `apps` - user programs and DOS test binaries
- `play` - `retroos-play`, the windowed host emulator built on `arch-interp`

The kernel is backend-agnostic: it links either `arch-metal` (Bazel, `no_std`,
bare metal) or `arch-interp` (`std`, hosted) and behaves the same.
All ring-3 execution is normalized into the same kernel-facing flow: run a task,
capture an event, handle it, repeat.

### Trust model

Each layer is held to a different standard, and failures are handled
accordingly:

| Layer | Standard | On failure |
|---|---|---|
| **arch** (`arch-abi`, `arch-metal`, `arch-interp`) | **Proven correct.** Its behaviour is specified and proved in Lean against the extracted Rust. The only unproved code allowed is `entry.asm` and very thin shells around single instructions or trivial glue. | Should never fail. An unproved step is an explicit, audited TrustBase axiom, never an unstated assumption. |
| **kernel** (ring 1) | **Expected correct.** Safe Rust, trusted but not proved. | A violated invariant is a kernel bug: **panic**, no recovery and no error path. |
| **user code** (ring 3: DOS, Linux, OS/2, Win32 programs) | **Adversarial garbage.** Every pointer, length, register and byte may be hostile. | Never crashes the kernel. Bad input gets an error (`EFAULT`, `EINVAL`, a DOS error code), a reflected fault, or the process is killed. |

What this means for code:

- **arch checks the kernel's requests with assertions, not error returns.** A
  kernel request outside its contract is a kernel bug, so arch panics. For
  example, the ring-0 `MAP_KERNEL_PHYSICAL` handler asserts `ring1_window`. Arch
  never panics on anything user code controls.
- **The kernel asserts its own invariants freely** and never adds a recovery
  path for its own bugs.
- **A panic reachable from user input is always a kernel bug.** Code that
  touches guest memory or guest-supplied values must turn bad input into an
  error, never into an `expect` or an `assert`.
- **Proofs cover the arch layer, not the kernel.** The Lean headlines say what
  arch guarantees whatever the kernel does through the safe interface: ring-3
  isolation, frame conservation, and that metal's kernel-half page-table
  writes never reach ring 3 or the user page tables. Kernel memory safety comes
  from safe Rust, and the arch proofs must hold for any sequence of safe calls.

### Compatibility

Compatibility work should live above the `arch` boundary. The long-term goal is:

- `arch` stays minimal and trustworthy
- kernel core owns generic process/thread/file/event machinery
- compatibility layers reuse a shared core where possible
- DOS/Linux/Windows-specific hacks stay out of `arch`

### Toolchain Bootstrap

Building `core` and `compiler_builtins` from source requires a bootstrap mechanism to break the circular dependency (toolchain needs stdlib, stdlib needs toolchain).

Solution: Single toolchain with config-based stdlib selection:

```
//toolchain:retro_rust_toolchain_impl
    rust_std = select({
        ":is_bootstrap": ":empty_stdlib",      # For building core/compiler_builtins
        "//conditions:default": ":full_stdlib"  # For user code
    })
```

The `with_bootstrap` transition rule flips the config when building stdlib targets.

### Directory Structure

```
RetroOS/
├── boot/           # MBR + protected-mode bootloader
├── arch-abi/       # Kernel-facing arch interface (shared contract)
├── arch-metal/     # Bare-metal arch backend + device drivers
├── arch-interp/    # Hosted (Unicorn) arch backend
├── kernel/         # Ring-1 kernel: scheduler, syscalls, VFS, DOS/DPMI, VGA, sound
├── play/           # retroos-play windowed host emulator
├── lib/            # Shared freestanding library (VGA render, ELF, TAR, MD5)
├── boot-bundle/    # Core static files (DN and BusyBox)
├── showcase-bundle/ # Optional programs and assets in their C: layout
├── boot-bundle/    # Programs shipped in the boot filesystem (DN, VC, MC, RC, BusyBox)
├── stdlib/         # core + compiler_builtins from rust-src
└── toolchain/      # Bazel toolchain definitions
```

RETROOS.INI selects which filesystems are exposed and their DOS drive letters.
Unlisted physical partitions stay unmounted. An SMB mount can expose **H:**
with `drive=H` and `path=/host`; **A:** and **B:** are floppy drives. Use F12 **Disk → HD** to see active mappings
or **Disk → Mnt** to stage and export a mount profile.

Disk installer preparation asks whether to copy the showcase only when the C:
directory does not yet exist. Existing C: directories skip copying by default.
Use `--copy-showcase` or `--no-copy-showcase` for scripted preparation.
Copying adds missing ordinary files and preserves existing files and symlink
directories. These are disk files, with no showcase mount or RAM image.

## Formal Verification & Trusted Computing Base

The `arch-abi` and `arch-metal` Lean 4 proof suites live in `arch-abi/lean/` and
`arch-metal/lean/` (with real Rust code extracted via Charon + Aeneas from
`arch-abi/src/page_supply_core.rs`, `arch-abi/src/mapping.rs`, and
`arch-metal/src/pf_core.rs`).

### Literate specification

The original Lean sources are rendered by [Verso](https://verso.lean-lang.org/)
into one searchable HTML collection covering the ABI, metal and hosted KVM
refinement, with semantic code highlighting, module navigation,
and Lean-reported headline axiom dependencies. After setting up the proof
toolchain, build the collection with:

```sh
tools/lean_ci.sh docs
```

The collection is generated under
`arch-metal/lean/.lake/build/architecture-html/`.
See [the specification entry point](arch-abi/SPEC.md) for local browsing
and dependency setup.
CI builds the collection after the proof and audit checks.

### Headline theorems and auditing

All headline correctness theorems live in `TrustBase.lean` (`arch-abi/lean/ArchAbi/TrustBase.lean`
and `arch-metal/lean/RetroosPaging/TrustBase.lean`) and carry `@[retroos_headline]`.
`Audit.lean` (`ArchAbi/Audit.lean`, `RetroosPaging/Audit.lean`, both built on
`ArchAbi/AuditLib.lean`) fails `lake build` unless:

1. **Registration is complete**: every `@[retroos_headline]` theorem is listed in
   `Audit.lean` with its axiom allowlist, and every public theorem in `TrustBase`
   that rests on an unproved axiom is a registered headline.
2. **Axioms are reviewed**: each headline uses only Lean's standard axioms,
   `bv_decide`'s native-evaluation axioms, and the `TrustBase` axioms on its
   allowlist; `sorryAx` is always rejected. Extending an allowlist is the review
   point for a new assumption.
3. **No hidden system hypotheses**: a headline may take hypotheses about its
   inputs, but not about internal invariants or couplings (`UnifiedRing3Inv`,
   `*Coupling`, `MetalInv`, `ValidState`, the axiom bodies, …); those must be
   `axiom`s so they appear under rule 2.
4. **Jointly satisfiable**: each axiom's statement is a named body (`Ax1Body` …
   `Ax5Body`, `EditConformsBody`, `RearrangeConformsBody`) used by both the axiom
   and its witness. `all_axioms_satisfiable` instantiates all `arch-metal` axioms
   at once, with the same values for the constants they share;
   `archAbi_trustbase_axioms_satisfiable` does the same for `arch-abi`. Witnesses
   may use no `TrustBase` axioms, so the axioms cannot derive `False`.

Whether a headline's *conclusion* is as strong as its name suggests cannot be
checked mechanically; keep names honest (`…_until_first_trap`, `…_from_boot`).

CI (`.github/workflows/validate.yml`) runs `tools/lean_ci.sh proofs` (builds
both projects, including the audits) and `tools/lean_ci.sh drift` (re-extracts
the Rust with the Charon/Aeneas revision pinned in `arch-abi/lean/aeneas-rev`
and fails if the committed `*Core.lean` files change).

### What Is Currently Assumed (Explicit TCB Axioms)

- **`ring0_resume_conforms`** (`arch-metal`, Axiom 3a): ring 0's own resumes
  (exception reflection, the resume gate, the VM86 toggle, interrupt return)
  only store through checked user walks (`fixed_pages::user_store`,
  `copy_writable_low`) or into kernel data, and leave through the extracted
  `guest_exit_core` funnel. That such a resume keeps Ring 3 isolated is
  **proved** in `Ring0Trap.lean` for legacy, PAE and long paging and for
  VM86, 32-bit and 64-bit guests; only the glue's shape is assumed.
- **`ring0_kernel_path_preserves_ring3_inv`** (`arch-metal`, Axiom 3b): the
  paging path (`#PF`, copy-on-write) and the ring-1 kernel's arch calls keep
  Ring 3 isolated. Connecting `paging2.rs` and the arch-call surface to the
  unified CPU model is what shrinks this axiom.
- **`boot_establishes_unified_ring3_inv` & `boot_idt_gp_pf_safe`** (`arch-metal`):
  assumes boot/ring-3 setup establishes the unified physical memory isolation
  invariant and safe `#GP`/`#PF` IDT gates.
- **`boot_establishes_supply_metal_coupling`** (`arch-metal`): assumes boot and
  `PageSupply` initialization establish the frame-accounting invariant.
- **`boot_establishes_cow_coupling`** (`arch-metal`): covers **x86-64 long mode
  from the booted state** (`retroos_cow_pf_resume_long64_from_boot`); 386 legacy
  and 686 PAE paging modes, and COW faults after arbitrary reachable kernel states,
  are not yet proved.
- **`real_edit_range_conforms` & `real_rearrange_conforms`** (`arch-abi`): assumes
  the unextracted backend `EditMappings` / `Rearrange` trait implementations refine
  the abstract models verified against the extracted `arch-abi/src/mapping.rs`.
- **Unconnected boot states**: `bootedCpu` (unified memory model), `bootedSupplyState`
  (`PageSupply` + `MetalMachine`), and `bootedCowCpu`/`bootedCowMetal` (split-memory
  `IntelCpu` + `MetalMachine`) are currently separate model instances; unifying them
  into a single machine is an open refinement gap.
