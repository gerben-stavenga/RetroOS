//! Shared architecture contract for native x86 and hosted backends.
//!
//! `Core` owns execution and lifecycle and combines supporting traits. Register
//! frames, events, mappings and other boundary values remain ordinary data.
//! Backend-specific page-table and FPU representations are associated types.

#![no_std]

mod arch;
pub use arch::{Core, X86, Memory, Diagnostics, GuestBytes, Vcpu};
pub mod page_entry;
pub mod page_supply_core;
pub mod mapping;
pub use mapping::{MappingError, MappingFailure, UserPage};

/// Flat, exclusive cycle totals for one guest-entry path. Each elapsed
/// interval belongs to exactly one phase field, so those values may be summed.
/// Fault details are nested measurements, excluded from total_cycles.
/// Hosted backends may leave these counters zero.
#[derive(Clone, Copy, Default)]
pub struct ExecutionProfile {
    pub calls: u64,
    pub ring1: u64,
    pub policy_lookup: u64,
    pub policy_install: u64,
    pub bridge_in: u64,
    pub ring0_enter_frame_in: u64,
    pub ring0_enter_dispatch: u64,
    pub ring0_enter_frame_out: u64,
    pub guest: u64,
    pub ring0_exit_frame_in: u64,
    pub ring0_exit_dispatch: u64,
    pub ring0_exit_frame_out: u64,
    pub bridge_out: u64,
    pub decode: u64,
    pub user_fault_calls: u64,
    pub user_fault_cycles: u64,
    pub kernel_fault_calls: u64,
    pub kernel_fault_cycles: u64,
}

impl ExecutionProfile {
    pub fn total_cycles(&self) -> u64 {
        self.policy_lookup
            .wrapping_add(self.ring1)
            .wrapping_add(self.policy_install)
            .wrapping_add(self.bridge_in)
            .wrapping_add(self.ring0_enter_frame_in)
            .wrapping_add(self.ring0_enter_dispatch)
            .wrapping_add(self.ring0_enter_frame_out)
            .wrapping_add(self.guest)
            .wrapping_add(self.ring0_exit_frame_in)
            .wrapping_add(self.ring0_exit_dispatch)
            .wrapping_add(self.ring0_exit_frame_out)
            .wrapping_add(self.bridge_out)
            .wrapping_add(self.decode)
    }
}

#[derive(Clone, Copy)]
pub enum ExecutionProfileStage {
    Ring1,
    PolicyLookup,
    PolicyInstall,
    BridgeIn,
    Ring0EnterFrameIn,
    Ring0EnterDispatch,
    Ring0EnterFrameOut,
    Guest,
    Ring0ExitFrameIn,
    Ring0ExitDispatch,
    Ring0ExitFrameOut,
    BridgeOut,
    Decode,
}

pub mod cmdline;
pub mod instruction;
pub mod monitor;
pub mod serial;
pub mod net;
pub use serial::ComPort;

/// Number of scalar x86 I/O ports covered by the guest TSS bitmap. Ports at
/// and above this limit remain denied permanently.
pub const IO_POLICY_PORTS: usize = 0x3E0;
pub const IO_POLICY_BYTES: usize = IO_POLICY_PORTS / 8;

/// Complete thread-derived scalar-port policy. x86 IOPB semantics are used
/// directly: a set bit denies/traps the port, a clear bit permits it.
#[derive(Clone, PartialEq, Eq)]
pub struct IoPolicy {
    denied: [u8; IO_POLICY_BYTES],
}

impl IoPolicy {
    pub const fn deny_all() -> Self {
        Self { denied: [0xFF; IO_POLICY_BYTES] }
    }

    pub fn allow(&mut self, port: u16, count: usize) {
        let end = usize::from(port).saturating_add(count).min(IO_POLICY_PORTS);
        for p in usize::from(port)..end {
            self.denied[p / 8] &= !(1 << (p % 8));
        }
    }

    pub fn denied_bytes(&self) -> &[u8; IO_POLICY_BYTES] { &self.denied }
}

impl Default for IoPolicy {
    fn default() -> Self { Self::deny_all() }
}

/// Maximum number of RetroOS Multiboot modules accepted by the boot handoff.
pub const MAX_BOOT_MODULES: usize = 4;
pub const BOOT_MODULE_MOUNT_MAX: usize = 128;

/// A loader-supplied disk image retained at a physical address by the loader.
#[derive(Clone, Copy, Debug)]
pub struct BootModule {
    pub physical_start: u64,
    pub len: usize,
    mount: [u8; BOOT_MODULE_MOUNT_MAX],
    mount_len: usize,
}

impl BootModule {
    pub const fn new(
        physical_start: u64,
        len: usize,
        mount: [u8; BOOT_MODULE_MOUNT_MAX],
        mount_len: usize,
    ) -> Self {
        Self { physical_start, len, mount, mount_len }
    }

    pub fn mount(&self) -> &[u8] { &self.mount[..self.mount_len] }
}

/// Backend-provided read/write operations for loader-owned physical RAM.
#[derive(Clone, Copy)]
pub struct BootPhysicalIo {
    pub read: fn(u64, &mut [u8]) -> bool,
    pub write: fn(u64, &[u8]) -> bool,
}


/// Filesystem identity as printed by Linux `lsblk -o UUID`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeUuid {
    Ext4([u8; 16]),
    Fat([u8; 4]),
}

/// Boot-time platform configuration, read once by the platform entry point and
/// handed to `startup` — instead of the kernel poking firmware ports itself.
///
/// It carries the host-selected headless command line, working directory,
/// debug-watch addresses, and the is-QEMU flag. On metal, the backend's entry
/// reads these from QEMU's fw_cfg interface; the hosted `main` fills them
/// straight from its CLI args. It lives here — the boot boundary contract — so
/// the entry (which constructs it) and the kernel (which consumes it) share one
/// type across the crate split.
#[derive(Clone)]
pub struct BootConfig {
    cmdline: [u8; 4096],
    cmdline_len: Option<usize>, // None = no headless cmdline (interactive DN loop)
    cwd: [u8; 256],
    cwd_len: Option<usize>,
    /// VFS subtree that DOS drive `C:` maps to (normalized: no leading `/`, one
    /// trailing `/`; empty = root). Default `home/retroos/` on a Unix root;
    /// a selected FAT root maps C: to the whole volume. The build toolchain sets it to
    /// `""` (root) so TC's hardcoded `C:\TC` paths still resolve.
    c_root: [u8; 128],
    c_root_len: usize,
    c_root_explicit: bool,
    /// Debug write-watch addresses (metal QEMU `opt/debug-watch`), if any.
    pub debug_watch: Option<(u32, u32)>,
    /// Host is QEMU-like: fabricate the synthetic 0x3DA vtrace etc. (vs Bochs /
    /// real hardware, whose 0x3DA is passed through).
    pub is_qemu: bool,
    /// `audio=mixed`: on a BIOS machine with a real Sound Blaster, run the
    /// EMULATED sound stack (SB + OPL + GUS + GM mixed in software, rendered
    /// out the card) instead of handing the card to the guest. Buys wavetable
    /// GUS/GM music on an SB-only machine at the cost of mixing everything —
    /// a CPU-budget judgment that only the machine's owner can make, so it is
    /// a knob and never a probe heuristic. Ignored on UEFI machines, which
    /// have no ISA card to hand over and always mix.
    pub audio_mixed: bool,
    /// Divert every physical disk write into a volatile RAM overlay, so
    /// nothing reaches the medium. Set only by the explicit Multiboot argument
    /// `ram-overlay`.
    ///
    /// Off by default, i.e. RetroOS writes to its disk like an operating
    /// system. The previous default was the reverse — protect unless told
    /// otherwise — which meant every emulator silently discarded guest writes
    /// too, so a DOS program could not save a game and a test could not leave
    /// a verdict behind. Protection now has to be ASKED for, and the place
    /// that asks is the boot loader entry of the machine that wants it: a
    /// real install boots through GRUB, whose config its owner controls.
    /// Nothing infers this from the hardware.
    pub ram_overlay: bool,
    /// Save the boot log and leave diagnostics on screen instead of launching DOS.
    pub boot_log_only: bool,
    /// Opt-in dISAppointment LPC/ISA bridge setup.
    pub isa_lpc_disappointment: bool,
    /// Optional kernel serial-console port. `None` leaves UART logging disabled.
    pub serial_console_port: Option<ComPort>,
    /// Optional diagnostic-control port (`mcp=` / fw_cfg `opt/mcp`). `None`
    /// leaves it to RETROOS.INI `MCP=`, or disabled when that is absent too.
    pub mcp_port: Option<ComPort>,
    /// Loader-supplied Multiboot module images. Hosted entries leave these empty.
    pub boot_modules: [Option<BootModule>; MAX_BOOT_MODULES],
    /// Metal's temporary physical-memory access. Hosted entries leave this empty.
    pub boot_physical_io: Option<BootPhysicalIo>,
    /// Stable user TSC: epoch and 32.32 nanoseconds per cycle, matching now().
    pub user_tsc_clock: Option<(u64, u64)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SerialOwner {
    Log,
    Mcp,
}

impl BootConfig {
    pub const fn empty() -> Self {
        let mut cfg = BootConfig {
            cmdline: [0; 4096], cmdline_len: None,
            cwd: [0; 256], cwd_len: None,
            c_root: [0; 128], c_root_len: 0, c_root_explicit: false,
            debug_watch: None, is_qemu: false, audio_mixed: false,
            ram_overlay: false, boot_log_only: false, isa_lpc_disappointment: false,
            serial_console_port: None,
            mcp_port: None,
            boot_modules: [None; MAX_BOOT_MODULES],
            boot_physical_io: None,
            user_tsc_clock: None,
        };
        // Default C: root = "home/retroos/".
        let d = *b"home/retroos/";
        let mut i = 0;
        while i < d.len() { cfg.c_root[i] = d[i]; i += 1; }
        cfg.c_root_len = d.len();
        cfg
    }
    /// Apply `serial=` and `mcp=` assignments in command line order.
    /// Each service owns at most one port and each port has at most one owner;
    /// assigning a shared port evicts its previous owner.
    pub fn set_serial_services_from_cmdline(&mut self, s: &[u8]) {
        cmdline::for_each_key_value(s, |key, value| {
            let Some(port) = ComPort::parse_ascii(value) else { return };
            if cmdline::key_eq(key, b"serial") {
                self.claim_serial_port(SerialOwner::Log, port);
            } else if cmdline::key_eq(key, b"mcp") {
                self.claim_serial_port(SerialOwner::Mcp, port);
            }
        });
    }

    /// Select the diagnostic-control UART from fw_cfg `opt/mcp` (`com1` or
    /// `com2`). Applied after the launch command line, so it wins over `mcp=`
    /// there. Returns false when the value is not a supported port.
    pub fn set_mcp_value(&mut self, value: &[u8]) -> bool {
        let mut value = value;
        while value.first().is_some_and(|byte| byte.is_ascii_whitespace() || *byte == 0) {
            value = &value[1..];
        }
        while value.last().is_some_and(|byte| byte.is_ascii_whitespace() || *byte == 0) {
            value = &value[..value.len() - 1];
        }
        let Some(port) = ComPort::parse_ascii(value) else { return false };
        self.claim_serial_port(SerialOwner::Mcp, port);
        true
    }

    fn claim_serial_port(&mut self, owner: SerialOwner, port: ComPort) {
        if owner != SerialOwner::Log && self.serial_console_port == Some(port) {
            self.serial_console_port = None;
        }
        if owner != SerialOwner::Mcp && self.mcp_port == Some(port) {
            self.mcp_port = None;
        }
        match owner {
            SerialOwner::Log => self.serial_console_port = Some(port),
            SerialOwner::Mcp => self.mcp_port = Some(port),
        }
    }

    /// Record the headless command line (semicolon-separated program list).
    pub fn set_cmdline(&mut self, s: &[u8]) {
        self.set_serial_services_from_cmdline(s);
        let n = s.len().min(self.cmdline.len());
        self.cmdline[..n].copy_from_slice(&s[..n]);
        self.cmdline_len = Some(n);
    }
    /// Record the explicit working directory for the headless launch.
    pub fn set_cwd(&mut self, s: &[u8]) {
        let n = s.len().min(self.cwd.len());
        self.cwd[..n].copy_from_slice(&s[..n]);
        self.cwd_len = Some(n);
    }
    pub fn cmdline(&self) -> Option<&[u8]> { self.cmdline_len.map(|n| &self.cmdline[..n]) }
    pub fn cwd(&self) -> Option<&[u8]> { self.cwd_len.map(|n| &self.cwd[..n]) }
    /// Set the DOS C: root (VFS prefix). Normalized: leading `/` stripped, one
    /// trailing `/` added when non-empty; `"/"` or `""` → root.
    pub fn set_c_root(&mut self, s: &[u8]) {
        self.c_root_explicit = true;
        let mut t = s;
        while t.first() == Some(&b'/') { t = &t[1..]; }
        while t.last() == Some(&b'/') { t = &t[..t.len() - 1]; }
        let mut n = 0;
        for &b in t {
            if n < self.c_root.len() - 1 { self.c_root[n] = b; n += 1; }
        }
        if n > 0 { self.c_root[n] = b'/'; n += 1; }
        self.c_root_len = n;
    }
    /// The DOS C: root as a VFS prefix (e.g. `home/retroos/`, or `` for root).
    pub fn c_root(&self) -> &[u8] { &self.c_root[..self.c_root_len] }
    /// Whether the owner selected a C: mapping instead of the mount default.
    pub fn c_root_explicit(&self) -> bool { self.c_root_explicit }
}

#[cfg(test)]
mod boot_config_tests {
    use super::{BootConfig, ComPort};

    #[test]
    fn explicit_c_root_is_distinct_from_the_default_hint() {
        let mut config = BootConfig::empty();
        assert!(!config.c_root_explicit());
        assert_eq!(config.c_root(), b"home/retroos/");
        config.set_c_root(b"/home/retroos/");
        assert!(config.c_root_explicit());
        assert_eq!(config.c_root(), b"home/retroos/");
        config.set_c_root(b"/");
        assert!(config.c_root().is_empty());
    }

    #[test]
    fn mcp_directives_are_case_insensitive_and_last_valid_wins() {
        let mut config = BootConfig::empty();
        assert_eq!(config.mcp_port, None);
        config.set_cmdline(b"TESTS/X.COM;MCP=COM1 mcp=COM2 mcp=invalid");
        assert_eq!(config.mcp_port, Some(ComPort::Com2));
    }

    #[test]
    fn program_entries_and_boot_directives_share_one_parser() {
        let mut config = BootConfig::empty();
        config.set_cmdline(b"mcp=com1;retroos.mount=/data;TESTS/X.COM arg");
        assert_eq!(config.mcp_port, Some(ComPort::Com1));
        assert_eq!(config.cmdline(), Some(&b"mcp=com1;retroos.mount=/data;TESTS/X.COM arg"[..]));
    }

    #[test]
    fn serial_directive_is_preserved_before_program_setup() {
        let mut config = BootConfig::empty();
        config.set_serial_services_from_cmdline(b"mcp=com1");
        config.set_cmdline(b"TC/TCC.EXE -ms STUB.C");
        assert_eq!(config.mcp_port, Some(ComPort::Com1));
    }

    #[test]
    fn serial_directives_are_case_insensitive_and_last_valid_wins() {
        let mut config = BootConfig::empty();
        assert_eq!(config.serial_console_port, None);
        config.set_cmdline(b"SERIAL=COM1 serial=COM2 serial=invalid");
        assert_eq!(config.serial_console_port, Some(ComPort::Com2));
    }

    #[test]
    fn mcp_and_serial_ports_are_parsed_independently() {
        let mut config = BootConfig::empty();
        config.set_cmdline(b"mcp=com1 serial=com2;TESTS/X.COM");
        assert_eq!(config.mcp_port, Some(ComPort::Com1));
        assert_eq!(config.serial_console_port, Some(ComPort::Com2));
    }

    #[test]
    fn last_assignment_owns_a_shared_port() {
        let mut config = BootConfig::empty();
        config.set_cmdline(b"mcp=com1 serial=com1");
        assert_eq!(config.mcp_port, None);
        assert_eq!(config.serial_console_port, Some(ComPort::Com1));

        config.set_cmdline(b"serial=com2 mcp=com2");
        assert_eq!(config.serial_console_port, None);
        assert_eq!(config.mcp_port, Some(ComPort::Com2));
    }

    #[test]
    fn fw_cfg_mcp_overrides_serial_ownership() {
        let mut config = BootConfig::empty();
        config.set_cmdline(b"serial=com1 mcp=com2;TESTS/X.COM");
        assert_eq!(config.serial_console_port, Some(ComPort::Com1));
        assert_eq!(config.mcp_port, Some(ComPort::Com2));
        assert!(config.set_mcp_value(b" com1\n"));
        assert_eq!(config.serial_console_port, None);
        assert_eq!(config.mcp_port, Some(ComPort::Com1));
        assert!(!config.set_mcp_value(b"ttyS1"));
    }

}

/// Parse an `opt/debug-watch` value (`"addr0[,addr1]"`, hex with optional `0x`)
/// into write-watch addresses, for the metal entry to fill
/// `BootConfig::debug_watch`. Returns `None` if empty/unparseable.
pub fn parse_debug_watch(raw: &[u8]) -> Option<(u32, u32)> {
    fn trim(s: &[u8]) -> &[u8] {
        let start = s.iter().position(|&c| c > b' ').unwrap_or(s.len());
        let end = s.iter().rposition(|&c| c > b' ').map_or(start, |i| i + 1);
        &s[start..end]
    }
    fn parse_u32(mut s: &[u8]) -> Option<u32> {
        s = trim(s);
        if s.starts_with(b"0x") || s.starts_with(b"0X") { s = &s[2..]; }
        if s.is_empty() { return None; }
        let mut value = 0u32;
        for &b in s {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                b'_' => continue,
                _ => return None,
            };
            value = value.checked_mul(16)?.checked_add(digit)?;
        }
        Some(value)
    }
    let raw = trim(raw);
    if raw.is_empty() { return None; }
    let split = raw.iter().position(|&b| b == b',' || b == b' ' || b == b';');
    let addr0 = parse_u32(raw.get(..split.unwrap_or(raw.len()))?)?;
    let addr1 = match split {
        Some(idx) => parse_u32(trim(&raw[idx + 1..])).unwrap_or(0),
        None => 0,
    };
    Some((addr0, addr1))
}

// =============================================================================
// Guest-visible selector values (ABI-fixed across backends)
// =============================================================================
//
// These are the ring-3 GDT selector values the guest runs under. The metal
// backend installs a GDT with exactly these selectors; the interpreter presents
// the same values so `Regs::mode()` decodes identically on both. They live here
// (rather than in a backend) because they are part of the guest-visible ABI.

pub const USER_CS: u16 = 0x20 | 3; // Ring 3
pub const USER_DS: u16 = 0x28 | 3; // Ring 3
pub const USER_CS64: u16 = 0x30 | 3; // Ring 3

/// Architectural EFLAGS bits, also used in the low half of RFLAGS.
pub mod eflags {
    pub const CF_FLAG: u32 = 1 << 0;
    /// Reserved bit 1 reads as one.
    pub const FIXED_ONE: u32 = 1 << 1;
    pub const PF_FLAG: u32 = 1 << 2;
    pub const AF_FLAG: u32 = 1 << 4;
    pub const ZF_FLAG: u32 = 1 << 6;
    pub const SF_FLAG: u32 = 1 << 7;
    pub const TF_FLAG: u32 = 1 << 8;
    pub const IF_FLAG: u32 = 1 << 9;
    pub const DF_FLAG: u32 = 1 << 10;
    pub const OF_FLAG: u32 = 1 << 11;
    pub const IOPL_SHIFT: u32 = 12;
    pub const IOPL_MASK: u32 = 3 << IOPL_SHIFT;
    pub const NT_FLAG: u32 = 1 << 14;
    pub const RF_FLAG: u32 = 1 << 16;
    pub const VM_FLAG: u32 = 1 << 17;
    pub const AC_FLAG: u32 = 1 << 18;
    pub const VIF_FLAG: u32 = 1 << 19;
    pub const VIP_FLAG: u32 = 1 << 20;
    pub const ID_FLAG: u32 = 1 << 21;

    pub const STATUS_MASK: u32 = CF_FLAG | PF_FLAG | AF_FLAG | ZF_FLAG | SF_FLAG | OF_FLAG;
    pub const DEFINED_MASK: u32 = STATUS_MASK | FIXED_ONE | TF_FLAG | IF_FLAG | DF_FLAG
        | IOPL_MASK | NT_FLAG | RF_FLAG | VM_FLAG | AC_FLAG | VIF_FLAG | VIP_FLAG | ID_FLAG;
}

/// Host-only shadows carried in the high half of canonical RFLAGS. They are
/// never copied to a hardware interrupt frame. USER_TF is the guest's TF;
/// FORCED_TF says the personality also needs physical single stepping.
pub const USER_TF_SHADOW: u64 = 1 << 32;
pub const FORCED_TF_SHADOW: u64 = 1 << 33;
/// The application's virtual-interrupt policy permits hardware PVI. Unlike
/// the live virtual IOPL in low EFLAGS, this does not change while a protected-
/// mode IRQ handler temporarily runs with strict interrupt semantics.
pub const PVI_POLICY_SHADOW: u64 = 1 << 34;

/// Legacy physical-window flag: map the range as an **emulated MMIO aperture** —
/// present=0 with the regular Cache-Disable (PCD) attribute the kernel already
/// uses for device memory (NVMe BARs, AC'97/SB DMA map present+PCD). The
/// present=0 + PCD pair is the *trapped* twin: a guest access faults to the
/// kernel (MMIO apertures) instead of
/// demand-committing RAM — present distinguishes passthrough device memory
/// from an emulated one. No invented software bit. The interp must NOT ignore
/// map flags — that silently diverges from metal the moment a flag carries
/// meaning.
pub const MAP_MMIO: u64 = 1 << 10;

/// Legacy physical-window flag: disable caching for a present physical-device
/// mapping. This is the safe baseline for BARs and linear framebuffers.
pub const MAP_PHYS_CACHE_DISABLE: u64 = 1 << 4;

/// Legacy physical-window flag: the mapped physical frames are externally
/// owned and must not be returned to RetroOS's page allocator on unmap,
/// address-space teardown, or replacement.
pub const MAP_PHYS_FOREIGN: u64 = 1 << 11;

// =============================================================================
// Page geometry
// =============================================================================

/// Page size in bytes.
pub const PAGE_SIZE: usize = 4096;

/// Kernel virtual window reserved for physical framebuffer mappings.
pub const FB_WINDOW_BASE: usize = 0xFC00_0000;
pub const FB_WINDOW_END: usize = 0xFFF0_0000;

/// Boot-lifetime device mappings, below the 64 KiB physical-copy aperture.
/// Drivers reserve disjoint spans here for MMIO and coherent DMA memory.
pub const DEVICE_WINDOW_END: usize = FB_WINDOW_BASE - 64 * 1024;
// Firmware-loading devices need room for a full staged image in addition to
// their register BAR, transport rings, and other active devices' mappings.
// This reserves virtual addresses; physical RAM is allocated only as needed.
pub const DEVICE_WINDOW_BASE: usize = DEVICE_WINDOW_END - 64 * 1024 * 1024;

/// Low memory (first 1MB) is mapped here for VGA/BIOS/VM86 on the metal
/// backend; the interpreter reuses the same constant value.
pub const LOW_MEM_BASE: usize = 0xC0A0_0000;

/// A raw 4 KiB, page-aligned blob. Pure data shared by both backends (page
/// tables on metal, scratch frames, etc.). The inner array is public so each
/// backend can build page-table storage out of it.
#[derive(Clone)]
#[repr(C, align(4096))]
pub struct RawPage(pub [u8; PAGE_SIZE]);

// =============================================================================
// Register / interrupt-frame layout
// =============================================================================

/// CPU-pushed interrupt frame for 64-bit mode.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Frame64 {
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl core::fmt::Debug for Frame64 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Frame64")
            .field("rip", &format_args!("{:#018x}", self.rip))
            .field("cs", &format_args!("{:#06x}", self.cs))
            .field("rflags", &format_args!("{:#018x}", self.rflags))
            .field("rsp", &format_args!("{:#018x}", self.rsp))
            .field("ss", &format_args!("{:#06x}", self.ss))
            .finish()
    }
}

/// User execution mode, derived from register state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UserMode { VM86, Mode32, Mode64 }

/// Execution privilege domain derived from CPU frame state.
/// VM86 runs at CPL=3 even when real-mode `CS & 3 != 3`, so it is always `Guest`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Privilege {
    /// Ring 0 — arch / trap / paging core.
    Arch,
    /// Ring 1 — resident kernel.
    Kernel,
    /// Ring 3 or VM86 — unprivileged guest / user process.
    Guest,
}

impl Privilege {
    #[inline]
    pub const fn from_raw(vm86: bool, cs: u64) -> Self {
        if vm86 || (cs & 3) == 3 {
            Self::Guest
        } else if (cs & 3) == 0 {
            Self::Arch
        } else {
            Self::Kernel
        }
    }
}

/// CPU register state saved by the interrupt handler.
/// Also used as the saved CPU state in Thread (identical layout).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Regs {
    // Segment registers (zero-extended)
    pub gs: u64,
    pub fs: u64,
    pub es: u64,
    pub ds: u64,
    // x86-64 extended registers (zero in 32-bit mode)
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    // General purpose registers
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    /// Faulting linear address (`CR2`) on `#PF` (or encoded trap metadata on
    /// reflected Ring-3 traps). Occupies the ignored `pusha`/`popa` ESP slot.
    pub cr2: u64,
    pub rbx: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
    // Interrupt info (software-pushed, zero-extended to 64-bit)
    pub int_num: u64,
    pub err_code: u64,
    // CPU-pushed interrupt frame normalized to Frame64 before the kernel sees it.
    pub frame: Frame64,
}

impl Regs {
    pub const fn empty() -> Self {
        Regs {
            gs: 0, fs: 0, es: 0, ds: 0,
            r15: 0, r14: 0, r13: 0, r12: 0, r11: 0, r10: 0, r9: 0, r8: 0,
            rdi: 0, rsi: 0, rbp: 0, cr2: 0, rbx: 0, rdx: 0, rcx: 0, rax: 0,
            int_num: 0, err_code: 0,
            frame: Frame64 { rip: 0, cs: 0, rflags: 0, rsp: 0, ss: 0 },
        }
    }

    pub fn ip32(&self) -> u32 {
        self.frame.rip as u32
    }

    pub fn set_ip32(&mut self, ip: u32) {
        self.frame.rip = ip as u64;
    }

    pub fn cs32(&self) -> u32 {
        self.frame.cs as u32
    }

    pub fn set_cs32(&mut self, cs: u32) {
        self.frame.cs = cs as u64;
    }

    pub fn flags32(&self) -> u32 {
        self.frame.rflags as u32
    }

    pub fn set_flags32(&mut self, flags: u32) {
        let shadows = self.frame.rflags
            & (USER_TF_SHADOW | FORCED_TF_SHADOW | PVI_POLICY_SHADOW);
        self.frame.rflags = flags as u64 | shadows;
    }

    pub fn set_flag32(&mut self, mask: u32) {
        self.set_flags32(self.flags32() | mask);
    }

    pub fn clear_flag32(&mut self, mask: u32) {
        self.set_flags32(self.flags32() & !mask);
    }

    pub fn user_tf(&self) -> bool {
        self.frame.rflags & USER_TF_SHADOW != 0
    }

    pub fn set_user_tf(&mut self, on: bool) {
        if on { self.frame.rflags |= USER_TF_SHADOW; }
        else { self.frame.rflags &= !USER_TF_SHADOW; }
    }

    pub fn forced_tf(&self) -> bool {
        self.frame.rflags & FORCED_TF_SHADOW != 0
    }

    pub fn set_forced_tf(&mut self, on: bool) {
        if on { self.frame.rflags |= FORCED_TF_SHADOW; }
        else { self.frame.rflags &= !FORCED_TF_SHADOW; }
    }

    pub fn pvi_policy(&self) -> bool {
        self.frame.rflags & PVI_POLICY_SHADOW != 0
    }

    pub fn set_pvi_policy(&mut self, on: bool) {
        if on { self.frame.rflags |= PVI_POLICY_SHADOW; }
        else { self.frame.rflags &= !PVI_POLICY_SHADOW; }
    }

    /// Materialize the hardware TF from its two independent owners.
    pub fn project_tf(&mut self) {
        let on = self.user_tf() || self.forced_tf();
        if on { self.set_flag32(eflags::TF_FLAG); }
        else { self.clear_flag32(eflags::TF_FLAG); }
    }

    pub fn sp32(&self) -> u32 {
        self.frame.rsp as u32
    }

    pub fn set_sp32(&mut self, sp: u32) {
        self.frame.rsp = sp as u64;
    }

    pub fn ss32(&self) -> u32 {
        self.frame.ss as u32
    }

    pub fn set_ss32(&mut self, ss: u32) {
        self.frame.ss = ss as u64;
    }

    /// Get instruction pointer.
    pub fn ip(&self) -> u64 {
        self.frame.rip
    }

    /// Get code segment
    pub fn code_seg(&self) -> u16 {
        self.frame.cs as u16
    }

    /// Get flags
    pub fn flags(&self) -> u64 {
        self.frame.rflags
    }

    /// Derive execution mode from canonical register state.
    /// Checks CS first (64-bit wins over stale VM flag), then EFLAGS.VM.
    /// Returns Mode32 for kernel regs (ring 1 CS) too.
    pub fn mode(&self) -> UserMode {
        if self.frame.cs == USER_CS64 as u64 {
            UserMode::Mode64
        } else if self.frame.rflags & u64::from(eflags::VM_FLAG) != 0 {
            UserMode::VM86
        } else {
            UserMode::Mode32
        }
    }

    #[inline]
    pub fn is_vm86(&self) -> bool {
        self.mode() == UserMode::VM86
    }

    #[inline]
    pub fn privilege(&self) -> Privilege {
        Privilege::from_raw(self.is_vm86(), self.frame.cs)
    }

    #[inline]
    pub fn is_guest(&self) -> bool {
        self.privilege() == Privilege::Guest
    }

    /// Get stack pointer
    pub fn sp(&self) -> u64 {
        self.frame.rsp
    }

    /// Get stack segment
    pub fn stack_seg(&self) -> u16 {
        self.frame.ss as u16
    }

    /// Initialize for a 32-bit user process (stored as Frame64; arch converts
    /// on exit if needed). Canonical entry state, so it lives with the contract.
    pub fn init_user_process(&mut self, entry: u32, stack: u32) {
        let ds = USER_DS as u64;
        // VIF (bit 19) is the canonical guest interrupt-enable; a fresh Linux
        // process runs with interrupts on. Metal forces real IF=1 regardless,
        // but the interp projects VIF->IF, so without this it would run IF=0.

        *self = Self::empty();
        self.gs = ds;
        self.fs = ds;
        self.es = ds;
        self.ds = ds;
        self.frame = Frame64 {
            rip: entry as u64,
            cs: USER_CS as u64,
            rflags: u64::from(eflags::IF_FLAG | eflags::VIF_FLAG),
            rsp: stack as u64,
            ss: USER_DS as u64,
        };
    }

    /// Initialize for a 64-bit user process.
    pub fn init_user_process_64(&mut self, entry: u64, stack: u64) {
        let ds = USER_DS as u64;
        // VIF (bit 19) is the canonical guest interrupt-enable; a fresh Linux
        // process runs with interrupts on. Metal forces real IF=1 regardless,
        // but the interp projects VIF->IF, so without this it would run IF=0.

        *self = Self::empty();
        self.gs = 0;   // FS/GS are MSR bases in 64-bit mode, 0 = no TLS yet
        self.fs = 0;
        self.es = ds;
        self.ds = ds;
        self.frame = Frame64 {
            rip: entry,
            cs: USER_CS64 as u64,
            rflags: u64::from(eflags::IF_FLAG | eflags::VIF_FLAG),
            rsp: stack,
            ss: USER_DS as u64,
        };
    }
}

#[cfg(test)]
mod tf_shadow_tests {
    use super::*;

    #[test]
    fn physical_tf_is_projection_of_guest_and_forced_sources() {
        let mut r = Regs::empty();
        r.set_forced_tf(true);
        r.project_tf();
        assert_ne!(r.flags32() & eflags::TF_FLAG, 0);
        assert!(!r.user_tf());

        r.set_forced_tf(false);
        r.set_user_tf(true);
        r.project_tf();
        assert_ne!(r.flags32() & eflags::TF_FLAG, 0);

        r.set_user_tf(false);
        r.project_tf();
        assert_eq!(r.flags32() & eflags::TF_FLAG, 0);
    }

    #[test]
    fn low_flags_updates_preserve_host_shadows() {
        let mut r = Regs::empty();
        r.set_user_tf(true);
        r.set_forced_tf(true);
        r.set_pvi_policy(true);
        r.set_flags32(2);
        assert!(r.user_tf());
        assert!(r.forced_tf());
        assert!(r.pvi_policy());
    }
}

impl core::fmt::Debug for Regs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        writeln!(f, "INT: {:#04x}  ERR: {:#010x}", self.int_num, self.err_code)?;
        writeln!(f, "IP:  {:#010x}  CS: {:#06x}  FL: {:#010x}", self.ip(), self.code_seg(), self.flags())?;
        writeln!(f, "SP:  {:#010x}  SS: {:#06x}", self.sp(), self.stack_seg())?;
        writeln!(f, "RAX: {:#018x}  RBX: {:#018x}", self.rax, self.rbx)?;
        writeln!(f, "RCX: {:#018x}  RDX: {:#018x}", self.rcx, self.rdx)?;
        writeln!(f, "RSI: {:#018x}  RDI: {:#018x}", self.rsi, self.rdi)?;
        writeln!(f, "RBP: {:#018x}  R8:  {:#018x}", self.rbp, self.r8)?;
        writeln!(f, "R9:  {:#018x}  R10: {:#018x}", self.r9, self.r10)?;
        writeln!(f, "R11: {:#018x}  R12: {:#018x}", self.r11, self.r12)?;
        writeln!(f, "R13: {:#018x}  R14: {:#018x}", self.r13, self.r14)?;
        writeln!(f, "R15: {:#018x}", self.r15)?;
        write!(f, "DS: {:#06x}  ES: {:#06x}  FS: {:#06x}  GS: {:#06x}",
               self.ds as u16, self.es as u16, self.fs as u16, self.gs as u16)
    }
}

impl compact_fmt::Format for Regs {
    fn format(
        &self,
        out: &mut dyn compact_fmt::Write,
        _spec: compact_fmt::FormatSpec,
    ) -> compact_fmt::Result {
        compact_fmt::write!(out,
            "INT: {:#04x}  ERR: {:#010x}\nIP:  {:#010x}  CS: {:#06x}  FL: {:#010x}\nSP:  {:#010x}  SS: {:#06x}\nRAX: {:#018x}  RBX: {:#018x}\nRCX: {:#018x}  RDX: {:#018x}\nRSI: {:#018x}  RDI: {:#018x}\nRBP: {:#018x}  R8:  {:#018x}\nR9:  {:#018x}  R10: {:#018x}\nR11: {:#018x}  R12: {:#018x}\nR13: {:#018x}  R14: {:#018x}\nR15: {:#018x}\nDS: {:#06x}  ES: {:#06x}  FS: {:#06x}  GS: {:#06x}",
            self.int_num, self.err_code, self.ip(), self.code_seg(), self.flags(),
            self.sp(), self.stack_seg(), self.rax, self.rbx, self.rcx, self.rdx,
            self.rsi, self.rdi, self.rbp, self.r8, self.r9, self.r10, self.r11,
            self.r12, self.r13, self.r14, self.r15, self.ds as u16, self.es as u16,
            self.fs as u16, self.gs as u16)
    }
}

// =============================================================================
// Port-I/O operand width
// =============================================================================

/// Operand width for port I/O events.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IoSize {
    Byte  = 0,
    Word  = 1,
    Dword = 2,
}

impl IoSize {
    pub const fn bytes(self) -> u32 {
        match self { IoSize::Byte => 1, IoSize::Word => 2, IoSize::Dword => 4 }
    }
    pub const fn from_u32(v: u32) -> Self {
        match v & 3 { 0 => IoSize::Byte, 1 => IoSize::Word, _ => IoSize::Dword }
    }
}

// =============================================================================
// Canonical kernel-visible event
// =============================================================================

/// Canonical kernel-visible event. `do_arch_execute` returns one of these
/// for every ring-3 trap — the event loop matches on shape, not raw numbers.
///
/// Variants split by origin:
/// - **Monitor-produced** (`SoftInt`, `Hlt`, `In`/`Out`/`Ins`/`Outs`, `Fault`)
///   come from decoding a sensitive-instruction #GP. These are the only
///   variants that flow through `encode`.
/// - **Direct-IDT** (`Irq`, `PageFault`, `Exception`) come from raw `int_num`
///   / `err_code` / CR2 and are written into the arch boundary without
///   going through `encode`.
///
/// `decode` is the single inverse and handles both origins. The interpreter
/// backend produces these variants directly (no #GP encode round-trip), but
/// shares the exact same enum so the kernel event loop is backend-blind.
#[derive(Copy, Clone, Debug)]
pub enum KernelEvent {
    /// Hardware IRQ was ACK'd + queued inline by arch; the event loop just
    /// needs to know a scheduling point happened.
    Irq,
    /// Page fault at `addr` (CR2).
    PageFault { addr: u64 },
    /// CPU-raised fault from ring 3 — e.g. #DE (0), #UD (6), #NP (11), #SS (12),
    /// #AC (17). Never includes #BP/#OF (vectors 3/4) since those are only
    /// raised by the user `INT3`/`INTO` instructions, nor #PF (handled above).
    Exception(u8),
    /// User-executed `INT n` — either monitor-decoded from a #GP'd `INT n` or
    /// delivered directly through a DPL=3 IDT gate (vectors 3, 4, 0x30..=0xFF,
    /// plus VM86 `INT3`/`0xCC` which bypasses VME). Note that `INT 0x80` lands
    /// here too — it's not the same thing as the `SYSCALL` instruction, which
    /// has its own `Syscall` event.
    SoftInt(u8),
    /// User executed the `SYSCALL` instruction (64-bit only). Distinct from
    /// `SoftInt(0x80)`: the IDT gate path and the SYSCALL fast-path land at
    /// different arch entries (`int_vector` vs `syscall_entry_64`); arch tags
    /// the SYSCALL one with int_num=256 so this stays unambiguous.
    Syscall,
    /// HLT from user code — scheduler yields.
    Hlt,
    /// Port `IN` (AL/AX/EAX ← port). Kernel emulates, writes back into rax.
    In { port: u16, size: IoSize },
    /// Port `OUT` (port ← AL/AX/EAX).
    Out { port: u16, size: IoSize },
    /// String `INS` (ES:DI ← port, advance DI by size). One element per event;
    /// on `rep` the monitor re-faults per iteration (see `monitor`), so the
    /// kernel does a single element and decrements the count. `addr32` selects
    /// (E)CX / (E)DI width for the count and index register.
    Ins { size: IoSize, rep: bool, addr32: bool },
    /// String `OUTS` (port ← DS:SI, advance SI by size). One element per event;
    /// same `rep`/`addr32` semantics as `Ins`.
    Outs { size: IoSize, rep: bool, addr32: bool },
    /// Non-sensitive #GP or unknown opcode — reflect as fault.
    Fault,
    /// A CLI/STI just toggled the virtual IF for a PM DPMI client — the DOS
    /// personality's virtual-IF handler (`dpmi::vif`) opens/closes the window
    /// against its per-address-space map. `vif_was_on` distinguishes CLI (1→0)
    /// from STI (0→1). arch only reflects it — the policy lives in dos.
    VifWindow { entry_ip: u32, vif_was_on: bool },
    /// A protected-mode #DB. DOS attributes the retired instruction to every
    /// active TF source: guest tracing, VIF learning/tag repair, and device
    /// delays may coexist.
    DebugTrap,
    /// A trapped instruction was completed by the instruction monitor while
    /// physical TF was set. `user_was` records guest-TF ownership before the
    /// instruction, since POPF/IRET may change the current guest TF image.
    EmulatedStep { user_was: bool },
}

impl compact_fmt::Format for KernelEvent {
    fn format(
        &self,
        out: &mut dyn compact_fmt::Write,
        _: compact_fmt::FormatSpec,
    ) -> compact_fmt::Result {
        let size = |size: IoSize| match size {
            IoSize::Byte => "Byte",
            IoSize::Word => "Word",
            IoSize::Dword => "Dword",
        };
        match *self {
            Self::Irq => out.write_str("Irq"),
            Self::PageFault { addr } => compact_fmt::write!(out, "PageFault {{ addr: {} }}", addr),
            Self::Exception(n) => compact_fmt::write!(out, "Exception({})", n),
            Self::SoftInt(n) => compact_fmt::write!(out, "SoftInt({})", n),
            Self::Syscall => out.write_str("Syscall"),
            Self::Hlt => out.write_str("Hlt"),
            Self::In { port, size: operand } =>
                compact_fmt::write!(out, "In {{ port: {}, size: {} }}", port, size(operand)),
            Self::Out { port, size: operand } =>
                compact_fmt::write!(out, "Out {{ port: {}, size: {} }}", port, size(operand)),
            Self::Ins { size: operand, rep, addr32 } => compact_fmt::write!(
                out, "Ins {{ size: {}, rep: {}, addr32: {} }}", size(operand), rep, addr32,
            ),
            Self::Outs { size: operand, rep, addr32 } => compact_fmt::write!(
                out, "Outs {{ size: {}, rep: {}, addr32: {} }}", size(operand), rep, addr32,
            ),
            Self::Fault => out.write_str("Fault"),
            Self::VifWindow { entry_ip, vif_was_on } => compact_fmt::write!(
                out, "VifWindow {{ entry_ip: {}, vif_was_on: {} }}", entry_ip, vif_was_on,
            ),
            Self::DebugTrap => out.write_str("DebugTrap"),
            Self::EmulatedStep { user_was } => compact_fmt::write!(
                out, "EmulatedStep {{ user_was: {} }}", user_was,
            ),
        }
    }
}

impl KernelEvent {
    // Private wire format for `encode`/`decode`. Tags are an arbitrary
    // internal numbering — they have no relationship to any CPU vector,
    // IRQ number, or opcode. The arch boundary sees them only as opaque
    // `(u32 event, u64 extra)` pairs.
    const IRQ:        u32 = 1;
    const PAGE_FAULT: u32 = 2;
    const EXCEPTION:  u32 = 3;
    const SOFT_INT:   u32 = 4;
    const HLT:        u32 = 5;
    const IN:         u32 = 6;
    const OUT:        u32 = 7;
    const INS:        u32 = 8;
    const OUTS:       u32 = 9;
    const FAULT:      u32 = 10;
    const SYSCALL:    u32 = 11;
    const VIF_WINDOW: u32 = 12; // `vif_was_on` packed into tag bit 8; entry_ip in extra
    const DEBUG_TRAP:   u32 = 13;
    const EMULATED_STEP: u32 = 14;

    /// Encode an event tag and full-width payload. Metal passes the payload
    /// in ECX:EDX while the compatibility kernel uses 32-bit registers.
    /// Exact inverse of `decode`.
    #[inline]
    pub fn encode(self) -> (u32, u64) {
        if let Self::PageFault { addr } = self { return (Self::PAGE_FAULT, addr); }
        let (event, extra): (u32, u32) = match self {
            KernelEvent::Irq                  => (Self::IRQ, 0),
            KernelEvent::PageFault { .. }     => unreachable!(),
            KernelEvent::Exception(n)         => (Self::EXCEPTION, n as u32),
            KernelEvent::SoftInt(n)           => (Self::SOFT_INT, n as u32),
            KernelEvent::Syscall              => (Self::SYSCALL, 0),
            KernelEvent::Hlt                  => (Self::HLT, 0),
            KernelEvent::In  { port, size }   => (Self::IN,  (port as u32) | ((size as u32) << 16)),
            KernelEvent::Out { port, size }   => (Self::OUT, (port as u32) | ((size as u32) << 16)),
            KernelEvent::Ins  { size, rep, addr32 } => (Self::INS,  (size as u32) | ((rep as u32) << 8) | ((addr32 as u32) << 9)),
            KernelEvent::Outs { size, rep, addr32 } => (Self::OUTS, (size as u32) | ((rep as u32) << 8) | ((addr32 as u32) << 9)),
            KernelEvent::Fault                => (Self::FAULT, 0),
            KernelEvent::VifWindow { entry_ip, vif_was_on } => (Self::VIF_WINDOW | ((vif_was_on as u32) << 8), entry_ip),
            KernelEvent::DebugTrap              => (Self::DEBUG_TRAP, 0),
            KernelEvent::EmulatedStep { user_was } => (Self::EMULATED_STEP, user_was as u32),
        };
        (event, u64::from(extra))
    }

    /// Decode the `(event, extra)` pair produced by `encode`.
    pub fn decode(event: u32, extra: u64) -> Self {
        if event & 0xFF == Self::PAGE_FAULT { return Self::PageFault { addr: extra }; }
        let extra = extra as u32;
        match event & 0xFF {
            Self::IRQ        => KernelEvent::Irq,
            Self::PAGE_FAULT => unreachable!(),
            Self::EXCEPTION  => KernelEvent::Exception(extra as u8),
            Self::SOFT_INT   => KernelEvent::SoftInt(extra as u8),
            Self::SYSCALL    => KernelEvent::Syscall,
            Self::HLT        => KernelEvent::Hlt,
            Self::IN         => KernelEvent::In  { port: extra as u16, size: IoSize::from_u32(extra >> 16) },
            Self::OUT        => KernelEvent::Out { port: extra as u16, size: IoSize::from_u32(extra >> 16) },
            Self::INS        => KernelEvent::Ins  { size: IoSize::from_u32(extra), rep: extra & (1 << 8) != 0, addr32: extra & (1 << 9) != 0 },
            Self::OUTS       => KernelEvent::Outs { size: IoSize::from_u32(extra), rep: extra & (1 << 8) != 0, addr32: extra & (1 << 9) != 0 },
            Self::FAULT      => KernelEvent::Fault,
            Self::VIF_WINDOW => KernelEvent::VifWindow { entry_ip: extra, vif_was_on: event & (1 << 8) != 0 },
            Self::DEBUG_TRAP   => KernelEvent::DebugTrap,
            Self::EMULATED_STEP => KernelEvent::EmulatedStep { user_was: extra != 0 },
            _ => panic!("KernelEvent::decode: unknown tag {:#x}", event),
        }
    }
}

// =============================================================================
// IRQ event
// =============================================================================

/// One atomic physical key press or release.
///
/// `code` uniquely identifies every physical key:
/// - `0x01..=0x7F`: standard PC Set-1 key position (e.g. `0x01` Esc, `0x1D` Left Ctrl, `0x38` Left Alt)
/// - `0x80..=0xFF`: extended key position (`0x80 | scan`, e.g. `0x9D` Right Ctrl, `0xB8` Right Alt, `0xCB` Left Arrow)
///
/// PS/2 `0xE0`/`0xE1` multi-byte framing is decoded at the PS/2 hardware ingress
/// ([`Ps2Decoder`]) and re-encoded only at the DOS emulated 8042 boundary; nothing
/// else in the kernel ever sees raw `0xE0` prefix bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    pub code: u8,
    pub pressed: bool,
}

impl KeyEvent {
    pub const fn new(code: u8, pressed: bool) -> Self {
        Self { code, pressed }
    }
    pub const fn press(code: u8) -> Self {
        Self { code, pressed: true }
    }
    pub const fn release(code: u8) -> Self {
        Self { code, pressed: false }
    }
    pub const fn from_scan(scan: u8, extended: bool, pressed: bool) -> Self {
        Self {
            code: (scan & 0x7F) | if extended { 0x80 } else { 0 },
            pressed,
        }
    }
    /// Base 7-bit Set-1 scancode (`0x00..=0x7F`).
    pub const fn scan(self) -> u8 {
        self.code & 0x7F
    }
    /// Whether this key is on the extended (`0xE0`) side (gray arrows, Right Ctrl/Alt, etc.).
    pub const fn extended(self) -> bool {
        self.code & 0x80 != 0
    }
    /// Compact 16-bit wire encoding for lock-free rings (`bits 0..8 = code`, `bit 8 = !pressed`).
    pub const fn to_u16(self) -> u16 {
        (self.code as u16) | if self.pressed { 0 } else { 0x0100 }
    }
    pub const fn from_u16(raw: u16) -> Self {
        Self { code: raw as u8, pressed: (raw & 0x0100) == 0 }
    }
}

/// Stateful PS/2 Set-1 byte-stream decoder for bare-metal i8042 ingress.
/// Converts `0xE0`/`0xE1` multi-byte sequences into atomic [`KeyEvent`]s and
/// drops PrintScreen's fake `0xE0 0x2A`/`0xE0 0x36` shifts.
#[derive(Clone, Copy, Default)]
pub struct Ps2Decoder {
    e0: bool,
    e1_skip: u8,
}

impl Ps2Decoder {
    pub const fn new() -> Self {
        Self { e0: false, e1_skip: 0 }
    }

    pub fn feed(&mut self, byte: u8) -> Option<KeyEvent> {
        if self.e1_skip != 0 {
            self.e1_skip -= 1;
            return None;
        }
        if byte == 0xE0 {
            self.e0 = true;
            return None;
        }
        if byte == 0xE1 {
            self.e0 = false;
            self.e1_skip = 2;
            return None;
        }
        let extended = core::mem::take(&mut self.e0);
        let scan = byte & 0x7F;
        let pressed = (byte & 0x80) == 0;
        if extended && matches!(scan, 0x2A | 0x36) {
            return None;
        }
        Some(KeyEvent::from_scan(scan, extended, pressed))
    }
}

/// Typed IRQ event. Each hardware IRQ captures its data and pushes one of these.
#[derive(Clone, Copy)]
pub enum Irq {
    /// One atomic physical key press or release (never a raw `0xE0` prefix byte).
    Key(KeyEvent),
    /// One physical mouse report decoded into deltas + button mask. `dx` / `dy`
    /// are signed motion since the previous report, normalized so `+dy` means
    /// screen-down. `buttons`: bit 0 left, bit 1 right, bit 2 middle. Consumer
    /// is responsible for accumulating position and clamping to a screen range.
    Mouse { dx: i16, dy: i16, buttons: u8 },
    /// An unmasked hardware IRQ line. IRQ0 is the kernel clock-resample
    /// wakeup; other lines are forwarded to their device owner.
    Hw(u8),
    /// A message-signalled interrupt identified by its platform-configured source.
    ///
    /// This is deliberately distinct from [`Irq::Hw`]: an MSI source is a
    /// kernel-owned vector identity, not an ISA IRQ/GSI line. Conflating the
    /// two lets (for example) an HDA MSI called "11" steal a real device's
    /// wired IRQ 11.
    Msi(u8),
}

pub mod page_supply;

pub mod entry;

pub mod vm;
