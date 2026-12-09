//! Boot-time platform configuration shared between entry points (`kernel` metal
//! boot, hosted `main`, `arch-interp`) and kernel startup.

use crate::cmdline;
use crate::serial::ComPort;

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
    /// out the card) instead of handing the card to the guest.
    pub audio_mixed: bool,
    /// Divert every physical disk write into a volatile RAM overlay, so
    /// nothing reaches the medium. Set only by the explicit Multiboot argument
    /// `ram-overlay`.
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

#[cfg(test)]
mod tests {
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
