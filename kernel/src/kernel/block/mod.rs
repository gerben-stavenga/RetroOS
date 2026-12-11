//! Block-device layer — the `Disk` interface the filesystems read through,
//! and the probe that discovers which disks this machine has.
//!
//! Drivers below implement [`Disk`] and answer "what is here, and how do I
//! move sectors"; they never know which disk is the boot disk. That choice —
//! and the whole mount tree — belongs to `startup`.
//!
//! `dyn` rather than an enum because the transport set is open: ATA, NVMe,
//! virtio and USB mass storage are standards from outside RetroOS, and each
//! new one should be a new file, not an edit to a central type.

use alloc::{boxed::Box, vec::Vec};

pub mod cache;
pub mod file;
pub mod overlay;
pub mod partition;
use crate::kernel::drivers::{hdd, nvme::NvmeDisk};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlushError;

/// Semantic read intent; cache policy belongs to the kernel block layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadKind { Metadata, FileData }

/// One block device: a physical disk, an NVMe namespace, or a wrapper around
/// either (see the RAM overlay). Addressing is 512-byte LBAs throughout.
pub trait Disk {
    /// Read `buf.len().div_ceil(512)` sectors from `lba`. Returns sectors read.
    fn read(&self, lba: u64, buf: &mut [u8]) -> u32;
    fn read_with_kind(&self, lba: u64, buf: &mut [u8], _kind: ReadKind) -> u32 {
        self.read(lba, buf)
    }
    /// Write `buf.len().div_ceil(512)` sectors at `lba`. Returns sectors written.
    fn write(&self, lba: u64, buf: &[u8]) -> u32;
    /// Complete earlier writes before later writes are issued, reporting a
    /// failed durability barrier to the filesystem.
    fn flush(&self) -> Result<(), FlushError> { Ok(()) }
    /// Capacity in 512-byte sectors.
    fn sectors(&self) -> u64;
    /// Stable short name for logs and mount points: "ata0", "nvme0n1".
    fn name(&self) -> &str;
}

/// A contiguous extent on a disk — what a filesystem reads through.
///
/// This is the unit the rest of the kernel handles: it names the device, where
/// the extent starts, and — crucially — how long it is. Nothing above needs to
/// ask a global "which disk"; whoever holds a `Volume` already knows.
///
/// Addressing is VOLUME-RELATIVE and bounds-checked, so a filesystem cannot
/// read past its own extent into whatever follows on the disk.
#[derive(Clone, Copy)]
pub struct Volume {
    disk: &'static dyn Disk,
    start: u64,
    /// Length of the extent in 512-byte sectors.
    pub sectors: u64,
}

impl Volume {
    /// The whole disk as one volume — for partition-table scans, which by
    /// definition address the device rather than any partition on it.
    pub fn whole(disk: &'static dyn Disk) -> Volume {
        Volume { disk, start: 0, sectors: disk.sectors() }
    }

    /// An extent within `disk`, clamped to the device's real capacity so a
    /// bogus partition entry can't manufacture reach the hardware lacks.
    pub fn new(disk: &'static dyn Disk, start: u64, sectors: u64) -> Volume {
        let sectors = sectors.min(disk.sectors().saturating_sub(start));
        Volume { disk, start, sectors }
    }

    /// The disk this extent lives on.
    pub fn disk(&self) -> &'static dyn Disk {
        self.disk
    }

    /// How many of `len` bytes at volume-relative `lba` fall inside the extent.
    fn clamp(&self, lba: u64, len: usize) -> usize {
        let want = len.div_ceil(512) as u64;
        let avail = self.sectors.saturating_sub(lba).min(want);
        ((avail * 512) as usize).min(len)
    }

    /// Read `buf.len().div_ceil(512)` sectors from volume-relative `lba`.
    /// Returns sectors actually read from the device.
    ///
    /// Anything past the end of the extent reads as ZEROS rather than as the
    /// neighbouring partition's bytes. That is the whole point of carrying the
    /// length: a filesystem that miscalculates an offset gets an obviously
    /// empty block, not plausible garbage from somewhere else on the disk.
    pub fn read(&self, lba: u64, buf: &mut [u8]) -> u32 {
        self.read_with_kind(lba, buf, ReadKind::Metadata)
    }

    pub fn read_with_kind(&self, lba: u64, buf: &mut [u8], kind: ReadKind) -> u32 {
        let n = self.clamp(lba, buf.len());
        let (inside, past_end) = buf.split_at_mut(n);
        past_end.fill(0);
        if inside.is_empty() {
            return 0;
        }
        self.disk.read_with_kind(self.start + lba, inside, kind)
    }

    /// Write `buf.len().div_ceil(512)` sectors at volume-relative `lba`.
    /// Bytes past the end of the extent are DROPPED, not written to whatever
    /// follows. Returns sectors written.
    pub fn write(&self, lba: u64, buf: &[u8]) -> u32 {
        let n = self.clamp(lba, buf.len());
        if n == 0 {
            return 0;
        }
        self.disk.write(self.start + lba, &buf[..n])
    }

    pub fn flush(&self) -> Result<(), FlushError> {
        self.disk.flush()
    }
}

/// Discover every disk on this machine, in a stable order: the legacy ATA
/// channels (master then slave) first, then NVMe and AHCI.
///
/// The order is fixed so results are reproducible across runs; it is *not* a
/// priority ranking, and this function makes no claim about which disk
/// matters. Each disk is leaked to `&'static` at boot lifetime, exactly as
/// `vfs` does with its filesystems.
#[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
pub fn probe<A: crate::Core>(machine: &mut A) -> Vec<&'static dyn Disk> {
    let mut disks: Vec<&'static dyn Disk> = Vec::new();
    for disk in hdd::probe(machine) {
        disks.push(Box::leak(Box::new(disk)));
    }
    for d in NvmeDisk::probe_all(machine) {
        disks.push(Box::leak(Box::new(d)));
    }
    for d in crate::kernel::drivers::ahci::probe(machine) {
        disks.push(Box::leak(Box::new(d)));
    }
    disks
}
