//! DOS file handles, path resolution, directory searches and timestamps.

use crate::kernel::thread;
use crate::kernel::dos::dfs;
use super::lowmem::{Psp, psp_struct_seg, sft_set_file};

/// True for VFS paths on immutable removable media — the CD-ROM slot mount:
/// mutation must fail rather than fall through to the RAM-overlay scratch
/// path that read-only archive mounts get (CD installers write-test drives
/// to tell a disc from a hard disk). Floppies are NOT here: their slots are
/// genuinely writable, straight through to the image file.
pub(super) fn immutable_media_path(path: &[u8]) -> bool {
    let prefix = b"cdrom";
    path == prefix
        || (path.len() > prefix.len() && path.starts_with(prefix) && path[prefix.len()] == b'/')
}

/// Copy a guest ASCIIZ string while reserving the output's last byte for its
/// implicit terminator. Callers use the returned length and never need to
/// materialize that terminator.
#[inline(never)]
pub(super) fn read_asciiz<A: crate::Core>(machine: &mut A, address: u32, output: &mut [u8]) -> usize {
    let mut len = 0;
    while len + 1 < output.len() {
        let byte = machine.read::<u8>((address as usize + len) as u64);
        if byte == 0 { break; }
        output[len] = byte;
        len += 1;
    }
    len
}

/// First handle AH=45h may hand out (0-2 are the std slots).
pub(super) const FIRST_USER_HANDLE: usize = 3;

/// Two error namespaces funnel through here: VFS negative errnos (2/9/13/24)
/// and DFS path-resolution errors, which are already DOS codes (2/3/15). The
/// value sets don't collide, and 2 means "file not found" in both.
pub(super) fn dos_error_from_errno(err: i32) -> u16 {
    match -err {
        2 => 2,   // ENOENT / file not found
        3 => 3,   // DFS: path not found
        15 => 15, // DFS: invalid drive
        17 => 5,  // EEXIST -> access denied (directory already exists)
        18 => 17, // EXDEV -> not same device
        38 => 1,  // ENOSYS -> invalid function
        39 => 5,  // ENOTEMPTY -> access denied
        9 => 6,   // EBADF -> invalid handle
        13 => 5,  // EACCES -> access denied
        24 => 4,  // EMFILE -> too many open files
        30 => 5,  // EROFS (handle not writable) -> access denied
        _ => 1,   // invalid function / generic failure
    }
}

pub(super) fn open_policies(mode: u8) -> Option<(crate::kernel::vfs::OpenAccess, crate::kernel::vfs::SharePolicy)> {
    use crate::kernel::vfs::{OpenAccess, SharePolicy};
    let access = match mode & 3 {
        0 => OpenAccess::Read,
        1 => OpenAccess::Write,
        2 => OpenAccess::ReadWrite,
        _ => return None,
    };
    let share = match (mode >> 4) & 7 {
        0 => SharePolicy::Compatibility,
        1 => SharePolicy::DenyAll,
        2 => SharePolicy::DenyWrite,
        3 => SharePolicy::DenyRead,
        4 => SharePolicy::DenyNone,
        _ => return None,
    };
    Some((access, share))
}

/// Make an already-open VFS descriptor visible through DOS's JFT and SFT.
/// Failure consumes the descriptor, so the three tables cannot disagree.
#[inline(never)]
fn publish_file_handle<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    dos: &thread::DosState<A>,
    fd: i32,
    size: u32,
) -> Result<u16, i32> {
    if fd < 0 { return Err(fd); }
    if Psp::set_jft(machine, psp_struct_seg(dos), fd as usize, fd as u8).is_err() {
        crate::kernel::vfs::close(fd, &mut kt.fds);
        return Err(-24); // EMFILE
    }
    sft_set_file(machine, fd as u16, size);
    Ok(fd as u16)
}

/// Ring-3 DOS DLL fast-file table in private RW state (`0xBF80_0100..0xBF80_02FF`).
/// 32 handles × 16 bytes: `[base_va: u32, size: u32, pos: u32, flags: u32]`.
/// Handle `h` (`3..32`) maps read-only VFS page-cache pages at `0xB800_0000 + h * 1 MiB`.
const FAST_FILE_TABLE_VA: u32 = dos_abi::FAST_FILE_TABLE;
const FAST_FILE_MAP_BASE: u32 = dos_abi::FAST_FILE_MAP_BASE;
const FAST_FILE_SLOT_SPAN: u32 = dos_abi::FAST_FILE_SLOT_SPAN;
const FAST_FILE_MAX_HANDLES: usize = dos_abi::FAST_FILE_MAX as usize;

fn fast_file_slot_addr(handle: usize) -> u64 {
    (FAST_FILE_TABLE_VA + (handle as u32) * 16) as u64
}

/// Map a read-only regular VFS file into the Ring-3 DOS DLL's fast-file window
/// so PM `INT 21h` `AH=3Fh`/`42h` can serve reads/seeks in Ring 3 with 0 traps.
pub(super) fn try_map_fast_file<A: crate::Core>(
    machine: &mut A,
    kt: &thread::KernelThread<A>,
    handle: u16,
    size: u32,
) {
    let h = handle as usize;
    if h < FIRST_USER_HANDLE || h >= FAST_FILE_MAX_HANDLES || size == 0 || size > FAST_FILE_SLOT_SPAN {
        return;
    }
    if crate::kernel::vfs::mount_prefix(handle as i32, &kt.fds) == Some(b"cdrom/" as &[u8]) {
        return;
    }
    let thread::FdKind::Vfs(vfs_handle) = kt.fds[h] else { return };
    let slot_va = FAST_FILE_MAP_BASE + (h as u32) * FAST_FILE_SLOT_SPAN;
    if crate::kernel::vfs::mapping::map_private(
        machine, vfs_handle, 0, slot_va as usize, size as usize, 1, /* PROT_READ */
    ).is_ok() {
        let entry = [slot_va, size, 0u32, 1u32];
        machine.copy_to(fast_file_slot_addr(h), bytemuck::cast_slice(&entry));
    }
}

/// Unmap a fast-file slot (on close, dup, or EXEC) and sync any dirty position first.
pub(super) fn unmap_fast_file<A: crate::Core>(
    machine: &mut A,
    kt: &thread::KernelThread<A>,
    handle: u16,
) {
    let h = handle as usize;
    if h < FIRST_USER_HANDLE || h >= FAST_FILE_MAX_HANDLES { return; }
    let addr = fast_file_slot_addr(h);
    let flags = machine.read::<u32>(addr + 12);
    if flags & 1 == 0 { return; }
    if flags & 2 != 0 {
        let pos = machine.read::<u32>(addr + 8);
        let _ = crate::kernel::vfs::seek(handle as i32, pos as i32, 0, &kt.fds);
    }
    let base_va = machine.read::<u32>(addr);
    let size = machine.read::<u32>(addr + 4);
    let pages = (size as usize).div_ceil(4096);
    if base_va != 0 && pages > 0 {
        crate::kernel::memory::reset(machine, (base_va as usize) / 4096, pages);
    }
    machine.copy_to(addr, &[0u8; 16]);
}

/// Unmap all fast-file slots (called on EXEC before entering child).
pub(super) fn unmap_all_fast_files<A: crate::Core>(
    machine: &mut A,
    kt: &thread::KernelThread<A>,
) {
    for h in FIRST_USER_HANDLE..FAST_FILE_MAX_HANDLES {
        unmap_fast_file(machine, kt, h as u16);
    }
}

/// Apply DOS open/share semantics, then publish the descriptor as a handle.
#[inline(never)]
pub(super) fn accept_open_file<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    dos: &thread::DosState<A>,
    fd: i32,
    mode: u8,
) -> Result<u16, i32> {
    if fd < 0 { return Err(fd); }
    let policy = open_policies(mode);
    let writable = mode & 3 == 0 || (crate::kernel::vfs::fd_writable(fd, &kt.fds)
        && crate::kernel::vfs::fd_dos_attributes(fd, &kt.fds).is_some_and(|a| a & 1 == 0));
    let rc = policy.map_or(-22, |(access, share)| {
        if writable { crate::kernel::vfs::configure_open(fd, access, share, &kt.fds) }
        else { -13 }
    });
    if rc < 0 {
        crate::kernel::vfs::close(fd, &mut kt.fds);
        return Err(rc);
    }
    let size = crate::kernel::vfs::file_size(fd, &kt.fds);
    let handle = publish_file_handle(machine, kt, dos, fd, size)?;
    if mode & 3 == 0 {
        try_map_fast_file(machine, kt, handle, size);
    }
    Ok(handle)
}

/// Resolve a raw DOS path to a VFS path for OPEN (all components must exist).
/// Returns a heap-backed VFS path and its length, or a DOS error code.
/// (2 = file not found, 3 = path not found, 15 = invalid drive).
pub(crate) fn dfs_open_existing<A: crate::Core>(dos: &thread::DosState<A>, dos_in: &[u8])
    -> Result<(alloc::vec::Vec<u8>, usize), i32>
{
    // An empty name is not a file. `resolve` would fold it into the current
    // directory and `to_vfs_open` would hand back a perfectly good handle to
    // that *directory*, so a caller that built its filename wrongly gets a
    // successful open and reads garbage instead of an error it can act on.
    // Real DOS reports "file not found" here, and so do we.
    //
    // Seen for real: DOS/4GW passes an open's filename in a low-memory
    // transfer buffer via a real-mode-call structure. When that structure
    // arrives with DS=0 the buffer address resolves to the wrong linear
    // address, which reads as an empty string — Dark Forces then opened
    // C:\GAMES\DFORCES itself eight times and gave up. That DS=0 is a
    // separate bug; this guard makes it fail honestly rather than silently.
    if dos_in.is_empty() {
        return Err(2); // DOS error 2 — file not found
    }
    let mut abs = [0u8; dfs::DFS_PATH_MAX];
    let alen = dos.dfs.resolve(dos_in, &mut abs)?;
    let mut out = alloc::vec![0u8; crate::kernel::vfs::PATH_KEY_MAX];
    let vlen = dfs::DfsState::to_vfs_open(&abs[..alen], &mut out)?;
    Ok((out, vlen))
}
