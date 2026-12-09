//! DOS guest ASCIIZ reader, fast-file teardown, and EXEC path resolution.

use crate::kernel::thread;
use crate::kernel::dos::dfs;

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
