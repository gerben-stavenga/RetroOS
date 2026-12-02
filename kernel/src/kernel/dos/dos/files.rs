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

/// First handle AH=45h may hand out (0-2 are the std slots).
pub(super) const FIRST_USER_HANDLE: usize = 3;

const FAST_FILE_MAX_HANDLES: usize = dos_abi::FAST_FILE_MAX as usize;

fn fast_file_slot_addr(handle: usize) -> u64 {
    super::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, fast_file_table))
        + (handle as u64) * 16
}

/// Unmap a fast-file slot (on close, dup, or EXEC) and sync any dirty position first.
fn unmap_fast_file<A: crate::Core>(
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
pub(in crate::kernel::dos) fn unmap_all_fast_files<A: crate::Core>(
    machine: &mut A,
    kt: &thread::KernelThread<A>,
) {
    for h in FIRST_USER_HANDLE..FAST_FILE_MAX_HANDLES {
        unmap_fast_file(machine, kt, h as u16);
    }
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
