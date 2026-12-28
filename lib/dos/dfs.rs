//! Userspace DOS File System (DFS) and path-based `INT 21h` handlers for `DOS.DLL`.
//!
//! Runs in flat Ring-3 (`USER_CS` / `USER_DS`) using the generic OS `int3` syscalls
//! (`SYS_OPEN`, `SYS_UNLINK`, `SYS_RENAME`, `SYS_MKDIR`, `SYS_RMDIR`, `SYS_MMAP`,
//! `SYS_STATFS`, `SYS_STAT`, `SYS_GETDENTS`) and per-process `.bss` state.

use dos_abi::{
    DLL_DRIVE_COUNT, DLL_DRIVE_CWD_STRIDE, DLL_DRIVE_FLAG_IMMUTABLE, DLL_DRIVE_FLAG_REMOTE,
    DLL_DRIVE_FLAG_REMOVABLE, DLL_DRIVE_FLAG_VALID, DLL_DRIVE_PREFIX_STRIDE, DLL_SEARCH_SLOTS,
    DLL_SEARCH_SLOT_STRIDE, FAST_FILE_MAP_BASE, FAST_FILE_MAX, FAST_FILE_SLOT_SPAN,
};

use crate::irq::dos_data;
use crate::{
    EFLAGS_CF, EMS_DEVICE_HANDLE, SYS_CHMOD, SYS_CLOSE, SYS_GETDENTS, SYS_LSEEK, SYS_MKDIR,
    SYS_MMAP, SYS_OPEN, SYS_READ, SYS_RENAME, SYS_RMDIR, SYS_STAT, SYS_STATFS, SYS_UNLINK,
    errno_to_dos, flat_read_u8, flat_read_u16, flat_write_u8, flat_write_u16,
    flat_write_u32, local_unix_to_dos_datetime, os_syscall3, os_syscall5, psp_set_jft,
    sel_read_u8, sel_write_u8,
};

static mut SEARCH_TABLE: [u8; DLL_SEARCH_SLOTS * (DLL_SEARCH_SLOT_STRIDE as usize)] =
    [0; DLL_SEARCH_SLOTS * (DLL_SEARCH_SLOT_STRIDE as usize)];
static mut FCB_SEARCH: [u8; 304] = [0; 304];
static mut SEARCH_NEXT: u8 = 0;
static mut TEMP_SEQ: u16 = 0;

#[inline(always)]
fn search_table_addr() -> u32 {
    core::ptr::addr_of_mut!(SEARCH_TABLE) as u32
}

#[inline(always)]
fn fcb_search_addr() -> u32 {
    core::ptr::addr_of_mut!(FCB_SEARCH) as u32
}

const O_CREAT: u32 = 0o100;
const O_EXCL: u32 = 0o200;
const O_TRUNC: u32 = 0o1000;

/// Read a guest ASCIIZ string from `seg:off` (VM86 or PM16/PM32) into `out`.
pub(crate) fn read_guest_asciiz(
    is_vm86: bool,
    use32: bool,
    seg: u16,
    off_reg: u32,
    out: &mut [u8],
) -> usize {
    let mut len = 0usize;
    let base = if is_vm86 {
        ((seg as u32) << 4).wrapping_add(off_reg & 0xFFFF)
    } else if use32 {
        off_reg
    } else {
        off_reg & 0xFFFF
    };
    while len + 1 < out.len() {
        let b = if is_vm86 {
            unsafe { flat_read_u8(base.wrapping_add(len as u32)) }
        } else {
            unsafe { sel_read_u8(seg, base.wrapping_add(len as u32)) }
        };
        if b == 0 {
            break;
        }
        out[len] = b;
        len += 1;
    }
    len
}

pub(crate) fn write_guest_bytes(is_vm86: bool, use32: bool, seg: u16, off_reg: u32, data: &[u8]) {
    let base = if is_vm86 {
        ((seg as u32) << 4).wrapping_add(off_reg & 0xFFFF)
    } else if use32 {
        off_reg
    } else {
        off_reg & 0xFFFF
    };
    for (i, &b) in data.iter().enumerate() {
        if is_vm86 {
            unsafe { flat_write_u8(base.wrapping_add(i as u32), b) };
        } else {
            unsafe { sel_write_u8(seg, base.wrapping_add(i as u32), b) };
        }
    }
}

pub(crate) fn drive_slot(drive: u8) -> Option<usize> {
    let d = drive.to_ascii_uppercase();
    if (b'A'..=b'L').contains(&d) {
        Some((d - b'A') as usize)
    } else {
        None
    }
}

/// Read `(prefix_len, flags, prefix_bytes)` for drive `'A'..='L'`.
pub(crate) fn drive_info(drive: u8) -> Option<(usize, u8, [u8; 126])> {
    let slot = drive_slot(drive)?;
    let addr = (dos_data().drive_prefixes.as_ptr() as u32) + (slot as u32) * DLL_DRIVE_PREFIX_STRIDE;
    let len = unsafe { flat_read_u8(addr) } as usize;
    let flags = unsafe { flat_read_u8(addr + 1) };
    if flags & DLL_DRIVE_FLAG_VALID == 0 {
        return None;
    }
    let mut buf = [0u8; 126];
    let n = if len > 126 { 126 } else { len };
    for i in 0..n {
        buf[i] = unsafe { flat_read_u8(addr + 2 + i as u32) };
    }
    Some((n, flags, buf))
}

pub(crate) fn current_drive() -> u8 {
    let d = dos_data().current_drive;
    if (b'A'..=b'L').contains(&d) { d } else { b'C' }
}

pub(crate) fn get_drive_cwd(drive: u8, out: &mut [u8; 64]) -> Option<usize> {
    let slot = drive_slot(drive)?;
    let _ = drive_info(drive)?;
    let addr = (dos_data().drive_cwds.as_mut_ptr() as u32) + (slot as u32) * DLL_DRIVE_CWD_STRIDE;
    let mut len = 0usize;
    while len < 63 {
        let b = unsafe { flat_read_u8(addr + len as u32) };
        if b == 0 {
            break;
        }
        out[len] = b;
        len += 1;
    }
    out[len] = 0;
    Some(len)
}

pub(crate) fn set_drive_cwd(drive: u8, cwd: &[u8]) {
    let Some(slot) = drive_slot(drive) else { return };
    let addr = (dos_data().drive_cwds.as_mut_ptr() as u32) + (slot as u32) * DLL_DRIVE_CWD_STRIDE;
    let n = if cwd.len() > 63 { 63 } else { cwd.len() };
    for i in 0..n {
        unsafe { flat_write_u8(addr + i as u32, cwd[i]) };
    }
    unsafe { flat_write_u8(addr + n as u32, 0) };
}

#[inline]
fn missing_file_name(raw: &[u8]) -> bool {
    raw.is_empty() || matches!(raw[raw.len() - 1], b'\\' | b'/')
}

/// Collapse `.` and `..` and strip trailing spaces on components in `out[3..len]`.
fn canonicalize_components(out: &mut [u8; 128], len: usize) -> usize {
    let mut wp = 3usize;
    let mut i = 3usize;
    while i < len {
        while i < len && out[i] == b'\\' {
            i += 1;
        }
        if i >= len {
            break;
        }
        let start = i;
        while i < len && out[i] != b'\\' {
            i += 1;
        }
        let mut end = i;
        while end > start && out[end - 1] == b' ' {
            end -= 1;
        }
        let clen = end - start;
        if clen == 0 || (clen == 1 && out[start] == b'.') {
            continue;
        }
        if clen == 2 && out[start] == b'.' && out[start + 1] == b'.' {
            if wp > 3 {
                while wp > 3 && out[wp - 1] != b'\\' {
                    wp -= 1;
                }
                if wp > 3 {
                    wp -= 1;
                }
            }
            continue;
        }
        if wp > 3 {
            out[wp] = b'\\';
            wp += 1;
        }
        for k in 0..clen {
            out[wp + k] = out[start + k];
        }
        wp += clen;
    }
    wp
}

/// Resolve a DOS input path into canonical `"X:\UPPER\PATH"` form.
pub(crate) fn resolve_dos_path(dos_in: &[u8], out: &mut [u8; 128]) -> Result<usize, u16> {
    let (drive, rest) = if dos_in.len() >= 2 && dos_in[1] == b':' {
        (dos_in[0].to_ascii_uppercase(), &dos_in[2..])
    } else {
        (current_drive(), dos_in)
    };
    if drive_info(drive).is_none() {
        return Err(15);
    }
    out[0] = drive;
    out[1] = b':';
    out[2] = b'\\';
    let mut pos = 3usize;

    let absolute = !rest.is_empty() && (rest[0] == b'\\' || rest[0] == b'/');
    let rest = if absolute { &rest[1..] } else { rest };

    if !absolute {
        let mut cwd = [0u8; 64];
        let clen = get_drive_cwd(drive, &mut cwd).unwrap_or(0);
        for k in 0..clen {
            if pos >= out.len() {
                return Err(3);
            }
            out[pos] = cwd[k];
            pos += 1;
        }
        if clen > 0 && !rest.is_empty() {
            if pos >= out.len() {
                return Err(3);
            }
            out[pos] = b'\\';
            pos += 1;
        }
    }

    for &b in rest {
        if pos >= out.len() {
            return Err(3);
        }
        out[pos] = if b == b'/' { b'\\' } else { b.to_ascii_uppercase() };
        pos += 1;
    }

    pos = canonicalize_components(out, pos);
    while pos > 3 && out[pos - 1] == b'\\' {
        pos -= 1;
    }
    Ok(pos)
}

fn eq_ascii_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if a[i].to_ascii_uppercase() != b[i].to_ascii_uppercase() {
            return false;
        }
    }
    true
}

fn is_nul_device(name: &[u8]) -> bool {
    let mut base = name;
    if let Some(p) = name.iter().rposition(|&b| b == b'\\' || b == b'/' || b == b':') {
        base = &name[p + 1..];
    }
    if let Some(p) = base.iter().position(|&b| b == b'.') {
        base = &base[..p];
    }
    eq_ascii_ci(base, b"NUL")
}

fn is_dos_device_name(name: &[u8]) -> bool {
    // Strip optional path prefix and extension for device name check.
    let mut base = name;
    if let Some(p) = name.iter().rposition(|&b| b == b'\\' || b == b'/' || b == b':') {
        base = &name[p + 1..];
    }
    if let Some(p) = base.iter().position(|&b| b == b'.') {
        base = &base[..p];
    }
    eq_ascii_ci(base, b"NUL")
        || eq_ascii_ci(base, b"CON")
        || eq_ascii_ci(base, b"PRN")
        || eq_ascii_ci(base, b"AUX")
        || eq_ascii_ci(base, b"CLOCK$")
        || eq_ascii_ci(base, b"LPT1")
        || eq_ascii_ci(base, b"COM1")
}

/// Truncate an overlong DOS SFN component to MS-DOS 8.3 (`base[..8]` + optional `.ext[..3]`).
/// Returns `0` if `comp` is already a valid 8.3 name (or `.`/`..`).
fn truncate_dos_8_3(comp: &[u8], out: &mut [u8; 12]) -> usize {
    if comp.is_empty() || comp == b"." || comp == b".." {
        return 0;
    }
    let dot = comp.iter().position(|&b| b == b'.');
    let (raw_base, raw_ext) = match dot {
        Some(p) => {
            let after = &comp[p + 1..];
            let ext_end = after.iter().position(|&b| b == b'.').unwrap_or(after.len());
            (&comp[..p], &after[..ext_end])
        }
        None => (comp, &b""[..]),
    };
    let mut base_len = raw_base.len().min(8);
    while base_len > 0 && raw_base[base_len - 1] == b' ' {
        base_len -= 1;
    }
    let mut ext_len = raw_ext.len().min(3);
    while ext_len > 0 && raw_ext[ext_len - 1] == b' ' {
        ext_len -= 1;
    }
    if base_len == 0 {
        return 0;
    }
    out[..base_len].copy_from_slice(&raw_base[..base_len]);
    let mut len = base_len;
    if ext_len > 0 {
        out[len] = b'.';
        len += 1;
        out[len..len + ext_len].copy_from_slice(&raw_ext[..ext_len]);
        len += ext_len;
    }
    if len == comp.len() && &out[..len] == comp {
        0
    } else {
        len
    }
}

/// Convert canonical `"X:\..."` DOS path to VFS path by walking components via
/// `SYS_STAT` (fast exact/lowercase check) + batched `SYS_GETDENTS` (including
/// DOS 8.3 `BASE~1.EXT` tilde aliases and MS-DOS 8.3 truncation).
pub(crate) fn to_vfs_path(
    abs_dos: &[u8],
    allow_missing_last: bool,
    out: &mut [u8; dos_abi::VFS_PATH_CAPACITY],
) -> Result<(usize, u8), u16> {
    if abs_dos.len() < 3 || abs_dos[1] != b':' || abs_dos[2] != b'\\' {
        return Err(3);
    }
    let Some((plen, dflags, prefix)) = drive_info(abs_dos[0]) else {
        return Err(15);
    };
    let mut pos = 0usize;
    for k in 0..plen {
        out[pos] = prefix[k];
        pos += 1;
    }

    let rest = &abs_dos[3..];
    if rest.is_empty() {
        return Ok((pos, dflags));
    }

    // Most paths use ordinary names. Resolve the complete pathname against
    // the kernel's existing namespace cache in one call. Tilde aliases and
    // missing components still use the DOS-specific component walk below.
    if !rest.contains(&b'~') && pos + usize::from(pos != 0) + rest.len() < out.len() {
        let mut path = [0u8; dos_abi::VFS_PATH_CAPACITY];
        path[..pos].copy_from_slice(&out[..pos]);
        let start = pos + usize::from(pos != 0);
        if pos != 0 { path[pos] = b'/'; }
        for (i, &b) in rest.iter().enumerate() {
            path[start + i] = if b == b'\\' { b'/' } else { b };
        }
        let rc = os_syscall5(dos_abi::SYS_LOOKUP_CASE, path.as_ptr() as u32,
            (start + rest.len()) as u32, out.as_mut_ptr() as u32, out.len() as u32 - 1, 0);
        if rc >= 0 { return Ok((rc as usize, dflags)); }
    }

    let mut i = 0usize;
    let mut st = [0u32; 4];
    let mut dent_buf = [0u8; 2048];
    while i < rest.len() {
        let start = i;
        while i < rest.len() && rest[i] != b'\\' {
            i += 1;
        }
        let comp = &rest[start..i];
        let is_last = i == rest.len();
        if comp.is_empty() {
            if !is_last {
                i += 1;
            }
            continue;
        }

        let parent_len = pos;
        let sep = if parent_len > 0 { 1 } else { 0 };
        if parent_len + sep + comp.len() >= out.len() {
            return Err(3);
        }

        // Fast path 1: try exact uppercase name via SYS_STAT.
        if sep != 0 {
            out[parent_len] = b'/';
        }
        for (k, &b) in comp.iter().enumerate() {
            out[parent_len + sep + k] = b;
        }
        let cand_len = parent_len + sep + comp.len();
        if os_syscall3(SYS_STAT, out.as_ptr() as u32, cand_len as u32, st.as_mut_ptr() as u32) == 0 {
            pos = cand_len;
            if !is_last {
                i += 1;
            }
            continue;
        }

        // Fast path 2: try lowercase name via SYS_STAT.
        let mut any_upper = false;
        for (k, &b) in comp.iter().enumerate() {
            let lo = b.to_ascii_lowercase();
            if lo != b {
                any_upper = true;
            }
            out[parent_len + sep + k] = lo;
        }
        if any_upper
            && os_syscall3(SYS_STAT, out.as_ptr() as u32, cand_len as u32, st.as_mut_ptr() as u32) == 0
        {
            pos = cand_len;
            if !is_last {
                i += 1;
            }
            continue;
        }

        // Fast path 3: if `comp` exceeds MS-DOS 8.3 (e.g. `ACTIVISIO` -> `ACTIVISI`),
        // try the DOS 8.3 truncated name (uppercase then lowercase) via SYS_STAT.
        let mut trunc = [0u8; 12];
        let trunc_len = truncate_dos_8_3(comp, &mut trunc);
        if trunc_len != 0 {
            if sep != 0 {
                out[parent_len] = b'/';
            }
            out[parent_len + sep..parent_len + sep + trunc_len].copy_from_slice(&trunc[..trunc_len]);
            let tcand_len = parent_len + sep + trunc_len;
            if os_syscall3(SYS_STAT, out.as_ptr() as u32, tcand_len as u32, st.as_mut_ptr() as u32) == 0 {
                pos = tcand_len;
                if !is_last {
                    i += 1;
                }
                continue;
            }
            let mut t_upper = false;
            for k in 0..trunc_len {
                let lo = trunc[k].to_ascii_lowercase();
                if lo != trunc[k] {
                    t_upper = true;
                }
                out[parent_len + sep + k] = lo;
            }
            if t_upper
                && os_syscall3(SYS_STAT, out.as_ptr() as u32, tcand_len as u32, st.as_mut_ptr() as u32) == 0
            {
                pos = tcand_len;
                if !is_last {
                    i += 1;
                }
                continue;
            }
        }

        // Slow path: batched SYS_GETDENTS scan of `parent/` for mixed-case match.
        let mut dir_key_len = parent_len;
        if dir_key_len > 0 {
            out[dir_key_len] = b'/';
            dir_key_len += 1;
        }
        let mut found = false;
        let mut idx = 0u32;
        loop {
            let nbytes = os_syscall5(
                SYS_GETDENTS,
                out.as_ptr() as u32,
                dir_key_len as u32,
                idx,
                dent_buf.as_mut_ptr() as u32,
                dent_buf.len() as u32,
            );
            if nbytes <= 0 {
                break;
            }
            let mut off = 0usize;
            let total = nbytes as usize;
            let mut entries_in_batch = 0u32;
            while off + 13 <= total {
                let rec_len = u16::from_le_bytes([dent_buf[off], dent_buf[off + 1]]) as usize;
                if rec_len < 13 || off + rec_len > total {
                    break;
                }
                let name_len = dent_buf[off + 12] as usize;
                let name = &dent_buf[off + 13..off + 13 + name_len];
                let matched = eq_ascii_ci(name, comp)
                    || (trunc_len != 0 && eq_ascii_ci(name, &trunc[..trunc_len]))
                    || {
                        let mut alias = [0u8; 12];
                        let alen = format_dos_8_3(name, &mut alias);
                        eq_ascii_ci(&alias[..alen], comp)
                    };
                if matched {
                    if parent_len + sep + name_len >= out.len() {
                        return Err(3);
                    }
                    if sep != 0 {
                        out[parent_len] = b'/';
                    }
                    out[parent_len + sep..parent_len + sep + name_len].copy_from_slice(name);
                    pos = parent_len + sep + name_len;
                    found = true;
                    break;
                }
                off += rec_len;
                entries_in_batch += 1;
            }
            if found || entries_in_batch == 0 {
                break;
            }
            idx += entries_in_batch;
        }

        if !found {
            if is_last && allow_missing_last {
                if sep != 0 {
                    out[parent_len] = b'/';
                }
                for (k, &b) in comp.iter().enumerate() {
                    out[parent_len + sep + k] = b;
                }
                pos = parent_len + sep + comp.len();
            } else if is_last {
                return Err(2); // file not found
            } else {
                return Err(3); // path not found
            }
        }
        if !is_last {
            i += 1;
        }
    }
    Ok((pos, dflags))
}

#[inline]
fn sft_set_file_entry(handle: u32, size: u32) {
    let lol = dos_data().lol;
    if lol == 0 {
        return;
    }
    let sft_off = unsafe { flat_read_u16(lol + 4) } as u32;
    let sft_seg = unsafe { flat_read_u16(lol + 6) } as u32;
    let sft_addr = (sft_seg << 4) + sft_off;
    if sft_addr == 0 || sft_addr >= 0xA0000 {
        return;
    }
    let count = unsafe { flat_read_u16(sft_addr + 4) } as u32;
    if handle < count {
        let e = sft_addr + 6 + handle * 59;
        for k in 0..59u32 {
            unsafe { flat_write_u8(e + k, 0) };
        }
        unsafe {
            flat_write_u16(e + 0x00, 1);      // refcount
            flat_write_u8(e + 0x04, 0x20);    // archive attribute
            flat_write_u16(e + 0x0D, 0x6000); // 12:00:00
            flat_write_u16(e + 0x0F, 0x5C76); // 2026-03-22
            flat_write_u32(e + 0x11, size);   // size
        }
    }
}

fn try_map_fast_file_r3(fd: u32, size: u32, read_only: bool, dflags: u8) {
    if (dflags & DLL_DRIVE_FLAG_IMMUTABLE) != 0 {
        return;
    }
    if fd < 3 || fd >= FAST_FILE_MAX || size == 0 || size > FAST_FILE_SLOT_SPAN {
        return;
    }
    let slot_va = FAST_FILE_MAP_BASE + fd * FAST_FILE_SLOT_SPAN;
    let rc = os_syscall5(SYS_MMAP, slot_va, size, 1, fd, 0);
    // `slot_va` is in high user space (>= 0xB800_0000), so `rc as i32` is negative on success.
    if (rc as u32) == slot_va {
        let slot = (dos_data().fast_file_table.as_mut_ptr() as u32) + fd * 16;
        // Bit 0 = mapped, Bit 1 = pos dirty, Bit 2 = read-only handle.
        let flags = 1u32 | if read_only { 4 } else { 0 };
        unsafe {
            flat_write_u32(slot, slot_va);
            flat_write_u32(slot + 4, size);
            flat_write_u32(slot + 8, 0);
            flat_write_u32(slot + 12, flags);
        }
    }
}

pub(crate) fn finish_open_handle(
    fd: i32,
    size: u32,
    read_only: bool,
    map_fast: bool,
    dflags: u8,
) -> Result<u32, u16> {
    if fd < 0 {
        return Err(errno_to_dos(fd));
    }
    let h = fd as u32;
    if !psp_set_jft(h, h as u8) {
        let _ = os_syscall3(SYS_CLOSE, h, 0, 0);
        return Err(4); // EMFILE
    }
    sft_set_file_entry(h, size);
    if map_fast {
        try_map_fast_file_r3(h, size, read_only, dflags);
    }
    Ok(h)
}

fn is_dos_legal(b: u8) -> bool {
    matches!(
        b,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9'
        | b'!' | b'#' | b'$' | b'%' | b'&' | b'\''
        | b'(' | b')' | b'-' | b'@' | b'^' | b'_'
        | b'`' | b'{' | b'}' | b'~'
    )
}

/// Format an on-disk filename into an uppercase DOS 8.3 alias (`out[..len]`, max 12 bytes).
pub(crate) fn format_dos_8_3(name: &[u8], out: &mut [u8; 12]) -> usize {
    // Special dot entries `.` and `..` pass through verbatim.
    if name == b"." {
        out[0] = b'.';
        return 1;
    }
    if name == b".." {
        out[0] = b'.';
        out[1] = b'.';
        return 2;
    }
    let mut dots = 0usize;
    let mut dot_pos = None;
    for (i, &b) in name.iter().enumerate() {
        if b == b'.' {
            dots += 1;
            dot_pos = Some(i);
        }
    }
    if dots <= 1 {
        let (base, ext) = match dot_pos {
            Some(p) => (&name[..p], &name[p + 1..]),
            None => (name, &b""[..]),
        };
        if !base.is_empty()
            && base.len() <= 8
            && ext.len() <= 3
            && base.iter().all(|&b| is_dos_legal(b))
            && ext.iter().all(|&b| is_dos_legal(b))
        {
            let mut len = 0usize;
            for &b in base {
                out[len] = b.to_ascii_uppercase();
                len += 1;
            }
            if !ext.is_empty() {
                out[len] = b'.';
                len += 1;
                for &b in ext {
                    out[len] = b.to_ascii_uppercase();
                    len += 1;
                }
            }
            return len;
        }
    }
    // Long / non-8.3 name -> `BASE~1.EXT`
    let (raw_base, raw_ext) = match dot_pos {
        Some(p) if p > 0 => (&name[..p], &name[p + 1..]),
        _ => (name, &b""[..]),
    };
    let mut len = 0usize;
    for &b in raw_base {
        if len >= 6 {
            break;
        }
        if is_dos_legal(b) && b != b'.' {
            out[len] = b.to_ascii_uppercase();
            len += 1;
        }
    }
    if len == 0 {
        out[0] = b'_';
        len = 1;
    }
    out[len] = b'~';
    out[len + 1] = b'1';
    len += 2;
    let mut ext_buf = [0u8; 3];
    let mut elen = 0usize;
    for &b in raw_ext {
        if elen >= 3 {
            break;
        }
        if is_dos_legal(b) && b != b'.' {
            ext_buf[elen] = b.to_ascii_uppercase();
            elen += 1;
        }
    }
    if elen > 0 {
        out[len] = b'.';
        len += 1;
        for k in 0..elen {
            out[len] = ext_buf[k];
            len += 1;
        }
    }
    len
}

/// DOS 8.3 wildcard matcher (`*` and `?` in 11-byte FCB form).
fn dos_wildcard_match(pattern: &[u8], name: &[u8]) -> bool {
    fn to_fcb(s: &[u8]) -> [u8; 11] {
        let mut fcb = [b' '; 11];
        let mut i = 0usize;
        let mut p = 0usize;
        while p < s.len() && s[p] != b'.' && i < 8 {
            if s[p] == b'*' {
                while i < 8 {
                    fcb[i] = b'?';
                    i += 1;
                }
                while p < s.len() && s[p] != b'.' {
                    p += 1;
                }
                break;
            }
            fcb[i] = s[p].to_ascii_uppercase();
            i += 1;
            p += 1;
        }
        while p < s.len() && s[p] != b'.' {
            p += 1;
        }
        if p < s.len() && s[p] == b'.' {
            p += 1;
            let mut j = 8usize;
            while p < s.len() && j < 11 {
                if s[p] == b'*' {
                    while j < 11 {
                        fcb[j] = b'?';
                        j += 1;
                    }
                    break;
                }
                fcb[j] = s[p].to_ascii_uppercase();
                j += 1;
                p += 1;
            }
        }
        fcb
    }
    let pf = to_fcb(pattern);
    let nf = to_fcb(name);
    for i in 0..11 {
        if pf[i] != b'?' && pf[i] != nf[i] {
            return false;
        }
    }
    true
}

const DTA_CURSOR: u32 = 0x0D;
const DTA_SLOT: u32 = 0x0F;
const DTA_GEN: u32 = 0x10;
const DTA_MAGIC: u32 = 0x11;
const DTA_MAGIC_VAL: u16 = 0x4F53;
const DTA_RESULT: u32 = 0x15;

fn write_dta_search_state(dta: u32, slot: u8, generation: u8, cursor: u16) {
    unsafe {
        flat_write_u16(dta + DTA_CURSOR, cursor);
        flat_write_u8(dta + DTA_SLOT, slot);
        flat_write_u8(dta + DTA_GEN, generation);
        flat_write_u16(dta + DTA_MAGIC, DTA_MAGIC_VAL);
    }
}

fn find_next_match() -> Result<(), u16> {
    let dta = dos_data().dta;
    if dta == 0 || unsafe { flat_read_u16(dta + DTA_MAGIC) } != DTA_MAGIC_VAL {
        return Err(18);
    }
    let slot = unsafe { flat_read_u8(dta + DTA_SLOT) } as usize;
    let generation = unsafe { flat_read_u8(dta + DTA_GEN) };
    if slot >= DLL_SEARCH_SLOTS {
        return Err(18);
    }
    let saddr = search_table_addr() + (slot as u32) * DLL_SEARCH_SLOT_STRIDE;
    let in_use = unsafe { flat_read_u8(saddr) };
    let sgen = unsafe { flat_read_u8(saddr + 1) };
    if in_use == 0 || sgen != generation {
        return Err(18);
    }
    let search_attr = unsafe { flat_read_u8(saddr + 2) };
    let dir_len = unsafe { flat_read_u8(saddr + 3) } as usize;
    let pat_len = unsafe { flat_read_u8(saddr + 4) } as usize;
    let mut dir = [0u8; 256];
    let mut pat = [0u8; 24];
    for k in 0..dir_len {
        dir[k] = unsafe { flat_read_u8(saddr + 8 + k as u32) };
    }
    for k in 0..pat_len {
        pat[k] = unsafe { flat_read_u8(saddr + 264 + k as u32) };
    }

    let mut idx = unsafe { flat_read_u16(dta + DTA_CURSOR) } as u32;
    let mut dent_buf = [0u8; 2048];
    let mut alias = [0u8; 12];
    loop {
        let nbytes = os_syscall5(
            SYS_GETDENTS,
            dir.as_ptr() as u32,
            dir_len as u32,
            idx,
            dent_buf.as_mut_ptr() as u32,
            dent_buf.len() as u32,
        );
        if nbytes <= 0 {
            return Err(18); // no more files
        }
        let total = nbytes as usize;
        let mut off = 0usize;
        let mut count = 0u32;
        while off + 13 <= total {
            let rec_len = u16::from_le_bytes([dent_buf[off], dent_buf[off + 1]]) as usize;
            if rec_len < 13 || off + rec_len > total {
                break;
            }
            let flags_attr = u16::from_le_bytes([dent_buf[off + 2], dent_buf[off + 3]]);
            let size = u32::from_le_bytes([
                dent_buf[off + 4],
                dent_buf[off + 5],
                dent_buf[off + 6],
                dent_buf[off + 7],
            ]);
            let mtime_local = u32::from_le_bytes([
                dent_buf[off + 8],
                dent_buf[off + 9],
                dent_buf[off + 10],
                dent_buf[off + 11],
            ]);
            let name_len = dent_buf[off + 12] as usize;
            let name = &dent_buf[off + 13..off + 13 + name_len];
            let entry_idx = idx + count;
            count += 1;
            off += rec_len;

            let is_dir = (flags_attr & 0x0100) != 0;
            let mut found_attr = (flags_attr & 0xFF) as u8;
            if is_dir {
                found_attr = (found_attr & !0x20) | 0x10;
            }
            if is_dir && (search_attr & 0x10) == 0 {
                continue;
            }
            // Hidden (0x02), System (0x04), Volume (0x08), Dir (0x10) must be allowed by mask.
            if (found_attr & 0x1E) & !search_attr != 0 {
                continue;
            }
            let alen = format_dos_8_3(name, &mut alias);
            if dos_wildcard_match(&pat[..pat_len], &alias[..alen]) {
                // Zero DTA result area (+0x15..+0x2B), update cursor, fill result.
                for k in DTA_RESULT..43 {
                    unsafe { flat_write_u8(dta + k, 0) };
                }
                write_dta_search_state(dta, slot as u8, generation, (entry_idx + 1) as u16);
                let (time, date) = local_unix_to_dos_datetime(mtime_local);
                unsafe {
                    flat_write_u8(dta + 0x15, found_attr);
                    flat_write_u16(dta + 0x16, time);
                    flat_write_u16(dta + 0x18, date);
                    flat_write_u32(dta + 0x1A, size);
                    for k in 0..alen {
                        flat_write_u8(dta + 0x1E + k as u32, alias[k]);
                    }
                    flat_write_u8(dta + 0x1E + alen as u32, 0);
                }
                return Ok(());
            }
        }
        if count == 0 {
            return Err(18);
        }
        idx += count;
    }
}

/// Query `(sectors_per_cluster, free_clusters, bytes_per_sector, total_clusters)`
/// for DOS drive `'A'..='L'`. Returns `None` if invalid or empty removable media.
fn query_disk_geometry(drv: u8) -> Option<(u32, u32, u32, u32)> {
    let (plen, dflags, prefix) = drive_info(drv)?;
    let mut st = [0u32; 4];
    let rc = os_syscall3(SYS_STATFS, prefix.as_ptr() as u32, plen as u32, st.as_mut_ptr() as u32);
    if (dflags & DLL_DRIVE_FLAG_REMOVABLE) != 0 {
        if rc != 0 {
            return None; // empty floppy or CD-ROM slot
        }
        if (dflags & DLL_DRIVE_FLAG_IMMUTABLE) != 0 {
            return Some((1, 0, 2048, 0xFFFF)); // inserted CD-ROM
        }
        let bsize = if st[0] >= 512 { st[0] } else { 512 };
        let spc = (bsize / 512).clamp(1, 64);
        let total = st[1].min(0xFFFF);
        let free = st[3].min(total);
        return Some((spc, free, 512, total));
    }
    if drv == b'C' || (dflags & DLL_DRIVE_FLAG_REMOTE) != 0 {
        // Report 128 MiB with 96 MiB free (8 sectors/cluster * 512 bytes * 32768 clusters).
        Some((8, 24576, 512, 32768))
    } else {
        // Secondary read-only partitions: 128 MiB geometry, 0 free clusters.
        Some((8, 0, 512, 32768))
    }
}

/// Handle path/drive/directory/open `INT 21h` functions in Ring 3.
/// Returns `true` if handled, `false` to fall back to kernel.
pub(crate) fn handle_int21_dfs(
    is_vm86: bool,
    use32: bool,
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
    esi: &mut u32,
    edi: &mut u32,
    ds: &mut u16,
    es: &mut u16,
    flags: &mut u32,
) -> bool {
    let ah = ((*eax >> 8) & 0xFF) as u8;
    match ah {
        // AH=11h / AH=12h: FCB FindFirst / FCB FindNext via `SYS_GETDENTS`.
        0x11 | 0x12 => {
            if ah == 0x11 {
                let fcb_in_off = if is_vm86 {
                    ((*ds as u32) << 4).wrapping_add(*edx & 0xFFFF)
                } else if use32 {
                    *edx
                } else {
                    *edx & 0xFFFF
                };
                let read_b = |delta: u32| -> u8 {
                    if is_vm86 {
                        unsafe { flat_read_u8(fcb_in_off.wrapping_add(delta)) }
                    } else {
                        unsafe { sel_read_u8(*ds, fcb_in_off.wrapping_add(delta)) }
                    }
                };
                let (is_ext, base_off) = if read_b(0) == 0xFF { (1u8, 7u32) } else { (0u8, 0u32) };
                let drive_byte = read_b(base_off);
                let mut name = [0u8; 8];
                let mut ext = [0u8; 3];
                for k in 0..8 {
                    name[k] = read_b(base_off + 1 + k as u32);
                }
                for k in 0..3 {
                    ext[k] = read_b(base_off + 9 + k as u32);
                }
                let mut dos_path = [0u8; 96];
                let mut dpos = 0usize;
                if drive_byte != 0 && drive_byte <= 26 {
                    dos_path[0] = b'A' - 1 + drive_byte;
                    dos_path[1] = b':';
                    dos_path[2] = b'\\';
                    dpos = 3;
                }
                let mut nlen = 8;
                for k in 0..8 {
                    if name[k] == b' ' {
                        nlen = k;
                        break;
                    }
                }
                dos_path[dpos..dpos + nlen].copy_from_slice(&name[..nlen]);
                dpos += nlen;
                let mut elen = 3;
                for k in 0..3 {
                    if ext[k] == b' ' {
                        elen = k;
                        break;
                    }
                }
                if elen != 0 {
                    dos_path[dpos] = b'.';
                    dpos += 1;
                    dos_path[dpos..dpos + elen].copy_from_slice(&ext[..elen]);
                    dpos += elen;
                }
                let mut abs = [0u8; 128];
                let alen = match resolve_dos_path(&dos_path[..dpos], &mut abs) {
                    Ok(n) => n,
                    Err(_) => {
                        *eax = (*eax & !0xFF) | 0xFF;
                        return true;
                    }
                };
                let mut split = 3usize;
                for k in 3..alen {
                    if abs[k] == b'\\' {
                        split = k + 1;
                    }
                }
                let dir_dos_len = if split > 3 { split - 1 } else { 3 };
                let pat = &abs[split..alen];
                if pat.is_empty() || pat.len() > 24 {
                    *eax = (*eax & !0xFF) | 0xFF;
                    return true;
                }
                let mut vfs_dir = [0u8; dos_abi::VFS_PATH_CAPACITY];
                let vlen = match to_vfs_path(&abs[..dir_dos_len], false, &mut vfs_dir) {
                    Ok((n, _)) => n,
                    Err(_) => {
                        *eax = (*eax & !0xFF) | 0xFF;
                        return true;
                    }
                };
                if vlen >= 255 {
                    *eax = (*eax & !0xFF) | 0xFF;
                    return true;
                }
                let mut dir_key_len = vlen;
                if dir_key_len > 0 && dir_key_len < 255 {
                    vfs_dir[dir_key_len] = b'/';
                    dir_key_len += 1;
                }
                let drive = if drive_byte == 0 {
                    current_drive().wrapping_sub(b'A') + 1
                } else {
                    drive_byte
                };
                let faddr = fcb_search_addr();
                unsafe {
                    flat_write_u8(faddr, drive);
                    flat_write_u8(faddr + 1, is_ext);
                    flat_write_u8(faddr + 2, dir_key_len as u8);
                    flat_write_u8(faddr + 3, pat.len() as u8);
                    flat_write_u16(faddr + 4, 0);
                    for k in 0..dir_key_len {
                        flat_write_u8(faddr + 8 + k as u32, vfs_dir[k]);
                    }
                    for (k, &b) in pat.iter().enumerate() {
                        flat_write_u8(faddr + 264 + k as u32, b);
                    }
                }
            }
            let faddr = fcb_search_addr();
            let drive = unsafe { flat_read_u8(faddr) };
            let is_ext = unsafe { flat_read_u8(faddr + 1) } != 0;
            let dir_len = unsafe { flat_read_u8(faddr + 2) } as usize;
            let pat_len = unsafe { flat_read_u8(faddr + 3) } as usize;
            if pat_len == 0 {
                *eax = (*eax & !0xFF) | 0xFF;
                return true;
            }
            let mut dir = [0u8; 256];
            let mut pat = [0u8; 24];
            for k in 0..dir_len {
                dir[k] = unsafe { flat_read_u8(faddr + 8 + k as u32) };
            }
            for k in 0..pat_len {
                pat[k] = unsafe { flat_read_u8(faddr + 264 + k as u32) };
            }
            let mut idx = unsafe { flat_read_u16(faddr + 4) } as u32;
            let mut dent_buf = [0u8; 2048];
            let mut alias = [0u8; 12];
            let mut found = false;
            loop {
                let nbytes = os_syscall5(
                    SYS_GETDENTS,
                    dir.as_ptr() as u32,
                    dir_len as u32,
                    idx,
                    dent_buf.as_mut_ptr() as u32,
                    dent_buf.len() as u32,
                );
                if nbytes <= 0 {
                    break;
                }
                let total = nbytes as usize;
                let mut off = 0usize;
                let mut count = 0u32;
                while off + 13 <= total {
                    let rec_len = u16::from_le_bytes([dent_buf[off], dent_buf[off + 1]]) as usize;
                    if rec_len < 13 || off + rec_len > total {
                        break;
                    }
                    let flags_attr = u16::from_le_bytes([dent_buf[off + 2], dent_buf[off + 3]]);
                    let size = u32::from_le_bytes([
                        dent_buf[off + 4],
                        dent_buf[off + 5],
                        dent_buf[off + 6],
                        dent_buf[off + 7],
                    ]);
                    let mtime_local = u32::from_le_bytes([
                        dent_buf[off + 8],
                        dent_buf[off + 9],
                        dent_buf[off + 10],
                        dent_buf[off + 11],
                    ]);
                    let name_len = dent_buf[off + 12] as usize;
                    let name = &dent_buf[off + 13..off + 13 + name_len];
                    let entry_idx = idx + count;
                    count += 1;
                    off += rec_len;

                    let alen = format_dos_8_3(name, &mut alias);
                    if !dos_wildcard_match(&pat[..pat_len], &alias[..alen]) {
                        continue;
                    }
                    unsafe { flat_write_u16(faddr + 4, (entry_idx + 1) as u16) };
                    let is_dir = (flags_attr & 0x0100) != 0;
                    let dta = dos_data().dta;
                    let total_fcb = if is_ext { 39u32 } else { 32u32 };
                    for k in 0..total_fcb {
                        unsafe { flat_write_u8(dta + k, 0) };
                    }
                    let fcb_base = if is_ext {
                        unsafe {
                            flat_write_u8(dta, 0xFF);
                            flat_write_u8(dta + 6, if is_dir { 0x10 } else { 0x20 });
                        }
                        dta + 7
                    } else {
                        dta
                    };
                    unsafe { flat_write_u8(fcb_base, drive) };
                    let mut name_buf = [b' '; 8];
                    let mut ext_buf = [b' '; 3];
                    let dot = alias[..alen].iter().position(|&c| c == b'.');
                    let (n_part, e_part) = match dot {
                        Some(d) => (&alias[..d], &alias[d + 1..alen]),
                        None => (&alias[..alen], &b""[..]),
                    };
                    for (k, &c) in n_part.iter().take(8).enumerate() {
                        name_buf[k] = c.to_ascii_uppercase();
                    }
                    for (k, &c) in e_part.iter().take(3).enumerate() {
                        ext_buf[k] = c.to_ascii_uppercase();
                    }
                    unsafe {
                        for k in 0..8 {
                            flat_write_u8(fcb_base + 1 + k as u32, name_buf[k]);
                        }
                        for k in 0..3 {
                            flat_write_u8(fcb_base + 9 + k as u32, ext_buf[k]);
                        }
                        flat_write_u16(fcb_base + 0x0E, 128);
                        flat_write_u32(fcb_base + 0x10, size);
                        let (time, date) = local_unix_to_dos_datetime(mtime_local);
                        flat_write_u16(fcb_base + 0x14, date);
                        flat_write_u16(fcb_base + 0x16, time);
                    }
                    found = true;
                    break;
                }
                if found || count == 0 {
                    break;
                }
                idx += count;
            }
            if found {
                *eax &= !0xFF;
            } else {
                *eax = (*eax & !0xFF) | 0xFF;
            }
            true
        }
        // AH=0Eh: Select disk (DL=drive, 0=A, 2=C, ...) -> AL=LASTDRIVE (0 traps!).
        0x0E => {
            let drv = b'A'.wrapping_add((*edx & 0xFF) as u8);
            if drive_info(drv).is_some() {
                dos_data().current_drive = drv;
            }
            let last = dos_data().last_drive as u32;
            *eax = (*eax & !0xFF) | if last != 0 { last } else { DLL_DRIVE_COUNT as u32 };
            true
        }
        // AH=19h: Get current drive -> AL (0=A, 2=C, ...) (0 traps!).
        0x19 => {
            let drv = current_drive().wrapping_sub(b'A') as u32;
            *eax = (*eax & !0xFF) | drv;
            true
        }
        // AH=47h: Get current directory (DL=drive 0=default/1=A, DS:(E)SI=64-byte buf) (0 traps!).
        0x47 => {
            let dl = (*edx & 0xFF) as u8;
            let drive = if dl == 0 {
                current_drive()
            } else {
                b'A'.wrapping_add(dl - 1)
            };
            let mut cwd = [0u8; 64];
            if let Some(len) = get_drive_cwd(drive, &mut cwd) {
                write_guest_bytes(is_vm86, use32, *ds, *esi, &cwd[..len + 1]);
                *flags &= !EFLAGS_CF;
            } else {
                *eax = (*eax & !0xFFFF) | 15; // invalid drive
                *flags |= EFLAGS_CF;
            }
            true
        }
        // AH=44h: IOCTL AL=08h (is removable) / AL=09h (is remote) (0 traps!).
        0x44 => match (*eax & 0xFF) as u8 {
            0x08 => {
                let bl = (*ebx & 0xFF) as u8;
                let drv = if bl == 0 {
                    current_drive()
                } else {
                    b'A'.wrapping_add(bl - 1)
                };
                let removable = drive_info(drv)
                    .map(|(_, f, _)| (f & DLL_DRIVE_FLAG_REMOVABLE) != 0)
                    .unwrap_or(false);
                *eax = (*eax & !0xFFFF) | u32::from(!removable);
                *flags &= !EFLAGS_CF;
                true
            }
            0x09 => {
                let bl = (*ebx & 0xFF) as u8;
                let drv = if bl == 0 {
                    current_drive()
                } else {
                    b'A'.wrapping_add(bl - 1)
                };
                let remote = drive_info(drv)
                    .map(|(_, f, _)| (f & DLL_DRIVE_FLAG_REMOTE) != 0)
                    .unwrap_or(false);
                *edx = (*edx & !0xFFFF) | if remote { 0x1000 } else { 0 };
                *flags &= !EFLAGS_CF;
                true
            }
            _ => false,
        },
        // AH=60h: Canonicalize path (DS:(E)SI -> ES:(E)DI) (0 traps!).
        0x60 => {
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *esi, &mut raw);
            let mut out = [0u8; 128];
            let mut pos;
            if len >= 2 && raw[1] == b':' {
                out[0] = raw[0].to_ascii_uppercase();
                out[1] = b':';
                out[2] = b'\\';
                pos = 3;
                let skip = if len > 2 && (raw[2] == b'/' || raw[2] == b'\\') { 3 } else { 2 };
                for &ch in &raw[skip..len] {
                    if pos >= 127 {
                        break;
                    }
                    out[pos] = if ch == b'/' { b'\\' } else { ch.to_ascii_uppercase() };
                    pos += 1;
                }
            } else {
                let drv = current_drive();
                out[0] = drv;
                out[1] = b':';
                out[2] = b'\\';
                pos = 3;
                let mut cwd = [0u8; 64];
                let clen = get_drive_cwd(drv, &mut cwd).unwrap_or(0);
                for k in 0..clen {
                    if pos >= 127 {
                        break;
                    }
                    out[pos] = cwd[k];
                    pos += 1;
                }
                if pos > 3 && out[pos - 1] != b'\\' && pos < 127 {
                    out[pos] = b'\\';
                    pos += 1;
                }
                for &ch in &raw[..len] {
                    if pos >= 127 {
                        break;
                    }
                    out[pos] = if ch == b'/' { b'\\' } else { ch.to_ascii_uppercase() };
                    pos += 1;
                }
            }
            out[pos] = 0;
            write_guest_bytes(is_vm86, use32, *es, *edi, &out[..pos + 1]);
            *flags &= !EFLAGS_CF;
            true
        }
        // AH=1Bh / AH=1Ch: Get Allocation Info (default / DL=drive 0=default/1=A).
        0x1B | 0x1C => {
            let dl = (*edx & 0xFF) as u8;
            let drive = if ah == 0x1B || dl == 0 {
                current_drive().wrapping_sub(b'A') + 1
            } else {
                dl
            };
            let drv_letter = b'A'.wrapping_add(drive.wrapping_sub(1));
            if let Some((spc, _free, bps, total)) = query_disk_geometry(drv_letter) {
                *eax = (*eax & !0xFF) | (spc & 0xFF);
                *ecx = (*ecx & !0xFFFF) | bps;
                *edx = (*edx & !0xFFFF) | total;
            } else {
                *eax = (*eax & !0xFF) | 0xFF;
            }
            if (1..=26).contains(&drive) {
                let media_base = dos_data().alloc_media;
                let addr = media_base + (drive as u32 - 1);
                unsafe { flat_write_u8(addr, if drive <= 2 { 0xF0 } else { 0xF8 }) };
                if is_vm86 {
                    *ds = (addr >> 4) as u16;
                    *ebx = (*ebx & !0xFFFF) | (addr & 0x0F);
                } else {
                    *ds = dos_abi::LOW_MEM_SEL;
                    *ebx = addr;
                }
            }
            *flags &= !EFLAGS_CF;
            true
        }
        // AH=36h: Get disk free space (DL=drive 0=default/1=A) via `SYS_STATFS`.
        0x36 => {
            let dl = (*edx & 0xFF) as u8;
            let drv = if dl == 0 {
                current_drive()
            } else {
                b'A'.wrapping_add(dl - 1)
            };
            if let Some((spc, free, bps, total)) = query_disk_geometry(drv) {
                *eax = (*eax & !0xFFFF) | spc;
                *ebx = (*ebx & !0xFFFF) | free;
                *ecx = (*ecx & !0xFFFF) | bps;
                *edx = (*edx & !0xFFFF) | total;
            } else {
                *eax = (*eax & !0xFFFF) | 0xFFFF;
            }
            true
        }
        // AH=39h: Create directory (DS:(E)DX) via `SYS_MKDIR`.
        0x39 => {
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut raw);
            let mut abs = [0u8; 128];
            let mut vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let rc = match resolve_dos_path(&raw[..len], &mut abs) {
                Err(e) => Err(e),
                Ok(alen) => match to_vfs_path(&abs[..alen], true, &mut vfs) {
                    Err(e) => Err(e),
                    Ok((_, df)) if df & DLL_DRIVE_FLAG_IMMUTABLE != 0 => Err(5),
                    Ok((vlen, _)) => {
                        let r = os_syscall3(SYS_MKDIR, vfs.as_ptr() as u32, vlen as u32, 0);
                        if r == 0 { Ok(()) } else { Err(errno_to_dos(r)) }
                    }
                },
            };
            match rc {
                Ok(()) => *flags &= !EFLAGS_CF,
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=3Ah: Remove directory (DS:(E)DX) via `SYS_RMDIR`.
        0x3A => {
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut raw);
            let mut abs = [0u8; 128];
            let mut vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let rc = match resolve_dos_path(&raw[..len], &mut abs) {
                Err(e) => Err(e),
                Ok(alen) => match to_vfs_path(&abs[..alen], false, &mut vfs) {
                    Err(e) => Err(e),
                    Ok((_, df)) if df & DLL_DRIVE_FLAG_IMMUTABLE != 0 => Err(5),
                    Ok((vlen, _)) => {
                        let r = os_syscall3(SYS_RMDIR, vfs.as_ptr() as u32, vlen as u32, 0);
                        if r == 0 { Ok(()) } else { Err(errno_to_dos(r)) }
                    }
                },
            };
            match rc {
                Ok(()) => *flags &= !EFLAGS_CF,
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=3Bh: Change directory (DS:(E)DX) via `SYS_STAT`.
        0x3B => {
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut raw);
            let mut abs = [0u8; 128];
            let mut vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let mut st = [0u32; 4];
            let rc = match resolve_dos_path(&raw[..len], &mut abs) {
                Err(e) => Err(e),
                Ok(alen) => match to_vfs_path(&abs[..alen], false, &mut vfs) {
                    Err(_) => Err(3),
                    Ok((vlen, _)) => {
                        if alen == 3
                            || (os_syscall3(SYS_STAT, vfs.as_ptr() as u32, vlen as u32, st.as_mut_ptr() as u32) == 0
                                && st[2] != 0)
                        {
                            set_drive_cwd(abs[0], &abs[3..alen]);
                            Ok(())
                        } else {
                            Err(3)
                        }
                    }
                },
            };
            match rc {
                Ok(()) => *flags &= !EFLAGS_CF,
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=3Ch: Create or truncate file (DS:(E)DX, CX=attr) via `SYS_OPEN`.
        0x3C => {
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut raw);
            if missing_file_name(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | 3;
                *flags |= EFLAGS_CF;
                return true;
            }
            if is_nul_device(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | crate::NULL_FILE_HANDLE;
                *flags &= !EFLAGS_CF;
                return true;
            }
            if is_dos_device_name(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | 5;
                *flags |= EFLAGS_CF;
                return true;
            }
            let mut abs = [0u8; 128];
            let mut vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let rc = match resolve_dos_path(&raw[..len], &mut abs) {
                Err(e) => Err(e),
                Ok(alen) => match to_vfs_path(&abs[..alen], true, &mut vfs) {
                    Err(e) => Err(e),
                    Ok((_, df)) if df & DLL_DRIVE_FLAG_IMMUTABLE != 0 => Err(5),
                    Ok((vlen, df)) => {
                        let fd = os_syscall5(
                            SYS_OPEN,
                            vfs.as_ptr() as u32,
                            vlen as u32,
                            2 | O_CREAT | O_TRUNC,
                            0,
                            0,
                        );
                        finish_open_handle(fd, 0, false, false, df)
                    }
                },
            };
            match rc {
                Ok(h) => {
                    *eax = (*eax & !0xFFFF) | h;
                    *flags &= !EFLAGS_CF;
                }
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=3Dh: Open existing file (DS:(E)DX, AL=mode) via `SYS_OPEN` + `SYS_MMAP`.
        0x3D => {
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut raw);
            if missing_file_name(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | 2;
                *flags |= EFLAGS_CF;
                return true;
            }
            if eq_ascii_ci(&raw[..len], b"EMMXXXX0") {
                *eax = (*eax & !0xFFFF) | EMS_DEVICE_HANDLE;
                *flags &= !EFLAGS_CF;
                return true;
            }
            if is_nul_device(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | crate::NULL_FILE_HANDLE;
                *flags &= !EFLAGS_CF;
                return true;
            }
            if is_dos_device_name(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | 2;
                *flags |= EFLAGS_CF;
                return true;
            }
            let mode = (*eax & 0xFF) as u32;
            let access = mode & 3;
            let share = (mode >> 4) & 7;
            let mut abs = [0u8; 128];
            let mut vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let mut st = [0u32; 4];
            let rc = match resolve_dos_path(&raw[..len], &mut abs) {
                Err(e) => Err(e),
                Ok(alen) => match to_vfs_path(&abs[..alen], false, &mut vfs) {
                    Err(e) => Err(e),
                    Ok((vlen, df)) => {
                        let fd = os_syscall5(
                            SYS_OPEN,
                            vfs.as_ptr() as u32,
                            vlen as u32,
                            access,
                            share,
                            0,
                        );
                        if fd < 0 {
                            Err(errno_to_dos(fd))
                        } else {
                            let size = if os_syscall3(
                                SYS_STAT,
                                vfs.as_ptr() as u32,
                                vlen as u32,
                                st.as_mut_ptr() as u32,
                            ) == 0
                            {
                                st[0]
                            } else {
                                0
                            };
                            finish_open_handle(fd, size, access == 0, access == 0 || access == 2, df)
                        }
                    }
                },
            };
            match rc {
                Ok(h) => {
                    *eax = (*eax & !0xFFFF) | h;
                    *flags &= !EFLAGS_CF;
                }
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=41h: Delete file (DS:(E)DX) via `SYS_STAT` + `SYS_UNLINK`.
        0x41 => {
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut raw);
            if missing_file_name(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | 2;
                *flags |= EFLAGS_CF;
                return true;
            }
            let mut abs = [0u8; 128];
            let mut vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let mut st = [0u32; 4];
            let rc = match resolve_dos_path(&raw[..len], &mut abs) {
                Err(e) => Err(e),
                Ok(alen) => match to_vfs_path(&abs[..alen], false, &mut vfs) {
                    Err(e) => Err(e),
                    Ok((_, df)) if df & DLL_DRIVE_FLAG_IMMUTABLE != 0 => Err(5),
                    Ok((vlen, _)) => {
                        if os_syscall3(SYS_STAT, vfs.as_ptr() as u32, vlen as u32, st.as_mut_ptr() as u32) == 0
                            && (st[3] & 1) != 0
                        {
                            Err(5) // read-only
                        } else {
                            let r = os_syscall3(SYS_UNLINK, vfs.as_ptr() as u32, vlen as u32, 0);
                            if r >= 0 { Ok(()) } else { Err(5) }
                        }
                    }
                },
            };
            match rc {
                Ok(()) => *flags &= !EFLAGS_CF,
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=43h: Get/Set File Attributes (AL=00h get, AL=01h set, DS:(E)DX).
        0x43 => {
            let al = (*eax & 0xFF) as u8;
            if al > 1 {
                *eax = (*eax & !0xFFFF) | 1;
                *flags |= EFLAGS_CF;
                return true;
            }
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut raw);
            if missing_file_name(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | 2;
                *flags |= EFLAGS_CF;
                return true;
            }
            let mut abs = [0u8; 128];
            let mut vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let mut st = [0u32; 4];
            let rc = match resolve_dos_path(&raw[..len], &mut abs) {
                Err(e) => Err(e),
                Ok(alen) => match to_vfs_path(&abs[..alen], false, &mut vfs) {
                    Err(e) => Err(e),
                    Ok((vlen, _)) => {
                        if al == 0 {
                            if os_syscall3(SYS_STAT, vfs.as_ptr() as u32, vlen as u32, st.as_mut_ptr() as u32) == 0 {
                                Ok(st[3] & 0xFFFF)
                            } else {
                                Err(2)
                            }
                        } else {
                            let r = os_syscall3(SYS_CHMOD, vfs.as_ptr() as u32, vlen as u32, *ecx & 0xFF);
                            if r == 0 { Ok(0) } else { Err(errno_to_dos(r)) }
                        }
                    }
                },
            };
            match rc {
                Ok(attr) => {
                    if al == 0 {
                        *ecx = (*ecx & !0xFFFF) | attr;
                    }
                    *flags &= !EFLAGS_CF;
                }
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=56h: Rename file (DS:(E)DX = old, ES:(E)DI = new) via `SYS_RENAME`.
        0x56 => {
            let mut old_raw = [0u8; 128];
            let mut new_raw = [0u8; 128];
            let olen = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut old_raw);
            let nlen = read_guest_asciiz(is_vm86, use32, *es, *edi, &mut new_raw);
            let mut old_abs = [0u8; 128];
            let mut new_abs = [0u8; 128];
            let mut old_vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let mut new_vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let rc = match (
                resolve_dos_path(&old_raw[..olen], &mut old_abs),
                resolve_dos_path(&new_raw[..nlen], &mut new_abs),
            ) {
                (Err(e), _) | (_, Err(e)) => Err(e),
                (Ok(oa), Ok(na)) => match (
                    to_vfs_path(&old_abs[..oa], false, &mut old_vfs),
                    to_vfs_path(&new_abs[..na], true, &mut new_vfs),
                ) {
                    (Err(e), _) | (_, Err(e)) => Err(e),
                    (Ok((_, d1)), Ok((_, d2)))
                        if (d1 | d2) & DLL_DRIVE_FLAG_IMMUTABLE != 0 =>
                    {
                        Err(5)
                    }
                    (Ok((ov, _)), Ok((nv, _))) => {
                        let r = os_syscall5(
                            SYS_RENAME,
                            old_vfs.as_ptr() as u32,
                            ov as u32,
                            new_vfs.as_ptr() as u32,
                            nv as u32,
                            0,
                        );
                        if r == 0 { Ok(()) } else { Err(errno_to_dos(r)) }
                    }
                },
            };
            match rc {
                Ok(()) => *flags &= !EFLAGS_CF,
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=4Eh: Find first matching file (CX=attr, DS:(E)DX=filespec) via `SYS_GETDENTS`.
        0x4E => {
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut raw);
            if missing_file_name(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | 2;
                *flags |= EFLAGS_CF;
                return true;
            }
            let mut abs = [0u8; 128];
            let alen = match resolve_dos_path(&raw[..len], &mut abs) {
                Ok(n) => n,
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                    return true;
                }
            };
            // Split `abs` into parent directory + wildcard pattern.
            let mut split = 3usize;
            for k in 3..alen {
                if abs[k] == b'\\' {
                    split = k + 1;
                }
            }
            let dir_dos_len = if split > 3 { split - 1 } else { 3 };
            let pat = &abs[split..alen];
            if pat.is_empty() || pat.len() > 24 {
                *eax = (*eax & !0xFFFF) | 18;
                *flags |= EFLAGS_CF;
                return true;
            }
            let mut vfs_dir = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let vlen = match to_vfs_path(&abs[..dir_dos_len], false, &mut vfs_dir) {
                Ok((n, _)) => n,
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                    return true;
                }
            };
            if vlen >= 255 {
                *eax = (*eax & !0xFFFF) | 3;
                *flags |= EFLAGS_CF;
                return true;
            }
            let mut dir_key_len = vlen;
            if dir_key_len > 0 && dir_key_len < 255 {
                vfs_dir[dir_key_len] = b'/';
                dir_key_len += 1;
            }
            // Claim round-robin search slot.
            let next = unsafe { core::ptr::read(core::ptr::addr_of!(SEARCH_NEXT)) };
            let slot = (next as usize) % DLL_SEARCH_SLOTS;
            unsafe { core::ptr::write(core::ptr::addr_of_mut!(SEARCH_NEXT), next.wrapping_add(1)) };
            let saddr = search_table_addr() + (slot as u32) * DLL_SEARCH_SLOT_STRIDE;
            let generation = unsafe { flat_read_u8(saddr + 1) }.wrapping_add(1);
            unsafe {
                flat_write_u8(saddr, 1);
                flat_write_u8(saddr + 1, generation);
                flat_write_u8(saddr + 2, (*ecx & 0xFF) as u8);
                flat_write_u8(saddr + 3, dir_key_len as u8);
                flat_write_u8(saddr + 4, pat.len() as u8);
                for k in 0..dir_key_len {
                    flat_write_u8(saddr + 8 + k as u32, vfs_dir[k]);
                }
                for (k, &b) in pat.iter().enumerate() {
                    flat_write_u8(saddr + 264 + k as u32, b);
                }
            }
            let dta = dos_data().dta;
            if dta == 0 {
                *eax = (*eax & !0xFFFF) | 18;
                *flags |= EFLAGS_CF;
                return true;
            }
            for k in 0..43u32 {
                unsafe { flat_write_u8(dta + k, 0) };
            }
            write_dta_search_state(dta, slot as u8, generation, 0);
            match find_next_match() {
                Ok(()) => *flags &= !EFLAGS_CF,
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=4Fh: Find next matching file via `SYS_GETDENTS`.
        0x4F => {
            match find_next_match() {
                Ok(()) => *flags &= !EFLAGS_CF,
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=59h: Get Extended Error Information (0 traps!).
        0x59 => {
            let code = dos_data().last_error;
            let (class, action, locus): (u32, u32, u32) = match code {
                0 => (0, 0, 0),
                2 | 3 => (8, 3, 1),
                18 => (8, 6, 1),
                _ => (12, 4, 1),
            };
            *eax = (*eax & !0xFFFF) | code as u32;
            *ebx = (*ebx & !0xFFFF) | (class << 8) | action;
            *ecx = (*ecx & !0xFFFF) | (locus << 8);
            *flags &= !EFLAGS_CF;
            true
        }
        // AH=5Ah: Create temporary file (DS:(E)DX = dir/prefix) via `SYS_OPEN(O_CREAT|O_EXCL)`.
        0x5A => {
            let mut prefix = [0u8; 128];
            let mut plen = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut prefix[..115]);
            if plen > 0 && prefix[plen - 1] != b'\\' && prefix[plen - 1] != b'/' {
                prefix[plen] = b'\\';
                plen += 1;
            }
            let hex = b"0123456789ABCDEF";
            let mut abs = [0u8; 128];
            let mut vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let mut res: Result<(u32, usize), u16> = Err(5);
            for _ in 0..1024u32 {
                let seq = unsafe { core::ptr::read(core::ptr::addr_of!(TEMP_SEQ)) };
                unsafe { core::ptr::write(core::ptr::addr_of_mut!(TEMP_SEQ), seq.wrapping_add(1)) };
                let suffix = [
                    b'T',
                    b'M',
                    b'P',
                    hex[(seq >> 12) as usize],
                    hex[((seq >> 8) & 15) as usize],
                    hex[((seq >> 4) & 15) as usize],
                    hex[(seq & 15) as usize],
                    b'.',
                    b'$',
                    b'$',
                    b'$',
                ];
                prefix[plen..plen + 11].copy_from_slice(&suffix);
                let final_len = plen + 11;
                let alen = match resolve_dos_path(&prefix[..final_len], &mut abs) {
                    Ok(n) => n,
                    Err(e) => {
                        res = Err(e);
                        break;
                    }
                };
                let (vlen, df) = match to_vfs_path(&abs[..alen], true, &mut vfs) {
                    Ok(v) => v,
                    Err(e) => {
                        res = Err(e);
                        break;
                    }
                };
                if df & DLL_DRIVE_FLAG_IMMUTABLE != 0 {
                    res = Err(5);
                    break;
                }
                let fd = os_syscall5(
                    SYS_OPEN,
                    vfs.as_ptr() as u32,
                    vlen as u32,
                    2 | O_CREAT | O_EXCL,
                    0,
                    0,
                );
                if fd == -17 {
                    continue; // EEXIST: try next sequence number
                }
                res = finish_open_handle(fd, 0, false, false, df).map(|h| (h, final_len));
                break;
            }
            match res {
                Ok((h, final_len)) => {
                    prefix[final_len] = 0;
                    write_guest_bytes(is_vm86, use32, *ds, *edx, &prefix[..final_len + 1]);
                    *eax = (*eax & !0xFFFF) | h;
                    *flags &= !EFLAGS_CF;
                }
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=5Bh: Create new file (fails if exists, DS:(E)DX) via `SYS_OPEN(O_CREAT|O_EXCL)`.
        0x5B => {
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut raw);
            if missing_file_name(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | 3;
                *flags |= EFLAGS_CF;
                return true;
            }
            if is_nul_device(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | crate::NULL_FILE_HANDLE;
                *flags &= !EFLAGS_CF;
                return true;
            }
            if is_dos_device_name(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | 5;
                *flags |= EFLAGS_CF;
                return true;
            }
            let mut abs = [0u8; 128];
            let mut vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let rc = match resolve_dos_path(&raw[..len], &mut abs) {
                Err(e) => Err(e),
                Ok(alen) => match to_vfs_path(&abs[..alen], true, &mut vfs) {
                    Err(e) => Err(e),
                    Ok((_, df)) if df & DLL_DRIVE_FLAG_IMMUTABLE != 0 => Err(5),
                    Ok((vlen, df)) => {
                        let fd = os_syscall5(
                            SYS_OPEN,
                            vfs.as_ptr() as u32,
                            vlen as u32,
                            2 | O_CREAT | O_EXCL,
                            0,
                            0,
                        );
                        if fd == -17 {
                            Err(80) // DOS file exists
                        } else {
                            finish_open_handle(fd, 0, false, false, df)
                        }
                    }
                },
            };
            match rc {
                Ok(h) => {
                    *eax = (*eax & !0xFFFF) | h;
                    *flags &= !EFLAGS_CF;
                }
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=6Ch: Extended Open/Create (BX=mode, DX=action, DS:(E)SI=path).
        0x6C => {
            if (*eax & 0xFF) != 0 {
                *eax = (*eax & !0xFFFF) | 1;
                *flags |= EFLAGS_CF;
                return true;
            }
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *esi, &mut raw);
            if missing_file_name(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | 2;
                *flags |= EFLAGS_CF;
                return true;
            }
            if is_nul_device(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | crate::NULL_FILE_HANDLE;
                *ecx = (*ecx & !0xFFFF) | 1;
                *flags &= !EFLAGS_CF;
                return true;
            }
            if is_dos_device_name(&raw[..len]) {
                *eax = (*eax & !0xFFFF) | 2;
                *flags |= EFLAGS_CF;
                return true;
            }
            let mode = *ebx & 0xFF;
            let access = mode & 3;
            let share = (mode >> 4) & 7;
            let action = *edx & 0xFFFF;
            let exist_action = action & 0x0F;
            let missing_action = (action >> 4) & 0x0F;
            let mut abs = [0u8; 128];
            let mut vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let mut st = [0u32; 4];
            let rc = match resolve_dos_path(&raw[..len], &mut abs) {
                Err(e) => Err(e),
                Ok(alen) => match to_vfs_path(&abs[..alen], missing_action == 1, &mut vfs) {
                    Err(e) => Err(e),
                    Ok((vlen, df)) => {
                        let exists = os_syscall3(
                            SYS_STAT,
                            vfs.as_ptr() as u32,
                            vlen as u32,
                            st.as_mut_ptr() as u32,
                        ) == 0;
                        if exists {
                            match exist_action {
                                1 => {
                                    // Open existing
                                    let fd = os_syscall5(
                                        SYS_OPEN,
                                        vfs.as_ptr() as u32,
                                        vlen as u32,
                                        access,
                                        share,
                                        0,
                                    );
                                    finish_open_handle(fd, st[0], access == 0, access == 0 || access == 2, df).map(|h| (h, 1u32))
                                }
                                2 => {
                                    // Truncate & open
                                    if df & DLL_DRIVE_FLAG_IMMUTABLE != 0 {
                                        Err(5)
                                    } else {
                                        let fd = os_syscall5(
                                            SYS_OPEN,
                                            vfs.as_ptr() as u32,
                                            vlen as u32,
                                            access | O_CREAT | O_TRUNC,
                                            share,
                                            0,
                                        );
                                        finish_open_handle(fd, 0, false, false, df).map(|h| (h, 3u32))
                                    }
                                }
                                _ => Err(80), // fail if exists
                            }
                        } else if missing_action == 1 {
                            if df & DLL_DRIVE_FLAG_IMMUTABLE != 0 {
                                Err(5)
                            } else {
                                let fd = os_syscall5(
                                    SYS_OPEN,
                                    vfs.as_ptr() as u32,
                                    vlen as u32,
                                    access | O_CREAT | O_TRUNC,
                                    share,
                                    0,
                                );
                                finish_open_handle(fd, 0, false, false, df).map(|h| (h, 2u32))
                            }
                        } else {
                            Err(2) // file not found
                        }
                    }
                },
            };
            match rc {
                Ok((h, act)) => {
                    *eax = (*eax & !0xFFFF) | h;
                    *ecx = (*ecx & !0xFFFF) | act;
                    *flags &= !EFLAGS_CF;
                }
                Err(e) => {
                    *eax = (*eax & !0xFFFF) | e as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=4Bh AL=03h: Load Overlay (DS:(E)DX=path, ES:(E)BX=[load_seg, reloc_factor]).
        0x4B if (*eax & 0xFF) == 0x03 => {
            let mut raw = [0u8; 128];
            let len = read_guest_asciiz(is_vm86, use32, *ds, *edx, &mut raw);
            let (load_seg, reloc_factor) = if is_vm86 {
                let pb = ((*es as u32) << 4).wrapping_add(*ebx & 0xFFFF);
                (unsafe { flat_read_u16(pb) }, unsafe { flat_read_u16(pb + 2) })
            } else {
                let pb = if use32 { *ebx } else { *ebx & 0xFFFF };
                let r16 = |off: u32| -> u16 {
                    let lo = unsafe { sel_read_u8(*es, off) } as u16;
                    let hi = unsafe { sel_read_u8(*es, off.wrapping_add(1)) } as u16;
                    lo | (hi << 8)
                };
                (r16(pb), r16(pb.wrapping_add(2)))
            };

            let mut abs = [0u8; 128];
            let mut vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
            let fd = if len == 0 {
                -1
            } else if let Ok(alen) = resolve_dos_path(&raw[..len], &mut abs) {
                if let Ok((vlen, _)) = to_vfs_path(&abs[..alen], false, &mut vfs) {
                    os_syscall5(SYS_OPEN, vfs.as_ptr() as u32, vlen as u32, 0, 0, 0)
                } else {
                    -1
                }
            } else {
                -1
            };
            if fd < 0 {
                *eax = (*eax & !0xFFFF) | 2;
                *flags |= EFLAGS_CF;
                return true;
            }
            let size = os_syscall3(SYS_LSEEK, fd as u32, 0, 2);
            if size <= 0 {
                let _ = os_syscall3(SYS_CLOSE, fd as u32, 0, 0);
                *eax = (*eax & !0xFFFF) | 2;
                *flags |= EFLAGS_CF;
                return true;
            }
            let size = size as u32;
            let _ = os_syscall3(SYS_LSEEK, fd as u32, 0, 0);

            let mut hdr = [0u8; 28];
            let want_hdr = size.min(28);
            let got_hdr = os_syscall3(SYS_READ, fd as u32, hdr.as_mut_ptr() as u32, want_hdr);
            if got_hdr < want_hdr as i32 {
                let _ = os_syscall3(SYS_CLOSE, fd as u32, 0, 0);
                *eax = (*eax & !0xFFFF) | 11;
                *flags |= EFLAGS_CF;
                return true;
            }

            let load_base = (load_seg as u32) << 4;
            let is_mz = size >= 28 && ((hdr[0] == b'M' && hdr[1] == b'Z') || (hdr[0] == b'Z' && hdr[1] == b'M'));
            if is_mz {
                let w = |off: usize| u16::from_le_bytes([hdr[off], hdr[off + 1]]);
                let last_page_bytes = w(0x02) as u32;
                let total_pages = w(0x04) as u32;
                let reloc_count = w(0x06) as u32;
                let header_paragraphs = w(0x08) as u32;
                let reloc_offset = w(0x18) as u32;
                let file_size = if last_page_bytes == 0 {
                    total_pages.saturating_mul(512)
                } else {
                    total_pages.saturating_sub(1).saturating_mul(512).saturating_add(last_page_bytes)
                };
                let header_size = header_paragraphs.saturating_mul(16);
                let load_size = file_size.saturating_sub(header_size);
                let reloc_end = reloc_offset.saturating_add(reloc_count.saturating_mul(4));
                if header_size > size || load_size > size - header_size || reloc_end > size {
                    let _ = os_syscall3(SYS_CLOSE, fd as u32, 0, 0);
                    *eax = (*eax & !0xFFFF) | 11;
                    *flags |= EFLAGS_CF;
                    return true;
                }
                let _ = os_syscall3(SYS_LSEEK, fd as u32, header_size, 0);
                let mut done = 0u32;
                while done < load_size {
                    let rc = os_syscall3(SYS_READ, fd as u32, load_base.wrapping_add(done), load_size - done);
                    if rc <= 0 {
                        break;
                    }
                    done += rc as u32;
                }
                if reloc_count > 0 {
                    let _ = os_syscall3(SYS_LSEEK, fd as u32, reloc_offset, 0);
                    let mut rem = reloc_count;
                    let mut rbuf = [0u8; 256];
                    while rem > 0 {
                        let batch = rem.min(64);
                        let bytes = batch * 4;
                        let rc = os_syscall3(SYS_READ, fd as u32, rbuf.as_mut_ptr() as u32, bytes);
                        if rc < bytes as i32 {
                            break;
                        }
                        for i in 0..(batch as usize) {
                            let off = u16::from_le_bytes([rbuf[i * 4], rbuf[i * 4 + 1]]) as u32;
                            let seg = u16::from_le_bytes([rbuf[i * 4 + 2], rbuf[i * 4 + 3]]) as u32;
                            let a = load_base.wrapping_add((seg << 4) + off);
                            let v = unsafe { flat_read_u16(a) };
                            unsafe { flat_write_u16(a, v.wrapping_add(reloc_factor)) };
                        }
                        rem -= batch;
                    }
                }
            } else {
                for i in 0..(want_hdr as usize) {
                    unsafe { flat_write_u8(load_base.wrapping_add(i as u32), hdr[i]) };
                }
                let mut done = want_hdr;
                while done < size {
                    let rc = os_syscall3(SYS_READ, fd as u32, load_base.wrapping_add(done), size - done);
                    if rc <= 0 {
                        break;
                    }
                    done += rc as u32;
                }
            }

            let _ = os_syscall3(SYS_CLOSE, fd as u32, 0, 0);
            *flags &= !EFLAGS_CF;
            true
        }
        _ => false,
    }
}
