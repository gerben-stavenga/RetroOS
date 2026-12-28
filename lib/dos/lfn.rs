//! Userspace `INT 21h AH=71h` Long Filename (LFN) implementation for `DOS.DLL`.
//!
//! Runs in flat Ring-3 (`USER_CS`/`USER_DS`) using the existing OS-agnostic
//! VFS syscalls (`SYS_OPEN`, `SYS_CLOSE`, `SYS_STAT`, `SYS_FSTAT`, `SYS_CHMOD`,
//! `SYS_MKDIR`, `SYS_RMDIR`, `SYS_UNLINK`, `SYS_RENAME`, `SYS_FUTIMENS`,
//! `SYS_GETDENTS`) and per-process `.bss` state.

use dos_abi::{
    DLL_DRIVE_COUNT, DLL_DRIVE_FLAG_IMMUTABLE, DLL_LFN_CWD_STRIDE, DLL_LFN_SEARCH_SLOTS,
    DLL_LFN_SEARCH_SLOT_STRIDE,
};

static mut LFN_CWDS: [u8; DLL_DRIVE_COUNT * (DLL_LFN_CWD_STRIDE as usize)] =
    [0; DLL_DRIVE_COUNT * (DLL_LFN_CWD_STRIDE as usize)];
static mut LFN_SEARCH_TABLE: [u8; DLL_LFN_SEARCH_SLOTS * (DLL_LFN_SEARCH_SLOT_STRIDE as usize)] =
    [0; DLL_LFN_SEARCH_SLOTS * (DLL_LFN_SEARCH_SLOT_STRIDE as usize)];

#[inline(always)]
fn lfn_cwds_addr() -> u32 {
    core::ptr::addr_of_mut!(LFN_CWDS) as u32
}

#[inline(always)]
fn lfn_search_table_addr() -> u32 {
    core::ptr::addr_of_mut!(LFN_SEARCH_TABLE) as u32
}

use crate::dfs::{
    current_drive, drive_info, drive_slot, finish_open_handle, format_dos_8_3, get_drive_cwd,
    set_drive_cwd, write_guest_bytes,
};
use crate::{
    EFLAGS_CF, SYS_CHMOD, SYS_CLOSE, SYS_FSTAT, SYS_FUTIMENS, SYS_GETDENTS, SYS_MKDIR, SYS_OPEN,
    SYS_RENAME, SYS_RMDIR, SYS_STAT, SYS_UNLINK, dos_datetime_to_local_unix, errno_to_dos,
    flat_read_u8, flat_read_u16, flat_write_u8, flat_write_u16, local_unix_to_dos_datetime,
    os_syscall3, os_syscall5, sel_read_u8,
};

const O_CREAT: u32 = 0o100;
const O_TRUNC: u32 = 0o1000;
const PATH_MAX: usize = 260;
const NAME_MAX: usize = 255;
const FILETIME_EPOCH: u64 = 11_644_473_600;

/// Fold ASCII + CP437 OEM lowercase bytes to uppercase for case-insensitive LFN matching.
#[inline]
fn oem_upper(b: u8) -> u8 {
    match b {
        b'a'..=b'z' => b - 32,
        0x81 => 0x9A, // ü -> Ü
        0x82 => 0x90, // é -> É
        0x84 => 0x8E, // ä -> Ä
        0x86 => 0x8F, // å -> Å
        0x87 => 0x80, // ç -> Ç
        0x91 => 0x92, // æ -> Æ
        0x94 => 0x99, // ö -> Ö
        0xA4 => 0xA5, // ñ -> Ñ
        _ => b,
    }
}

const CP437_HIGH: [u16; 128] = [
    0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7,
    0x00EA, 0x00EB, 0x00E8, 0x00EF, 0x00EE, 0x00EC, 0x00C4, 0x00C5,
    0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9,
    0x00FF, 0x00D6, 0x00DC, 0x00A2, 0x00A3, 0x00A5, 0x20A7, 0x0192,
    0x00E1, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00D1, 0x00AA, 0x00BA,
    0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556,
    0x2555, 0x2563, 0x2551, 0x2557, 0x255D, 0x255C, 0x255B, 0x2510,
    0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F,
    0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567,
    0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256B,
    0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
    0x03B1, 0x00DF, 0x0393, 0x03C0, 0x03A3, 0x03C3, 0x00B5, 0x03C4,
    0x03A6, 0x0398, 0x03A9, 0x03B4, 0x221E, 0x03C6, 0x03B5, 0x2229,
    0x2261, 0x00B1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00F7, 0x2248,
    0x00B0, 0x2219, 0x00B7, 0x221A, 0x207F, 0x00B2, 0x25A0, 0x00A0,
];

/// Convert a CP437 OEM filename component into valid UTF-8 for VFS syscalls.
fn oem_to_utf8(src: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut pos = 0usize;
    for &b in src {
        if b < 0x80 {
            if pos >= out.len() {
                return None;
            }
            out[pos] = b;
            pos += 1;
        } else {
            let cp = CP437_HIGH[(b - 0x80) as usize] as u32;
            let mut tmp = [0u8; 4];
            let s = char::from_u32(cp)?.encode_utf8(&mut tmp);
            let sb = s.as_bytes();
            if pos + sb.len() > out.len() {
                return None;
            }
            out[pos..pos + sb.len()].copy_from_slice(sb);
            pos += sb.len();
        }
    }
    Some(pos)
}

/// Convert a UTF-8 VFS filename component into CP437 OEM bytes for DOS matching/output.
fn utf8_to_oem(src: &[u8], out: &mut [u8]) -> usize {
    if src.iter().all(|&b| b < 0x80) {
        let n = src.len().min(out.len());
        out[..n].copy_from_slice(&src[..n]);
        return n;
    }
    let mut pos = 0usize;
    let Ok(s) = core::str::from_utf8(src) else {
        let n = src.len().min(out.len());
        out[..n].copy_from_slice(&src[..n]);
        return n;
    };
    for ch in s.chars() {
        if pos >= out.len() {
            break;
        }
        let cp = ch as u32;
        if cp < 0x80 {
            out[pos] = cp as u8;
        } else if cp <= 0xFFFF {
            let mut mapped = b'_';
            for (idx, &entry) in CP437_HIGH.iter().enumerate() {
                if entry == cp as u16 {
                    mapped = (0x80 + idx) as u8;
                    break;
                }
            }
            out[pos] = mapped;
        } else {
            out[pos] = b'_';
        }
        pos += 1;
    }
    pos
}

fn eq_oem_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if oem_upper(a[i]) != oem_upper(b[i]) {
            return false;
        }
    }
    true
}

/// Read an LFN ASCIIZ string (up to 260 bytes). Returns `Err(206)` if unterminated / > 260 bytes.
fn read_lfn_string(
    is_vm86: bool,
    use32: bool,
    seg: u16,
    off_reg: u32,
    out: &mut [u8; 264],
) -> Result<usize, u16> {
    let base = if is_vm86 {
        ((seg as u32) << 4).wrapping_add(off_reg & 0xFFFF)
    } else if use32 {
        off_reg
    } else {
        off_reg & 0xFFFF
    };
    for i in 0..=PATH_MAX {
        let b = if is_vm86 {
            unsafe { flat_read_u8(base.wrapping_add(i as u32)) }
        } else {
            unsafe { sel_read_u8(seg, base.wrapping_add(i as u32)) }
        };
        if b == 0 {
            return Ok(i);
        }
        if i < out.len() {
            out[i] = b;
        }
    }
    Err(206)
}

fn write_guest_asciiz(is_vm86: bool, use32: bool, seg: u16, off_reg: u32, data: &[u8]) {
    write_guest_bytes(is_vm86, use32, seg, off_reg, data);
    let zero = [0u8; 1];
    write_guest_bytes(is_vm86, use32, seg, off_reg.wrapping_add(data.len() as u32), &zero);
}

fn get_lfn_cwd(drive: u8, out: &mut [u8; 260]) -> Result<usize, u16> {
    let slot = drive_slot(drive).ok_or(15u16)?;
    if drive_info(drive).is_none() {
        return Err(15);
    }
    let addr = lfn_cwds_addr() + (slot as u32) * DLL_LFN_CWD_STRIDE;
    let mut len = 0usize;
    while len < 259 {
        let b = unsafe { flat_read_u8(addr + len as u32) };
        if b == 0 {
            break;
        }
        out[len] = b;
        len += 1;
    }
    if len == 0 {
        let mut short_cwd = [0u8; 64];
        if let Some(slen) = get_drive_cwd(drive, &mut short_cwd) {
            out[..slen].copy_from_slice(&short_cwd[..slen]);
            len = slen;
        }
    }
    out[len] = 0;
    Ok(len)
}

fn set_lfn_cwd(drive: u8, cwd: &[u8]) {
    let Some(slot) = drive_slot(drive) else { return };
    let addr = lfn_cwds_addr() + (slot as u32) * DLL_LFN_CWD_STRIDE;
    let n = cwd.len().min(259);
    for i in 0..n {
        unsafe { flat_write_u8(addr + i as u32, cwd[i]) };
    }
    unsafe { flat_write_u8(addr + n as u32, 0) };
    // Keep 8.3 CWD table in sync (uppercased, max 63 bytes).
    let mut short = [0u8; 64];
    let sn = n.min(63);
    for i in 0..sn {
        short[i] = oem_upper(cwd[i]);
    }
    set_drive_cwd(drive, &short[..sn]);
}

/// Canonicalize a case-preserving LFN path into `"X:\..."` (`out[..len]`).
fn resolve_lfn_abs(input: &[u8], out: &mut [u8; 264]) -> Result<usize, u16> {
    if input.is_empty() {
        return Err(2);
    }
    let (drive, rest) = if input.len() >= 2 && input[1] == b':' {
        (input[0].to_ascii_uppercase(), &input[2..])
    } else {
        (current_drive(), input)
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
        let mut cwd = [0u8; 260];
        let clen = get_lfn_cwd(drive, &mut cwd)?;
        if pos + clen >= PATH_MAX {
            return Err(206);
        }
        out[pos..pos + clen].copy_from_slice(&cwd[..clen]);
        pos += clen;
        if clen > 0 && !rest.is_empty() {
            if pos >= PATH_MAX {
                return Err(206);
            }
            out[pos] = b'\\';
            pos += 1;
        }
    }
    for &b in rest {
        if pos >= PATH_MAX {
            return Err(206);
        }
        out[pos] = if b == b'/' { b'\\' } else { b };
        pos += 1;
    }
    // Collapse `.` and `..` while preserving case.
    let mut wp = 3usize;
    let mut i = 3usize;
    while i < pos {
        while i < pos && out[i] == b'\\' {
            i += 1;
        }
        if i >= pos {
            break;
        }
        let start = i;
        while i < pos && out[i] != b'\\' {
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
    while wp > 3 && out[wp - 1] == b'\\' {
        wp -= 1;
    }
    Ok(wp)
}

struct ResolvedLfn {
    vfs: [u8; dos_abi::VFS_PATH_CAPACITY],
    vfs_len: usize,
    long_dos: [u8; 264],
    long_len: usize,
    short_dos: [u8; 264],
    short_len: usize,
    drive_flags: u8,
}

/// Resolve an LFN input path into VFS path, canonical case-preserving long DOS path,
/// and canonical 8.3 short DOS path.
fn resolve_lfn_full(input: &[u8], allow_missing_last: bool) -> Result<ResolvedLfn, u16> {
    let mut abs = [0u8; 264];
    let alen = resolve_lfn_abs(input, &mut abs)?;
    let drive = abs[0];
    let Some((plen, dflags, prefix)) = drive_info(drive) else {
        return Err(15);
    };
    let mut res = ResolvedLfn {
        vfs: [0u8; dos_abi::VFS_PATH_CAPACITY],
        vfs_len: plen,
        long_dos: [0u8; 264],
        long_len: 3,
        short_dos: [0u8; 264],
        short_len: 3,
        drive_flags: dflags,
    };
    res.vfs[..plen].copy_from_slice(&prefix[..plen]);
    res.long_dos[0] = drive;
    res.long_dos[1] = b':';
    res.long_dos[2] = b'\\';
    res.short_dos[0] = drive;
    res.short_dos[1] = b':';
    res.short_dos[2] = b'\\';

    let rest = &abs[3..alen];
    if rest.is_empty() {
        return Ok(res);
    }

    let mut i = 0usize;
    let mut dent_buf = [0u8; 2048];
    let mut alias = [0u8; 12];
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
        if comp.len() > NAME_MAX {
            return Err(206);
        }

        let parent_len = res.vfs_len;
        let sep = if parent_len > 0 { 1 } else { 0 };
        let mut dir_key = [0u8; dos_abi::VFS_PATH_CAPACITY];
        dir_key[..parent_len].copy_from_slice(&res.vfs[..parent_len]);
        let mut dir_key_len = parent_len;
        if dir_key_len > 0 && dir_key_len < dir_key.len() {
            dir_key[dir_key_len] = b'/';
            dir_key_len += 1;
        }

        let mut matched_vfs = [0u8; 256];
        let mut matched_vfs_len = 0usize;
        let mut matched_name = [0u8; 256];
        let mut matched_len = 0usize;
        let mut matched_alias = [0u8; 12];
        let mut matched_alen = 0usize;
        let mut name_oem = [0u8; 256];
        let mut comp_utf8 = [0u8; 512];
        let mut found = false;
        let mut idx = 0u32;
        loop {
            let nbytes = os_syscall5(
                SYS_GETDENTS,
                dir_key.as_ptr() as u32,
                dir_key_len as u32,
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
                let name_len = dent_buf[off + 12] as usize;
                let name = &dent_buf[off + 13..off + 13 + name_len];
                let oem_len = utf8_to_oem(name, &mut name_oem);
                let alen_cur = format_dos_8_3(&name_oem[..oem_len], &mut alias);
                if eq_oem_ci(&name_oem[..oem_len], comp) || eq_oem_ci(&alias[..alen_cur], comp) {
                    matched_vfs[..name_len].copy_from_slice(name);
                    matched_vfs_len = name_len;
                    matched_name[..oem_len].copy_from_slice(&name_oem[..oem_len]);
                    matched_len = oem_len;
                    matched_alias[..alen_cur].copy_from_slice(&alias[..alen_cur]);
                    matched_alen = alen_cur;
                    found = true;
                    break;
                }
                off += rec_len;
                count += 1;
            }
            if found || count == 0 {
                break;
            }
            idx += count;
        }

        let (vfs_name, actual_name, actual_len, short_name, short_len) = if found {
            (
                &matched_vfs[..matched_vfs_len],
                &matched_name[..matched_len],
                matched_len,
                &matched_alias[..matched_alen],
                matched_alen,
            )
        } else if is_last && allow_missing_last {
            let ulen = oem_to_utf8(comp, &mut comp_utf8).ok_or(206u16)?;
            let alen_cur = format_dos_8_3(comp, &mut alias);
            matched_alias[..alen_cur].copy_from_slice(&alias[..alen_cur]);
            (
                &comp_utf8[..ulen],
                comp,
                comp.len(),
                &matched_alias[..alen_cur],
                alen_cur,
            )
        } else if is_last {
            return Err(2);
        } else {
            return Err(3);
        };

        if parent_len + sep + vfs_name.len() >= res.vfs.len() {
            return Err(206);
        }
        if sep != 0 {
            res.vfs[parent_len] = b'/';
        }
        res.vfs[parent_len + sep..parent_len + sep + vfs_name.len()].copy_from_slice(vfs_name);
        res.vfs_len = parent_len + sep + vfs_name.len();

        let lsep = if res.long_len > 3 { 1 } else { 0 };
        if res.long_len + lsep + actual_len >= PATH_MAX {
            return Err(206);
        }
        if lsep != 0 {
            res.long_dos[res.long_len] = b'\\';
        }
        res.long_dos[res.long_len + lsep..res.long_len + lsep + actual_len]
            .copy_from_slice(actual_name);
        res.long_len += lsep + actual_len;

        let ssep = if res.short_len > 3 { 1 } else { 0 };
        if res.short_len + ssep + short_len >= PATH_MAX {
            return Err(206);
        }
        if ssep != 0 {
            res.short_dos[res.short_len] = b'\\';
        }
        res.short_dos[res.short_len + ssep..res.short_len + ssep + short_len]
            .copy_from_slice(short_name);
        res.short_len += ssep + short_len;

        if !is_last {
            i += 1;
        }
    }
    Ok(res)
}

/// Glob wildcard match for LFN patterns (`*` and `?`, case-insensitive OEM).
fn lfn_wildcard_match(pat: &[u8], name: &[u8]) -> bool {
    if pat == b"*.*" || pat == b"*" {
        return true;
    }
    let mut pi = 0usize;
    let mut ni = 0usize;
    let mut star_p = None;
    let mut star_n = 0usize;
    while ni < name.len() {
        if pi < pat.len() && (pat[pi] == b'?' || oem_upper(pat[pi]) == oem_upper(name[ni])) {
            pi += 1;
            ni += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_n = ni;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_n += 1;
            ni = star_n;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

fn epoch_days_fast(year: u32, month: u32, day: u32) -> u32 {
    let y = if month <= 2 { year - 1 } else { year };
    let m = if month <= 2 { month + 9 } else { month - 3 };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe).saturating_sub(719_468)
}

fn filetime_from_unix(unix: u32) -> u64 {
    if unix == 0 {
        0
    } else {
        (unix as u64 + FILETIME_EPOCH) * 10_000_000
    }
}

fn dos_to_filetime(time: u16, date: u16, hundredths: u8) -> Option<u64> {
    if hundredths > 199 {
        return None;
    }
    let year = 1980 + u32::from(date >> 9);
    let month = u32::from((date >> 5) & 15);
    let day = u32::from(date & 31);
    let hour = u64::from(time >> 11);
    let minute = u64::from((time >> 5) & 63);
    let second = u64::from(time & 31) * 2;
    if !(1..=12).contains(&month) || day == 0 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap = (year % 4 == 0) && (year % 100 != 0 || year % 400 == 0);
    let days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month as usize - 1]
        + u32::from(month == 2 && leap);
    if day > days {
        return None;
    }
    let unix = u64::from(epoch_days_fast(year, month, day)) * 86_400
        + hour * 3600
        + minute * 60
        + second;
    Some((unix + FILETIME_EPOCH) * 10_000_000 + u64::from(hundredths) * 100_000)
}

fn filetime_to_dos(time: u64) -> Option<(u16, u16, u8)> {
    let unix = (time / 10_000_000).checked_sub(FILETIME_EPOCH)?;
    let mut year = 1980u32;
    while year < 2108 && unix >= u64::from(epoch_days_fast(year + 1, 1, 1)) * 86_400 {
        year += 1;
    }
    if year > 2107 || unix < u64::from(epoch_days_fast(1980, 1, 1)) * 86_400 {
        return None;
    }
    let mut month = 1u32;
    while month < 12 && unix >= u64::from(epoch_days_fast(year, month + 1, 1)) * 86_400 {
        month += 1;
    }
    let day = unix / 86_400 - u64::from(epoch_days_fast(year, month, 1)) + 1;
    let secs = unix % 86_400;
    let pt = ((secs / 3600) << 11) | (((secs / 60) % 60) << 5) | ((secs % 60) / 2);
    let pd = ((year - 1980) << 9) | (month << 5) | day as u32;
    let hund = ((unix % 2) * 100 + (time % 10_000_000) / 100_000) as u8;
    Some((pt as u16, pd as u16, hund))
}

fn lfn_find_next_slot(slot: usize, format: u16, out: &mut [u8; 318]) -> Result<(), u16> {
    let saddr = lfn_search_table_addr() + (slot as u32) * DLL_LFN_SEARCH_SLOT_STRIDE;
    if unsafe { flat_read_u8(saddr) } == 0 {
        return Err(6); // invalid handle
    }
    let allow_attr = unsafe { flat_read_u8(saddr + 1) };
    let must_attr = unsafe { flat_read_u8(saddr + 2) };
    let dir_len = unsafe { flat_read_u16(saddr + 4) } as usize;
    let pat_len = unsafe { flat_read_u8(saddr + 3) } as usize;
    let mut dir = [0u8; dos_abi::VFS_PATH_CAPACITY];
    let mut pat = [0u8; 256];
    if dir_len > dir.len() || pat_len > pat.len()
        || 8 + dir_len + pat_len > DLL_LFN_SEARCH_SLOT_STRIDE as usize {
        return Err(6);
    }
    for k in 0..dir_len {
        dir[k] = unsafe { flat_read_u8(saddr + 8 + k as u32) };
    }
    for k in 0..pat_len {
        pat[k] = unsafe { flat_read_u8(saddr + 8 + dir_len as u32 + k as u32) };
    }
    let mut idx = unsafe { flat_read_u16(saddr + 6) } as u32;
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
            return Err(18);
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
            if (found_attr & 0x1E) & !allow_attr != 0 {
                continue;
            }
            if (found_attr & must_attr) != must_attr {
                continue;
            }
            let alen = format_dos_8_3(name, &mut alias);
            if !lfn_wildcard_match(&pat[..pat_len], name)
                && !lfn_wildcard_match(&pat[..pat_len], &alias[..alen])
            {
                continue;
            }
            unsafe { flat_write_u16(saddr + 6, (entry_idx + 1) as u16) };
            out.fill(0);
            out[..4].copy_from_slice(&(found_attr as u32).to_le_bytes());
            let time = if format == 0 {
                filetime_from_unix(mtime_local)
            } else {
                let (t, d) = local_unix_to_dos_datetime(mtime_local);
                u64::from(t) | (u64::from(d) << 16)
            };
            out[20..28].copy_from_slice(&time.to_le_bytes());
            out[32..36].copy_from_slice(&size.to_le_bytes());
            let ncopy = name_len.min(NAME_MAX);
            out[44..44 + ncopy].copy_from_slice(&name[..ncopy]);
            out[304..304 + alen].copy_from_slice(&alias[..alen]);
            return Ok(());
        }
        if count == 0 {
            return Err(18);
        }
        idx += count;
    }
}

/// Handle `INT 21h AH=71h` (LFN services) in Ring 3. Always returns `true`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_int21_lfn(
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
    let al = (*eax & 0xFF) as u8;
    let res: Result<Option<u16>, u16> = (|| match al {
        // 7139h mkdir / 713Ah rmdir / 713Bh chdir
        0x39..=0x3B => {
            let mut raw = [0u8; 264];
            let len = read_lfn_string(is_vm86, use32, *ds, *edx, &mut raw)?;
            let r = resolve_lfn_full(&raw[..len], al == 0x39)?;
            if al == 0x3B {
                let mut st = [0u32; 4];
                if r.long_len > 3
                    && (os_syscall3(
                        SYS_STAT,
                        r.vfs.as_ptr() as u32,
                        r.vfs_len as u32,
                        st.as_mut_ptr() as u32,
                    ) != 0
                        || st[2] == 0)
                {
                    return Err(3);
                }
                set_lfn_cwd(r.long_dos[0], &r.long_dos[3..r.long_len]);
                Ok(None)
            } else {
                if (r.drive_flags & DLL_DRIVE_FLAG_IMMUTABLE) != 0 {
                    return Err(5);
                }
                let nr = if al == 0x39 { SYS_MKDIR } else { SYS_RMDIR };
                let rc = os_syscall3(nr, r.vfs.as_ptr() as u32, r.vfs_len as u32, 0);
                if rc == 0 { Ok(None) } else { Err(errno_to_dos(rc)) }
            }
        }
        // 7141h delete file (SI=0 literal, SI=1 wildcard)
        0x41 => {
            let mut raw = [0u8; 264];
            let len = read_lfn_string(is_vm86, use32, *ds, *edx, &mut raw)?;
            let si = (*esi & 0xFFFF) as u16;
            if si == 0 {
                let r = resolve_lfn_full(&raw[..len], false)?;
                if (r.drive_flags & DLL_DRIVE_FLAG_IMMUTABLE) != 0 {
                    return Err(5);
                }
                let mut st = [0u32; 4];
                if os_syscall3(SYS_STAT, r.vfs.as_ptr() as u32, r.vfs_len as u32, st.as_mut_ptr() as u32) != 0 {
                    return Err(2);
                }
                if st[2] != 0 || (st[3] & 0x11) != 0 {
                    return Err(5);
                }
                let rc = os_syscall3(SYS_UNLINK, r.vfs.as_ptr() as u32, r.vfs_len as u32, 0);
                if rc >= 0 { Ok(None) } else { Err(errno_to_dos(rc)) }
            } else if si == 1 {
                // Wildcard delete
                let mut abs = [0u8; 264];
                let alen = resolve_lfn_abs(&raw[..len], &mut abs)?;
                let mut split = 3usize;
                for k in 3..alen {
                    if abs[k] == b'\\' {
                        split = k + 1;
                    }
                }
                let dir_dos_len = if split > 3 { split - 1 } else { 3 };
                let pat = &abs[split..alen];
                let dir_r = resolve_lfn_full(&abs[..dir_dos_len], false)?;
                if (dir_r.drive_flags & DLL_DRIVE_FLAG_IMMUTABLE) != 0 {
                    return Err(5);
                }
                let mut dir_key = [0u8; dos_abi::VFS_PATH_CAPACITY];
                dir_key[..dir_r.vfs_len].copy_from_slice(&dir_r.vfs[..dir_r.vfs_len]);
                let mut dlen = dir_r.vfs_len;
                if dlen > 0 && dlen < dir_key.len() {
                    dir_key[dlen] = b'/';
                    dlen += 1;
                }
                let allow_attr = (*ecx & 0xFF) as u8;
                let mut deleted = 0u32;
                let mut dent_buf = [0u8; 2048];
                let mut idx = 0u32;
                loop {
                    let nbytes = os_syscall5(
                        SYS_GETDENTS,
                        dir_key.as_ptr() as u32,
                        dlen as u32,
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
                        let name_len = dent_buf[off + 12] as usize;
                        let name = &dent_buf[off + 13..off + 13 + name_len];
                        off += rec_len;
                        count += 1;
                        if (flags_attr & 0x0100) != 0 {
                            continue;
                        }
                        let attr = (flags_attr & 0xFF) as u8;
                        if (attr & 0x1E) & !allow_attr != 0 {
                            continue;
                        }
                        if !lfn_wildcard_match(pat, name) {
                            continue;
                        }
                        if (attr & 1) != 0 {
                            return Err(5);
                        }
                        let mut full = [0u8; dos_abi::VFS_PATH_CAPACITY];
                        if dlen + name_len <= full.len() {
                            full[..dlen].copy_from_slice(&dir_key[..dlen]);
                            full[dlen..dlen + name_len].copy_from_slice(name);
                            let rc = os_syscall3(SYS_UNLINK, full.as_ptr() as u32, (dlen + name_len) as u32, 0);
                            if rc < 0 {
                                return Err(errno_to_dos(rc));
                            }
                            deleted += 1;
                        }
                    }
                    if count == 0 {
                        break;
                    }
                    idx += count;
                }
                if deleted == 0 { Err(2) } else { Ok(None) }
            } else {
                Err(1)
            }
        }
        // 7143h get/set attributes & timestamps
        0x43 => {
            let mut raw = [0u8; 264];
            let len = read_lfn_string(is_vm86, use32, *ds, *edx, &mut raw)?;
            if len == 0 || matches!(raw[len - 1], b'\\' | b'/') {
                return Err(2);
            }
            let r = resolve_lfn_full(&raw[..len], false)?;
            match (*ebx & 0xFF) as u8 {
                0 => {
                    let mut st = [0u32; 4];
                    if os_syscall3(SYS_STAT, r.vfs.as_ptr() as u32, r.vfs_len as u32, st.as_mut_ptr() as u32) == 0 {
                        *ecx = (*ecx & !0xFFFF) | (st[3] & 0xFFFF);
                        Ok(None)
                    } else {
                        Err(2)
                    }
                }
                1 => {
                    if (r.drive_flags & DLL_DRIVE_FLAG_IMMUTABLE) != 0 {
                        return Err(5);
                    }
                    let attr = (*ecx & 0xFFFF) as u16;
                    if (attr & !0x37) != 0 {
                        return Err(13);
                    }
                    let rc = os_syscall3(SYS_CHMOD, r.vfs.as_ptr() as u32, r.vfs_len as u32, attr as u32);
                    if rc == 0 { Ok(None) } else { Err(errno_to_dos(rc)) }
                }
                3 | 4 => {
                    let fd = os_syscall5(SYS_OPEN, r.vfs.as_ptr() as u32, r.vfs_len as u32, 0, 0, 0);
                    if fd < 0 {
                        return Err(errno_to_dos(fd));
                    }
                    let out = if (*ebx & 0xFF) == 3 {
                        match dos_datetime_to_local_unix((*ecx & 0xFFFF) as u16, (*edi & 0xFFFF) as u16) {
                            Some(t) => {
                                let rc = os_syscall3(SYS_FUTIMENS, fd as u32, t, 0);
                                if rc == 0 { Ok(None) } else { Err(errno_to_dos(rc)) }
                            }
                            None => Err(13),
                        }
                    } else {
                        let mut st = [0u32; 3];
                        let rc = os_syscall3(SYS_FSTAT, fd as u32, st.as_mut_ptr() as u32, 0);
                        let (t, d) = if rc == 0 { local_unix_to_dos_datetime(st[1]) } else { (0, 0) };
                        *ecx = (*ecx & !0xFFFF) | t as u32;
                        *edi = (*edi & !0xFFFF) | d as u32;
                        Ok(None)
                    };
                    let _ = os_syscall3(SYS_CLOSE, fd as u32, 0, 0);
                    out
                }
                _ => Err(0x7100),
            }
        }
        // 7147h get LFN current directory
        0x47 => {
            let dl = (*edx & 0xFF) as u8;
            if dl > 26 {
                return Err(15);
            }
            let drv = if dl == 0 { current_drive() } else { b'A'.wrapping_add(dl - 1) };
            let mut cwd = [0u8; 260];
            let clen = get_lfn_cwd(drv, &mut cwd)?;
            write_guest_asciiz(is_vm86, use32, *ds, *esi, &cwd[..clen]);
            Ok(None)
        }
        // 714Eh / 714Fh LFN FindFirst / FindNext
        0x4E | 0x4F => {
            let format = (*esi & 0xFFFF) as u16;
            if format > 1 {
                return Err(1);
            }
            let first = al == 0x4E;
            let mut find_buf = [0u8; 318];
            let handle: u16 = if first {
                let mut raw = [0u8; 264];
                let len = read_lfn_string(is_vm86, use32, *ds, *edx, &mut raw)?;
                let mut abs = [0u8; 264];
                let alen = resolve_lfn_abs(&raw[..len], &mut abs)?;
                let mut split = 3usize;
                for k in 3..alen {
                    if abs[k] == b'\\' {
                        split = k + 1;
                    }
                }
                let dir_dos_len = if split > 3 { split - 1 } else { 3 };
                let pat = &abs[split..alen];
                if pat.is_empty() || pat.len() > NAME_MAX {
                    return Err(2);
                }
                let dir_r = resolve_lfn_full(&abs[..dir_dos_len], false)?;
                let mut dlen = dir_r.vfs_len;
                let mut dir_key = [0u8; dos_abi::VFS_PATH_CAPACITY];
                dir_key[..dlen].copy_from_slice(&dir_r.vfs[..dlen]);
                if dlen > 0 && dlen < dir_key.len() {
                    dir_key[dlen] = b'/';
                    dlen += 1;
                }
                if 8 + dlen + pat.len() > DLL_LFN_SEARCH_SLOT_STRIDE as usize {
                    return Err(206);
                }
                // Find free LFN search slot (1-based handle).
                let mut free_slot = None;
                for s in 0..DLL_LFN_SEARCH_SLOTS {
                    let saddr = lfn_search_table_addr() + (s as u32) * DLL_LFN_SEARCH_SLOT_STRIDE;
                    if unsafe { flat_read_u8(saddr) } == 0 {
                        free_slot = Some(s);
                        break;
                    }
                }
                let slot = free_slot.ok_or(4u16)?;
                let saddr = lfn_search_table_addr() + (slot as u32) * DLL_LFN_SEARCH_SLOT_STRIDE;
                unsafe {
                    flat_write_u8(saddr, 1);
                    flat_write_u8(saddr + 1, (*ecx & 0xFF) as u8);
                    flat_write_u8(saddr + 2, ((*ecx >> 8) & 0xFF) as u8);
                    flat_write_u8(saddr + 3, pat.len() as u8);
                    flat_write_u16(saddr + 4, dlen as u16);
                    flat_write_u16(saddr + 6, 0);
                    for k in 0..dlen {
                        flat_write_u8(saddr + 8 + k as u32, dir_key[k]);
                    }
                    for (k, &b) in pat.iter().enumerate() {
                        flat_write_u8(saddr + 8 + dlen as u32 + k as u32, b);
                    }
                }
                if let Err(e) = lfn_find_next_slot(slot, format, &mut find_buf) {
                    unsafe { flat_write_u8(saddr, 0) };
                    return Err(if e == 18 { 2 } else { e });
                }
                (slot + 1) as u16
            } else {
                let h = (*ebx & 0xFFFF) as u16;
                if h == 0 || (h as usize) > DLL_LFN_SEARCH_SLOTS {
                    return Err(6);
                }
                lfn_find_next_slot((h - 1) as usize, format, &mut find_buf)?;
                h
            };
            write_guest_bytes(is_vm86, use32, *es, *edi, &find_buf);
            *ecx &= !0xFFFF; // conversion flags = 0
            Ok(Some(if first { handle } else { 0x4F00 | (handle & 0xFF) }))
        }
        // 7156h rename
        0x56 => {
            let mut old_raw = [0u8; 264];
            let mut new_raw = [0u8; 264];
            let olen = read_lfn_string(is_vm86, use32, *ds, *edx, &mut old_raw)?;
            let nlen = read_lfn_string(is_vm86, use32, *es, *edi, &mut new_raw)?;
            let old_r = resolve_lfn_full(&old_raw[..olen], false)?;
            let new_r = resolve_lfn_full(&new_raw[..nlen], true)?;
            if old_r.long_dos[0] != new_r.long_dos[0] {
                return Err(17);
            }
            if ((old_r.drive_flags | new_r.drive_flags) & DLL_DRIVE_FLAG_IMMUTABLE) != 0 {
                return Err(5);
            }
            let rc = os_syscall5(
                SYS_RENAME,
                old_r.vfs.as_ptr() as u32,
                old_r.vfs_len as u32,
                new_r.vfs.as_ptr() as u32,
                new_r.vfs_len as u32,
                0,
            );
            if rc == 0 { Ok(None) } else { Err(errno_to_dos(rc)) }
        }
        // 7160h truename / short name / long name
        0x60 => {
            let mut raw = [0u8; 264];
            let len = read_lfn_string(is_vm86, use32, *ds, *esi, &mut raw)?;
            match (*ecx & 0xFF) as u8 {
                0 => {
                    let mut abs = [0u8; 264];
                    let alen = resolve_lfn_abs(&raw[..len], &mut abs)?;
                    for b in &mut abs[..alen] {
                        *b = b.to_ascii_uppercase();
                    }
                    write_guest_asciiz(is_vm86, use32, *es, *edi, &abs[..alen]);
                    Ok(None)
                }
                1 => {
                    let r = resolve_lfn_full(&raw[..len], false)?;
                    write_guest_asciiz(is_vm86, use32, *es, *edi, &r.short_dos[..r.short_len]);
                    Ok(None)
                }
                2 => {
                    let r = resolve_lfn_full(&raw[..len], false)?;
                    write_guest_asciiz(is_vm86, use32, *es, *edi, &r.long_dos[..r.long_len]);
                    Ok(None)
                }
                _ => Err(1),
            }
        }
        // 716Ch extended open/create
        0x6C => {
            let action = (*edx & 0xFFFF) as u16;
            if !matches!(action, 1 | 2 | 0x10 | 0x11 | 0x12) {
                return Err(1);
            }
            let bx = (*ebx & 0xFFFF) as u16;
            if (bx & 0x0400) != 0 {
                return Err(0x7100);
            }
            let mode = if (bx & 7) == 4 { (bx as u8) & !7 } else { bx as u8 };
            if (bx & 7) > 4 || (bx & 7) == 3 {
                return Err(12);
            }
            let access = (mode & 3) as u32;
            let share = ((mode >> 4) & 7) as u32;
            if access > 2 || share > 4 {
                return Err(12);
            }
            let create_attr = (*ecx & 0xFFFF) as u16;
            if (create_attr & !0x27) != 0 {
                return Err(13);
            }
            let mut raw = [0u8; 264];
            let len = read_lfn_string(is_vm86, use32, *ds, *esi, &mut raw)?;
            let r = resolve_lfn_full(&raw[..len], (action & 0x10) != 0)?;
            let mut st = [0u32; 4];
            let exists = os_syscall3(
                SYS_STAT,
                r.vfs.as_ptr() as u32,
                r.vfs_len as u32,
                st.as_mut_ptr() as u32,
            ) == 0;
            if exists && st[2] != 0 {
                return Err(5); // directory
            }
            if exists && (access != 0 || (action & 2) != 0) && (st[3] & 1) != 0 {
                return Err(5); // read-only
            }
            let taken: u32 = if exists {
                match action & 3 {
                    0 => return Err(80),
                    1 => 1,
                    2 => 3,
                    _ => return Err(1),
                }
            } else if (action & 0x10) != 0 {
                2
            } else {
                return Err(2);
            };
            if taken != 1 && (r.drive_flags & DLL_DRIVE_FLAG_IMMUTABLE) != 0 {
                return Err(5);
            }
            if taken == 3 && access == 0 {
                return Err(5);
            }
            let oflags = if taken == 1 { access } else { access | O_CREAT | O_TRUNC };
            let fd = os_syscall5(
                SYS_OPEN,
                r.vfs.as_ptr() as u32,
                r.vfs_len as u32,
                oflags,
                share,
                0,
            );
            let h = finish_open_handle(
                fd,
                if taken == 1 { st[0] } else { 0 },
                taken == 1 && access == 0,
                taken == 1 && (access == 0 || access == 2),
                r.drive_flags,
            )?;
            if taken != 1 {
                let _ = os_syscall3(SYS_CHMOD, r.vfs.as_ptr() as u32, r.vfs_len as u32, (create_attr | 0x20) as u32);
            }
            *ecx = (*ecx & !0xFFFF) | taken;
            Ok(Some(h as u16))
        }
        // 71A0h get volume information
        0xA0 => {
            let mut raw = [0u8; 264];
            let len = read_lfn_string(is_vm86, use32, *ds, *edx, &mut raw)?;
            let r = resolve_lfn_full(&raw[..len], false)?;
            if r.long_len != 3 {
                return Err(3);
            }
            const FS: &[u8] = b"RetroOS";
            if ((*ecx & 0xFFFF) as usize) <= FS.len() {
                return Err(122);
            }
            write_guest_asciiz(is_vm86, use32, *es, *edi, FS);
            *ebx = (*ebx & !0xFFFF) | 0x4002;
            *ecx = (*ecx & !0xFFFF) | NAME_MAX as u32;
            *edx = (*edx & !0xFFFF) | PATH_MAX as u32;
            Ok(Some(0))
        }
        // 71A1h find close
        0xA1 => {
            let h = (*ebx & 0xFFFF) as u16;
            if h == 0 || (h as usize) > DLL_LFN_SEARCH_SLOTS {
                return Err(6);
            }
            let saddr = lfn_search_table_addr() + ((h - 1) as u32) * DLL_LFN_SEARCH_SLOT_STRIDE;
            if unsafe { flat_read_u8(saddr) } == 0 {
                return Err(6);
            }
            unsafe { flat_write_u8(saddr, 0) };
            Ok(None)
        }
        // 71A6h get file information by handle
        0xA6 => {
            let h = *ebx & 0xFFFF;
            let mut st = [0u32; 6];
            let rc = os_syscall3(SYS_FSTAT, h, st.as_mut_ptr() as u32, 1);
            if rc != 0 || (st[2] & 1) == 0 {
                return Err(6);
            }
            let mut out = [0u8; 52];
            out[..4].copy_from_slice(&st[3].to_le_bytes());
            out[20..28].copy_from_slice(&filetime_from_unix(st[1]).to_le_bytes());
            out[36..40].copy_from_slice(&st[0].to_le_bytes());
            out[40..44].copy_from_slice(&1u32.to_le_bytes());
            out[44..48].copy_from_slice(&st[5].to_le_bytes());
            out[48..52].copy_from_slice(&st[4].to_le_bytes());
            write_guest_bytes(is_vm86, use32, *ds, *edx, &out);
            Ok(None)
        }
        // 71A7h FILETIME <-> DOS datetime
        0xA7 => match (*ebx & 0xFF) as u8 {
            0 => {
                let mut bytes = [0u8; 8];
                let base = if is_vm86 {
                    ((*ds as u32) << 4).wrapping_add(*esi & 0xFFFF)
                } else if use32 {
                    *esi
                } else {
                    *esi & 0xFFFF
                };
                for k in 0..8 {
                    bytes[k] = if is_vm86 {
                        unsafe { flat_read_u8(base.wrapping_add(k as u32)) }
                    } else {
                        unsafe { sel_read_u8(*ds, base.wrapping_add(k as u32)) }
                    };
                }
                let (t, d, hund) = filetime_to_dos(u64::from_le_bytes(bytes)).ok_or(13u16)?;
                *ecx = (*ecx & !0xFFFF) | t as u32;
                *edx = (*edx & !0xFFFF) | d as u32;
                *ebx = (*ebx & !0xFF00) | ((hund as u32) << 8);
                Ok(None)
            }
            1 => {
                let ft = dos_to_filetime(
                    (*ecx & 0xFFFF) as u16,
                    (*edx & 0xFFFF) as u16,
                    ((*ebx >> 8) & 0xFF) as u8,
                )
                .ok_or(13u16)?;
                write_guest_bytes(is_vm86, use32, *es, *edi, &ft.to_le_bytes());
                Ok(None)
            }
            _ => Err(1),
        },
        // 71A8h generate short filename without numeric tail
        0xA8 => {
            if (*edx & 0xFF) != 0x11 {
                return Err(0x7100);
            }
            let fmt = ((*edx >> 8) & 0xFF) as u8;
            if fmt > 1 {
                return Err(123);
            }
            let mut raw = [0u8; 264];
            let len = read_lfn_string(is_vm86, use32, *ds, *esi, &mut raw)?;
            if len == 0 || raw[..len].iter().any(|&b| b < 32 || b"\\/:*?\"<>|".contains(&b)) {
                return Err(123);
            }
            let dot = raw[..len].iter().rposition(|&b| b == b'.');
            let (raw_b, raw_e) = match dot {
                Some(d) => (&raw[..d], &raw[d + 1..len]),
                None => (&raw[..len], &b""[..]),
            };
            let mut base = [0u8; 8];
            let mut blen = 0usize;
            for &b in raw_b {
                if blen >= 8 {
                    break;
                }
                if b == b' ' || b == b'.' {
                    continue;
                }
                base[blen] = if b.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~".contains(&b) {
                    b.to_ascii_uppercase()
                } else {
                    b'_'
                };
                blen += 1;
            }
            if blen == 0 {
                return Err(123);
            }
            let mut ext = [0u8; 3];
            let mut elen = 0usize;
            for &b in raw_e {
                if elen >= 3 {
                    break;
                }
                if b == b' ' || b == b'.' {
                    continue;
                }
                ext[elen] = if b.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~".contains(&b) {
                    b.to_ascii_uppercase()
                } else {
                    b'_'
                };
                elen += 1;
            }
            if fmt == 0 {
                let mut fcb = [b' '; 11];
                fcb[..blen].copy_from_slice(&base[..blen]);
                fcb[8..8 + elen].copy_from_slice(&ext[..elen]);
                write_guest_bytes(is_vm86, use32, *es, *edi, &fcb);
            } else {
                let mut out = [0u8; 12];
                out[..blen].copy_from_slice(&base[..blen]);
                let mut olen = blen;
                if elen > 0 {
                    out[olen] = b'.';
                    olen += 1;
                    out[olen..olen + elen].copy_from_slice(&ext[..elen]);
                    olen += elen;
                }
                write_guest_asciiz(is_vm86, use32, *es, *edi, &out[..olen]);
            }
            Ok(None)
        }
        _ => Err(0x7100),
    })();

    match res {
        Ok(Some(ax)) => {
            *eax = (*eax & !0xFFFF) | ax as u32;
            *flags &= !EFLAGS_CF;
        }
        Ok(None) => {
            *flags &= !EFLAGS_CF;
        }
        Err(e) => {
            *eax = (*eax & !0xFFFF) | e as u32;
            *flags |= EFLAGS_CF;
        }
    }
    true
}
