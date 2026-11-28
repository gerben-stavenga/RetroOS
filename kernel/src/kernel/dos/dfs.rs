//! DFS — DOS File System wrapper over VFS.
//!
//! DFS exposes DOS semantics (drive letters, backslashes, uppercase canonical
//! form, case-insensitive lookup) over the case-sensitive VFS. Mirrors
//! DOSBox: the underlying filesystem is Linux-style; DFS walks it
//! component-by-component to map each DOS component to the real on-disk
//! case name. Drive `C:` is the default DOS root; `A:`/`B:` map to the
//! floppy slots; additional letters come from configured mounts.
//!
//! Letters are valid per DRIVE, not per media (MS-DOS semantics): A: with
//! no image inserted selects fine and fails at access time, like a real
//! empty drive — the slot mounts are permanent, so resolution always has
//! somewhere to land.
//!
//! All DOS INT 21h path-bearing handlers must route through DFS — never
//! touch the raw VFS directly from the DOS layer.
//!
//! Errors follow DOS conventions: 2=file not found, 3=path not found,
//! 15=invalid drive.
//!
//! Cwd is stored per the CDS convention: uppercase, no drive letter,
//! no leading or trailing backslash. Root is the empty string. e.g.
//! `"BORLANDC\BIN"`.

#![forbid(unsafe_code)]
use crate::kernel::vfs;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

#[path = "dfs_lfn.rs"]
pub mod lfn;

pub const DFS_PATH_MAX: usize = 128;
pub const DFS_CWD_MAX: usize = 64;

// ─── CI cache ──────────────────────────────────────────────────────────────
//
// Per-VFS-dir cache mapping `8.3 alias` (uppercased, DOS-visible) → original
// VFS name. The DOS personality is the only place case-folding lives;
// the VFS itself is POSIX-strict.
//
// Cache key: VFS dir path with no trailing `/` ("" = root).
// Entries retain the underlying directory order for find_first/find_next;
// a separate tree indexes their aliases for O(log N) lookup.
//
// Long names that don't fit 8.3 (legal-char, ≤8 base, ≤3 ext) get an alias
// of the form `BASE~N.EXT` (FAT-style) so DOS programs can both see them in
// dir walks and reach them by name.

pub mod ci {
    use super::*;
    use alloc::sync::Arc;

    #[derive(Clone)]
    pub struct Entry {
        pub original: Arc<[u8]>,
        pub size: u32,
        pub is_dir: bool,
        pub attributes: u8,
        /// Unix epoch seconds; 0 = unknown (the DTA then shows a blank date).
        pub mtime: u32,
    }

    struct DirCi {
        entries: Vec<(Arc<[u8]>, Entry)>,
        aliases: BTreeMap<Arc<[u8]>, usize>,
    }

    struct Cache {
        dirs: BTreeMap<Vec<u8>, Arc<DirCi>>,
        generation: u64,
    }

    static CACHE: spin::Mutex<Cache> = spin::Mutex::new(Cache {
        dirs: BTreeMap::new(),
        generation: u64::MAX,
    });

    /// Trim trailing `/` so cache keys are canonical.
    fn norm(vfs_dir: &[u8]) -> &[u8] {
        if vfs_dir.last() == Some(&b'/') { &vfs_dir[..vfs_dir.len() - 1] } else { vfs_dir }
    }

    #[inline(never)]
    fn build(vfs_dir: &[u8]) -> DirCi {
        // VFS readdir wants the prefix with a trailing `/` (or empty for root).
        let mut readdir_key = vfs_dir.to_vec();
        if !readdir_key.is_empty() && readdir_key.last() != Some(&b'/') {
            readdir_key.push(b'/');
        }
        let mut dir = DirCi {
            entries: Vec::new(),
            aliases: BTreeMap::new(),
        };
        let mut listed = Vec::new();
        let mut idx = 0usize;
        while let Some(e) = vfs::readdir(&readdir_key, idx) {
            listed.push(e);
            idx += 1;
        }
        let host_paths = crate::kernel::linux::environment::uses_host_paths();
        if host_paths {
            // DOS has no link entry type. Match Samba's view of Unix links,
            // including metadata from the target and no entry for a dangling link.
            listed.retain_mut(|entry| {
                if !entry.is_symlink { return true; }
                let child = [readdir_key.as_slice(), &entry.name[..entry.name_len]].concat();
                let Some(target) = vfs::stat(&child, true) else { return false; };
                entry.is_dir = target.is_dir;
                entry.is_symlink = false;
                entry.size = target.size;
                entry.mtime = target.mtime.unwrap_or(0);
                entry.dos_attributes = entry.dos_attributes.map(|attr| attr | u8::from(target.mode & 0o222 == 0));
                true
            });
            // Native and SMB directory enumeration can return different orders.
            // Assign colliding DOS aliases in the same order on both backends.
            listed.sort_unstable_by(|a, b| a.name[..a.name_len].cmp(&b.name[..b.name_len]));
        }
        let aliases = assign_directory_aliases(&listed);
        for (e, alias) in listed.into_iter().zip(aliases) {
            let original = Arc::<[u8]>::from(&e.name[..e.name_len]);
            // DOS has no symbolic-link file type. Present a link to a
            // directory as the directory it resolves to, otherwise file
            // managers such as DN/NC render it as a file and refuse to enter
            // it even though CHDIR on the same path succeeds.
            let is_dir = if e.is_dir {
                true
            } else if e.is_symlink {
                let mut child = readdir_key.clone();
                child.extend_from_slice(&original);
                vfs::dir_exists(&child)
            } else {
                false
            };
            let mut attributes = e.dos_attributes.unwrap_or(if is_dir { 0x10 } else { 0x20 });
            if host_paths && attributes == 0x80 {
                // SMB's NORMAL attribute has no DOS equivalent.
                attributes = 0x20;
            }
            if is_dir {
                attributes = (attributes & !0x20) | 0x10;
            }
            let entry_index = dir.entries.len();
            let alias = Arc::<[u8]>::from(alias);
            dir.aliases.insert(alias.clone(), entry_index);
            dir.entries.push((alias, Entry {
                original,
                size: if host_paths && is_dir { 0 } else { e.size },
                is_dir,
                attributes,
                mtime: e.mtime,
            }));
        }
        dir
    }

    fn ensure_cached(vfs_dir: &[u8]) -> Arc<DirCi> {
        let key = norm(vfs_dir);
        loop {
            let generation = vfs::directory_generation();
            {
                let mut cache = CACHE.lock();
                if cache.generation != generation {
                    cache.dirs.clear();
                    cache.generation = generation;
                }
                if let Some(dir) = cache.dirs.get(key) { return dir.clone(); }
            }
            let built = Arc::new(build(key));
            if vfs::directory_generation() != generation { continue; }
            let mut cache = CACHE.lock();
            if cache.generation != generation { continue; }
            return cache.dirs.entry(key.to_vec()).or_insert(built).clone();
        }
    }

    /// Look up an uppercase 8.3 alias and retain the original VFS name.
    pub fn lookup(vfs_dir: &[u8], alias: &[u8]) -> Option<Arc<[u8]>> {
        let dir = ensure_cached(vfs_dir);
        if let Some(&index) = dir.aliases.get(alias) {
            return Some(dir.entries[index].1.original.clone());
        }
        let decoded = lfn::decode_oem(alias);
        dir.entries.iter().find(|(_, entry)| lfn::equal(&entry.original, &decoded))
            .map(|(_, entry)| entry.original.clone())
    }

    /// LFN lookup accepts either namespace spelling; matching policy is DOS
    /// policy even when the backing filesystem is case-sensitive.
    pub fn lookup_lfn(vfs_dir: &[u8], name: &[u8]) -> Option<(Arc<[u8]>, Entry)> {
        let dir = ensure_cached(vfs_dir);
        dir.entries.iter().find(|(alias, _)| lfn::equal(&lfn::decode_oem(alias), name))
            .or_else(|| dir.entries.iter().find(|(_, entry)| lfn::equal(&entry.original, name)))
            .cloned()
    }

    /// Get the entry at `idx` in the backing directory's order.
    pub fn entry_at(vfs_dir: &[u8], idx: usize) -> Option<(Arc<[u8]>, Entry)> {
        ensure_cached(vfs_dir).entries.get(idx).cloned()
    }

}

/// FAT-style 8.3 chars: A-Z 0-9 plus a small set of punctuation. Lowercase
/// letters are "legal" too (they uppercase fine); space and other punct are
/// not. Used to decide whether a name fits 8.3 and to filter chars when
/// generating an alias.
fn is_dos_legal(b: u8) -> bool {
    b >= 0x80 || matches!(b,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9'
        | b'!' | b'#' | b'$' | b'%' | b'&' | b'\''
        | b'(' | b')' | b'-' | b'@' | b'^' | b'_'
        | b'`' | b'{' | b'}' | b'~')
}

fn oem_upper(byte: u8) -> u8 {
    lib::codepage::current_codepage().uppercase(byte)
}

fn upper_oem(name: &[u8]) -> Vec<u8> {
    name.iter().map(|&byte| oem_upper(byte)).collect()
}

/// True if the name fits a strict DOS 8.3 (single dot, ≤8 base, ≤3 ext, all
/// legal chars) — in which case its uppercase form IS the alias, no `~N`.
fn fits_8_3(name: &[u8]) -> bool {
    let dots: usize = name.iter().filter(|&&b| b == b'.').count();
    if dots > 1 { return false; }
    let (base, ext) = match name.iter().position(|&b| b == b'.') {
        Some(p) => (&name[..p], &name[p + 1..]),
        None => (name, &b""[..]),
    };
    // A DOS directory entry always has a basename. Unix dotfiles such as
    // `.INI` are long names from the DOS namespace's point of view; exposing
    // `.INI` verbatim makes file managers confuse it with a dot entry.
    if base.is_empty() || base.len() > 8 || ext.len() > 3 { return false; }
    base.iter().all(|&b| is_dos_legal(b))
        && ext.iter().all(|&b| is_dos_legal(b))
}

/// Generate the 8.3 alias for `name`, avoiding collisions in `existing`.
/// Short legal names → uppercased verbatim. Long/illegal → `BASE~N.EXT` with
/// N grown until unique; base shrinks as digits grow so alias stays ≤8 base.
#[inline(never)]
fn compute_alias_8_3(name: &[u8], existing: &BTreeMap<Vec<u8>, usize>) -> Vec<u8> {
    let (oem_name, replaced) = lfn::encode_oem(name);
    if !replaced && fits_8_3(&oem_name) {
        let alias = upper_oem(&oem_name);
        if !alias_taken(&alias, existing) {
            return alias;
        }
    }

    let last_dot = oem_name.iter().rposition(|&b| b == b'.').unwrap_or(oem_name.len());
    let base_src = &oem_name[..last_dot];
    let ext_src = if last_dot < oem_name.len() { &oem_name[last_dot + 1..] } else { &b""[..] };

    let base_clean: Vec<u8> = base_src.iter()
        .filter(|&&b| is_dos_legal(b))
        .map(|&b| oem_upper(b))
        .collect();
    let ext_clean: Vec<u8> = ext_src.iter()
        .filter(|&&b| is_dos_legal(b))
        .map(|&b| oem_upper(b))
        .take(3)
        .collect();

    for n in 1u32..=999_999 {
        let mut digits = [0u8; 8];
        let mut nn = n;
        let mut tmp = [0u8; 8];
        let mut tlen = 0;
        if nn == 0 { tmp[0] = b'0'; tlen = 1; }
        while nn > 0 { tmp[tlen] = b'0' + (nn % 10) as u8; tlen += 1; nn /= 10; }
        for i in 0..tlen { digits[i] = tmp[tlen - 1 - i]; }
        let dn = &digits[..tlen];

        // base + ~ + dn ≤ 8 chars; reserve room for `~` and the digits.
        let max_base = 8usize.saturating_sub(1 + dn.len());
        let prefix_len = base_clean.len().min(max_base);

        let mut alias = Vec::with_capacity(8 + 1 + 3);
        alias.extend_from_slice(&base_clean[..prefix_len]);
        alias.push(b'~');
        alias.extend_from_slice(dn);
        if !ext_clean.is_empty() {
            alias.push(b'.');
            alias.extend_from_slice(&ext_clean);
        }
        if !alias_taken(&alias, existing) {
            return alias;
        }
    }
    // Ran out of digits — fall back to a guaranteed-unique key. Shouldn't
    // happen in practice (>1M same-prefix files in one dir).
    upper_oem(&oem_name)
}

/// Native aliases are authoritative. Reserve them and real 8.3 filenames
/// before synthesizing any aliases, regardless of directory enumeration order.
fn assign_directory_aliases(entries: &[vfs::DirEntry]) -> Vec<Vec<u8>> {
    let mut assigned = alloc::vec![None; entries.len()];
    let mut used = BTreeMap::new();
    for native in [true, false] {
        for (index, entry) in entries.iter().enumerate() {
            if assigned[index].is_some() { continue; }
            let name = if native {
                let Some(short) = &entry.short_name else { continue };
                short.as_bytes()
            } else {
                let (name, replaced) = lfn::encode_oem(&entry.name[..entry.name_len]);
                if replaced || !fits_8_3(&name) { continue; }
                let alias = upper_oem(&name);
                if !used.contains_key(&alias) {
                    used.insert(alias.clone(), index);
                    assigned[index] = Some(alias);
                }
                continue;
            };
            let alias = upper_oem(name);
            if !used.contains_key(&alias) {
                used.insert(alias.clone(), index);
                assigned[index] = Some(alias);
            }
        }
    }
    entries.iter().enumerate().map(|(index, entry)| {
        assigned[index].take().unwrap_or_else(|| {
            let alias = compute_alias_8_3(&entry.name[..entry.name_len], &used);
            used.insert(alias.clone(), index);
            alias
        })
    }).collect()
}

fn alias_taken(alias: &[u8], existing: &BTreeMap<Vec<u8>, usize>) -> bool {
    existing.contains_key(alias)
}

/// Additional boot-mounted partitions. H: is assigned explicitly to network shares.
pub const EXTRA_DRIVES: [(u8, &[u8]); 7] = [
    (b'E', b"disk1/"), (b'F', b"disk2/"), (b'G', b"disk3/"),
    (b'I', b"disk4/"), (b'J', b"disk5/"), (b'K', b"disk6/"), (b'L', b"disk7/"),
];

static CONFIGURED_LAYOUT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static CONFIG_DRIVES: spin::Mutex<Vec<(u8, &'static [u8])>> = spin::Mutex::new(Vec::new());

pub fn reset_configured_drives() { CONFIG_DRIVES.lock().clear(); CONFIGURED_LAYOUT.store(false, core::sync::atomic::Ordering::Relaxed); set_c_root(b""); }

pub(crate) fn configure_c_root(prefix: &[u8]) {
    CONFIGURED_LAYOUT.store(true, core::sync::atomic::Ordering::Relaxed);
    set_c_root(prefix);
}

pub fn configure_drive(drive: u8, prefix: &'static [u8]) {
    if drive == b'C' { configure_c_root(prefix); return; }
    CONFIGURED_LAYOUT.store(true, core::sync::atomic::Ordering::Relaxed);
    CONFIG_DRIVES.lock().push((drive, prefix));
}

pub fn extra_drive_prefix(drive: u8) -> Option<&'static [u8]> {
    let drive = drive.to_ascii_uppercase();
    if let Some((_, prefix)) = CONFIG_DRIVES.lock().iter().find(|&&(d, _)| d == drive) {
        return Some(*prefix);
    }
    if CONFIGURED_LAYOUT.load(core::sync::atomic::Ordering::Relaxed) { return None; }
    EXTRA_DRIVES.iter().find(|&&(letter, prefix)|
        letter == drive && vfs::is_mounted(prefix)).map(|&(_, prefix)| prefix)
}

pub fn drive_available(drive: u8) -> bool {
    match drive.to_ascii_uppercase() {
        b'A'..=b'D' => true,
        drive => extra_drive_prefix(drive).is_some(),
    }
}

pub fn last_drive() -> u8 {
    (b'A'..=b'Z').rev().find(|&drive| drive_available(drive)).unwrap_or(b'D') - b'A' + 1
}

/// Return the drive and relative path for an additional mounted partition.
fn extra_vfs_path(path: &[u8]) -> Option<(u8, &[u8])> {
    let configured = CONFIG_DRIVES.lock();
    configured.iter().chain(EXTRA_DRIVES.iter().filter(|_| !CONFIGURED_LAYOUT.load(core::sync::atomic::Ordering::Relaxed))).find_map(|&(drive, prefix)| {
        let root = &prefix[..prefix.len() - 1];
        if vfs::is_mounted(prefix) {
            if path == root { return Some((drive, &path[path.len()..])); }
            if let Some(rest) = path.strip_prefix(prefix) { return Some((drive, rest)); }
        }
        None
    })
}

/// Per-thread DOS filesystem state.
pub struct DfsState {
    cwd: [Vec<u8>; 12],
    current_drive: u8,
    pub lfn_searches: lfn::Searches,
}

impl DfsState {
    pub const fn new() -> Self {
        Self { cwd: [const { Vec::new() }; 12], current_drive: b'C',
            lfn_searches: lfn::Searches::new() }
    }

    fn drive_slot(drive: u8) -> Option<usize> {
        let drive = drive.to_ascii_uppercase();
        (b'A'..=b'L').contains(&drive).then(|| usize::from(drive - b'A'))
    }

    /// Cwd per AH=47 convention: no drive, no leading `\`, no trailing `\`.
    pub fn get_cwd(&self) -> &[u8] {
        self.get_cwd_for(self.current_drive).unwrap_or(b"")
    }

    pub fn get_cwd_for(&self, drive: u8) -> Option<&[u8]> {
        if !self.drive_available(drive) { return None; }
        let slot = Self::drive_slot(drive)?;
        Some(&self.cwd[slot])
    }

    /// Overwrite cwd with `new_cwd` (expected already in AH=47 form).
    pub fn set_cwd(&mut self, new_cwd: &[u8]) {
        self.set_cwd_for(self.current_drive, new_cwd);
    }

    pub fn set_cwd_for_drive(&mut self, drive: u8, new_cwd: &[u8]) {
        self.set_cwd_for(drive, new_cwd);
    }

    fn set_cwd_for(&mut self, drive: u8, new_cwd: &[u8]) {
        if !self.drive_available(drive) { return; }
        let Some(slot) = Self::drive_slot(drive) else { return };
        self.cwd[slot] = new_cwd.to_vec();
    }

    pub(super) fn drive_available(&self, drive: u8) -> bool {
        drive_available(drive)
    }

    /// Select an available DOS drive, including additional mounted partitions.
    pub fn select_drive(&mut self, drive: u8) -> bool {
        let drive = drive.to_ascii_uppercase();
        if !self.drive_available(drive) {
            return false;
        }
        self.current_drive = drive;
        true
    }

    /// DOS zero-based drive number (A=0, C=2, D=3).
    pub fn current_drive_number(&self) -> u8 {
        self.current_drive - b'A'
    }

    /// Initialize DFS cwd from a VFS-form path (lowercase, forward-slash).
    /// Strips leading/trailing `/`, uppercases, converts `/` to `\`.
    /// Called when a DOS thread is spawned by non-DOS code.
    ///
    /// A DOS→DOS fork passes the parent's DRIVE-QUALIFIED cwd instead
    /// (`"D:"`, `"C:BOOT"`): the child must inherit the parent's current
    /// drive, or a program started from D:\ resolves its relative opens
    /// against C:\ (the DOS/4GW stub failed to find dos4gw.exe this way).
    /// The prefix is unambiguous — VFS-form paths never contain a colon.
    pub fn init_from_vfs(&mut self, vfs_cwd: &[u8]) {
        let mut s = vfs_cwd;
        if s.len() >= 2 && s[1] == b':' && s[0].is_ascii_alphabetic() {
            let drive = s[0].to_ascii_uppercase();
            if self.drive_available(drive)
                && let Some(slot) = Self::drive_slot(drive)
            {
                self.current_drive = drive;
                self.store_cwd_slot(slot, &s[2..]);
                return;
            }
        }
        while s.first() == Some(&b'/') { s = &s[1..]; }
        if let Some((drive, rest)) = extra_vfs_path(s) {
            self.current_drive = drive;
            self.store_cwd_slot(usize::from(drive - b'A'), rest);
            return;
        }
        // Strip the C: root prefix (c_root) so the cwd is stored relative to C:\
        // (e.g. "home/retroos/boot" → "boot" → "BOOT"), not the raw VFS path —
        // otherwise the DOS cwd is a driveless "HOME\RETROOS\BOOT" and every
        // cwd-relative open fails.
        let cr = c_root();
        let cr = cr.as_bytes();
        if s.len() >= cr.len() && &s[..cr.len()] == cr {
            s = &s[cr.len()..];
        }
        self.store_cwd_slot(2, s);
    }

    /// Store a forward-slash path as `cwd[slot]` in AH=47 form (uppercase,
    /// backslashes, no leading/trailing separator).
    fn store_cwd_slot(&mut self, slot: usize, mut s: &[u8]) {
        while s.first() == Some(&b'/') { s = &s[1..]; }
        while s.last() == Some(&b'/') { s = &s[..s.len()-1]; }
        let (name, _) = lfn::encode_oem(s);
        self.cwd[slot] = name.iter().map(|&b| if b == b'/' { b'\\' } else { oem_upper(b) }).collect();
    }

    /// Resolve a DOS input path to absolute DOS form `"X:\UPPER\PATH"`.
    /// Rules (matching DOS/CDS semantics):
    ///   - "X:..."         → drive X (ignored cwd unless no `\` after colon)
    ///   - "\..." / "/..." → current drive's root
    ///   - other           → current drive's cwd + path
    ///
    /// All `/` become `\`, all letters uppercased.
    /// Every available drive retains an independent current directory.
    pub fn resolve(&self, dos_in: &[u8], out: &mut [u8; DFS_PATH_MAX]) -> Result<usize, i32> {
        let mut pos: usize = 0;

        // Parse optional drive prefix.
        let (drive, rest) = if dos_in.len() >= 2 && dos_in[1] == b':' {
            (dos_in[0].to_ascii_uppercase(), &dos_in[2..])
        } else {
            (self.current_drive, dos_in)
        };
        if !self.drive_available(drive) {
            return Err(15);
        }

        // Emit "X:\"
        if pos + 3 > out.len() { return Err(3); }
        out[pos] = drive; out[pos+1] = b':'; out[pos+2] = b'\\';
        pos += 3;

        let absolute = !rest.is_empty() && (rest[0] == b'\\' || rest[0] == b'/');
        let rest = if absolute { &rest[1..] } else { rest };

        if !absolute {
            let cwd = self.get_cwd_for(drive).unwrap_or(b"");
            for &b in cwd {
                if pos >= out.len() { return Err(3); }
                out[pos] = b; pos += 1;
            }
            if !cwd.is_empty() && !rest.is_empty() {
                if pos >= out.len() { return Err(3); }
                out[pos] = b'\\'; pos += 1;
            }
        }

        for &b in rest {
            if pos >= out.len() { return Err(3); }
            out[pos] = if b == b'/' { b'\\' } else { oem_upper(b) };
            pos += 1;
        }

        // Canonicalize components and collapse `.` and `..` in place. DOS
        // ignores spaces in short paths; some programs pass an 8.3 name copied
        // directly from a space-padded field (for example `"LH66.RLE    "`).
        // NC issues
        // INT 21 AH=3Bh with literal ".." when navigating up; DN tracks
        // cwd itself and sends the parent absolute path, which is why
        // it never tripped this. Without collapsing, we hand
        // "C:\GAMES\PRINCE\.." to the VFS and get path-not-found.
        pos = canonicalize_components(out, pos);

        // Collapse any trailing '\' except the one right after "X:"
        while pos > 3 && out[pos-1] == b'\\' { pos -= 1; }

        Ok(pos)
    }

    /// Convert an absolute DOS path (output of `resolve`) to the VFS form
    /// `vfs::open` expects. Walks each DOS component through DFS's per-dir
    /// CI cache to recover the canonical (mixed-case) VFS name; the VFS
    /// itself is POSIX-strict.
    pub fn to_vfs_open(abs_dos: &[u8], out: &mut [u8]) -> Result<usize, i32> {
        let (mut pos, rest) = strip_drive_prefix(abs_dos, out)?;
        walk_components(rest, out, &mut pos, /*allow_missing_last=*/false, /*lfn=*/false)?;
        Ok(pos)
    }

    /// Same as `to_vfs_open` but the final component may not exist yet —
    /// that basename is appended verbatim (uppercase, as produced by
    /// `resolve`). Intermediate directories must exist.
    /// Use for CREATE / UNLINK / RENAME (destination) / MKDIR.
    pub fn to_vfs_create(abs_dos: &[u8], out: &mut [u8]) -> Result<usize, i32> {
        let (mut pos, rest) = strip_drive_prefix(abs_dos, out)?;
        walk_components(rest, out, &mut pos, /*allow_missing_last=*/true, /*lfn=*/false)?;
        Ok(pos)
    }

    /// Win32 paths accept case-insensitive long names, not only DOS aliases.
    pub fn to_vfs_open_lfn(abs_dos: &[u8], out: &mut [u8]) -> Result<usize, i32> {
        let (mut pos, rest) = strip_drive_prefix(abs_dos, out)?;
        walk_components(rest, out, &mut pos, /*allow_missing_last=*/false, /*lfn=*/true)?;
        Ok(pos)
    }

    pub fn to_vfs_create_lfn(abs_dos: &[u8], out: &mut [u8]) -> Result<usize, i32> {
        let (mut pos, rest) = strip_drive_prefix(abs_dos, out)?;
        walk_components(rest, out, &mut pos, /*allow_missing_last=*/true, /*lfn=*/true)?;
        Ok(pos)
    }

    /// Change directory to `dos_in`. Returns 0 on success, else DOS error.
    pub fn chdir(&mut self, dos_in: &[u8]) -> i32 {
        let mut abs = [0u8; DFS_PATH_MAX];
        let alen = match self.resolve(dos_in, &mut abs) {
            Ok(n) => n,
            Err(e) => return e,
        };
        // Walk the path as an existing directory.
        let mut vfs_buf = alloc::vec![0u8; vfs::PATH_KEY_MAX];
        let vlen = match Self::to_vfs_open(&abs[..alen], &mut vfs_buf) {
            Ok(n) => n,
            Err(e) => return e,
        };
        if !vfs::dir_exists(&vfs_buf[..vlen]) { return 3; }

        // Store this drive's cwd as the chunk after "X:\", converted to AH=47 form.
        // `abs[3..alen]` is already uppercase backslash DOS form.
        let new_cwd = &abs[3..alen];
        self.set_cwd_for(abs[0], new_cwd);
        0
    }
}

/// The VFS subtree that DOS drive `C:` maps to — `home/retroos/` on a Unix
/// root, or the entire selected FAT volume, unless BootConfig supplies an
/// explicit override. Linux keeps the real `/`.
/// DOS startup files live in the ordinary `c_root() + "RETROOS/"` directory.
#[derive(Clone, Copy)]
pub struct DriveRoot {
    bytes: [u8; 128],
    len: usize,
}
impl DriveRoot {
    pub fn as_bytes(&self) -> &[u8] { &self.bytes[..self.len] }
}
static C_ROOT: spin::Mutex<DriveRoot> = spin::Mutex::new(DriveRoot { bytes: [0; 128], len: 0 });

/// Set the C: → VFS prefix during storage setup.
pub fn set_c_root(prefix: &[u8]) {
    let mut root = C_ROOT.lock();
    let len = prefix.len().min(root.bytes.len());
    root.bytes[..len].copy_from_slice(&prefix[..len]);
    root.len = len;
}

/// A snapshot of the C: → VFS prefix (e.g. `home/retroos/`).
pub fn c_root() -> DriveRoot { *C_ROOT.lock() }

/// Convert a VFS-form path back to drive-qualified DOS form. Used only on
/// the initial exec path, where we have an already-resolved VFS path and
/// need a DOS form for the env program-path suffix: `C:\REST` (uppercased,
/// `/` → `\`). The `C_ROOT` prefix is stripped (it's implied by `C:`).
pub fn vfs_to_dos(vfs: &[u8], out: &mut [u8; DFS_PATH_MAX]) -> usize {
    let mut s = vfs;
    while s.first() == Some(&b'/') { s = &s[1..]; }
    let drive = if let Some((drive, rest)) = extra_vfs_path(s) {
        s = rest;
        drive
    } else {
        if let Some(rest) = s.strip_prefix(c_root().as_bytes()) { s = rest; }
        b'C'
    };
    let mut pos = 0;
    if pos + 3 > out.len() { return pos; }
    out[pos] = drive; out[pos+1] = b':'; out[pos+2] = b'\\';
    pos += 3;
    let (name, _) = lfn::encode_oem(s);
    for &b in &name {
        if pos >= out.len() { break; }
        out[pos] = if b == b'/' { b'\\' } else { oem_upper(b) };
        pos += 1;
    }
    pos
}

// ─── internal helpers ────────────────────────────────────────────────────────

/// Map `"X:\..."` → VFS prefix. Writes the prefix into `out`, returns the new
/// `pos` and the remaining DOS path (after `"X:\"`).
fn strip_drive_prefix<'a>(abs_dos: &'a [u8], out: &mut [u8])
    -> Result<(usize, &'a [u8]), i32>
{
    if abs_dos.len() < 3 || abs_dos[1] != b':' || abs_dos[2] != b'\\' {
        return Err(3);
    }
    let root;
    let prefix: &[u8] = match abs_dos[0] {
        b'A' => b"floppya/",
        b'B' => b"floppyb/",
        b'C' => { root = c_root(); root.as_bytes() },
        b'D' => b"cdrom/",
        drive => extra_drive_prefix(drive).ok_or(15)?,
    };
    // c_root carries a trailing slash (for path concat); the component walk
    // re-adds slashes, so write it WITHOUT the trailing one (and "" → root).
    let prefix = if prefix.last() == Some(&b'/') { &prefix[..prefix.len() - 1] } else { prefix };
    let mut pos = 0;
    if prefix.len() > out.len() { return Err(3); }
    for &b in prefix {
        out[pos] = b; pos += 1;
    }
    Ok((pos, &abs_dos[3..]))
}

/// Walk DOS path components, mapping each through the CI cache to its
/// VFS-canonical name. Each component arrives uppercased (output of
/// `resolve`); the cache key is also uppercase so it's a direct match.
/// Writes the resolved VFS path into `out` starting at `*pos`.
///
/// `allow_missing_last`: when true, a final component that's not in the
/// cache is written verbatim (used by CREATE — the basename doesn't exist
/// yet). Otherwise a missing final component is `2` (file not found) and a
/// missing intermediate is `3` (path not found).
fn walk_components(
    rest: &[u8],
    out: &mut [u8],
    pos: &mut usize,
    allow_missing_last: bool,
    lfn: bool,
) -> Result<(), i32> {
    if rest.is_empty() { return Ok(()); }

    let mut i = 0;
    while i < rest.len() {
        let start = i;
        while i < rest.len() && rest[i] != b'\\' { i += 1; }
        let comp = &rest[start..i];
        let is_last = i == rest.len();

        if comp.is_empty() {
            if !is_last { i += 1; }
            continue;
        }

        // `pos > 0` ⇒ we've already written a parent path, append a slash
        // before the next component. The `out[..*pos]` slice (without the
        // trailing slash) is the cache key.
        let dir_slice = &out[..*pos];
        let original = if lfn {
            ci::lookup_lfn(dir_slice, comp).map(|(_, entry)| entry.original)
        } else {
            ci::lookup(dir_slice, comp)
        };
        match original {
            Some(original) => {
                if *pos > 0 {
                    if *pos >= out.len() { return Err(3); }
                    out[*pos] = b'/'; *pos += 1;
                }
                for &b in original.iter() {
                    if *pos >= out.len() { return Err(3); }
                    out[*pos] = b; *pos += 1;
                }
            }
            None => {
                if is_last && allow_missing_last {
                    if *pos > 0 {
                        if *pos >= out.len() { return Err(3); }
                        out[*pos] = b'/'; *pos += 1;
                    }
                    let decoded = if lfn { comp.to_vec() } else { lfn::decode_oem(comp) };
                    for &b in &decoded {
                        if *pos >= out.len() { return Err(3); }
                        out[*pos] = b; *pos += 1;
                    }
                } else if is_last {
                    return Err(2); // file not found
                } else {
                    return Err(3); // path not found
                }
            }
        }

        if !is_last { i += 1; }
    }
    Ok(())
}

/// Canonicalize components in an absolute DOS path `"X:\..."`: discard
/// spaces, collapse `.`, and let `..` pop the previous component without ever
/// going below the `"X:\"` root. Returns the new length.
fn canonicalize_components(buf: &mut [u8], len: usize) -> usize {
    const ROOT_END: usize = 3; // "X:\"
    if len <= ROOT_END { return len; }
    let mut write = ROOT_END;
    let mut read = ROOT_END;
    while read < len {
        while read < len && buf[read] == b'\\' { read += 1; }
        if read >= len { break; }
        let comp_start = read;
        while read < len && buf[read] != b'\\' { read += 1; }
        let mut comp_end = comp_start;
        for src in comp_start..read {
            if buf[src] != b' ' {
                buf[comp_end] = buf[src];
                comp_end += 1;
            }
        }
        let comp_len = comp_end - comp_start;
        let is_dot = comp_len == 1 && buf[comp_start] == b'.';
        let is_dotdot = comp_len == 2 && buf[comp_start] == b'.' && buf[comp_start + 1] == b'.';
        if comp_len == 0 || is_dot {
            // skip
        } else if is_dotdot {
            // pop last written component (and its leading '\')
            while write > ROOT_END && buf[write - 1] != b'\\' { write -= 1; }
            if write > ROOT_END { write -= 1; }
        } else {
            if write > ROOT_END {
                buf[write] = b'\\';
                write += 1;
            }
            // write <= comp_start always (read advances first), so the
            // forward in-place copy can't clobber unread source bytes.
            for i in 0..comp_len {
                buf[write + i] = buf[comp_start + i];
            }
            write += comp_len;
        }
    }
    write
}

#[cfg(test)]
mod tests {
    #[test]
    fn cp437_short_names_cross_the_utf8_vfs_boundary() {
        let page = lib::codepage::current_codepage();
        assert_eq!(page.id, 437);
        assert!(lib::codepage::codepage(850).is_some());
        for byte in u8::MIN..=u8::MAX {
            assert_eq!(page.encode_exact(page.decode(byte)), Some(byte));
            assert_eq!(page.encode_display(page.decode(byte)), byte);
        }
        assert_eq!(page.encode_display('—'), b'-');
        assert_eq!(page.encode_display('⇒'), 0x1a); // right arrow glyph
        assert_eq!(page.encode_display('\u{00a0}'), 0xff); // exact beats space lookalike
        assert_eq!(page.encode_display('🦀'), 0xfe);
        let dfs = DfsState::new();
        let mut absolute = [0; DFS_PATH_MAX];
        let len = dfs.resolve(b"C:\\caf\x82.txt", &mut absolute).unwrap();
        assert_eq!(&absolute[..len], b"C:\\CAF\x90.TXT");
        assert_eq!(compute_alias_8_3("café.txt".as_bytes(), &BTreeMap::new()), b"CAF\x90.TXT");
        assert_eq!(lfn::decode_oem(b"CAF\x90.TXT"), "CAFÉ.TXT".as_bytes());
    }

    use super::{DfsState, DFS_PATH_MAX, compute_alias_8_3, lfn, strip_drive_prefix};
    use alloc::collections::BTreeMap;

    #[test]
    fn native_fat_aliases_and_real_short_names_are_reserved_before_generated_aliases() {
        use crate::kernel::vfs::{DirEntry, ShortName};
        let names: &[(&[u8], Option<&[u8]>)] = &[
            (b"My long ext4 filename.txt", None),
            (b"MYLONG~1.TXT", None),
            (b"My long FAT filename.txt", Some(b"MYLONG~2.TXT")),
        ];
        let entries: alloc::vec::Vec<_> = names.iter().map(|(name, short)| {
            let mut entry = DirEntry {
                name: alloc::vec![0; name.len()], name_len: name.len(), short_name: short.and_then(ShortName::new),
                size: 0, is_dir: false, is_symlink: false, mode: 0o644,
                dos_attributes: None, mtime: 0, node: 0, mount_idx: 0,
            };
            entry.name[..name.len()].copy_from_slice(name);
            entry
        }).collect();
        let aliases = super::assign_directory_aliases(&entries);
        assert_eq!(aliases[0], b"MYLONG~3.TXT");
        assert_eq!(aliases[1], b"MYLONG~1.TXT");
        assert_eq!(aliases[2], b"MYLONG~2.TXT");
    }

    #[test]
    fn colliding_short_names_receive_distinct_dos_aliases() {
        let mut aliases = BTreeMap::new();
        let first = compute_alias_8_3(b"foo", &aliases);
        aliases.insert(first.clone(), 0);
        let second = compute_alias_8_3(b"FOO", &aliases);

        assert_eq!(first, b"FOO");
        assert_eq!(second, b"FOO~1");
    }

    #[test]
    fn unix_dotfile_receives_a_valid_nonempty_dos_basename() {
        let aliases = BTreeMap::new();

        assert!(!super::fits_8_3(b".INI"));
        assert_eq!(compute_alias_8_3(b".INI", &aliases), b"~1.INI");
    }

    #[test]
    fn resolve_discards_spaces_from_each_component() {
        let dfs = DfsState::new();
        let mut out = [0u8; DFS_PATH_MAX];

        let len = dfs.resolve(b"di r   \\lh66 .rle    ", &mut out).unwrap();

        assert_eq!(&out[..len], b"C:\\DIR\\LH66.RLE");
    }

    #[test]
    fn drive_d_maps_to_the_cdrom_slot() {
        let mut dfs = DfsState::new();
        let mut dos = [0u8; DFS_PATH_MAX];
        let mut vfs = [0u8; DFS_PATH_MAX];

        let len = dfs.resolve(b"D:\\DATA\\DESCENT.HOG", &mut dos).unwrap();
        let (prefix_len, rest) = strip_drive_prefix(&dos[..len], &mut vfs).unwrap();
        assert_eq!(&vfs[..prefix_len], b"cdrom");
        assert_eq!(rest, b"DATA\\DESCENT.HOG");

        assert!(dfs.select_drive(b'D'));
        assert_eq!(dfs.current_drive_number(), 3);
        let len = dfs.resolve(b"README.TXT", &mut dos).unwrap();
        assert_eq!(&dos[..len], b"D:\\README.TXT");
    }

    #[test]
    fn unmounted_h_drive_is_unavailable() {
        let mut dfs = DfsState::new();
        let mut out = [0u8; DFS_PATH_MAX];
        assert!(!dfs.select_drive(b'H'));
        assert_eq!(dfs.resolve(b"H:\\FILE.TXT", &mut out), Err(15));
        dfs.init_from_vfs(b"H:DIR");
        assert_eq!(dfs.current_drive_number(), 2);
    }

    #[test]
    fn fork_child_inherits_the_parent_drive() {
        let mut dfs = DfsState::new();
        let mut dos = [0u8; DFS_PATH_MAX];

        // A DOS→DOS fork passes a drive-qualified cwd; the child must
        // resolve relative names against the parent's drive (the DOS/4GW
        // stub execs a bare "dos4gw.exe" from D:\).
        dfs.init_from_vfs(b"D:");
        assert_eq!(dfs.current_drive_number(), 3);
        let len = dfs.resolve(b"dos4gw.exe", &mut dos).unwrap();
        assert_eq!(&dos[..len], b"D:\\DOS4GW.EXE");

        let mut dfs = DfsState::new();
        dfs.init_from_vfs(b"C:RETROOS");
        assert_eq!(dfs.current_drive_number(), 2);
        let len = dfs.resolve(b"X.TXT", &mut dos).unwrap();
        assert_eq!(&dos[..len], b"C:\\RETROOS\\X.TXT");

        // Linux-parent form (no colon) still lands on C: via c_root strip.
        let mut dfs = DfsState::new();
        dfs.init_from_vfs(b"retroos");
        assert_eq!(dfs.current_drive_number(), 2);
        assert_eq!(dfs.get_cwd(), b"RETROOS");
    }

    #[test]
    fn drives_a_and_b_map_to_the_floppy_slots() {
        let mut dfs = DfsState::new();
        let mut dos = [0u8; DFS_PATH_MAX];
        let mut vfs = [0u8; DFS_PATH_MAX];

        let len = dfs.resolve(b"A:\\SUBDIR\\README.TXT", &mut dos).unwrap();
        let (prefix_len, rest) = strip_drive_prefix(&dos[..len], &mut vfs).unwrap();
        assert_eq!(&vfs[..prefix_len], b"floppya");
        assert_eq!(rest, b"SUBDIR\\README.TXT");

        // Letters are valid per drive, not per media: selection succeeds
        // with nothing inserted, and each drive keeps its own cwd.
        assert!(dfs.select_drive(b'B'));
        assert_eq!(dfs.current_drive_number(), 1);
        let len = dfs.resolve(b"GAME.SAV", &mut dos).unwrap();
        assert_eq!(&dos[..len], b"B:\\GAME.SAV");
        let (prefix_len, _) = strip_drive_prefix(&dos[..len], &mut vfs).unwrap();
        assert_eq!(&vfs[..prefix_len], b"floppyb");
    }

    #[test]
    fn installed_dos_pages_roundtrip_and_have_matching_fonts() {
        for id in [437, 850, 852, 866] {
            let page = lib::codepage::codepage(id).unwrap();
            let fonts = page.fonts();
            assert_eq!(fonts.h8.len(), 256 * 8);
            assert_eq!(fonts.h14.len(), 256 * 14);
            assert_eq!(fonts.h16.len(), 256 * 16);
            for byte in u8::MIN..=u8::MAX {
                assert_eq!(page.encode_exact(page.decode(byte)), Some(byte), "page {id} byte {byte:#x}");
            }
        }
        let central = lib::codepage::codepage(852).unwrap();
        assert_eq!(central.decode(0x9f), 'č');
        let cyrillic = lib::codepage::codepage(866).unwrap();
        assert_eq!(cyrillic.decode(0x80), 'А');
        assert_eq!(cyrillic.uppercase(0xa0), 0x80);
    }
}
